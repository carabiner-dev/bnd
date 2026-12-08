// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/carabiner-dev/command/keys"
	"github.com/carabiner-dev/jsonl"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/filters"
	"github.com/policylabs/signer/key"
	"github.com/spf13/cobra"

	"github.com/carabiner-dev/bnd/internal/supplychain"
	"github.com/carabiner-dev/bnd/pkg/render"
)

type getOptions struct {
	collectorOptions
	outFileOptions
	subjectsOptions
	keys.Options
	pki              pkiVerifyOptions
	supplyChainOpts  supplychain.Options
	VerifySignatures bool
	predicates       bool
	statements       bool
	jsonl            bool
	predicateTypes   []string
}

// Validate checks the options
func (ro *getOptions) Validate() error {
	errs := []error{}
	errs = append(errs,
		ro.collectorOptions.Validate(),
		ro.outFileOptions.Validate(),
		ro.Options.Validate(),
		ro.pki.Validate(),
		ro.supplyChainOpts.Validate(),
	)

	if ro.predicates && ro.statements {
		errs = append(errs, errors.New("only --statements or --predicates can be set at a time"))
	}

	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (ro *getOptions) AddFlags(cmd *cobra.Command) {
	ro.collectorOptions.AddFlags(cmd)
	ro.outFileOptions.AddFlags(cmd)
	ro.subjectsOptions.AddFlags(cmd)
	ro.Options.AddFlags(cmd)
	ro.pki.AddFlags(cmd)
	ro.supplyChainOpts.AddFlags(cmd)

	cmd.PersistentFlags().BoolVarP(
		&ro.VerifySignatures, "verify", "v", true, "verify the signatures of read attestations",
	)
	cmd.PersistentFlags().BoolVar(
		&ro.statements, "statements", false, "dump the bare statements (discard any envelopes)",
	)
	cmd.PersistentFlags().BoolVar(
		&ro.predicates, "predicates", false, "dump only the attestation predicates",
	)
	cmd.PersistentFlags().BoolVar(
		&ro.jsonl, "jsonl", false, "dump all read attestations in a JSONL bundle",
	)

	cmd.PersistentFlags().StringSliceVar(
		&ro.predicateTypes, "type", []string{}, "list of predicate types to match",
	)
}

// addGet registers the `get` subcommand and a hidden `read` alias
// that shares the same implementation. Keeping the legacy name as a
// hidden sibling means existing scripts continue to work without
// cluttering the help output.
func addGet(parentCmd *cobra.Command) {
	parentCmd.AddCommand(newGetCmd(false))
	parentCmd.AddCommand(newGetCmd(true))
}

func newGetCmd(asReadAlias bool) *cobra.Command {
	opts := &getOptions{pki: defaultPKIVerifyOptions()}

	use := "get [flags] repo:collector/spec1 [repo:collector/spec2...]"
	short := "get attestations from source repositories"
	if asReadAlias {
		use = "read [flags] repo:collector/spec1 [repo:collector/spec2...]"
		short = "alias for `bnd get`"
	}

	cmd := &cobra.Command{
		Short: short,
		Long: fmt.Sprintf(`
🥨 %s get
The get subcommand retrieves attestations from a source repository.

By using the get subcommand, bnd can retrieve attestations from different
repositories. Under the hood, this subcommand uses AMPEL's attestation
collector and its default drivers. Here are some use examples using different
repository drivers:

Read from a linear JSON file (jsonl):

> bnd get jsonl:attestations.jsonl

Read attestations from a git commit note:

> bnd get note:slsa-framework/slsa-source-poc@82d60d3569844fa1d060000909c6b62e3d3fd947

Read from a GitHub release:

> bnd get release:github.com/example/repo@v1.0.1

Read from the GitHub attestations store and output them as a jsonl file:

> bnd get --jsonl --out=attestations.jsonl github:owner/repo

Read attestations from a directory:

> bnd get fs:/home/files/attestations/

Read all SPDX attestations from a jsonl bundle, extracting the bare
(unsigned) SBOMs:

> bnd get --type="https://spdx.dev/Document" --predicates jsonl:attestations.jsonl

`, appname),
		Use:               use,
		Hidden:            asReadAlias,
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			for _, arg := range args {
				if !slices.Contains(opts.collectors, arg) {
					opts.collectors = append(opts.collectors, arg)
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return fmt.Errorf("validating options: %w", err)
			}

			// Check if the supply chain config should be used
			useConfig, notice := opts.supplyChainOpts.ShouldUseConfig(len(opts.collectors) > 0)
			if notice != "" {
				fmt.Fprintln(os.Stderr, notice)
			}
			if useConfig {
				conf := opts.supplyChainOpts.GetSupplyChainConf()
				opts.AddCollectorStrings(conf.GetRepositories())
				scKeys, err := conf.GetPublicKeys()
				if err != nil {
					return fmt.Errorf("getting supply chain keys: %w", err)
				}
				opts.AddKeys(scKeys...)
			}

			// If there are no collectors, don't err. Just return the help screen
			if len(opts.collectors) == 0 {
				return cmd.Help()
			}

			// Parse any public keys passed in args
			parsedKeys, err := opts.ParseKeys()
			if err != nil {
				return fmt.Errorf("parsing public keys: %w", err)
			}

			agent, err := opts.GetAgent(collector.WithKeys(parsedKeys...))
			if err != nil {
				return fmt.Errorf("creating collector agent: %w", err)
			}

			// The collectors verify the signatures of the artifacts they
			// read with the same trust the attestations get.
			sigVerifier, err := opts.pki.SignatureVerifier()
			if err != nil {
				return err
			}
			if sigVerifier != nil {
				agent.SetVerifier(sigVerifier)
			}

			// Build the fetch options  from the specified options
			funcs := buildFetchOptionFuncs(opts)

			var atts []attestation.Envelope
			// Call the optimized methods if subjects are specified
			if len(opts.Subjects) > 0 {
				subs, err2 := opts.getSubjects()
				if err2 != nil {
					return err2
				}
				atts, err = agent.FetchAttestationsBySubject(cmd.Context(), subs)
			} else {
				// Fetch the attestations
				atts, err = agent.Fetch(context.Background(), funcs...)
			}
			if err != nil {
				return fmt.Errorf("fetching attestations: %w", err)
			}

			o, closer, err := getOutputWriter(opts)
			if err != nil {
				return err
			}
			defer closer()

			if !opts.jsonl && !opts.statements && !opts.predicates {
				fmt.Println("\n🔎  Query Results:")
				fmt.Println("-----------------")
			}

			return renderAttestations(opts, parsedKeys, atts, o)
		},
	}
	opts.AddFlags(cmd)
	return cmd
}

func renderAttestations(opts *getOptions, verificationKeys []key.PublicKeyProvider, atts []attestation.Envelope, o io.Writer) error {
	sigVerifier, err := opts.pki.SignatureVerifier()
	if err != nil {
		return err
	}
	renderer, err := render.New(
		render.WithVerifySignatures(opts.VerifySignatures),
		render.WithPublicKey(verificationKeys...),
		render.WithSignatureVerifier(sigVerifier),
	)
	if err != nil {
		return err
	}
	for i, a := range atts {
		switch {
		case opts.predicates && !opts.jsonl:
			fmt.Println(string(a.GetPredicate().GetData()))
			continue
		case opts.jsonl && !opts.predicates && !opts.statements:
			data, err := json.Marshal(a)
			if err != nil {
				return fmt.Errorf("marshaling envelope: %w", err)
			}
			// Writte the flattened data to the writer
			if _, err := io.Copy(o, jsonl.FlattenJSONStream(bytes.NewBuffer(data))); err != nil {
				return fmt.Errorf("flattening json data: %w", err)
			}
			if _, err := io.WriteString(o, "\n"); err != nil {
				return err
			}
		case !opts.jsonl && opts.statements:
			data, err := json.MarshalIndent(a.GetStatement(), "", "  ")
			if err != nil {
				return err
			}
			if _, err := o.Write(data); err != nil {
				return fmt.Errorf("writing attestation to output: %w", err)
			}
			if _, err := io.WriteString(o, "\n"); err != nil {
				return err
			}
		case opts.jsonl && opts.statements:
			data, err := json.Marshal(a.GetStatement())
			if err != nil {
				return err
			}
			if _, err := io.Copy(o, jsonl.FlattenJSONStream(bytes.NewBuffer(data))); err != nil {
				return fmt.Errorf("flattening json data: %w", err)
			}
			if _, err := io.WriteString(o, "\n"); err != nil {
				return err
			}
		case opts.jsonl && opts.predicates:
			// Writte the flattened data to the writer
			if _, err := io.Copy(o, jsonl.FlattenJSONStream(bytes.NewBuffer(a.GetPredicate().GetData()))); err != nil {
				return fmt.Errorf("flattening json data: %w", err)
			}
			if _, err := io.WriteString(o, "\n"); err != nil {
				return err
			}
		default:
			fmt.Printf("\nAttestation #%d\n", i)
			if err := renderer.DisplayEnvelopeDetails(os.Stdout, a); err != nil {
				return fmt.Errorf("rendering attestation: %w", err)
			}
		}
	}
	return nil
}

func getOutputWriter(opts *getOptions) (o io.Writer, closer func(), err error) {
	o = os.Stdout
	closer = func() {}
	if opts.jsonl && opts.OutPath != "" {
		o, closer, err = opts.OutputWriter()
		if err != nil {
			return nil, nil, fmt.Errorf("opening output file: %w", err)
		}
	}
	return o, closer, nil
}

func buildFetchOptionFuncs(opts *getOptions) []collector.FetchOptionsFunc {
	funcs := []collector.FetchOptionsFunc{}
	enabledFilters := []attestation.Filter{}

	// If predicate types are defined, add a filter
	if len(opts.predicateTypes) > 0 {
		ptMap := map[attestation.PredicateType]struct{}{}
		for _, pt := range opts.predicateTypes {
			ptMap[attestation.PredicateType(pt)] = struct{}{}
		}
		enabledFilters = append(enabledFilters, &filters.PredicateTypeMatcher{
			PredicateTypes: ptMap,
		})
	}

	if len(enabledFilters) > 0 {
		q := attestation.NewQuery()
		funcs = append(funcs, collector.WithQuery(q.WithFilter(enabledFilters...)))
	}
	return funcs
}
