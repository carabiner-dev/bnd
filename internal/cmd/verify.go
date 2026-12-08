// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"slices"

	"github.com/carabiner-dev/command"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	signerbundle "github.com/policylabs/signer/bundle"
	"github.com/policylabs/signer/options"
	pkiverifier "github.com/policylabs/signer/pki/verifier"
	"github.com/spf13/cobra"
)

type verifyOptions struct {
	verifierSetOptions
	identityMatchOptions
	bundleOptions
}

// Validates the options in context with arguments
func (o *verifyOptions) Validate() error {
	return errors.Join(
		o.verifierSetOptions.Validate(),
		o.identityMatchOptions.Validate(),
		o.bundleOptions.Validate(),
	)
}

// AddFlags adds the flags to the subcommand
func (o *verifyOptions) AddFlags(cmd *cobra.Command) {
	o.verifierSetOptions.AddFlags(cmd)
	o.identityMatchOptions.AddFlags(cmd)
	o.bundleOptions.AddFlags(cmd)
}

// verifyStatement verifies the bundle with the statement verifier of the
// signer, which names who signed as identities of any kind, and prints
// them. It is how a bundle is verified when the signers to expect are
// named with --signer, and how a bundle signed with a certificate of an
// organization's own PKI is verified always: the bundle verifier cannot
// describe its signer. It reports false, having done nothing, for any
// other run.
//
// With --signer set, one of the signers of the bundle has to match one of
// the expected ones. The older sigstore identity flags cannot name the
// signer of a PKI bundle: setting them on one is an error, not a check
// silently skipped.
func verifyStatement(verifier *signer.Verifier, opts *verifyOptions) (handled bool, err error) {
	expected, err := opts.ExpectedSigners()
	if err != nil {
		return true, err
	}

	// Without signers to expect the bundle is only read to tell if it
	// is a PKI one, which leaves stdin out: it can be read once.
	if len(expected) == 0 && opts.Path == "-" {
		return false, nil
	}
	data, err := opts.ReadBundle()
	if err != nil {
		if len(expected) > 0 {
			return true, err
		}
		// The bundle verifier reports unreadable bundles.
		return false, nil
	}
	parsed, err := signerbundle.ParseJSON(data)
	isPKI := err == nil && pkiverifier.Handles(parsed)
	if len(expected) == 0 && !isPKI {
		return false, nil
	}

	fail := func(err error) (bool, error) {
		fmt.Println("\n❌ Bundle Verification Failed")
		fmt.Println("")
		return true, err
	}

	if isPKI {
		if opts.hasSigstoreIdentity() {
			return fail(errors.New(
				"the bundle is signed with a PKI certificate: --identity and --issuer check sigstore identities " +
					"and do not apply to it, name the signer to expect with --signer",
			))
		}
		if opts.PKI == nil || !opts.PKI.Active() {
			return fail(errors.New(
				"the bundle is signed with a PKI certificate: name the certificates to trust with --pki-trusted-certs",
			))
		}
	}

	// The signers are matched here, against all the identities the
	// verification names, and not by the sigstore verifier.
	verification, err := verifier.VerifyStatementBytes(data, options.WithSkipIdentityCheck(true))
	if err != nil {
		return fail(fmt.Errorf("error verifying bundle: %w", err))
	}
	sig := verification.GetSignature()
	if !sig.GetVerified() {
		return fail(fmt.Errorf("error verifying bundle: %s", sig.GetError()))
	}

	matches := func(id *sapi.Identity) bool { return verification.MatchesIdentity(id) }
	if len(expected) > 0 && !slices.ContainsFunc(expected, matches) {
		fmt.Println("\n❌ Bundle Verification Failed")
		fmt.Println("")
		fmt.Println("The signature is valid, but its signer is not one of the expected:")
		for _, id := range sig.GetIdentities() {
			fmt.Printf("Signer:      %s\n", id.Principal())
		}
		fmt.Println("")
		return true, errors.New("the signer of the bundle is not one of the expected signers")
	}

	fmt.Printf("\n✅ Bundle Verification OK!\n\n")
	for _, id := range sig.GetIdentities() {
		fmt.Printf("Signer:      %s\n", id.Principal())
	}
	fmt.Println("")
	return true, nil
}

// addVerify adds the verification command
func addVerify(parentCmd *cobra.Command) {
	opts := &verifyOptions{
		verifierSetOptions: defaultVerifierSetOptions(),
	}
	verifyCmd := &cobra.Command{
		Short:             "Verifies a bundle signature",
		Use:               "verify",
		Example:           fmt.Sprintf("%s verify bundle.json ", appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if err := opts.SetBundlePath(args[0]); err != nil {
					return err
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}

			// Silence usage here as options are validated
			cmd.SilenceUsage = true

			verifier, err := signer.NewVerifierFromSet(opts.VerifierSet)
			if err != nil {
				return fmt.Errorf("building verifier: %w", err)
			}

			// With --signer, and for a bundle signed with a certificate
			// of an organization's PKI, the signers are identities of
			// any kind, verified apart.
			handled, err := verifyStatement(verifier, opts)
			if handled {
				return err
			}

			result, err := verifier.VerifyBundle(
				opts.Path,
				options.WithExpectedIdentity(opts.ExpectedIssuer, opts.ExpectedSan),
				options.WithExpectedIdentityRegex(opts.ExpectedIssuerRegex, opts.ExpectedSanRegex),
				options.WithSkipIdentityCheck(opts.SkipIdentityCheck),
			)
			if err != nil || result == nil {
				fmt.Println("\n❌ Bundle Verification Failed")
				fmt.Println("")
				if err != nil {
					return fmt.Errorf("error verifying bundle: %w", err)
				}
				return errors.New("bundle verify returned nil")
			}

			fmt.Printf("\n✅ Bundle Verification OK!\n")
			if !opts.SkipIdentityCheck && result.VerifiedIdentity != nil {
				fmt.Println("")
				san := result.VerifiedIdentity.SubjectAlternativeName.SubjectAlternativeName
				if san != "" {
					fmt.Printf("Signer:      %s\n", san)
				}
				// SPIFFE bundles have no OIDC issuer; only print when
				// we actually got one (sigstore path).
				if issuer := result.VerifiedIdentity.Issuer.Issuer; issuer != "" {
					fmt.Printf("OIDC Issuer: %s\n", issuer)
				}
			}
			fmt.Println("")

			return nil
		},
	}
	opts.AddFlags(verifyCmd)
	// --signer names a signer of any kind. The flags that describe a
	// sigstore certificate date from before identities had a principal
	// and stay out of the short help.
	if err := command.Demote(verifyCmd, legacyIdentityFlags...); err != nil {
		panic(fmt.Sprintf("demoting the sigstore identity flags: %v", err))
	}
	parentCmd.AddCommand(verifyCmd)
}
