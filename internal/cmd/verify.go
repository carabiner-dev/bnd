// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"

	"github.com/policylabs/signer"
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

// verifyPKIBundle verifies the bundle when it is signed with a key and a
// certificate of an organization's own PKI, against the certificates
// --pki-trusted-certs names, and prints who signed it. It reports false,
// having done nothing, for any other bundle.
//
// The signer of such a bundle is an X.509 identity, which the sigstore
// identity flags cannot express: setting them is an error, not a check
// silently skipped.
func verifyPKIBundle(verifier *signer.Verifier, opts *verifyOptions) (handled bool, err error) {
	if opts.Path == "-" {
		return false, nil
	}
	data, err := opts.ReadBundle()
	if err != nil {
		return false, nil //nolint:nilerr // the bundle verifier reports unreadable bundles
	}
	parsed, err := signerbundle.ParseJSON(data)
	if err != nil || !pkiverifier.Handles(parsed) {
		return false, nil //nolint:nilerr // not a bundle this path handles
	}

	fail := func(err error) (bool, error) {
		fmt.Println("\n❌ Bundle Verification Failed")
		fmt.Println("")
		return true, err
	}

	if opts.ExpectedIssuer != "" || opts.ExpectedIssuerRegex != "" ||
		opts.ExpectedSan != "" || opts.ExpectedSanRegex != "" {
		return fail(errors.New(
			"the bundle is signed with a PKI certificate: --identity and --issuer check sigstore identities and do not apply to it",
		))
	}

	if opts.PKI == nil || !opts.PKI.Active() {
		return fail(errors.New(
			"the bundle is signed with a PKI certificate: name the certificates to trust with --pki-trusted-certs",
		))
	}

	verification, err := verifier.VerifyStatement(&signer.BundleArtifact{Bundle: parsed})
	if err != nil {
		return fail(fmt.Errorf("error verifying bundle: %w", err))
	}
	sig := verification.GetSignature()
	if !sig.GetVerified() {
		return fail(fmt.Errorf("error verifying bundle: %s", sig.GetError()))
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

			// A bundle signed with a certificate of an organization's
			// PKI is verified apart: its signer is not a sigstore
			// identity.
			handled, err := verifyPKIBundle(verifier, opts)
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
	parentCmd.AddCommand(verifyCmd)
}
