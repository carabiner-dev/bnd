// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"

	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
)

// verifierSetOptions wraps options.VerifierSet — the bundled
// verify-side OptionsSet. It registers --key (raw public-key
// verification), --sigstore-roots, and the --spiffe-* namespace; the
// verifier dispatches to the right backend by inspecting the bundle's
// leaf certificate (SPIFFE leaf carries a spiffe:// URI SAN). Callers
// supply trust material for whichever backends they're willing to
// accept; the inactive children contribute nothing at validate time.
type verifierSetOptions struct {
	*options.VerifierSet
}

func defaultVerifierSetOptions() verifierSetOptions {
	return verifierSetOptions{VerifierSet: options.DefaultVerifierSet()}
}

// identityMatchOptions covers the sigstore-style certificate-identity
// assertions that aren't part of the OptionsSet families. SPIFFE
// identity constraints (trust domain, path) flow through
// --spiffe-trust-domain / --spiffe-path / --spiffe-path-regex on the
// VerifierSet, so they're not duplicated here.
type identityMatchOptions struct {
	// Signers are the signers to expect, as principals or specs: the
	// bundle has to be signed by one of them.
	Signers []string

	SkipIdentityCheck   bool
	ExpectedIssuer      string
	ExpectedIssuerRegex string
	ExpectedSan         string
	ExpectedSanRegex    string
}

func (o *identityMatchOptions) AddFlags(cmd *cobra.Command) {
	pf := cmd.PersistentFlags()
	pf.StringSliceVar(&o.Signers, "signer", nil,
		"signer to expect, as a principal or a spec with matchers: sigstore::<issuer>::<identity>, "+
			"key::<type>::<id>, spiffe://<trust-domain>/<path> or x509::<fingerprint>::<kind>:<name> "+
			"(repeatable, the bundle has to be signed by one of them)")
	pf.BoolVar(&o.SkipIdentityCheck, "skip-identity", false,
		"allow skipping identity verification")
	pf.StringVar(&o.ExpectedSan, "identity", "",
		"expected sigstore certificate identity (SAN)")
	pf.StringVar(&o.ExpectedSanRegex, "identity-regex", "",
		"regex to check the sigstore certificate identity (SAN)")
	pf.StringVar(&o.ExpectedIssuer, "issuer", "",
		"expected OIDC issuer for the certificate identity")
	pf.StringVar(&o.ExpectedIssuerRegex, "issuer-regex", "",
		"regex to check the certificate's OIDC identity issuer")
}

// legacyIdentityFlags are the flags that describe the certificate of a
// sigstore signer field by field. --signer replaces them.
var legacyIdentityFlags = []string{"identity", "identity-regex", "issuer", "issuer-regex"}

// hasSigstoreIdentity tells if any of the legacy identity flags is set.
func (o *identityMatchOptions) hasSigstoreIdentity() bool {
	return o.ExpectedIssuer != "" || o.ExpectedIssuerRegex != "" ||
		o.ExpectedSan != "" || o.ExpectedSanRegex != ""
}

// ExpectedSigners parses the identities --signer names.
func (o *identityMatchOptions) ExpectedSigners() ([]*sapi.Identity, error) {
	ids := make([]*sapi.Identity, 0, len(o.Signers))
	for _, s := range o.Signers {
		id, err := sapi.NewIdentityFromSpec(s)
		if err != nil {
			return nil, fmt.Errorf("parsing --signer %q: %w", s, err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (o *identityMatchOptions) Validate() error {
	var errs []error
	if _, err := o.ExpectedSigners(); err != nil {
		errs = append(errs, err)
	}
	if len(o.Signers) > 0 && o.hasSigstoreIdentity() {
		errs = append(errs, errors.New("--signer cannot be combined with --identity or --issuer"))
	}
	if len(o.Signers) > 0 && o.SkipIdentityCheck {
		errs = append(errs, errors.New("--signer cannot be combined with --skip-identity"))
	}
	if o.ExpectedIssuer != "" && o.ExpectedIssuerRegex != "" {
		errs = append(errs, errors.New("only one of --issuer or --issuer-regex can be set"))
	}
	if o.ExpectedSan != "" && o.ExpectedSanRegex != "" {
		errs = append(errs, errors.New("only one of --identity or --identity-regex can be set"))
	}
	return errors.Join(errs...)
}
