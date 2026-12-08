// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"

	"github.com/policylabs/signer"
	"github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
)

// pkiVerifyOptions are the flags to trust an organization's own PKI in
// the commands that show who signed what they read: --pki-trusted-certs
// and --pki-require-timestamp. The verify command gets the same flags
// from its verifier set.
type pkiVerifyOptions struct {
	*options.PKIVerifySet
}

func defaultPKIVerifyOptions() pkiVerifyOptions {
	return pkiVerifyOptions{PKIVerifySet: options.DefaultPKIVerifySet("pki")}
}

func (o *pkiVerifyOptions) AddFlags(cmd *cobra.Command) {
	o.PKIVerifySet.AddFlags(cmd)
}

// active tells if any of the flags was given. Options built without the
// set, as the zero value is, have none.
func (o *pkiVerifyOptions) active() bool {
	return o.PKIVerifySet != nil && o.Active()
}

// Validate checks the flags when any was given.
func (o *pkiVerifyOptions) Validate() error {
	if !o.active() {
		return nil
	}
	if err := o.PKIVerifySet.Validate(); err != nil {
		return fmt.Errorf("validating PKI verification config: %w", err)
	}
	return nil
}

// SignatureVerifier returns the verifier of signatures for the flags
// given: one that, on top of what the default verifier checks, trusts
// the certificates of the organization's PKI. Without the flags it
// returns nil, and signatures are verified with the default verifier.
func (o *pkiVerifyOptions) SignatureVerifier() (*signer.Verifier, error) {
	if !o.active() {
		return nil, nil
	}
	opts, err := o.BuildVerifier()
	if err != nil {
		return nil, fmt.Errorf("reading trusted PKI certificates: %w", err)
	}
	return signer.NewVerifier(func(v *options.Verifier) { *v = *opts }), nil
}
