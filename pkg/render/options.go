// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
)

type Options struct {
	VerifySignatures bool
	PublicKeys       []key.PublicKeyProvider

	// SignatureVerifier verifies the signatures in place of the
	// verifier shared by the process, which trusts sigstore only. It is
	// how an envelope signed with a certificate of an organization's own
	// PKI verifies: with a verifier that trusts its certificates. Nil
	// keeps the shared verifier.
	SignatureVerifier *signer.Verifier
}

// VerifyArgs returns the arguments to verify an envelope with: the
// public keys and, when one is set, the signature verifier.
func (o *Options) VerifyArgs() []any {
	args := []any{o.PublicKeys}
	if o.SignatureVerifier != nil {
		args = append(args, o.SignatureVerifier)
	}
	return args
}

var defaultOptions = Options{
	VerifySignatures: true,
	PublicKeys:       []key.PublicKeyProvider{},
}

type FnOpt func(opts *Options) error

func WithVerifySignatures(sino bool) FnOpt {
	return func(opts *Options) error {
		opts.VerifySignatures = sino
		return nil
	}
}

// WithSignatureVerifier sets the verifier of signatures, see
// Options.SignatureVerifier.
func WithSignatureVerifier(v *signer.Verifier) FnOpt {
	return func(opts *Options) error {
		opts.SignatureVerifier = v
		return nil
	}
}

func WithPublicKey(ks ...key.PublicKeyProvider) FnOpt {
	return func(opts *Options) error {
		opts.PublicKeys = append(opts.PublicKeys, ks...)
		return nil
	}
}
