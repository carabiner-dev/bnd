// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
)

type signOptions struct {
	Sign bool
}

func (so *signOptions) Validate() error {
	return nil
}

func (so *signOptions) AddFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().BoolVar(
		&so.Sign, "sign", true, "trigger the signing process",
	)
}

// signerSetOptions wraps the upstream options.SignerSet — the bundled
// sign-side OptionsSet that registers --backend plus every per-backend
// child set's flags (key, sigstore, spiffe). Use defaultSignerSetOptions
// to construct.
type signerSetOptions struct {
	*options.SignerSet
}

// defaultSignerSetOptions builds a signerSetOptions defaulted to the
// sigstore backend, matching the previous bnd default. The set brings
// some twenty flags; the tiered help keeps the less common ones, the
// OIDC details among them, out of --help (see installHelp).
func defaultSignerSetOptions() signerSetOptions {
	return signerSetOptions{SignerSet: options.DefaultSignerSet()}
}
