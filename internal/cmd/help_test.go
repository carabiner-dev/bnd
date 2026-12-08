// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// helpOf returns what a program set up as bnd is prints for the
// arguments.
func helpOf(t *testing.T, args ...string) string {
	t.Helper()
	root := &cobra.Command{Use: appname}
	addStatement(root)
	addVerify(root)
	installHelp(root)

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	require.NoError(t, root.Execute())
	return out.String()
}

// The help of a signing command shows the flags most runs need and says
// how many it left out. The OIDC details are among the ones left out:
// they are not hidden for good, --help-all shows them.
func TestSigningHelp(t *testing.T) {
	t.Parallel()
	help := helpOf(t, "statement", "--help")
	for _, want := range []string{
		"--signing-backend", "--signing-key ", "--signing-cert ", "--sigstore-instance",
		"15 more flags not shown: keys (4), signing (1), sigstore (8), spiffe (2).",
		"--help-all",
	} {
		require.Contains(t, help, want)
	}
	for _, unwanted := range []string{
		"--sigstore-oidc-client-id", "--signing-cert-chain", "--spiffe-socket",
	} {
		require.NotContains(t, help, unwanted)
	}

	all := helpOf(t, "statement", "--help-all")
	require.Contains(t, all, "--sigstore-oidc-client-id")
	require.Contains(t, all, "--signing-cert-chain")
	require.NotContains(t, all, "not shown")
}

// The help of verify shows how to trust a PKI, and the rest of its
// flags with --help-all=pki.
func TestVerifyHelp(t *testing.T) {
	t.Parallel()
	help := helpOf(t, "verify", "--help")
	require.Contains(t, help, "--pki-trusted-certs")
	require.Contains(t, help, "--key ")
	require.Contains(t, help, "--signer ")
	require.NotContains(t, help, "--pki-require-timestamp")
	require.NotContains(t, help, "--spiffe-trust-domain")

	require.Contains(t, helpOf(t, "verify", "--help-all=pki"), "--pki-require-timestamp")

	// --signer names a signer of any kind. The flags that describe a
	// sigstore certificate stay out of the short help.
	for _, legacy := range legacyIdentityFlags {
		require.NotContains(t, help, "--"+legacy+" ")
		require.Contains(t, helpOf(t, "verify", "--help-all"), "--"+legacy+" ")
	}
}
