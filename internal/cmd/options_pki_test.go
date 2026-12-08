// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"testing"

	"github.com/policylabs/attestation"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/bnd/pkg/bundle"
)

// The commands that show who signed what they read take the flags to
// trust a PKI.
func TestPKIFlagsRegistered(t *testing.T) {
	t.Parallel()
	root := &cobra.Command{Use: appname}
	addInspect(root)
	addLs(root)
	addGet(root)
	addVerify(root)
	for _, name := range []string{"inspect", "ls", "get", "verify"} {
		cmd, _, err := root.Find([]string{name})
		require.NoError(t, err)
		for _, flag := range []string{"pki-trusted-certs", "pki-require-timestamp"} {
			require.NotNil(t, cmd.PersistentFlags().Lookup(flag), "%s must take --%s", name, flag)
		}
	}
}

// Options built without the flag set have no verifier and nothing to
// validate.
func TestPKIVerifyOptionsUnset(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string]pkiVerifyOptions{
		"zero value":   {},
		"no flags set": defaultPKIVerifyOptions(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, opts.Validate())
			v, err := opts.SignatureVerifier()
			require.NoError(t, err)
			require.Nil(t, v)
		})
	}
}

// ls names the signer of an attestation signed with a certificate of a
// PKI when told to trust it, and reports it unverified otherwise.
func TestLsRowsPKISigner(t *testing.T) {
	t.Parallel()
	f := newPKIBundleFixture(t)

	rows := func(t *testing.T, trusted ...string) []lsRow {
		t.Helper()
		reader, err := os.Open(f.bundle)
		require.NoError(t, err)
		defer reader.Close() //nolint:errcheck
		env, err := bundle.NewTool().ParseBundle(reader)
		require.NoError(t, err)

		opts := &lsOptions{pki: defaultPKIVerifyOptions(), VerifySignatures: true}
		opts.pki.TrustedCertificatePaths = trusted
		got, err := buildLsRows(opts, nil, []attestation.Envelope{env})
		require.NoError(t, err)
		require.NotEmpty(t, got)
		return got
	}

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, f.signer, rows(t, f.root)[0].identity)
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, "[unverified]", rows(t, f.otherRoot)[0].identity)
	})

	t.Run("no pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, "[unverified]", rows(t)[0].identity)
	})
}
