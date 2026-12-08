// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const pkiTestStatement = `{
	"_type": "https://in-toto.io/Statement/v1",
	"subject": [{"name": "app", "digest": {"sha256": "5f2b4c1d9e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c"}}],
	"predicateType": "https://example.com/scan/v1",
	"predicate": {"findings": 0}
}`

// pkiBundleFixture is a bundle signed with a certificate of a PKI, the
// root of that PKI and the root of another, in files.
type pkiBundleFixture struct {
	bundle, root, otherRoot string

	// signer is the principal of who signed the bundle: the
	// fingerprint of the root's key and the name in the certificate.
	signer string

	// envelope is the statement signed with the key alone, with no
	// certificate, publicKey the key to verify it and keySigner the
	// principal of the key.
	envelope, publicKey, keySigner string
}

func newPKIBundleFixture(t *testing.T) *pkiBundleFixture {
	t.Helper()
	issue := func(tmpl *x509.Certificate, pub crypto.PublicKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		require.NoError(t, err)
		tmpl.SerialNumber = serial
		tmpl.NotBefore = time.Now().Add(-time.Minute)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	newRoot := func(name string) (*x509.Certificate, *ecdsa.PrivateKey) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		return issue(tmpl, &priv.PublicKey, tmpl, priv), priv
	}
	root, rootKey := newRoot("Test Root CA")
	otherRoot, _ := newRoot("Another Root CA")

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	leaf := issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Release signing"},
		EmailAddresses: []string{"release@example.com"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, public.Key, root, rootKey)

	artifact, err := signer.NewSigner().SignStatement(
		[]byte(pkiTestStatement),
		options.WithKey(signingKey), options.WithCertificateChain(leaf),
	)
	require.NoError(t, err)
	var bundle bytes.Buffer
	_, err = artifact.WriteTo(&bundle)
	require.NoError(t, err)

	rootPublic, err := key.NewParser().ParsePublicKey(
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: root.RawSubjectPublicKeyInfo}),
	)
	require.NoError(t, err)

	dir := t.TempDir()
	f := &pkiBundleFixture{
		bundle:    filepath.Join(dir, "scan.bundle.json"),
		root:      filepath.Join(dir, "root.pem"),
		otherRoot: filepath.Join(dir, "other-root.pem"),
		signer:    "x509::" + rootPublic.Fingerprint() + "::email:release@example.com",
		envelope:  filepath.Join(dir, "scan.dsse.json"),
		publicKey: filepath.Join(dir, "signer.pub"),
		keySigner: "key::" + string(public.Scheme) + "::" + public.Fingerprint(),
	}

	// The same statement signed with the key and no certificate.
	keySigned, err := signer.NewSigner().SignStatement([]byte(pkiTestStatement), options.WithKey(signingKey))
	require.NoError(t, err)
	var envelope bytes.Buffer
	_, err = keySigned.WriteTo(&envelope)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.envelope, envelope.Bytes(), 0o600))
	spki, err := x509.MarshalPKIXPublicKey(public.Key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(
		f.publicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600,
	))
	require.NoError(t, os.WriteFile(f.bundle, bundle.Bytes(), 0o600))
	for path, cert := range map[string]*x509.Certificate{f.root: root, f.otherRoot: otherRoot} {
		require.NoError(t, os.WriteFile(
			path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600,
		))
	}
	return f
}

// runVerify runs the verify command with the arguments.
func runVerify(args ...string) error {
	root := &cobra.Command{Use: appname, SilenceErrors: true, SilenceUsage: true}
	addVerify(root)
	for _, sub := range root.Commands() {
		// The log level is a flag of the real root command.
		sub.PersistentPreRunE = nil
	}
	root.SetArgs(append([]string{"verify"}, args...))
	return root.Execute()
}

// A bundle signed with a certificate of an organization's PKI verifies
// when the command is told to trust that PKI, and only then.
func TestVerifyPKIBundle(t *testing.T) {
	t.Parallel()
	f := newPKIBundleFixture(t)

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, runVerify(f.bundle, "--pki-trusted-certs", f.root))
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, runVerify(f.bundle, "--pki-trusted-certs", f.otherRoot), "verifying bundle")
	})

	t.Run("no pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, runVerify(f.bundle), "--pki-trusted-certs")
	})

	// The sigstore identity flags cannot name the signer of the bundle,
	// and are refused instead of ignored.
	t.Run("a sigstore identity is expected", func(t *testing.T) {
		t.Parallel()
		err := runVerify(
			f.bundle, "--pki-trusted-certs", f.root,
			"--identity", "release@example.com", "--issuer", "https://accounts.example.com",
		)
		require.ErrorContains(t, err, "do not apply")
	})
}

// --signer names who is expected to have signed, as an identity of any
// kind. A valid signature of someone else does not pass.
func TestVerifyExpectedSigner(t *testing.T) {
	t.Parallel()
	f := newPKIBundleFixture(t)
	const otherRoot = "x509::sha256:0000000000000000000000000000000000000000000000000000000000000000"

	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"the signer of a pki bundle", []string{f.bundle, "--pki-trusted-certs", f.root, "--signer", f.signer}, ""},
		{
			"one of several", []string{
				f.bundle, "--pki-trusted-certs", f.root,
				"--signer", "sigstore::https://accounts.example.com::someone@example.com", "--signer", f.signer,
			}, "",
		},
		{
			"another name under the root",
			[]string{f.bundle, "--pki-trusted-certs", f.root, "--signer", f.signer + ".mx"},
			"not one of the expected signers",
		},
		{
			"the name under another root",
			[]string{f.bundle, "--pki-trusted-certs", f.root, "--signer", otherRoot + "::email:release@example.com"},
			"not one of the expected signers",
		},
		{
			"the signer, pki not trusted",
			[]string{f.bundle, "--signer", f.signer},
			"--pki-trusted-certs",
		},
		{"a key", []string{f.envelope, "--key", f.publicKey, "--signer", f.keySigner}, ""},
		{
			"another key",
			[]string{f.envelope, "--key", f.publicKey, "--signer", "key::ecdsa-sha2-nistp256::sha256:" + otherRoot[13:]},
			"not one of the expected signers",
		},
		{"not an identity", []string{f.bundle, "--signer", "nonsense"}, "parsing --signer"},
		{
			"with the sigstore identity flags",
			[]string{f.bundle, "--signer", f.signer, "--identity", "release@example.com"},
			"cannot be combined",
		},
		{
			"with the identity check skipped",
			[]string{f.bundle, "--signer", f.signer, "--skip-identity"},
			"cannot be combined",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := runVerify(tc.args...)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// Bundles signed any other way are left to the bundle verifier.
func TestVerifyStatementLeavesOtherBundles(t *testing.T) {
	t.Parallel()
	opts := &verifyOptions{verifierSetOptions: defaultVerifierSetOptions()}
	opts.Path = filepath.Join("testdata", "single.bundle.json")
	handled, err := verifyStatement(signer.NewVerifier(), opts)
	require.NoError(t, err)
	require.False(t, handled)
}
