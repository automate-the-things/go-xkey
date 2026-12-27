// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build tpm_simulator

package cmd

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// TestTPMSimulator_KeyDoesNotLoadOnASecondInstance answers the open point of
// docs/plans/124.md. The key store on disk still names the key, but the second
// simulator is another TPM: its storage root key cannot unwrap the key. A test
// that closes the TPM and opens it again needs a TPM that keeps its state.
func TestTPMSimulator_KeyDoesNotLoadOnASecondInstance(t *testing.T) {
	useTPMSimulator(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dataDir := t.TempDir()
	attrs := func() *xkms.KeyAttributes {
		return &xkms.KeyAttributes{
			CN:                 "oidc-aws-dpop-probe",
			Hash:               crypto.SHA256,
			KeyAlgorithm:       x509.ECDSA,
			KeyType:            xkms.KeyTypeSigning,
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
		}
	}
	// withInstance runs use on a new simulator over the same key store.
	withInstance := func(use func(backend *xkms.TPM2Backend)) {
		opened, err := openTPMWithKeyStore(logger, dataDir, "")
		require.NoError(t, err)
		defer func() { require.NoError(t, opened.Close()) }()
		require.NoError(t, opened.TPM().Provision(nil))
		cfg := xkms.DefaultTPMConfig
		require.NoError(t, xkmstest.EnrollPlatformSRK(opened.TPM(), &cfg))
		backend, err := xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
			TPM:        opened.TPM(),
			KeyBackend: opened.Keys(),
			Logger:     logger,
		})
		require.NoError(t, err)
		use(backend)
	}
	digest := sha256.Sum256([]byte("signing input"))

	withInstance(func(backend *xkms.TPM2Backend) {
		_, err := backend.GenerateKey(ctx, attrs())
		require.NoError(t, err)
		signer, err := backend.Signer(ctx, attrs())
		require.NoError(t, err)
		_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err)
	})
	withInstance(func(backend *xkms.TPM2Backend) {
		signer, err := backend.Signer(ctx, attrs())
		require.NoError(t, err, "the key store still finds the key by its name")
		_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.ErrorContains(t, err, "TPM_RC_INTEGRITY")
	})
}
