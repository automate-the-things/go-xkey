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
	"fmt"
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
	attrs := func() *xkms.KeyAttributes { return dpopProbeAttrs("oidc-aws-dpop-probe") }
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

// dpopProbeAttrs names a P-256 signing key as a login would make it.
func dpopProbeAttrs(cn string) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:                 cn,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
}

// TestTPMSimulator_PlatformPCRChangeStopsKeysUnderThePlatformSRK shows what
// guards a key of the SDK's TPM backend. docs/plans/124.md wants a DPoP key
// that survives a firmware or kernel update, which changes PCR 7 or PCR 11.
//
//   - The backend binds each key it makes to the platform policy.
//   - A key without a policy stops as well: the TPM loads it under the Platform
//     SRK, whose own policy covers the same PCRs.
//   - The same key under the Shared SRK, which has no policy, goes on signing,
//     so the cause is the parent and not the changed PCR as such.
func TestTPMSimulator_PlatformPCRChangeStopsKeysUnderThePlatformSRK(t *testing.T) {
	for _, pcr := range []int{7, 11} {
		t.Run(fmt.Sprintf("PCR%d", pcr), func(t *testing.T) {
			useTPMSimulator(t)
			ctx := context.Background()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			opened, err := openTPMWithKeyStore(logger, t.TempDir(), "")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, opened.Close()) })
			tpm := opened.TPM()
			require.NoError(t, tpm.Provision(nil))
			cfg := xkms.DefaultTPMConfig
			require.NoError(t, xkmstest.EnrollPlatformSRK(tpm, &cfg))
			openBackend := func() *xkms.TPM2Backend {
				backend, err := xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
					TPM:        tpm,
					KeyBackend: opened.Keys(),
					Logger:     logger,
				})
				require.NoError(t, err)
				return backend
			}

			_, err = openBackend().GenerateKey(ctx, dpopProbeAttrs("backend-key"))
			require.NoError(t, err)
			platformSRK, err := tpm.PlatformSRKAttributes()
			require.NoError(t, err)
			sharedSRK, err := tpm.SSRKAttributes()
			require.NoError(t, err)
			withoutPolicy := func(cn string, parent *xkms.KeyAttributes) *xkms.KeyAttributes {
				attrs := dpopProbeAttrs(cn)
				attrs.StoreType = xkms.StoreTPM2
				attrs.Parent = parent
				return attrs
			}
			underPlatformSRK := withoutPolicy("no-policy-platform-srk", platformSRK)
			underSharedSRK := withoutPolicy("no-policy-shared-srk", sharedSRK)
			for _, attrs := range []*xkms.KeyAttributes{underPlatformSRK, underSharedSRK} {
				_, err = tpm.CreateECDSA(attrs, opened.Keys(), false)
				require.NoError(t, err)
			}

			digest := sha256.Sum256([]byte("signing input"))
			signBackendKey := func() error {
				signer, err := openBackend().Signer(ctx, dpopProbeAttrs("backend-key"))
				if err != nil {
					return err
				}
				_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
				return err
			}
			sign := func(attrs *xkms.KeyAttributes) error {
				_, err := tpm.Sign(rand.Reader, digest[:], &xkms.TPMSignerOpts{
					KeyAttributes: attrs,
					Backend:       opened.Keys(),
				})
				return err
			}

			require.NoError(t, signBackendKey())
			require.NoError(t, sign(underPlatformSRK))
			require.NoError(t, sign(underSharedSRK))

			require.NoError(t, tpm.ExtendPCR(pcr, cfg.PlatformPCRBank, []byte("an update")))

			require.ErrorContains(t, signBackendKey(), "TPM_RC_POLICY_FAIL")
			require.ErrorContains(t, sign(underPlatformSRK), "TPM_RC_POLICY_FAIL")
			require.NoError(t, sign(underSharedSRK))
		})
	}
}
