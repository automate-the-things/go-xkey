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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

// sharedSimTPM is a GUI-provisioned simulator TPM whose transport, key
// store and certificate store a second opener can reuse.
type sharedSimTPM struct {
	gui   xkms.TrustedPlatformModule
	sim   xkms.TPMParams
	certs xkms.TPMCertificateStorer
}

func provisionGUISimTPM(t *testing.T) *sharedSimTPM {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sim, err := xkms.OpenSimulator()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sim.Close()) })
	factory, err := xkms.NewTPMStorageFactory(logger, filepath.Join(t.TempDir(), "tpm"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, factory.Close()) })
	keys := factory.KeyBackend()
	certs := xkms.NewTPMBlobCertStore(logger, keys)
	params := xkms.TPMParams{Logger: logger, Backend: keys, CertStore: certs, Transport: sim.Transport()}
	guiParams := params
	guiParams.Config = guiTPMConfig()
	gui, err := xkms.NewTPM2(&guiParams)
	if err != nil && !errors.Is(err, xkms.ErrTPMNotInitialized) {
		require.NoError(t, err)
	}
	require.NotNil(t, gui)
	require.NoError(t, gui.Provision(nil))
	return &sharedSimTPM{gui: gui, sim: params, certs: certs}
}

// openCLI opens the shared TPM the way `xkey acme enroll` does.
func (s *sharedSimTPM) openCLI(t *testing.T) xkms.TrustedPlatformModule {
	t.Helper()
	params := s.sim
	params.Config = cliEnrollTPMConfig(t)
	tpm, err := newACMETPM(&params)
	require.NoError(t, err)
	return tpm
}

func selfSignedCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// TestNewACMETPM_ReopenedTPMServesTheEK checks that the adapter over a
// reopened provisioned TPM returns the EK public key.
func TestNewACMETPM_ReopenedTPMServesTheEK(t *testing.T) {
	shared := provisionGUISimTPM(t)
	tpm := shared.openCLI(t)

	adapter := sdkacme.NewACMEXKMSTPMAdapter(tpm, shared.sim.Backend)
	assert.NotNil(t, adapter.EK())
}

// TestNewACMETPM_ReadsTheIAKCertificateTheGUIStored checks that the CLI
// reads the IAK certificate the GUI stored for the same TPM.
func TestNewACMETPM_ReadsTheIAKCertificateTheGUIStored(t *testing.T) {
	shared := provisionGUISimTPM(t)
	iakAttrs, err := shared.gui.IAKAttributes()
	require.NoError(t, err)
	want := selfSignedCert(t, iakAttrs.CN)
	require.NoError(t, shared.certs.Save(iakAttrs, want))

	tpm := shared.openCLI(t)
	got, err := tpm.IAKCertificate()
	require.NoError(t, err)
	assert.Equal(t, want.Raw, got.Raw)
}
