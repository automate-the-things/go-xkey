// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// generatePIVSlotForTest generates a key in slot 9a and returns the command's
// output, which is the CSR for the "csr" output format.
func generatePIVSlotForTest(t *testing.T, outputFormat string) []byte {
	t.Helper()
	cmd, out := newPIVGenerateTestCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "output-format", outputFormat))
	require.NoError(t, runPivGenerate(cmd, []string{string(xkms.PIVSlotAuthentication)}))
	return out.Bytes()
}

// signCSRForTest signs a PEM CSR with a new test CA.
func signCSRForTest(t *testing.T, csrPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      csr.Subject,
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// importForTest imports cert into slot 9a as a new xkey process would,
// verifying it and without --force.
func importForTest(t *testing.T, cert *x509.Certificate) error {
	t.Helper()
	newPIVProcess()
	cmd := newPIVImportTestCmd(t, true, false)
	return runPivImport(cmd, []string{string(xkms.PIVSlotAuthentication), writePEMCertFile(t, cert)})
}

// slotCertForTest returns the certificate in slot 9a.
func slotCertForTest(t *testing.T) (*x509.Certificate, error) {
	t.Helper()
	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	defer func() { _ = storage.Close() }()
	return storage.Retrieve(xkms.PIVSlotAuthentication)
}

func TestRunPivImport_CertificateFromTheSlotsOwnCSR(t *testing.T) {
	withFilePIVStorage(t)

	cert := signCSRForTest(t, generatePIVSlotForTest(t, "csr"))
	_, err := slotCertForTest(t)
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound, "the slot starts with a key and no certificate")

	require.NoError(t, importForTest(t, cert))

	got, err := slotCertForTest(t)
	require.NoError(t, err)
	assert.Equal(t, cert.Raw, got.Raw)
}

func TestRunPivImport_CertificateForAnotherKeyIsRefused(t *testing.T) {
	t.Run("slot with no certificate", func(t *testing.T) {
		withFilePIVStorage(t)
		generatePIVSlotForTest(t, "csr")

		require.ErrorIs(t, importForTest(t, pivTestCert(t, "another-key")), ErrPIVCertKeyMismatch)

		_, err := slotCertForTest(t)
		assert.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)
	})

	t.Run("slot with a certificate", func(t *testing.T) {
		withFilePIVStorage(t)
		generatePIVSlotForTest(t, "self-signed")
		before, err := slotCertForTest(t)
		require.NoError(t, err)

		require.ErrorIs(t, importForTest(t, pivTestCert(t, "another-key")), ErrPIVCertKeyMismatch)

		after, err := slotCertForTest(t)
		require.NoError(t, err)
		assert.Equal(t, before.Raw, after.Raw)
	})
}

// The slot's key decides, not the certificate beside it: with a certificate
// for another key in the slot, that key's certificate is still refused and
// the slot key's own is accepted.
func TestRunPivImport_SlotKeyDecidesOverTheSlotCertificate(t *testing.T) {
	withFilePIVStorage(t)

	own := signCSRForTest(t, generatePIVSlotForTest(t, "csr"))
	stale := pivTestCert(t, "stale")
	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, stale))
	require.NoError(t, storage.Close())

	require.ErrorIs(t, importForTest(t, stale), ErrPIVCertKeyMismatch)
	require.NoError(t, importForTest(t, own))

	got, err := slotCertForTest(t)
	require.NoError(t, err)
	assert.Equal(t, own.Raw, got.Raw)
}
