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

package services

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/backend/software"
	pkgstorage "github.com/jeremyhahn/go-xkms/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSlotKeyTestService returns a PIV service in local mode over an in-memory
// certificate store and an in-memory software key store. Both are process-wide,
// so a test that uses it must not run in parallel.
func newSlotKeyTestService(t *testing.T) *PIVService {
	t.Helper()
	initTestPIVManager(t)

	keys, err := software.NewBackend(&software.Config{KeyStorage: pkgstorage.New()})
	require.NoError(t, err)
	backend, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{
		Backend:     keys,
		CertStorage: pkgstorage.New(),
	})
	require.NoError(t, err)

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"software": backend},
		DefaultBackend: "software",
		KeyUseAudit:    audit.NewKeyUseSink(),
	}))
	service, err := xkms.Get()
	require.NoError(t, err)
	require.NoError(t, service.InitPIVBackendResolver())

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetLocalBackend("software")
	svc.SetContext(context.Background())
	return svc
}

// generateSlotKey generates a P-256 key in slot with the given output format.
func generateSlotKey(t *testing.T, svc *PIVService, slot, outputFormat string) *PIVGenerateAdvancedResult {
	t.Helper()
	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         slot,
		Algorithm:    "ECCP256",
		Subject:      "Slot " + slot,
		OutputFormat: outputFormat,
		ValidityDays: 30,
		CASource:     "local",
	})
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

// requireCertificateKey checks that publicPEM is one "PUBLIC KEY" block that
// holds the public key of the certificate in certPEM.
func requireCertificateKey(t *testing.T, certPEM, publicPEM string) {
	t.Helper()
	certBlock, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, certBlock, "the certificate is not PEM")
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)

	block, rest := pem.Decode([]byte(publicPEM))
	require.NotNil(t, block, "the public key is not PEM")
	require.Empty(t, rest)
	require.Equal(t, "PUBLIC KEY", block.Type)
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, cert.PublicKey, public)
}

func TestPIVSlotKey_ExportGivesTheKeyOfTheCertificate(t *testing.T) {
	svc := newSlotKeyTestService(t)
	auth := generateSlotKey(t, svc, "9a", "self-signed")
	sign := generateSlotKey(t, svc, "9c", "self-signed")

	for _, tc := range []struct{ slot, certPEM string }{
		{"9a", auth.CertPEM},
		{"9A", auth.CertPEM},
		{"9c", sign.CertPEM},
		{"9C", sign.CertPEM},
	} {
		t.Run(tc.slot, func(t *testing.T) {
			public, err := svc.ExportPublicKey(tc.slot)
			require.NoError(t, err)
			requireCertificateKey(t, tc.certPEM, public)
		})
	}
}

func TestPIVSlotKey_ExportFromSlotWithoutKey(t *testing.T) {
	svc := newSlotKeyTestService(t)
	generateSlotKey(t, svc, "9a", "self-signed")

	public, err := svc.ExportPublicKey("9d")
	require.EqualError(t, err, "pivcert: no key found in slot 9d")
	assert.Empty(t, public)
}

func TestPIVSlotKey_LocalDeleteRemovesCertificateAndKey(t *testing.T) {
	svc := newSlotKeyTestService(t)
	generateSlotKey(t, svc, "9a", "self-signed")
	other := generateSlotKey(t, svc, "9c", "self-signed")

	require.NoError(t, svc.DeleteCertificate("9A"))

	_, err := svc.ExportCertificate("9a")
	require.ErrorIs(t, err, ErrPIVNoCertificate)
	_, err = svc.ExportPublicKey("9a")
	require.EqualError(t, err, "pivcert: no key found in slot 9a")

	certPEM, err := svc.ExportCertificate("9c")
	require.NoError(t, err)
	assert.Equal(t, other.CertPEM, certPEM)
	public, err := svc.ExportPublicKey("9c")
	require.NoError(t, err)
	requireCertificateKey(t, other.CertPEM, public)
}

func TestPIVSlotKey_LocalDeleteOfSlotWithOnlyAKey(t *testing.T) {
	svc := newSlotKeyTestService(t)
	generated := generateSlotKey(t, svc, "9d", "public-key")
	require.Empty(t, generated.CertPEM)
	public, err := svc.ExportPublicKey("9d")
	require.NoError(t, err)
	require.Equal(t, generated.PublicKeyPEM, public)
	// Ask the store itself: ExportCertificate reports every store error as a
	// missing certificate.
	_, err = xkms.ExportPIVCertificate(context.Background(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9d",
		Format:  "pem",
	})
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)

	require.NoError(t, svc.DeleteCertificate("9d"))

	_, err = svc.ExportPublicKey("9d")
	require.EqualError(t, err, "pivcert: no key found in slot 9d")
}

func TestPIVSlotKey_LocalDeleteOfEmptySlot(t *testing.T) {
	svc := newSlotKeyTestService(t)
	other := generateSlotKey(t, svc, "9a", "self-signed")

	err := svc.DeleteCertificate("9e")
	require.ErrorIs(t, err, ErrPIVNoCertificate)
	assert.Contains(t, err.Error(), "slot 9e has neither certificate nor key")

	public, err := svc.ExportPublicKey("9a")
	require.NoError(t, err)
	requireCertificateKey(t, other.CertPEM, public)
}

// keyDeleteRecorder records the backend and the ID of each key it is asked to
// delete.
type keyDeleteRecorder struct {
	mockPIVClient
	deleted []string
}

func (c *keyDeleteRecorder) DeleteKey(_ context.Context, backend, keyID string) (*transport.DeleteKeyResponse, error) {
	c.deleted = append(c.deleted, backend+":"+keyID)
	return &transport.DeleteKeyResponse{Success: true}, nil
}

func TestPIVSlotKey_RemoteDeleteTakesOnlyTheKeyOfTheSlot(t *testing.T) {
	client := &keyDeleteRecorder{mockPIVClient: mockPIVClient{
		listKeysResp: &transport.ListKeysResponse{Keys: []transport.KeyInfo{
			{KeyID: "web-server", Backend: "software"},
			{KeyID: "piv-9c", Backend: "software"},
			{KeyID: "piv-9a", Backend: "software"},
			{KeyID: "piv-9d", Backend: "software"},
		}},
	}}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	require.NoError(t, svc.DeleteCertificate("9a"))
	assert.Equal(t, []string{"software:piv-9a"}, client.deleted)
}

func TestPIVSlotKey_GenerateInLocalMode(t *testing.T) {
	svc := newSlotKeyTestService(t)

	result := generateSlotKey(t, svc, "9A", "self-signed")
	assert.Equal(t, "9a", result.Slot)
	assert.Equal(t, 256, result.KeySize)
	assert.Contains(t, result.Subject, "CN=Slot 9A")
	assert.Equal(t, "Key generated in slot 9a using ECCP256", result.Message)

	stored, err := svc.ExportCertificate("9a")
	require.NoError(t, err)
	assert.Equal(t, result.CertPEM, stored)
}

func TestPIVSlotKey_GenerateErrors(t *testing.T) {
	busy := errors.New("pkcs11: 0x30: CKR_DEVICE_ERROR")
	refused := errors.New("pkcs11: 0xA0: CKR_PIN_INCORRECT")
	generate := func(cause error) error {
		svc := NewPIVService(&mockPIVClient{generatePIVKeyErr: cause}, "software")
		svc.SetContext(context.Background())
		result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
			Slot:         "9a",
			Algorithm:    "ECCP256",
			OutputFormat: "self-signed",
			CASource:     "remote",
		})
		assert.Nil(t, result)
		return err
	}

	err := generate(busy)
	require.ErrorIs(t, err, busy)
	assert.Contains(t, err.Error(), "YubiKey device busy")

	assert.Same(t, refused, generate(refused), "any other error comes back as it is")
}

func TestPIVSlotKey_GenerateMessageNamesTheSlot(t *testing.T) {
	for _, tc := range []struct{ slot, format, message string }{
		{"9c", "ca-signed", "CA-signed certificate generated in slot 9c (Digital Signature)"},
		{"82", "ca-signed", "CA-signed certificate generated in slot 82 (PIV Key 82)"},
		{"82", "public-key", "Public key generated for slot 82 (PIV Key 82)"},
	} {
		t.Run(tc.slot+" "+tc.format, func(t *testing.T) {
			client := &mockPIVClient{generatePIVKeyResp: &transport.GeneratePIVKeyResponse{Slot: tc.slot}}
			svc := NewPIVService(client, "software")
			svc.SetContext(context.Background())

			result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
				Slot:         tc.slot,
				Algorithm:    "ECCP256",
				OutputFormat: tc.format,
				CASource:     "remote",
			})
			require.NoError(t, err)
			assert.Equal(t, tc.message, result.Message)
		})
	}
}
