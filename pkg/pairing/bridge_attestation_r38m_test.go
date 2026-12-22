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

package pairing

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

var (
	errR38mIDevIDWrite = errors.New("r38m: idevid write failed")
	errR38mIAKRestore  = errors.New("r38m: iak restore failed")
	errR38mIAKDelete   = errors.New("r38m: iak delete failed")
)

// r38mPairStore is a certificate store whose IDevID writes all fail; it
// answers the reads storeEnrollmentCertPair makes first with prevIAK and
// prevIDevID, and fails the rollback writes it is told to.
type r38mPairStore struct {
	TPMEnroller
	prevIAK, prevIDevID *x509.Certificate
	iakWrites           int
	failIAKRestore      bool
	failIAKDelete       bool
	deleted             bool
	idevidWrites        []*x509.Certificate
}

func (s *r38mPairStore) IAKCertificate() (*x509.Certificate, error) {
	if s.prevIAK == nil {
		return nil, errMockCertNotFound
	}
	return s.prevIAK, nil
}

func (s *r38mPairStore) IDevIDCertificate() (*x509.Certificate, error) {
	if s.prevIDevID == nil {
		return nil, errMockCertNotFound
	}
	return s.prevIDevID, nil
}

func (s *r38mPairStore) ProvisionIAKCert(_ []byte, _ *x509.Certificate) error {
	s.iakWrites++
	if s.iakWrites > 1 && s.failIAKRestore {
		return errR38mIAKRestore
	}
	return nil
}

func (s *r38mPairStore) ProvisionIDevIDCert(_ []byte, cert *x509.Certificate) error {
	s.idevidWrites = append(s.idevidWrites, cert)
	return errR38mIDevIDWrite
}

func (s *r38mPairStore) DeleteIAKCertificate(_ []byte) error {
	s.deleted = true
	if s.failIAKDelete {
		return errR38mIAKDelete
	}
	return nil
}

// TestStoreEnrollmentCertPair_RollbackFailuresAreReported proves a failed
// rollback after the IDevID write fails is joined to the write's error, so
// the caller learns the TPM may now hold a mismatched pair.
func TestStoreEnrollmentCertPair_RollbackFailuresAreReported(t *testing.T) {
	iak, idevid := selfSignedTestCert(t, "iak-new"), selfSignedTestCert(t, "idevid-new")

	t.Run("previous IAK not restored, previous IDevID not restored", func(t *testing.T) {
		store := &r38mPairStore{
			prevIAK:        selfSignedTestCert(t, "iak-old"),
			prevIDevID:     selfSignedTestCert(t, "idevid-old"),
			failIAKRestore: true,
		}

		err := storeEnrollmentCertPair(store, iak, idevid)

		require.ErrorIs(t, err, errR38mIDevIDWrite)
		assert.ErrorIs(t, err, errR38mIAKRestore)
		assert.Contains(t, err.Error(), "restore the previous IAK certificate")
		assert.Contains(t, err.Error(), "restore the previous IDevID certificate")
		assert.False(t, store.deleted, "a previous IAK certificate is restored, not deleted")
		require.Len(t, store.idevidWrites, 2)
		assert.Same(t, store.prevIDevID, store.idevidWrites[1], "the previous IDevID certificate is written back")
	})

	t.Run("new IAK not deleted", func(t *testing.T) {
		store := &r38mPairStore{failIAKDelete: true}

		err := storeEnrollmentCertPair(store, iak, idevid)

		require.ErrorIs(t, err, errR38mIDevIDWrite)
		assert.ErrorIs(t, err, errR38mIAKDelete)
		assert.True(t, store.deleted, "with no previous IAK certificate the new one is deleted")
		assert.Len(t, store.idevidWrites, 1, "with no previous IDevID certificate none is written back")
	})
}

// TestEnrollmentHandlers_AuditWriteFailureIsReturned proves every TCG
// enrollment handler returns the audit sink's error, on success and on
// failure alike: an operation the audit log cannot record is not reported
// as done.
func TestEnrollmentHandlers_AuditWriteFailureIsReturned(t *testing.T) {
	auditErr := errors.New("r38m: audit sink unavailable")
	sha1PCRs, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "sha1", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0x01}}}},
	})
	require.NoError(t, err)

	csrReady := func() *mockTPMEnroller {
		return &mockTPMEnroller{
			ekCert:      selfSignedTestCert(t, "ek"),
			iakAttrs:    validIAKAttrs(),
			idevidAttrs: validIDevIDAttrs(),
			fixedProps:  &xkms.PropertiesFixed{Manufacturer: "ACME"},
		}
	}
	quote := pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}}
	certs := pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    selfSignedTestCert(t, "iak").Raw,
		IDevIDCert: selfSignedTestCert(t, "idevid").Raw,
	}
	activate := pairingproto.RemoteActivateCredentialParams{CredentialBlob: []byte{0x01}, EncryptedSecret: []byte{0x02}}

	tests := []struct {
		name   string
		tpm    *mockTPMEnroller
		params any
		call   func(*Bridge, context.Context, json.RawMessage) (interface{}, error)
	}{
		{"csr built", csrReady(), pairingproto.RemoteGetTCGCSRIDevIDParams{}, (*Bridge).handleGetTCGCSRIDevID},
		{"csr fails", &mockTPMEnroller{ekCertErr: errors.New("ek unreadable")}, pairingproto.RemoteGetTCGCSRIDevIDParams{}, (*Bridge).handleGetTCGCSRIDevID},
		{"activate fails", &mockTPMEnroller{activateErr: errors.New("activate failed")}, activate, (*Bridge).handleActivateCredential},
		{"quote made", &mockTPMEnroller{iakAttrs: quoteReadyIAKAttrs(), quote: xkms.Quote{PCRs: encodedSHA256PCRs(t)}}, quote, (*Bridge).handleGetAttestationQuote},
		{"quote fails", &mockTPMEnroller{iakAttrs: quoteReadyIAKAttrs(), quoteErr: errors.New("quote failed")}, quote, (*Bridge).handleGetAttestationQuote},
		{"quote bank unavailable", &mockTPMEnroller{iakAttrs: quoteReadyIAKAttrs(), quote: xkms.Quote{PCRs: sha1PCRs}}, quote, (*Bridge).handleGetAttestationQuote},
		{"certs stored", &mockTPMEnroller{}, certs, (*Bridge).handleStoreEnrollmentCerts},
		{"certs not stored", &mockTPMEnroller{provisionIAKErr: errors.New("nvram full")}, certs, (*Bridge).handleStoreEnrollmentCerts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
				Logger:      testLogger(),
				TPM:         tt.tpm,
				AuditLogger: &mockAuditLogger{logErr: auditErr},
			})
			require.NoError(t, err)
			params, err := json.Marshal(tt.params)
			require.NoError(t, err)

			result, err := tt.call(b, context.Background(), params)

			require.ErrorIs(t, err, auditErr)
			assert.Nil(t, result)
		})
	}
}

// r38mPartialTPM is a TPM the constructor hands back beside its error; only
// its Close is called.
type r38mPartialTPM struct {
	xkms.TrustedPlatformModule
	closed   bool
	closeErr error
}

func (m *r38mPartialTPM) Close() error {
	m.closed = true
	return m.closeErr
}

// TestOpenTPMEnroller_UnreachableDevice proves a TPM path that exists but
// cannot be used is reported as ErrTPMUnavailable with its cause, not as a
// host without a TPM, and that a partially opened TPM is closed even when
// its Close fails.
func TestOpenTPMEnroller_UnreachableDevice(t *testing.T) {
	logger := testLogger()
	device := filepath.Join(t.TempDir(), "tpm0")
	require.NoError(t, os.WriteFile(device, nil, 0o600))

	t.Run("device path not stat-able", func(t *testing.T) {
		SetNewEnrollerTPM(t, func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
			t.Fatal("the TPM is not opened when its device cannot be stat'ed")
			return nil, nil
		})

		got, err := OpenTPMEnroller(&TPMEnrollerConfig{Device: filepath.Join(device, "child"), Logger: logger})

		require.ErrorIs(t, err, pairingproto.ErrTPMUnavailable)
		assert.NotErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
		assert.Nil(t, got)
	})

	t.Run("partial TPM whose Close fails", func(t *testing.T) {
		openErr := errors.New("r38m: tpm init failed")
		partial := &r38mPartialTPM{closeErr: errors.New("r38m: close failed")}
		SetNewEnrollerTPM(t, func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) { return partial, openErr })

		got, err := OpenTPMEnroller(&TPMEnrollerConfig{Device: device, Logger: logger})

		require.ErrorIs(t, err, pairingproto.ErrTPMUnavailable)
		assert.ErrorIs(t, err, openErr)
		assert.Nil(t, got)
		assert.True(t, partial.closed, "the partially initialized TPM is closed")
	})

	t.Run("device opens on a re-probe", func(t *testing.T) {
		SetNewEnrollerTPM(t, func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
			return nil, xkms.ErrTPMOpeningDevice
		})

		got, err := OpenTPMEnroller(&TPMEnrollerConfig{Device: device, Logger: logger})

		require.ErrorIs(t, err, pairingproto.ErrTPMUnavailable)
		assert.Nil(t, got)
	})
}
