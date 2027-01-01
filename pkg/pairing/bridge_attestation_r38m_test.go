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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
