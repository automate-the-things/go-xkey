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
	"reflect"
	"testing"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

var errR38oRead = errors.New("r38o: certificate slot unreadable")

// r38oStore sends one remote.storeEnrollmentCerts request to b.
func r38oStore(t *testing.T, b *Bridge, iak, idevid *x509.Certificate) error {
	t.Helper()
	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{IAKCert: iak.Raw, IDevIDCert: idevid.Raw})
	require.NoError(t, err)
	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	return err
}

// r38oReadErrTPM is a mockTPMEnroller whose slots answer reads with an error.
type r38oReadErrTPM struct {
	*mockTPMEnroller
	iakErr, idevidErr error
}

func (r *r38oReadErrTPM) IAKCertificate() (*x509.Certificate, error) {
	if r.iakErr != nil {
		return nil, r.iakErr
	}
	return r.mockTPMEnroller.IAKCertificate()
}

func (r *r38oReadErrTPM) IDevIDCertificate() (*x509.Certificate, error) {
	if r.idevidErr != nil {
		return nil, r.idevidErr
	}
	return r.mockTPMEnroller.IDevIDCertificate()
}

// TestHandleStoreEnrollmentCerts_UnreadableSlotWritesNothing proves a stored
// certificate that cannot be read stops the enrollment before its first
// write: an unreadable slot is not an empty one.
func TestHandleStoreEnrollmentCerts_UnreadableSlotWritesNothing(t *testing.T) {
	for name, fail := range map[string]func(*r38oReadErrTPM){
		"IAK":    func(r *r38oReadErrTPM) { r.iakErr = errR38oRead },
		"IDevID": func(r *r38oReadErrTPM) { r.idevidErr = errR38oRead },
	} {
		t.Run(name, func(t *testing.T) {
			iak, idevid := selfSignedTestCert(t, "iak-1"), selfSignedTestCert(t, "idevid-1")
			tpm := &r38oReadErrTPM{mockTPMEnroller: &mockTPMEnroller{
				storedIAK: iak, storedIDevID: idevid, failIDevIDCN: "idevid-2",
			}}
			fail(tpm)

			err := r38oStore(t, newTestBridgeWithTPM(t, tpm), selfSignedTestCert(t, "iak-2"), selfSignedTestCert(t, "idevid-2"))

			require.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
			assert.ErrorIs(t, err, errR38oRead)
			assert.Nil(t, tpm.provisionedIAK, "no IAK certificate is written")
			assert.Nil(t, tpm.provisionedIDevID, "no IDevID certificate is written")
			assert.Same(t, iak, tpm.storedIAK)
			assert.Same(t, idevid, tpm.storedIDevID)
		})
	}
}

// TestHandleStoreEnrollmentCerts_EmptySlotIsWritten proves each answer the
// library gives for an empty slot still lets the first enrollment through.
func TestHandleStoreEnrollmentCerts_EmptySlotIsWritten(t *testing.T) {
	for name, tpm := range map[string]*r38oReadErrTPM{
		"no entry in the certificate store": {iakErr: xkms.ErrTPMIAKCertNotFound, idevidErr: xkms.ErrTPMIDevIDCertNotFound},
		"NV index not defined":              {iakErr: gotpm2.TPMRCHandle, idevidErr: gotpm2.TPMRCHandle},
	} {
		t.Run(name, func(t *testing.T) {
			tpm.mockTPMEnroller = &mockTPMEnroller{}
			iak, idevid := selfSignedTestCert(t, "iak-1"), selfSignedTestCert(t, "idevid-1")

			require.NoError(t, r38oStore(t, newTestBridgeWithTPM(t, tpm), iak, idevid))

			assert.Equal(t, iak.Raw, tpm.storedIAK.Raw)
			assert.Equal(t, idevid.Raw, tpm.storedIDevID.Raw)
		})
	}
}

// TestTPMEnroller_DoesNotRequireTheCertificateSlots proves an implementation
// outside this package needs no method for reading or deleting certificates,
// and that one without them still enrolls and reports a failed second write
// together with the rollback it has not got.
func TestTPMEnroller_DoesNotRequireTheCertificateSlots(t *testing.T) {
	exported := reflect.TypeFor[TPMEnroller]()
	for _, method := range []string{"IAKCertificate", "IDevIDCertificate", "DeleteIAKCertificate"} {
		_, found := exported.MethodByName(method)
		assert.False(t, found, "TPMEnroller must not require %s", method)
	}

	// Embedding the interface hides every method of the mock it does not name.
	tpm := &mockTPMEnroller{failIDevIDCN: "idevid-2"}
	b := newTestBridgeWithTPM(t, struct{ TPMEnroller }{tpm})
	require.NoError(t, r38oStore(t, b, selfSignedTestCert(t, "iak-1"), selfSignedTestCert(t, "idevid-1")))
	assert.Equal(t, "iak-1", tpm.storedIAK.Subject.CommonName)
	assert.Equal(t, "idevid-1", tpm.storedIDevID.Subject.CommonName)

	err := r38oStore(t, b, selfSignedTestCert(t, "iak-2"), selfSignedTestCert(t, "idevid-2"))
	require.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
	assert.ErrorContains(t, err, "cannot restore the previous enrollment certificates")

	tpm.provisionIAKErr = errR38oRead
	require.ErrorIs(t, r38oStore(t, b, selfSignedTestCert(t, "iak-3"), selfSignedTestCert(t, "idevid-3")), errR38oRead)
	assert.Equal(t, "idevid-1", tpm.storedIDevID.Subject.CommonName, "no IDevID write follows a failed IAK write")
}
