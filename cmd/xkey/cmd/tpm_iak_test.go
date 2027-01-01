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
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// iakTestCertHandle is an owner NV index no xkey default uses. The IAK
// certificate has no default index.
const iakTestCertHandle = 0x01C90010

var errDevIDStep = errors.New("injected TPM failure")

// failingDevIDTPM is the shared simulator with single steps of the IAK and
// IDevID replacement made to fail.
type failingDevIDTPM struct {
	sharedTPM
	iakAttrsErr   error
	createErr     error
	lookupCertErr error
	deleteCertErr error
	// request is the certificate request the last CreateIDevID returned.
	request *xkms.TCG_CSR_IDEVID
}

func (f *failingDevIDTPM) IAKAttributes() (*xkms.KeyAttributes, error) {
	if f.iakAttrsErr != nil {
		return nil, f.iakAttrsErr
	}
	return f.sharedTPM.IAKAttributes()
}

func (f *failingDevIDTPM) CreateIAK(ekAttrs *xkms.KeyAttributes, qualifyingData []byte) (*xkms.KeyAttributes, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	return f.sharedTPM.CreateIAK(ekAttrs, qualifyingData)
}

func (f *failingDevIDTPM) CreateIDevID(akAttrs *xkms.KeyAttributes, ekCert *x509.Certificate, qualifyingData []byte) (*xkms.KeyAttributes, *xkms.TCG_CSR_IDEVID, error) {
	if f.createErr != nil {
		return nil, nil, f.createErr
	}
	attrs, request, err := f.sharedTPM.CreateIDevID(akAttrs, ekCert, qualifyingData)
	f.request = request
	return attrs, request, err
}

func (f *failingDevIDTPM) DeleteIAKCertificate(hierarchyAuth []byte) error {
	if f.deleteCertErr != nil {
		return f.deleteCertErr
	}
	return f.sharedTPM.DeleteIAKCertificate(hierarchyAuth)
}

func (f *failingDevIDTPM) DeleteIDevIDCertificate(hierarchyAuth []byte) error {
	if f.deleteCertErr != nil {
		return f.deleteCertErr
	}
	return f.sharedTPM.DeleteIDevIDCertificate(hierarchyAuth)
}

// withFailingDevIDTPM makes the tpm subcommands open sim through a
// failingDevIDTPM, which fails nothing until a field is set.
func (f *failingDevIDTPM) IAKCertificate() (*x509.Certificate, error) {
	if f.lookupCertErr != nil {
		return nil, f.lookupCertErr
	}
	return f.sharedTPM.IAKCertificate()
}

func (f *failingDevIDTPM) IDevIDCertificate() (*x509.Certificate, error) {
	if f.lookupCertErr != nil {
		return nil, f.lookupCertErr
	}
	return f.sharedTPM.IDevIDCertificate()
}

func withFailingDevIDTPM(t *testing.T, sim *provisionedSimulator) *failingDevIDTPM {
	t.Helper()
	f := &failingDevIDTPM{sharedTPM: newSharedTPM(t, sim.tpm)}
	setVar(t, &openTPM, func() (xkms.TrustedPlatformModule, error) { return f, nil })
	return f
}

// withIAKCert stores a certificate for the IAK of sim and returns it.
func withIAKCert(t *testing.T, sim *provisionedSimulator) *x509.Certificate {
	t.Helper()
	sim.tpm.Config().IAK.CertHandle = iakTestCertHandle
	pub, err := sim.tpm.IAK()
	require.NoError(t, err)
	cert := issueTestCert(t, sim.caCert, sim.caKey, "xkey-iak", pub)
	require.NoError(t, sim.tpm.ProvisionIAKCert(nil, cert))
	return cert
}

// TestTPMIAKCreate_FailureKeepsOldCertificate: the IAK certificate cannot be
// made again on the device, so only a create that succeeded may remove it.
func TestTPMIAKCreate_FailureKeepsOldCertificate(t *testing.T) {
	sim := withProvisionedSimulatorTPM(t)
	cert := withIAKCert(t, sim)
	tpm := withFailingDevIDTPM(t, sim)
	setVar(t, &iakCreateTemplate, "rsa-pss")
	setVar(t, &iakCreateForce, true)

	tpm.createErr = errDevIDStep
	_, _, err := runTPMSubcommand(runIAKCreate)
	require.ErrorIs(t, err, errDevIDStep)
	stored, err := sim.tpm.IAKCertificate()
	require.NoError(t, err, "the failed create removed the certificate")
	assert.Equal(t, cert.Raw, stored.Raw)

	tpm.createErr = nil
	tpm.iakAttrsErr = emptyHandleError(t, sim) // the failed run left no IAK
	_, _, err = runTPMSubcommand(runIAKCreate)
	require.NoError(t, err)
	_, err = sim.tpm.IAKCertificate()
	assert.Error(t, err, "the successful create left the old certificate")
}

// emptyHandleError returns what the TPM answers for a handle without a key.
func emptyHandleError(t *testing.T, sim *provisionedSimulator) error {
	t.Helper()
	_, err := sim.tpm.KeyAttributes(0x8101FFF0)
	require.Error(t, err)
	return err
}

// TestTPMIAKCreate_ForceCertificateLookup: only a confirmed absence of the old
// certificate lets a forced create skip its removal.
func TestTPMIAKCreate_ForceCertificateLookup(t *testing.T) {
	t.Run("the lookup fails", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		withIAKCert(t, sim)
		withFailingDevIDTPM(t, sim).lookupCertErr = errDevIDStep
		setVar(t, &iakCreateTemplate, "rsa-pss")
		setVar(t, &iakCreateForce, true)

		stdout, _, err := runTPMSubcommand(runIAKCreate)
		assert.ErrorIs(t, err, ErrIAKCertRemove)
		assert.ErrorIs(t, err, errDevIDStep)
		assert.NotContains(t, stdout, "IAK created successfully")
	})

	for name, certHandle := range map[string]uint32{
		"no certificate at the index": iakTestCertHandle,
		"no index configured":         0,
	} {
		t.Run(name, func(t *testing.T) {
			sim := withProvisionedSimulatorTPM(t)
			sim.tpm.Config().IAK.CertHandle = certHandle
			// A removal would fail the command.
			withFailingDevIDTPM(t, sim).deleteCertErr = errDevIDStep
			setVar(t, &iakCreateTemplate, "rsa-pss")
			setVar(t, &iakCreateForce, true)

			stdout, _, err := runTPMSubcommand(runIAKCreate)
			require.NoError(t, err)
			assert.Contains(t, stdout, "IAK created successfully")
		})
	}

	t.Run("the certificate is present", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		withIAKCert(t, sim)
		withFailingDevIDTPM(t, sim)
		setVar(t, &iakCreateTemplate, "rsa-pss")
		setVar(t, &iakCreateForce, true)

		_, _, err := runTPMSubcommand(runIAKCreate)
		require.NoError(t, err)
		_, err = sim.tpm.IAKCertificate()
		assert.ErrorIs(t, err, tpm2.TPMRCHandle, "the old certificate is still at its index")
	})
}

// TestIsNoCertificate covers the answers of a certificate store, which the
// simulator TPM does not have.
func TestIsNoCertificate(t *testing.T) {
	for _, err := range []error{
		tpm2.TPMRCHandle,
		xkms.ErrTPMIAKCertNotFound,
		xkms.ErrTPMIDevIDCertNotFound,
		xkms.ErrTPMCertStoreNotConfigured,
		xkms.ErrTPMNotConfigured,
	} {
		assert.True(t, isNoCertificate(err), "%v", err)
	}
	for _, err := range []error{nil, errDevIDStep, tpm2.TPMRCAuthFail} {
		assert.False(t, isNoCertificate(err), "%v", err)
	}
}

func TestTPMIAKCreate_ForceStepFailures(t *testing.T) {
	t.Run("the IAK cannot be read", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		cert := withIAKCert(t, sim)
		withFailingDevIDTPM(t, sim).iakAttrsErr = errDevIDStep
		setVar(t, &iakCreateTemplate, "rsa-pss")
		setVar(t, &iakCreateForce, true)

		_, _, err := runTPMSubcommand(runIAKCreate)
		require.ErrorIs(t, err, errDevIDStep)
		stored, err := sim.tpm.IAKCertificate()
		require.NoError(t, err)
		assert.Equal(t, cert.Raw, stored.Raw)
	})

	t.Run("the old certificate cannot be removed", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		withIAKCert(t, sim)
		withFailingDevIDTPM(t, sim).deleteCertErr = errDevIDStep
		setVar(t, &iakCreateTemplate, "rsa-pss")
		setVar(t, &iakCreateForce, true)

		_, _, err := runTPMSubcommand(runIAKCreate)
		assert.ErrorIs(t, err, ErrIAKCertRemove)
		assert.ErrorIs(t, err, errDevIDStep)
	})
}

// TestTPMIAKCreate_CSRSubject: the request cannot carry a subject, so the
// command refuses one and writes nothing.
func TestTPMIAKCreate_CSRSubject(t *testing.T) {
	output := filepath.Join(t.TempDir(), "request.csr")
	setVar(t, &iakCSROutput, output)
	setVar(t, &iakCSRSubject, "CN=device-001,O=Example")

	_, _, err := runTPMSubcommand(runIAKCSR)
	assert.ErrorIs(t, err, ErrCSRSubjectUnsupported)
	assert.NoFileExists(t, output)
}
