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
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTPMIDevIDCreate_FailureKeepsOldCertificate: the IDevID certificate
// cannot be made again on the device, so only a create that succeeded may
// remove it.
func TestTPMIDevIDCreate_FailureKeepsOldCertificate(t *testing.T) {
	sim := withProvisionedSimulatorTPM(t)
	cert := issueTestCert(t, sim.caCert, sim.caKey, "xkey-001", sim.withIDevID(t))
	require.NoError(t, sim.tpm.ProvisionIDevIDCert(nil, cert))
	tpm := withFailingDevIDTPM(t, sim)
	setVar(t, &idevidCreateForce, true)

	tpm.createErr = errDevIDStep
	_, _, err := runTPMSubcommand(runIDevIDCreate)
	require.ErrorIs(t, err, errDevIDStep)
	stored, err := sim.tpm.IDevIDCertificate()
	require.NoError(t, err, "the failed create removed the certificate")
	assert.Equal(t, cert.Raw, stored.Raw)

	tpm.createErr = nil
	tpm.deleteCertErr = errDevIDStep
	_, _, err = runTPMSubcommand(runIDevIDCreate)
	require.ErrorIs(t, err, ErrIDevIDCertRemove)

	tpm.deleteCertErr = nil
	_, _, err = runTPMSubcommand(runIDevIDCreate)
	require.NoError(t, err)
	_, err = sim.tpm.IDevIDCertificate()
	assert.Error(t, err, "the successful create left the old certificate")
}

// TestTPMIDevIDCreate_ForceCertificateLookup: only a confirmed absence of the
// old certificate lets a forced create skip its removal.
func TestTPMIDevIDCreate_ForceCertificateLookup(t *testing.T) {
	t.Run("the lookup fails", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		cert := issueTestCert(t, sim.caCert, sim.caKey, "xkey-001", sim.withIDevID(t))
		require.NoError(t, sim.tpm.ProvisionIDevIDCert(nil, cert))
		withFailingDevIDTPM(t, sim).lookupCertErr = errDevIDStep
		setVar(t, &idevidCreateForce, true)

		stdout, _, err := runTPMSubcommand(runIDevIDCreate)
		assert.ErrorIs(t, err, ErrIDevIDCertRemove)
		assert.ErrorIs(t, err, errDevIDStep)
		assert.NotContains(t, stdout, "IDevID created successfully")
	})

	t.Run("no certificate at the index", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		sim.withIDevID(t)
		require.NotZero(t, sim.tpm.Config().IDevID.CertHandle)
		requireForcedIDevIDWithoutRemoval(t, sim)
	})

	t.Run("no index configured", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		sim.withIDevID(t)
		sim.tpm.Config().IDevID.CertHandle = 0
		requireForcedIDevIDWithoutRemoval(t, sim)
	})

	t.Run("the certificate is present", func(t *testing.T) {
		sim := withProvisionedSimulatorTPM(t)
		cert := issueTestCert(t, sim.caCert, sim.caKey, "xkey-001", sim.withIDevID(t))
		require.NoError(t, sim.tpm.ProvisionIDevIDCert(nil, cert))
		withFailingDevIDTPM(t, sim)
		setVar(t, &idevidCreateForce, true)

		_, _, err := runTPMSubcommand(runIDevIDCreate)
		require.NoError(t, err)
		_, err = sim.tpm.IDevIDCertificate()
		assert.ErrorIs(t, err, tpm2.TPMRCHandle, "the old certificate is still at its index")
	})
}

// requireForcedIDevIDWithoutRemoval runs a forced create on sim that must
// succeed without a certificate removal, which would fail the command.
func requireForcedIDevIDWithoutRemoval(t *testing.T, sim *provisionedSimulator) {
	t.Helper()
	withFailingDevIDTPM(t, sim).deleteCertErr = errDevIDStep
	setVar(t, &idevidCreateForce, true)

	stdout, _, err := runTPMSubcommand(runIDevIDCreate)
	require.NoError(t, err)
	assert.Contains(t, stdout, "IDevID created successfully")
}

// TestTPMIDevIDCreate_CSRSubject: the request cannot carry a subject, so the
// command refuses one and writes nothing.
func TestTPMIDevIDCreate_CSRSubject(t *testing.T) {
	output := filepath.Join(t.TempDir(), "request.csr")
	setVar(t, &idevidCSROutput, output)
	setVar(t, &idevidCSRSubject, "CN=device-001,O=Example")

	_, _, err := runTPMSubcommand(runIDevIDCSR)
	assert.ErrorIs(t, err, ErrCSRSubjectUnsupported)
	assert.NoFileExists(t, output)
}

// requireRequestIdentity checks the product model and serial of a request.
func requireRequestIdentity(t *testing.T, request *xkms.TCG_CSR_IDEVID, model, serial string) {
	t.Helper()
	require.NotNil(t, request)
	unpacked, err := xkms.UnpackIDevIDCSR(request)
	require.NoError(t, err)
	assert.Equal(t, model, string(unpacked.CsrContents.ProdModel))
	assert.Equal(t, serial, string(unpacked.CsrContents.ProdSerial))
}

// TestTPMIDevIDCreate_ModelAndSerial: the request made with the key and the
// one 'tpm idevid csr' writes both hold the model and serial given.
func TestTPMIDevIDCreate_ModelAndSerial(t *testing.T) {
	sim := withProvisionedSimulatorTPM(t)
	tpm := withFailingDevIDTPM(t, sim)
	setVar(t, &idevidModel, "device-01")
	setVar(t, &idevidSerial, "ABC123")
	sim.withIDevID(t)
	requireRequestIdentity(t, tpm.request, "device-01", "ABC123")

	output := filepath.Join(t.TempDir(), "idevid.csr")
	setVar(t, &idevidCSROutput, output)
	setVar(t, &idevidCSRModel, "device-02")
	setVar(t, &idevidCSRSerial, "DEF456")
	_, _, err := runTPMSubcommand(runIDevIDCSR)
	require.NoError(t, err)
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	request, err := xkms.UnmarshalIDevIDCSR(data)
	require.NoError(t, err)
	requireRequestIdentity(t, request, "device-02", "DEF456")
}

func TestApplyIDevIDIdentity_KeepsWhatIsNotGiven(t *testing.T) {
	config := &xkms.IDevIDConfig{Model: "xkey", Serial: "001"}
	applyIDevIDIdentity(config, "", "")
	assert.Equal(t, "xkey", config.Model)
	assert.Equal(t, "001", config.Serial)
	assert.NotPanics(t, func() { applyIDevIDIdentity(nil, "device-01", "ABC123") })
}
