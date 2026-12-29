//go:build tpm_simulator

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateFIDO2TPM2KeyBackendOpensProvisionedTPM is ruling 988: after
// `tpm install` provisioned the TPM (and setup enrolled the Platform SRK), the
// fido2 tpm2 backend opens it with the same configuration the `tpm` commands
// use (SSRK, EK, IAK, IDevID, LAK), and so creates credential keys under the
// provisioned SRK.
func TestCreateFIDO2TPM2KeyBackendOpensProvisionedTPM(t *testing.T) {
	sim := installTPMForSRK(t)
	pinFile := writeSRKPINFile(t, testSRKUserPIN)

	_, err := runSRKEnroll(t, "", "--pin-file", pinFile)
	require.NoError(t, err)

	require.NoError(t, createSRKCredential(t, sim, pinFile, ""))
}

// A passkey made with the tpm2 backend and barrier storage signs after the
// daemon is stopped and started again with a fresh TPM object: its key blobs
// are in the barrier, under their own prefix.
func TestNewFIDO2Device_TPM2PasskeySurvivesRestartWithBarrier(t *testing.T) {
	sim := installTPMForSRK(t)
	initFIDO2TestBarrier(t)
	pinFile := writeSRKPINFile(t, testSRKUserPIN)
	_, err := runSRKEnroll(t, "", "--pin-file", pinFile)
	require.NoError(t, err)
	setViperForTest(t, "fido2.pin_file", pinFile)
	setViperForTest(t, "fido2.pin_stdin", false)

	unseals := countFIDO2BarrierUnseals(t)
	start := func() *fido2Device {
		*unseals = 0
		openFreshSRKTPM(t, sim)
		cfg := barrierDeviceConfig(t, "tpm2")
		cfg.PlatformSRKPIN, cfg.PlatformSRKPINErr = resolveFIDO2PlatformSRKPIN()
		device, err := newFIDO2Device(t.Context(), cfg, discardLogger())
		require.NoError(t, err)
		assert.Equal(t, 1, *unseals, "one start unseals the barrier once")
		return device
	}

	first := start()
	passkey := registerTestPasskey(t, first.auth)
	require.NoError(t, first.Close())

	storage, err := openFIDO2TPMKeyStorage(barrierDeviceConfig(t, "tpm2"))
	require.NoError(t, err)
	blobs, err := storage.List(t.Context(), "")
	require.NoError(t, err)
	assert.NotEmpty(t, blobs, "the key blobs are under the tpm2 prefix of the barrier")

	second := start()
	defer func() { assert.NoError(t, second.Close()) }()
	requireTestPasskeySigns(t, second.auth, passkey)
}
