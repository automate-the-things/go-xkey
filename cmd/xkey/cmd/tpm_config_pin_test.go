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

package cmd

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// pinHierarchyAuth sets --hierarchy-auth to auth until cleanup.
func pinHierarchyAuth(t *testing.T, auth string) {
	t.Helper()
	saved := *tpmCfg
	t.Cleanup(func() { *tpmCfg = saved })
	tpmCfg.hierarchyAuth = auth
}

// withoutHierarchyAuth checks that config carries auth as its Endorsement
// hierarchy password and returns config without it: the password is sealed in
// memory of its own, so two configurations never compare equal with it.
func withoutHierarchyAuth(t *testing.T, config *xkms.TPMConfig, auth string) xkms.TPMConfig {
	t.Helper()
	require.NotNil(t, config.EK)
	require.NotNil(t, config.EK.HierarchyAuth)
	require.NoError(t, config.EK.HierarchyAuth.WithBytes(context.Background(), func(got []byte) error {
		assert.Equal(t, auth, string(got), "hierarchy password")
		return nil
	}))
	plain, ek := *config, *config.EK
	ek.HierarchyAuth = nil
	plain.EK = &ek
	return plain
}

// TestNewTPMConfig_PinsHandlesAndAlgorithms pins every key block the
// "xkey tpm" commands open, and provision, a TPM with.
func TestNewTPMConfig_PinsHandlesAndAlgorithms(t *testing.T) {
	pinHierarchyAuth(t, "endorsement")

	opened, err := newTPMConfig("/dev/tpmrm0", ekCertHandleRSA)
	require.NoError(t, err)
	config := withoutHierarchyAuth(t, opened, "endorsement")

	assert.Equal(t, "/dev/tpmrm0", config.Device)
	assert.Equal(t, "SHA-256", config.Hash)
	assert.Equal(t, xkms.PCRBankSHA256, config.PlatformPCRBank)
	assert.False(t, config.UseSimulator)

	assert.Equal(t, &xkms.EKConfig{
		Handle:       0x81010001,
		CertHandle:   0x01C00002,
		KeyAlgorithm: "RSA",
	}, config.EK)
	assert.Equal(t, &xkms.SRKConfig{
		Handle:       0x81000001,
		KeyAlgorithm: "RSA",
	}, config.SSRK)
	assert.Equal(t, &xkms.IAKConfig{
		Handle:             0x81010002,
		Hash:               "SHA-256",
		KeyAlgorithm:       "RSA",
		SignatureAlgorithm: "SHA256-RSA-PSS",
	}, config.IAK)
	assert.Equal(t, &xkms.IDevIDConfig{
		Handle:             0x81020000,
		CertHandle:         0x01C90000,
		Hash:               "SHA-256",
		KeyAlgorithm:       "RSA",
		SignatureAlgorithm: "SHA256-RSA-PSS",
		Model:              "xkey",
		Serial:             "001",
	}, config.IDevID)
	assert.Equal(t, &xkms.LAKConfig{
		Handle:             0x81010003,
		CertHandle:         0x01C00003,
		Hash:               "SHA-256",
		KeyAlgorithm:       "RSA",
		SignatureAlgorithm: "SHA256-RSA-PSS",
	}, config.LAK)
	assert.Nil(t, config.PlatformSRK)
}

// TestNewTPMConfig_EKCertIndex checks that the RSA and the EC EK certificate
// index each reach the configuration, and change no other EK setting.
func TestNewTPMConfig_EKCertIndex(t *testing.T) {
	for name, tt := range map[string]struct{ index, want uint32 }{
		"RSA": {ekCertHandleRSA, 0x01C00002},
		"EC":  {ekCertHandleEC, 0x01C0000A},
	} {
		t.Run(name, func(t *testing.T) {
			config, err := newTPMConfig("/dev/tpmrm0", tt.index)
			require.NoError(t, err)
			require.NotNil(t, config.EK)
			assert.Equal(t, tt.want, config.EK.CertHandle)
			assert.Equal(t, uint32(0x81010001), config.EK.Handle)
			assert.Equal(t, "RSA", config.EK.KeyAlgorithm)
		})
	}
}

// TestACMEEnrollTPMConfig_PinsWholeConfiguration checks that ACME enrollment
// opens the TPM with the "xkey tpm" configuration and go-xkms's default
// device identity, and that a LAK block in the config file is not used.
func TestACMEEnrollTPMConfig_PinsWholeConfiguration(t *testing.T) {
	const auth = "endorsement"
	pinHierarchyAuth(t, auth)
	// Both win over the config directory, and another test's command may have
	// left them set.
	savedFile, savedHome := cfgFile, resolvedHome
	t.Cleanup(func() { cfgFile, resolvedHome = savedFile, savedHome })
	cfgFile, resolvedHome = "", nil

	provisioning, err := newTPMConfig("/dev/tpmrm0", ekCertHandleRSA)
	require.NoError(t, err)
	want := withoutHierarchyAuth(t, provisioning, auth)
	require.NotNil(t, want.IDevID)
	want.IDevID.Model = xkms.DefaultTPMConfig.IDevID.Model
	want.IDevID.Serial = xkms.DefaultTPMConfig.IDevID.Serial
	require.NotEqual(t, "xkey", want.IDevID.Model, "the two default identities differ")

	t.Run("no file", func(t *testing.T) {
		useACMEConfigDir(t, "")
		enroll, err := acmeEnrollTPMConfig("/dev/tpmrm0")
		require.NoError(t, err)
		assert.Equal(t, want, withoutHierarchyAuth(t, enroll, auth))
	})

	t.Run("a file's LAK block changes nothing", func(t *testing.T) {
		// The hash shows that the file was read.
		useACMEConfigDir(t, "tpm:\n"+
			"  hash: SHA-384\n"+
			"  lak:\n"+
			"    handle: 2164326467\n"+ // 0x81010043
			"    cert-handle: 29360195\n"+ // 0x01C00043
			"    algorithm: ECDSA\n"+
			"    signature-algorithm: ECDSA-SHA256\n")
		enroll, err := acmeEnrollTPMConfig("/dev/tpmrm0")
		require.NoError(t, err)
		wantFile := want
		wantFile.Hash = "SHA-384"
		assert.Equal(t, wantFile, withoutHierarchyAuth(t, enroll, auth))
	})
}

// TestTPMDeviceParams_CarriesNoKeyConfiguration checks that the PIN and seal
// path names a data directory, a device and a logger and nothing else:
// go-xkms's localtpm chooses every handle and algorithm.
func TestTPMDeviceParams_CarriesNoKeyConfiguration(t *testing.T) {
	logger := discardLogger()
	dataDir := t.TempDir()

	assert.Equal(t, localtpm.DeviceParams{
		DataDir: dataDir,
		Device:  "/dev/tpm-pinned",
		Logger:  logger,
	}, tpmDeviceParams(logger, dataDir, "/dev/tpm-pinned"))
}

// TestInitTPMForAttestation_PinsHostConfiguration checks that the attestation
// TPM of "xkey device listen" and "xkey device relay" is opened with
// go-xkms's default key blocks, the enroller's hash and the given PCR bank.
func TestInitTPMForAttestation_PinsHostConfiguration(t *testing.T) {
	logger := discardLogger()
	tpm := &c704dClosingTPM{}
	opened := c704dStubAttestationTPM(t, tpm, nil)

	got, storeErr, err := initTPMForAttestation("/dev/tpm-pinned", xkms.PCRBankSHA384, false, logger)
	require.NoError(t, err)
	require.NoError(t, storeErr)
	assert.Same(t, tpm, got)

	params := *opened
	require.NotNil(t, params)
	require.NotNil(t, params.Config)
	assert.Same(t, logger, params.Logger)

	want := xkms.DefaultTPMConfig
	want.Device = "/dev/tpm-pinned"
	want.Hash = pairing.DefaultTPMEnrollerHash
	want.PlatformPCRBank = xkms.PCRBankSHA384
	want.UseSimulator = false
	assert.Equal(t, want, *params.Config)
}
