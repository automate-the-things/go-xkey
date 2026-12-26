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
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	pkgxkms "github.com/jeremyhahn/go-xkms/sdk/go/xkms"
)

// testPIVBarrierPassword unseals the barrier withSoftwarePIVKeyStore makes.
const testPIVBarrierPassword = "piv-key-store-pw"

// withSoftwarePIVKeyStore gives the software PIV backend its key store: an
// isolated xKey home whose passphrase barrier encrypts the store, the
// barrier password in XKEY_BARRIER_PASSWORD, and a fresh xkms service and
// PIV manager (restored afterwards), so no test reaches the host's home.
func withSoftwarePIVKeyStore(t *testing.T) string {
	t.Helper()
	home := isolatedBackupHome(t)
	t.Setenv(xhome.EnvHome, "")
	t.Setenv("XKEY_DATA_DIR", "")
	initTestOATHBarrier(t, home, testPIVBarrierPassword)
	t.Setenv("XKEY_BARRIER_PASSWORD", testPIVBarrierPassword)
	newPIVProcess()
	t.Cleanup(newPIVProcess)
	return home
}

// newPIVProcess drops the in-process xkms service and PIV manager, as a new
// xkey process starts without them.
func newPIVProcess() {
	xkms.Reset()
	pkgxkms.ResetPIV()
	pivKeyUse = nil
}

// TestSoftwarePIV_KeyOutlivesTheProcess generates a software PIV key, then,
// in what is to xkey a new process, signs a CSR with it: the key lives in
// xKey's encrypted key store, not in the generating process's memory.
func TestSoftwarePIV_KeyOutlivesTheProcess(t *testing.T) {
	withFilePIVStorage(t)

	gen := newPIVGenerateCmd(t)
	gen.SetOut(&bytes.Buffer{})
	require.NoError(t, runPivGenerate(gen, []string{string(xkms.PIVSlotAuthentication)}))

	newPIVProcess()

	csrCmd, _ := newPIVCSRTestCmd(t, "piv-user")
	out := filepath.Join(t.TempDir(), "piv.csr")
	require.NoError(t, csrCmd.Flags().Set("output", out))
	require.NoError(t, runPivCSR(csrCmd, []string{string(xkms.PIVSlotAuthentication)}))

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature(), "the CSR is signed by the slot's persisted key")

	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	slotCert, err := storage.Retrieve(xkms.PIVSlotAuthentication)
	require.NoError(t, err)
	assert.Equal(t, slotCert.PublicKey, csr.PublicKey, "the generated key, not a new one, signed")
}

// XKEY_DATA_DIR moves the key store for the probe and for the open: the key of
// a moved store decides an import, and nothing is made in the home.
func TestSoftwarePIV_FindsTheStoreUnderXKEYDataDir(t *testing.T) {
	withFilePIVStorage(t)
	own := signCSRForTest(t, generatePIVSlotForTest(t, "csr"))
	newPIVProcess()
	moved := filepath.Join(t.TempDir(), "moved")
	require.NoError(t, os.Rename(backupTestDataDir(os.Getenv("HOME")), moved))
	t.Setenv(xhome.EnvHome, t.TempDir())
	t.Setenv("XKEY_DATA_DIR", moved)

	dataDir, exists, err := probeSoftwarePIVKeyStore()
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Equal(t, moved, dataDir)

	other := pivTestCert(t, "another-key")
	storeSlotCertForTest(t, other)
	require.ErrorIs(t, importForTest(t, other), ErrPIVCertKeyMismatch, "the key is compared, not the certificate")
	require.NoError(t, importForTest(t, own))

	entries, err := os.ReadDir(os.Getenv(xhome.EnvHome))
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// The software key check starts no other backend, whatever is configured. The
// TPM device does not exist, and a log line would name a backend that failed.
func TestSoftwarePIV_StartsTheSoftwareBackendOnly(t *testing.T) {
	withFilePIVStorage(t)
	loadedConfig.TPM.Device = filepath.Join(t.TempDir(), "no-tpm")
	cert := signCSRForTest(t, generatePIVSlotForTest(t, "csr"))

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	require.NoError(t, importForTest(t, cert))
	assert.NotContains(t, logs.String(), "failed to initialize backend")
	assert.NotContains(t, logs.String(), "no-tpm")
	_, err := xkms.GetBackend(string(PIVBackendSoftware))
	require.NoError(t, err)
	for _, name := range []string{string(PIVBackendTPM2), string(PIVBackendPKCS11)} {
		_, err := xkms.GetBackend(name)
		assert.Error(t, err, name)
	}
}

// A key made by the service with every backend (the GUI's, and earlier
// versions of this command) is the one the software backend alone finds.
func TestSoftwarePIV_ReadsKeysOfTheFullService(t *testing.T) {
	datastore, err := xkms.NewFileStorageBackend(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = datastore.Close() })
	t.Cleanup(newPIVProcess)
	t.Setenv("XKMS_DENY_HARDWARE_TPM", "1")

	newPIVProcess()
	configs := map[xkms.ServiceBackendType]map[string]interface{}{}
	require.NoError(t, startLocalKeyStore(datastore, configs, logKeyUse(discardLogger())))
	storage, err := createPIVStorage(&PIVConfig{
		Backend: PIVBackendSoftware, StorageType: PIVStorageTypeFile, StoragePath: t.TempDir(),
	}, slog.Default())
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{string(PIVBackendSoftware): storage},
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	require.NoError(t, svc.InitPIVBackendResolver())
	_, err = xkms.GeneratePIVKey(t.Context(), &transport.GeneratePIVKeyRequest{
		Backend: string(PIVBackendSoftware), Slot: string(xkms.PIVSlotAuthentication), Algorithm: "ecdsap256",
	})
	require.NoError(t, err)
	want, err := pivSlotSigner(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication)
	require.NoError(t, err)

	require.NoError(t, startSoftwareKeyBackend(datastore, logKeyUse(discardLogger())))
	got, err := pivSlotSigner(t.Context(), PIVBackendSoftware, xkms.PIVSlotAuthentication)
	require.NoError(t, err)
	assert.True(t, publicKeysEqual(want.Public(), got.Public()))
}

// TestSoftwarePIV_RequiresTheEncryptedKeyStore proves the software backend
// refuses to make a key it could not keep: without a barrier there is no
// encrypted key store.
func TestSoftwarePIV_RequiresTheEncryptedKeyStore(t *testing.T) {
	isolatedBackupHome(t)
	t.Setenv(xhome.EnvHome, "")
	newPIVProcess()
	t.Cleanup(newPIVProcess)

	err := ensureSoftwarePIVKeyStore(newPIVGenerateCmd(t), slog.Default())
	assert.ErrorIs(t, err, ErrPIVSoftwareKeyStoreRequiresBarrier)
}

// TestSoftwarePIV_WrongBarrierPasswordRefused proves the key store is not
// opened without the barrier's password.
func TestSoftwarePIV_WrongBarrierPasswordRefused(t *testing.T) {
	withSoftwarePIVKeyStore(t)
	t.Setenv("XKEY_BARRIER_PASSWORD", "not-the-password")

	err := ensureSoftwarePIVKeyStore(newPIVGenerateCmd(t), slog.Default())
	assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
}

// TestProbeBarrierRootKey tells an absent barrier from an unreadable one.
func TestProbeBarrierRootKey(t *testing.T) {
	home := withSoftwarePIVKeyStore(t)
	dataDir := backupTestDataDir(home)

	exists, err := probeBarrierRootKey(dataDir)
	require.NoError(t, err)
	assert.True(t, exists)

	for _, absent := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		exists, err = probeBarrierRootKey(absent)
		require.NoError(t, err)
		assert.False(t, exists)
	}

	breakKeyStoreForTest(t, home)
	_, err = probeBarrierRootKey(dataDir)
	require.Error(t, err)
	assert.False(t, barrierRootKeyExists(dataDir))
}
