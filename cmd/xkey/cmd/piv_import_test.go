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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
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

// storeSlotCertForTest puts cert in slot 9a without a check.
func storeSlotCertForTest(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, cert))
	require.NoError(t, storage.Close())
}

// certForPublicKey returns a certificate for pub from a new test CA.
func certForPublicKey(t *testing.T, cn string, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// pivCertForKeyOf returns a new certificate for the key of cert.
func pivCertForKeyOf(t *testing.T, cert *x509.Certificate) *x509.Certificate {
	t.Helper()
	return certForPublicKey(t, "renewed", cert.PublicKey)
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

// breakKeyStoreForTest makes the barrier under home unreadable, for root as
// well: each of its files becomes a link to itself.
func breakKeyStoreForTest(t *testing.T, home string) {
	t.Helper()
	var files []string
	require.NoError(t, filepath.WalkDir(backupTestDataDir(home), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	require.NotEmpty(t, files)
	for _, file := range files {
		require.NoError(t, os.Remove(file))
		require.NoError(t, os.Symlink(file, file))
	}
}

// breakDataDirForTest names an xKey home that cannot be made.
func breakDataDirForTest(t *testing.T) {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0600))
	t.Setenv(xhome.EnvHome, filepath.Join(blocker, "home"))
	xhome.ResetRoot()
	t.Cleanup(xhome.ResetRoot)
}

// A key store that is there but cannot be read says nothing about the slot's
// key, so the certificate of an older key, still in the slot, proves nothing.
func TestRunPivImport_UnreadableKeyStoreIsRefused(t *testing.T) {
	for name, breakStore := range map[string]func(*testing.T, string){
		"storage cannot be read":         breakKeyStoreForTest,
		"data directory is not resolved": func(t *testing.T, _ string) { breakDataDirForTest(t) },
	} {
		t.Run(name, func(t *testing.T) {
			withFilePIVStorage(t)
			home := os.Getenv("HOME")
			generatePIVSlotForTest(t, "csr")
			old := pivTestCert(t, "old-key")
			storeSlotCertForTest(t, old)
			breakStore(t, home)

			err := importForTest(t, pivCertForKeyOf(t, old))
			require.ErrorIs(t, err, ErrPIVVerificationFailed)
			require.NotErrorIs(t, err, ErrPIVSlotKeyNotFound)
			var cause *os.PathError
			require.ErrorAs(t, err, &cause, "the refusal names its cause")

			got, err := slotCertForTest(t)
			require.NoError(t, err)
			assert.Equal(t, old.Raw, got.Raw, "the stored certificate is unchanged")
		})
	}
}

// Without a barrier there is no key store, so the certificate in the slot is
// all there is to compare with.
func TestRunPivImport_WithoutBarrierComparesWithTheSlotCertificate(t *testing.T) {
	withFilePIVStorage(t)
	isolatedBackupHome(t) // a new home, with no barrier
	current := pivTestCert(t, "current")

	require.ErrorIs(t, importForTest(t, current), ErrPIVSlotKeyNotFound, "an empty slot has nothing to compare with")

	storeSlotCertForTest(t, current)
	require.ErrorIs(t, importForTest(t, pivTestCert(t, "another-key")), ErrPIVCertKeyMismatch)

	require.NoError(t, importForTest(t, pivCertForKeyOf(t, current)))
}

// deleteBarrierRootForTest removes the barrier's root key and its metadata
// from the store under dataDir and leaves the other records.
func deleteBarrierRootForTest(t *testing.T, dataDir string) {
	t.Helper()
	store, err := xkms.NewFileStorageBackend(dataDir)
	require.NoError(t, err)
	records, err := store.List(t.Context(), "barrier/")
	require.NoError(t, err)
	require.Contains(t, records, defaultBarrierRootKeyPath)
	for _, record := range records {
		require.NoError(t, store.Delete(t.Context(), record))
	}
	require.NoError(t, store.Close())
}

// Keys without the root key that opens them are not an empty store.
func TestRunPivImport_KeysWithoutTheRootKeyAreRefused(t *testing.T) {
	withFilePIVStorage(t)
	home := os.Getenv("HOME")
	generatePIVSlotForTest(t, "csr")
	old := pivTestCert(t, "old-key")
	storeSlotCertForTest(t, old)
	newPIVProcess()
	deleteBarrierRootForTest(t, backupTestDataDir(home))

	err := importForTest(t, pivCertForKeyOf(t, old))
	require.ErrorIs(t, err, ErrPIVVerificationFailed)
	require.ErrorIs(t, err, errPIVKeyStoreRootMissing)
	require.NotErrorIs(t, err, ErrPIVSlotKeyNotFound)

	got, err := slotCertForTest(t)
	require.NoError(t, err)
	assert.Equal(t, old.Raw, got.Raw, "the stored certificate is unchanged")
}

// Records of other features may be in the data directory without a barrier.
func TestRunPivImport_OtherRecordsAreNotKeys(t *testing.T) {
	withFilePIVStorage(t)
	dataDir := backupTestDataDir(isolatedBackupHome(t))
	require.NoError(t, os.MkdirAll(dataDir, 0700))
	store, err := xkms.NewFileStorageBackend(dataDir)
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), "oidc/token", []byte("x")))
	require.NoError(t, store.Close())

	current := pivTestCert(t, "current")
	storeSlotCertForTest(t, current)
	require.NoError(t, importForTest(t, pivCertForKeyOf(t, current)))
}

// stubPKCS11OpenForTest replaces the opening of the token's key backend.
func stubPKCS11OpenForTest(t *testing.T, open func() error) {
	t.Helper()
	previous := openPIVPKCS11Backend
	t.Cleanup(func() { openPIVPKCS11Backend = previous })
	openPIVPKCS11Backend = func(*PIVConfig, *slog.Logger) error { return open() }
}

func TestRunPivImport_PKCS11SlotDecidesOverTheKeyName(t *testing.T) {
	withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
	misnamed := newTokenKeyForTest(t, "piv-9a", "9c")
	inSlot := newTokenKeyForTest(t, "auth", "9a")

	for name, token := range map[string]*fakePIVToken{
		"both keys listed":         {listed: []tokenKey{misnamed, inSlot}, hasSlots: true},
		"only misnamed key listed": {listed: []tokenKey{misnamed}, unlisted: []tokenKey{inSlot}, hasSlots: true},
		"listed key states no slot": {
			listed: []tokenKey{{name: "piv-9a", signer: misnamed.signer}}, unlisted: []tokenKey{inSlot}, hasSlots: true},
	} {
		t.Run(name, func(t *testing.T) {
			loadedConfig.PIV.StoragePath = t.TempDir()
			stubPKCS11OpenForTest(t, func() error {
				useTokenForTest(t, token)
				return nil
			})

			require.ErrorIs(t, importForTest(t, misnamed.certificate(t)), ErrPIVCertKeyMismatch)
			_, err := slotCertForTest(t)
			require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)

			own := inSlot.certificate(t)
			require.NoError(t, importForTest(t, own))
			got, err := slotCertForTest(t)
			require.NoError(t, err)
			assert.Equal(t, own.Raw, got.Raw)
		})
	}
}

func TestRunPivImport_PKCS11SharedLabelIsRefused(t *testing.T) {
	withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
	first, second := newTokenKeyForTest(t, "piv-9a", ""), newTokenKeyForTest(t, "piv-9a", "")
	stubPKCS11OpenForTest(t, func() error {
		useTokenForTest(t, &fakePIVToken{listed: []tokenKey{first, second}})
		return nil
	})

	for _, key := range []tokenKey{first, second} {
		err := importForTest(t, key.certificate(t))
		require.ErrorIs(t, err, ErrPIVVerificationFailed)
		require.ErrorIs(t, err, errPIVSlotKeyAmbiguous)
	}
	_, err := slotCertForTest(t)
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)
}

func TestRunPivImport_PKCS11OpenFailureIsRefused(t *testing.T) {
	withFilePIVStorage(t)
	loadedConfig.PIV.Backend = string(PIVBackendPKCS11)
	old := pivTestCert(t, "old-key")
	storeSlotCertForTest(t, old)
	stubPKCS11OpenForTest(t, func() error { return errTokenForTest })

	err := importForTest(t, old)
	require.ErrorIs(t, err, ErrPIVVerificationFailed)
	require.ErrorIs(t, err, errTokenForTest)
}

// The software backend with its certificates on a token: standard input holds
// the PIN once, so a second read would find nothing.
func TestRunPivImport_ReadsThePINOnce(t *testing.T) {
	dir := withFilePIVStorage(t)
	cert := signCSRForTest(t, generatePIVSlotForTest(t, "csr"))

	reads := 0
	originalStdin := stdinReader
	t.Cleanup(func() { stdinReader = originalStdin })
	stdinReader = func() ([]byte, error) {
		reads++
		if reads > 1 {
			return nil, nil
		}
		return []byte("123456\n"), nil
	}
	var pin string
	originalStorage := newPKCS11PIVStorage
	t.Cleanup(func() { newPKCS11PIVStorage = originalStorage })
	newPKCS11PIVStorage = func(cfg *PIVConfig, logger *slog.Logger) (xkms.PIVCertificateStorage, error) {
		pin = cfg.PKCS11PIN
		return createPIVStorage(&PIVConfig{Backend: PIVBackendSoftware, StorageType: PIVStorageTypeFile, StoragePath: dir}, logger)
	}

	newPIVProcess()
	cmd := newPIVImportTestCmd(t, true, false)
	for flag, value := range map[string]string{
		"backend":        string(PIVBackendSoftware),
		"piv-storage":    string(PIVStorageTypePKCS11),
		"pkcs11-library": "/nonexistent/token.so",
		"pkcs11-token":   "certificates",
	} {
		cmd.Flags().String(flag, "", "")
		require.NoError(t, setFlagForTest(t, cmd.Flags(), flag, value))
	}
	cmd.Flags().Bool("pkcs11-pin-stdin", false, "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "pkcs11-pin-stdin", "true"))

	require.NoError(t, runPivImport(cmd, []string{string(xkms.PIVSlotAuthentication), writePEMCertFile(t, cert)}))
	assert.Equal(t, 1, reads)
	assert.Equal(t, "123456", pin)

	got, err := slotCertForTest(t)
	require.NoError(t, err)
	assert.Equal(t, cert.Raw, got.Raw)
}
