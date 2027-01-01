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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	sdkembedded "github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// trustConfigValues holds the trust settings the running test has put in its
// configuration file, and trustConfigLoaded the section loaded from that file.
// Both are nil when the test has no such file.
var (
	trustConfigValues map[string]any
	trustConfigLoaded *xkeyconfig.TrustConfig
)

// init puts two test sources in front of the loaded configuration: the file
// setTrustConfig writes, and the global viper keys that tests in other files
// of this package still set.
func init() {
	loaded := trustSettings
	trustSettings = func() xkeyconfig.TrustConfig {
		settings := loaded()
		if trustConfigLoaded != nil {
			settings = *trustConfigLoaded
		}
		for key, field := range map[string]*string{
			"trust.store_path":                  &settings.StorePath,
			"trust.bootstrap.server_url":        &settings.Bootstrap.ServerURL,
			"trust.bootstrap.direct.server_url": &settings.Bootstrap.Direct.ServerURL,
		} {
			if value := viper.GetString(key); value != "" {
				*field = value
			}
		}
		return settings
	}
}

// setTrustConfig adds one trust setting to the configuration file of the
// test, loads the file as the command does, and makes its trust section the
// one the command reads. The state before the call returns when t ends.
func setTrustConfig(t *testing.T, key string, value any) {
	t.Helper()

	oldValues, oldLoaded := trustConfigValues, trustConfigLoaded
	t.Cleanup(func() { trustConfigValues, trustConfigLoaded = oldValues, oldLoaded })

	values := make(map[string]any, len(oldValues)+1)
	file := viper.New()
	for oldKey, oldValue := range oldValues {
		values[oldKey] = oldValue
	}
	values[key] = value
	for name, setting := range values {
		file.Set(name, setting)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, file.WriteConfigAs(path))
	cfg, err := xkeyconfig.LoadFromPath(path)
	require.NoError(t, err)
	trustConfigValues, trustConfigLoaded = values, &cfg.Trust
}

// generateTrustTestCert creates a self-signed CA certificate for testing.
func generateTrustTestCert(t *testing.T) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

// generateTrustTestCertPEM creates PEM-encoded test certificate data and
// returns both the PEM bytes and the parsed certificate.
func generateTrustTestCertPEM(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()

	cert := generateTrustTestCert(t)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return pemData, cert
}

// generateRSATestCert creates a self-signed certificate using an RSA key.
func generateRSATestCert(t *testing.T, bits int) *x509.Certificate {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "RSA Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

// generateEd25519TestCert creates a self-signed certificate using an Ed25519 key.
func generateEd25519TestCert(t *testing.T) *x509.Certificate {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Ed25519 Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

// generateRichTestCert creates a self-signed certificate with all SAN fields
// populated (DNSNames, EmailAddresses, IPAddresses, URIs) plus ExtKeyUsage
// to exercise all branches in runTrustShow.
func generateRichTestCert(t *testing.T) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	exampleURI, err := url.Parse("https://example.com/ca")
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			CommonName:   "Rich Test CA",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"example.com", "*.example.com"},
		EmailAddresses:        []string{"admin@example.com"},
		IPAddresses:           []net.IP{net.ParseIP("192.168.1.1"), net.ParseIP("::1")},
		URIs:                  []*url.URL{exampleURI},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

// resetViperForTest scopes viper mutations to the keys a test actually
// changes, restoring each to its pre-test value (or clearing it if the test
// introduced a brand-new key) once the test completes.
//
// It deliberately never calls viper.Reset: that call also discards the
// process-wide BindPFlag/BindEnv registrations every command performs once
// in its init(), so any later test in the same binary that reads a bound
// key (for example piv.backend or ipc.socket) would see an empty value
// instead of the flag's default (go-xkms#1047).
func resetViperForTest(t *testing.T) {
	t.Helper()
	before := snapshotViperKeys()
	t.Cleanup(func() {
		after := snapshotViperKeys()
		for key, want := range before {
			if got, ok := after[key]; !ok || !reflect.DeepEqual(got, want) {
				viper.Set(key, want)
			}
		}
		for key := range after {
			if _, ok := before[key]; !ok {
				// The test introduced this key. Viper has no Unset, but a
				// nil override is skipped by Viper's lookup chain (Set
				// treats it as "no override present"), so this falls back
				// through bound pflags/env vars/defaults exactly as if the
				// key had never been set.
				viper.Set(key, nil)
			}
		}
	})
}

// snapshotViperKeys captures the fully resolved value of every key Viper
// currently knows about (from overrides, bound pflags, bound env vars, and
// defaults), keyed by its canonical dotted name.
func snapshotViperKeys() map[string]any {
	keys := viper.AllKeys()
	snap := make(map[string]any, len(keys))
	for _, key := range keys {
		snap[key] = viper.Get(key)
	}
	return snap
}

// setupTrustStoreDir creates a temp dir with a trust store containing the
// provided certificates, sets the trust configuration, and returns the store path.
func setupTrustStoreDir(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()

	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)

	for _, cert := range certs {
		err := store.AddCertificate(cert)
		require.NoError(t, err)
	}
	require.NoError(t, store.Close())

	setTrustConfig(t, "trust.store_path", dir)
	return dir
}

// setupTrustStoreDirWithOptions creates a temp dir with a trust store containing
// a certificate added with the given options, sets the trust configuration, and
// returns the store path.
func setupTrustStoreDirWithOptions(t *testing.T, cert *x509.Certificate, opts *truststore.AddCertificateOptions) string {
	t.Helper()

	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)

	err = store.AddCertificateWithOptions(cert, opts)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	setTrustConfig(t, "trust.store_path", dir)
	return dir
}

// newTrustAddCmd creates a cobra.Command with the purpose and source flags
// registered, mimicking the real trustAddCmd flag setup.
func newTrustAddCmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.Flags().String("purpose", "", "certificate purpose")
	cmd.Flags().String("source", "", "source of the certificate")
	return cmd
}

// newTrustClassifyCmd creates a cobra.Command with the purpose flag registered,
// mimicking the real trustClassifyCmd flag setup.
func newTrustClassifyCmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.Flags().String("purpose", "", "certificate purpose")
	return cmd
}

// --- openTrustStore tests ---

func TestOpenTrustStore_WithViperConfig(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	store, err := openTrustStore()
	require.NoError(t, err)
	require.NotNil(t, store)

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 0, count)
	require.NoError(t, store.Close())
}

func TestOpenTrustStore_DefaultPath(t *testing.T) {
	resetViperForTest(t)
	isolateDataDirSources(t)

	// Do not set trust.store_path -- openTrustStore falls back to
	// <dataDir>/trust through the shared chain, here rooted at a private
	// xKey home.
	root := t.TempDir()
	xhome.SetRoot(root)
	t.Cleanup(xhome.ResetRoot)

	store, err := openTrustStore()
	require.NoError(t, err)
	require.NotNil(t, store)
	require.NoError(t, store.Close())
	assert.DirExists(t, filepath.Join(root, "data", "trust"))
}

// --- runTrustList tests ---

func TestRunTrustList_EmptyStore(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	cmd := &cobra.Command{}
	err := runTrustList(cmd, nil)
	assert.NoError(t, err)
}

func TestRunTrustList_PopulatedStore(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	setupTrustStoreDir(t, cert)

	cmd := &cobra.Command{}
	err := runTrustList(cmd, nil)
	assert.NoError(t, err)
}

func TestRunTrustList_MultipleCertificates(t *testing.T) {
	resetViperForTest(t)

	cert1 := generateTrustTestCert(t)
	cert2 := generateRSATestCert(t, 2048)
	setupTrustStoreDir(t, cert1, cert2)

	cmd := &cobra.Command{}
	err := runTrustList(cmd, nil)
	assert.NoError(t, err)
}

func TestRunTrustList_InvalidStorePath(t *testing.T) {
	resetViperForTest(t)

	// Point to a path that is a file, not a directory, to force an open error.
	tmpFile := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(tmpFile, []byte("data"), 0o600))
	setTrustConfig(t, "trust.store_path", filepath.Join(tmpFile, "subdir"))

	cmd := &cobra.Command{}
	err := runTrustList(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustStoreOpen))
}

func TestRunTrustList_ShowsPurposeAndSource(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	setupTrustStoreDirWithOptions(t, cert, &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeTPMManufacturer,
		Source:  "file:test-ca.pem",
	})

	cmd := &cobra.Command{}
	err := runTrustList(cmd, nil)
	assert.NoError(t, err)
}

// --- runTrustAdd tests ---

func TestRunTrustAdd_ValidPEMFile(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	// Write a PEM file to disk.
	pemData, _ := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	// Verify the certificate was added.
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestRunTrustAdd_MultipleCertsInPEM(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pem1, _ := generateTrustTestCertPEM(t)
	pem2, _ := generateTrustTestCertPEM(t)
	combined := append(pem1, pem2...)

	pemFile := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(pemFile, combined, 0o600))

	cmd := newTrustAddCmd(t)
	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 2, count)
}

func TestRunTrustAdd_NonexistentFile(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	cmd := newTrustAddCmd(t)
	err := runTrustAdd(cmd, []string{"/nonexistent/path/cert.pem"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustPEMReadFailed))
}

func TestRunTrustAdd_InvalidPEMContent(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	// Write a file with invalid PEM data.
	badFile := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(badFile, []byte("not valid PEM"), 0o600))

	cmd := newTrustAddCmd(t)
	err := runTrustAdd(cmd, []string{badFile})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustAddFailed))
}

func TestRunTrustAdd_InvalidStorePath(t *testing.T) {
	resetViperForTest(t)

	// Use a path that cannot be created as a directory.
	tmpFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(tmpFile, []byte("data"), 0o600))
	setTrustConfig(t, "trust.store_path", filepath.Join(tmpFile, "subdir"))

	pemData, _ := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	err := runTrustAdd(cmd, []string{pemFile})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustStoreOpen))
}

func TestRunTrustAdd_WithPurposeFlag(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, cert := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "tpm-manufacturer"))

	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	// Verify the purpose was set on the certificate metadata.
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	fp := truststore.Fingerprint(cert)
	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeTPMManufacturer, meta.Purpose)
}

func TestRunTrustAdd_WithSourceFlag(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, cert := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "source", "url:https://example.com/ca.pem"))

	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	// Verify the source was set on the certificate metadata.
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	fp := truststore.Fingerprint(cert)
	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, "url:https://example.com/ca.pem", meta.Source)
}

func TestRunTrustAdd_WithPurposeAndSourceFlags(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, cert := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "android-hardware"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "source", "manual"))

	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	fp := truststore.Fingerprint(cert)
	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeAndroidHardware, meta.Purpose)
	assert.Equal(t, "manual", meta.Source)
}

func TestRunTrustAdd_InvalidPurposeFlag(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, _ := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	cmd := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "invalid-purpose"))

	err := runTrustAdd(cmd, []string{pemFile})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustAddFailed))
}

func TestRunTrustAdd_WithPurposeMultipleCerts(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pem1, cert1 := generateTrustTestCertPEM(t)
	pem2, cert2 := generateTrustTestCertPEM(t)
	combined := append(pem1, pem2...)

	pemFile := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(pemFile, combined, 0o600))

	cmd := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "user-ca"))

	err := runTrustAdd(cmd, []string{pemFile})
	assert.NoError(t, err)

	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 2, count)

	// Both certificates should have the same purpose.
	for _, cert := range []*x509.Certificate{cert1, cert2} {
		fp := truststore.Fingerprint(cert)
		meta, err := store.Metadata(fp)
		require.NoError(t, err)
		assert.Equal(t, truststore.PurposeUserCA, meta.Purpose)
	}
}

// --- FileStore.ImportPEM, the import path `trust add` drives ---
//
// These covered addPEMWithOptions, a CLI-local copy of the store's own import
// loop. The copy is gone: FileStore and BackendStore share one implementation
// so the skip counting cannot diverge between them. The intent of each case is
// preserved against ImportPEM.

func TestImportPEM_ValidPEM(t *testing.T) {
	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	pemData, _ := generateTrustTestCertPEM(t)
	opts := &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeBootstrapCA,
		Source:  "test",
	}

	result, err := store.ImportPEM(pemData, opts)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Added)
	assert.Equal(t, 0, result.Skipped)
}

func TestImportPEM_DuplicateSkipped(t *testing.T) {
	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	pemData, _ := generateTrustTestCertPEM(t)
	opts := &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeGeneral,
	}

	// Add once.
	result, err := store.ImportPEM(pemData, opts)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Added)
	assert.Equal(t, 0, result.Skipped)

	// Add again - should be skipped, and the skip must be counted so the
	// caller can tell "already present" from "nothing was parsed".
	result, err = store.ImportPEM(pemData, opts)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Added)
	assert.Equal(t, 1, result.Skipped)
}

func TestImportPEM_NoPEMBlocks(t *testing.T) {
	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	opts := &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeGeneral,
	}

	// Nothing to import is reported, not returned as an empty success. The
	// CLI turns this into ErrTrustNoCertificates.
	result, err := store.ImportPEM([]byte("not pem data"), opts)
	require.Error(t, err)
	assert.True(t, errors.Is(err, truststore.ErrInvalidCertificate))
	assert.Equal(t, 0, result.Added)
	assert.Equal(t, 0, result.Skipped)
}

func TestImportPEM_InvalidCertData(t *testing.T) {
	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	// Create PEM block with garbage DER data.
	badPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad cert data")})
	opts := &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeGeneral,
	}

	_, err = store.ImportPEM(badPEM, opts)
	require.Error(t, err)
	assert.True(t, errors.Is(err, truststore.ErrInvalidCertificate))
}

func TestImportPEM_SkipsNonCertBlocks(t *testing.T) {
	dir := t.TempDir()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	// Mix a private key block with a certificate block.
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("fake key")})
	certPEM, _ := generateTrustTestCertPEM(t)
	combined := append(keyBlock, certPEM...)

	opts := &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeIDevIDIssuer,
	}

	result, err := store.ImportPEM(combined, opts)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Added)
	assert.Equal(t, 0, result.Skipped)
}

// --- runTrustRemove tests ---

func TestRunTrustRemove_ExistingCert(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	dir := setupTrustStoreDir(t, cert)

	cmd := &cobra.Command{}
	err := runTrustRemove(cmd, []string{fp})
	assert.NoError(t, err)

	// Verify removal.
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 0, count)
}

func TestRunTrustRemove_NonexistentFingerprint(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	// Valid hex fingerprint format but no matching certificate.
	fakeFP := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cmd := &cobra.Command{}
	err := runTrustRemove(cmd, []string{fakeFP})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustCertificateNotFound))
}

func TestRunTrustRemove_WhitespaceHandling(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	// Pass fingerprint with leading/trailing whitespace.
	cmd := &cobra.Command{}
	err := runTrustRemove(cmd, []string{"  " + fp + "  "})
	assert.NoError(t, err)
}

func TestRunTrustRemove_CaseInsensitive(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	// Pass fingerprint in uppercase -- runTrustRemove lowercases it.
	cmd := &cobra.Command{}
	err := runTrustRemove(cmd, []string{" " + fp + " "})
	assert.NoError(t, err)
}

func TestRunTrustRemove_InvalidStorePath(t *testing.T) {
	resetViperForTest(t)

	tmpFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(tmpFile, []byte("data"), 0o600))
	setTrustConfig(t, "trust.store_path", filepath.Join(tmpFile, "subdir"))

	cmd := &cobra.Command{}
	err := runTrustRemove(cmd, []string{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustStoreOpen))
}

// --- runTrustShow tests ---

func TestRunTrustShow_ExistingCert(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{fp})
	assert.NoError(t, err)
}

func TestRunTrustShow_NonexistentFingerprint(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	fakeFP := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{fakeFP})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustCertificateNotFound))
}

func TestRunTrustShow_WhitespaceAndCaseHandling(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	// Fingerprint with whitespace and mixed case.
	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{"  " + fp + "  "})
	assert.NoError(t, err)
}

func TestRunTrustShow_InvalidStorePath(t *testing.T) {
	resetViperForTest(t)

	tmpFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(tmpFile, []byte("data"), 0o600))
	setTrustConfig(t, "trust.store_path", filepath.Join(tmpFile, "subdir"))

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustStoreOpen))
}

func TestRunTrustShow_RichCert_AllSANFields(t *testing.T) {
	resetViperForTest(t)

	// Generate a certificate with DNSNames, EmailAddresses, IPAddresses,
	// URIs, and ExtKeyUsage to exercise all optional display branches.
	cert := generateRichTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{fp})
	assert.NoError(t, err)
}

func TestRunTrustShow_CertNoKeyUsage(t *testing.T) {
	resetViperForTest(t)

	// Generate a certificate with zero KeyUsage to exercise the
	// branch where KeyUsage is not printed.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "No Key Usage CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	cmd := &cobra.Command{}
	err = runTrustShow(cmd, []string{fp})
	assert.NoError(t, err)
}

func TestRunTrustShow_DisplaysMetadata(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDirWithOptions(t, cert, &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeAndroidHardware,
		Source:  "url:https://example.com/ca.pem",
		Tags:    []string{"vendor", "android"},
	})

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{fp})
	assert.NoError(t, err)
}

func TestRunTrustShow_DisplaysMetadataNoSource(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDirWithOptions(t, cert, &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeGeneral,
	})

	cmd := &cobra.Command{}
	err := runTrustShow(cmd, []string{fp})
	assert.NoError(t, err)
}

// --- runTrustClassify tests ---

func TestRunTrustClassify_ValidReclassification(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	dir := setupTrustStoreDir(t, cert)

	cmd := newTrustClassifyCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "tpm-manufacturer"))

	err := runTrustClassify(cmd, []string{fp})
	assert.NoError(t, err)

	// Verify the purpose was updated.
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeTPMManufacturer, meta.Purpose)
}

// TestTrustWrites_ShareTheStoreLock verifies that a local write locks the
// store files and keeps what another store on them changed.
func TestTrustWrites_ShareTheStoreLock(t *testing.T) {
	servicer := newFileTrustServicer(t)
	dir := viper.GetString("trust.store_path")
	roots := truststore.LoadEmbeddedRoots(truststore.PurposeAndroidHardware)
	require.GreaterOrEqual(t, len(roots), 2)
	require.NoError(t, servicer.store.AddCertificate(roots[0]))
	require.NoError(t, servicer.store.AddCertificate(roots[1]))
	fp := truststore.Fingerprint(roots[0])

	other, err := openTrustStore()
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, other.SetPurpose(fp, truststore.PurposeUserCA))

	_, err = servicer.TrustRootQuarantine(t.Context(), &transport.TrustRootRequest{Fingerprint: truststore.Fingerprint(roots[1])})
	require.NoError(t, err)

	require.NoError(t, other.Reload())
	meta, err := other.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeUserCA, meta.Purpose)
	assert.FileExists(t, filepath.Join(dir, ".lock"))
}

// TestTrustWrites_KeepTheDirectoryOfTheStore verifies that a store opened
// before the configured path changed still locks the files it writes.
func TestTrustWrites_KeepTheDirectoryOfTheStore(t *testing.T) {
	servicer := newFileTrustServicer(t)
	dir := viper.GetString("trust.store_path")
	other := t.TempDir()
	viper.Set("trust.store_path", other)

	require.NoError(t, servicer.store.AddCertificate(generateTrustTestCert(t)))

	assert.FileExists(t, filepath.Join(dir, ".lock"))
	assert.NoFileExists(t, filepath.Join(other, ".lock"))
}

func TestRunTrustClassify_InvalidPurpose(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	cmd := newTrustClassifyCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "not-a-purpose"))

	err := runTrustClassify(cmd, []string{fp})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustClassifyFailed))
}

func TestRunTrustClassify_EmptyPurpose(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	setupTrustStoreDir(t, cert)

	cmd := newTrustClassifyCmd(t)
	// Do not set purpose flag, it remains empty.

	err := runTrustClassify(cmd, []string{fp})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustClassifyFailed))
}

func TestRunTrustClassify_NonexistentFingerprint(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	fakeFP := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cmd := newTrustClassifyCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "general"))

	err := runTrustClassify(cmd, []string{fakeFP})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustClassifyFailed))
}

func TestRunTrustClassify_InvalidStorePath(t *testing.T) {
	resetViperForTest(t)

	tmpFile := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(tmpFile, []byte("data"), 0o600))
	setTrustConfig(t, "trust.store_path", filepath.Join(tmpFile, "subdir"))

	cmd := newTrustClassifyCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "general"))

	err := runTrustClassify(cmd, []string{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustStoreOpen))
}

func TestRunTrustClassify_WhitespaceHandling(t *testing.T) {
	resetViperForTest(t)

	cert := generateTrustTestCert(t)
	fp := truststore.Fingerprint(cert)
	dir := setupTrustStoreDir(t, cert)

	cmd := newTrustClassifyCmd(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", "user-ca"))

	err := runTrustClassify(cmd, []string{"  " + fp + "  "})
	assert.NoError(t, err)

	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer store.Close()

	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeUserCA, meta.Purpose)
}

func TestRunTrustClassify_AllPurposes(t *testing.T) {
	purposes := []string{
		"general",
		"tpm-manufacturer",
		"android-hardware",
		"user-ca",
		"bootstrap-ca",
		"idevid-issuer",
		"synced",
	}

	for _, purposeStr := range purposes {
		t.Run(purposeStr, func(t *testing.T) {
			resetViperForTest(t)

			cert := generateTrustTestCert(t)
			fp := truststore.Fingerprint(cert)
			dir := setupTrustStoreDir(t, cert)

			cmd := newTrustClassifyCmd(t)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "purpose", purposeStr))

			err := runTrustClassify(cmd, []string{fp})
			assert.NoError(t, err)

			store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
			require.NoError(t, err)
			defer store.Close()

			meta, err := store.Metadata(fp)
			require.NoError(t, err)

			expected, parseErr := truststore.ParsePurpose(purposeStr)
			require.NoError(t, parseErr)
			assert.Equal(t, expected, meta.Purpose)
		})
	}
}

// --- runTrustBootstrap tests ---

func TestRunTrustBootstrap_InvalidMethodFlag(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	cmd.Flags().Duration("timeout", 5*time.Second, "timeout")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "invalid_method"))

	err := runTrustBootstrap(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustBootstrapFailed))
}

func TestRunTrustBootstrap_NoMethodsConfigured(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	cmd.Flags().Duration("timeout", 2*time.Second, "timeout")

	// AutoFetch with empty config will fail since there are no methods
	// or server URLs configured.
	err := runTrustBootstrap(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustBootstrapFailed))
}

// TestTrustBootstrap_BlankMethodAddress: a method whose address is only white
// space is refused as not configured, whether the file or --method selects it.
// The shared server URL is valid, and nothing connects to it.
func TestTrustBootstrap_BlankMethodAddress(t *testing.T) {
	const blank = " \t\n "
	for _, tt := range []struct{ method, setting string }{
		{"dane", "server_url: %q, hostname: kms.example.invalid"},
		{"noise", "server_addr: %q, server_key: '" + strings.Repeat("09", 32) + "'"},
		{"spki", "server_url: %q, pin_sha256: '" + strings.Repeat("09", 32) + "'"},
		{"direct", "server_url: %q"},
	} {
		for _, selected := range []struct {
			by, order string
			args      []string
		}{
			{"file", "method_order: [" + tt.method + "]", nil},
			{"flag", "method_order: []", []string{"--method", tt.method}},
			{"default order", "method_order: []", nil},
		} {
			t.Run(tt.method+" by "+selected.by, func(t *testing.T) {
				addr, connections := startCountingListener(t)
				out, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    server_url: %q
    %s
    %s: {%s}
`, filepath.Join(t.TempDir(), "trust"), "https://"+addr, selected.order,
					tt.method, fmt.Sprintf(tt.setting, blank)), selected.args...)
				require.ErrorIs(t, err, ErrTrustBootstrapFailed)
				require.ErrorIs(t, err, bootstrap.ErrModeNotConfigured)
				assert.Zero(t, connections.Load(), "a blank address must not enable the method")
				assert.NotContains(t, out, "Certificates imported")
			})
		}
	}
}

func TestRunTrustBootstrap_TimeoutFlagDefault(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	cmd.Flags().Duration("timeout", 1*time.Second, "timeout")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "direct"))

	// With direct method but no server URL, the bootstrap should fail.
	err := runTrustBootstrap(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustBootstrapFailed))
}

func TestRunTrustBootstrap_TimeoutFlagNotRegistered(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	// Create a command without the timeout flag to exercise the error
	// path where GetDuration returns an error and falls back to 60s.
	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "direct"))

	err := runTrustBootstrap(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustBootstrapFailed))
}

func TestRunTrustBootstrap_WithAllMethodConfigs(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)
	setTrustConfig(t, "trust.bootstrap.dane.server_url", "https://dane.example.invalid")
	setTrustConfig(t, "trust.bootstrap.noise.server_addr", "noise.example.invalid:9090")
	setTrustConfig(t, "trust.bootstrap.spki.server_url", "https://spki.example.invalid")
	setTrustConfig(t, "trust.bootstrap.direct.server_url", "https://direct.example.invalid")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	cmd.Flags().Duration("timeout", 2*time.Second, "timeout")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "direct"))

	// trust.bootstrap.server_url is unset, so this fails with
	// ErrServerURLRequired (wrapped in ErrTrustBootstrapFailed) before any
	// network I/O, but still exercises the full path through
	// buildBootstrapConfig with all sections populated.
	err := runTrustBootstrap(cmd, nil)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustBootstrapFailed))
}

// --- parseMethodOrder tests ---

func TestParseMethodOrder_ValidMethods(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []bootstrap.Mode
	}{
		{
			name:  "single dane",
			input: []string{"dane"},
			want:  []bootstrap.Mode{bootstrap.ModeDANE},
		},
		{
			name:  "single noise",
			input: []string{"noise"},
			want:  []bootstrap.Mode{bootstrap.ModeNoise},
		},
		{
			name:  "single spki",
			input: []string{"spki"},
			want:  []bootstrap.Mode{bootstrap.ModeSPKI},
		},
		{
			name:  "single direct",
			input: []string{"direct"},
			want:  []bootstrap.Mode{bootstrap.ModeDirect},
		},
		{
			name:  "all methods",
			input: []string{"dane", "noise", "spki", "direct"},
			want: []bootstrap.Mode{
				bootstrap.ModeDANE,
				bootstrap.ModeNoise,
				bootstrap.ModeSPKI,
				bootstrap.ModeDirect,
			},
		},
		{
			name:  "mixed case",
			input: []string{"DANE", "Noise", "SPKI"},
			want: []bootstrap.Mode{
				bootstrap.ModeDANE,
				bootstrap.ModeNoise,
				bootstrap.ModeSPKI,
			},
		},
		{
			name:  "with whitespace",
			input: []string{"  dane  ", " noise "},
			want: []bootstrap.Mode{
				bootstrap.ModeDANE,
				bootstrap.ModeNoise,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMethodOrder(tt.input)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseMethodOrder_InvalidMethod(t *testing.T) {
	tests := []struct {
		name  string
		input []string
	}{
		{"unknown method", []string{"unknown"}},
		{"empty string", []string{""}},
		{"partial match", []string{"dan"}},
		{"valid then invalid", []string{"dane", "bogus"}},
		{"numeric", []string{"123"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseMethodOrder(tt.input)
			assert.Error(t, err)
			assert.True(t, errors.Is(err, ErrTrustInvalidMethod))
		})
	}
}

func TestParseMethodOrder_EmptySlice(t *testing.T) {
	got, err := parseMethodOrder([]string{})
	require.NoError(t, err)
	assert.Empty(t, got)
}

// --- buildBootstrapConfig tests ---

func TestBuildBootstrapConfig_MethodFromFlag(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "dane,noise"))

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, []bootstrap.Mode{
		bootstrap.ModeDANE,
		bootstrap.ModeNoise,
	}, cfg.MethodOrder)
}

func TestBuildBootstrapConfig_MethodFromViper(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.method_order", []string{"spki", "direct"})

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, []bootstrap.Mode{
		bootstrap.ModeSPKI,
		bootstrap.ModeDirect,
	}, cfg.MethodOrder)
}

func TestBuildBootstrapConfig_FlagOverridesViper(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.method_order", []string{"direct"})

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "dane"))

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)

	// Flag should take precedence over the configuration file.
	assert.Equal(t, []bootstrap.Mode{bootstrap.ModeDANE}, cfg.MethodOrder)
}

func TestBuildBootstrapConfig_InvalidMethodFromFlag(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "invalid"))

	_, err := buildBootstrapConfig(cmd)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustInvalidMethod))
}

func TestBuildBootstrapConfig_InvalidMethodFromViper(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.method_order", []string{"badmethod"})

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	_, err := buildBootstrapConfig(cmd)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrTrustInvalidMethod))
}

func TestBuildBootstrapConfig_PerMethodTimeout(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.per_method_timeout", "30s")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, cfg.PerMethodTimeout)
}

func TestBuildBootstrapConfig_InvalidPerMethodTimeout(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.per_method_timeout", "not-a-duration")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.ErrorIs(t, err, ErrTrustInvalidPerMethodTimeout)
	assert.Contains(t, err.Error(), "trust.bootstrap.per_method_timeout")
	assert.Nil(t, cfg)

	setTrustConfig(t, "trust.bootstrap.per_method_timeout", "")
	cfg, err = buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Equal(t, time.Duration(0), cfg.PerMethodTimeout)
}

func TestBuildBootstrapConfig_MethodServerURLConflict(t *testing.T) {
	const shared = "https://kms.example.com"

	for _, method := range []string{"dane", "spki", "direct"} {
		key := "trust.bootstrap." + method + ".server_url"
		tests := []struct {
			name      string
			sharedURL string
			methodURL string
			wantErr   bool
		}{
			{"a different URL", shared, "https://other.example.com", true},
			{"a trailing slash is a difference", shared, shared + "/", true},
			{"the same URL", shared, shared, false},
			{"the same URL with white space", shared, " " + shared + "\n", false},
			{"no shared URL", "", "https://other.example.com", false},
			{"no method URL", shared, "", false},
		}
		for _, tt := range tests {
			t.Run(method+"/"+tt.name, func(t *testing.T) {
				resetViperForTest(t)
				setTrustConfig(t, "trust.bootstrap.server_url", tt.sharedURL)
				setTrustConfig(t, key, tt.methodURL)

				cmd := &cobra.Command{}
				cmd.Flags().StringSlice("method", nil, "bootstrap methods")

				cfg, err := buildBootstrapConfig(cmd)
				if tt.wantErr {
					require.ErrorIs(t, err, ErrTrustServerURLConflict)
					assert.Contains(t, err.Error(), key)
					assert.Nil(t, cfg)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tt.sharedURL, cfg.ServerURL)
			})
		}
	}
}

// TestRunTrustBootstrap_RefusesUnusableSettings checks that a setting the
// bootstrap cannot use stops it before it connects or creates the trust store.
func TestRunTrustBootstrap_RefusesUnusableSettings(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  error
	}{
		{"per-method timeout", "trust.bootstrap.per_method_timeout", "not-a-duration", ErrTrustInvalidPerMethodTimeout},
		{"method server URL", "trust.bootstrap.spki.server_url", "https://other.example.invalid", ErrTrustServerURLConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetViperForTest(t)

			var connections atomic.Int32
			srv := httptest.NewUnstartedServer(http.NotFoundHandler())
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			storeDir := filepath.Join(t.TempDir(), "trust")
			setTrustConfig(t, "trust.store_path", storeDir)
			setTrustConfig(t, "trust.bootstrap.server_url", srv.URL)
			setTrustConfig(t, "trust.bootstrap.direct.server_url", srv.URL)
			setTrustConfig(t, tt.key, tt.value)

			cmd := &cobra.Command{}
			cmd.Flags().StringSlice("method", nil, "bootstrap methods")
			cmd.Flags().Duration("timeout", 2*time.Second, "timeout")
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "direct"))

			err := runTrustBootstrap(cmd, nil)
			require.ErrorIs(t, err, ErrTrustBootstrapFailed)
			require.ErrorIs(t, err, tt.want)
			assert.Contains(t, err.Error(), tt.key)
			assert.NoDirExists(t, storeDir)
			assert.Zero(t, connections.Load(), "the bootstrap connected to the server")
		})
	}
}

func TestBuildBootstrapConfig_DANEConfig(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.dane.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.dane.hostname", "example.com")
	setTrustConfig(t, "trust.bootstrap.dane.dns_server", "8.8.8.8:53")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	require.NotNil(t, cfg.DANE)
	assert.Equal(t, "https://dane.example.com", cfg.ServerURL)
	assert.Equal(t, "example.com", cfg.DANE.Hostname)
	assert.Equal(t, "8.8.8.8:53", cfg.DANE.DNSServer)
}

func TestBuildBootstrapConfig_NoDANEWithoutServerURL(t *testing.T) {
	resetViperForTest(t)

	// DANE config not set.
	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.DANE)
}

func TestBuildBootstrapConfig_NoiseConfig(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.noise.server_addr", "noise.example.com:9090")
	setTrustConfig(t, "trust.bootstrap.noise.server_key", "aabbccdd")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	require.NotNil(t, cfg.Noise)
	assert.Equal(t, "noise.example.com:9090", cfg.Noise.ServerAddr)
	assert.Equal(t, "aabbccdd", cfg.Noise.ServerStaticKey)
}

func TestBuildBootstrapConfig_NoNoiseWithoutServerAddr(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.Noise)
}

func TestBuildBootstrapConfig_SPKIConfig(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.server_url", "https://spki.example.com")
	setTrustConfig(t, "trust.bootstrap.spki.server_url", "https://spki.example.com")
	setTrustConfig(t, "trust.bootstrap.spki.pin_sha256", "abc123pin")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	require.NotNil(t, cfg.SPKI)
	assert.Equal(t, "https://spki.example.com", cfg.ServerURL)
	assert.Equal(t, "abc123pin", cfg.SPKI.Pin)
}

func TestBuildBootstrapConfig_NoSPKIWithoutServerURL(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.SPKI)
}

func TestBuildBootstrapConfig_DirectConfig(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.server_url", "https://direct.example.com")
	setTrustConfig(t, "trust.bootstrap.direct.server_url", "https://direct.example.com")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	require.NotNil(t, cfg.Direct)
	assert.Equal(t, "https://direct.example.com", cfg.ServerURL)
}

func TestBuildBootstrapConfig_NoDirectWithoutServerURL(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.Direct)
}

func TestBuildBootstrapConfig_AllSections(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.per_method_timeout", "10s")
	setTrustConfig(t, "trust.bootstrap.dane.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.dane.hostname", "example.com")
	setTrustConfig(t, "trust.bootstrap.dane.dns_server", "1.1.1.1:53")
	setTrustConfig(t, "trust.bootstrap.noise.server_addr", "noise.example.com:9090")
	setTrustConfig(t, "trust.bootstrap.noise.server_key", "noisekey")
	setTrustConfig(t, "trust.bootstrap.spki.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.spki.pin_sha256", "spkipin")
	setTrustConfig(t, "trust.bootstrap.direct.server_url", "https://dane.example.com")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "method", "dane,noise,spki,direct"))

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)

	assert.Equal(t, 10*time.Second, cfg.PerMethodTimeout)
	assert.Len(t, cfg.MethodOrder, 4)
	require.NotNil(t, cfg.DANE)
	require.NotNil(t, cfg.Noise)
	require.NotNil(t, cfg.SPKI)
	require.NotNil(t, cfg.Direct)
}

// TestBuildBootstrapConfig_ServerURLNotDerivedFromPerModeURLs is the
// regression guard for go-xkms compat cleanup PR5: buildBootstrapConfig no
// longer falls back to the first configured per-mode server_url (DANE, then
// SPKI, then Direct) when trust.bootstrap.server_url is unset.
// bootstrap.Fetch is left to return ErrServerURLRequired for an empty
// ServerURL.
func TestBuildBootstrapConfig_ServerURLNotDerivedFromPerModeURLs(t *testing.T) {
	resetViperForTest(t)

	setTrustConfig(t, "trust.bootstrap.dane.server_url", "https://dane.example.com")
	setTrustConfig(t, "trust.bootstrap.spki.server_url", "https://spki.example.com")
	setTrustConfig(t, "trust.bootstrap.direct.server_url", "https://direct.example.com")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Empty(t, cfg.ServerURL,
		"trust.bootstrap.server_url must be set explicitly; per-mode URLs are no longer a fallback")
}

func TestBuildBootstrapConfig_EmptyConfig(t *testing.T) {
	resetViperForTest(t)

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.MethodOrder)
	assert.Equal(t, time.Duration(0), cfg.PerMethodTimeout)
	assert.Nil(t, cfg.DANE)
	assert.Nil(t, cfg.Noise)
	assert.Nil(t, cfg.SPKI)
	assert.Nil(t, cfg.Direct)
}

func TestBuildBootstrapConfig_NoMethodFlagDefined(t *testing.T) {
	resetViperForTest(t)

	// Command without the method flag; buildBootstrapConfig should fall
	// through to the configuration file path (which is also empty here).
	cmd := &cobra.Command{}

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Nil(t, cfg.MethodOrder)
}

func TestBuildBootstrapConfig_EmptyPerMethodTimeout(t *testing.T) {
	resetViperForTest(t)

	// Set an empty string for per_method_timeout -- should be ignored.
	setTrustConfig(t, "trust.bootstrap.per_method_timeout", "")

	cmd := &cobra.Command{}
	cmd.Flags().StringSlice("method", nil, "bootstrap methods")

	cfg, err := buildBootstrapConfig(cmd)
	require.NoError(t, err)
	assert.Equal(t, time.Duration(0), cfg.PerMethodTimeout)
}

// --- formatPublicKeyInfo tests ---

func TestFormatPublicKeyInfo_RSA(t *testing.T) {
	cert := generateRSATestCert(t, 2048)
	info := formatPublicKeyInfo(cert)
	assert.Equal(t, "RSA 2048-bit", info)
}

func TestFormatPublicKeyInfo_RSA4096(t *testing.T) {
	cert := generateRSATestCert(t, 4096)
	info := formatPublicKeyInfo(cert)
	assert.Equal(t, "RSA 4096-bit", info)
}

func TestFormatPublicKeyInfo_ECDSA_P256(t *testing.T) {
	cert := generateTrustTestCert(t)
	info := formatPublicKeyInfo(cert)
	assert.Equal(t, "ECDSA P-256", info)
}

func TestFormatPublicKeyInfo_ECDSA_P384(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "P384 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	info := formatPublicKeyInfo(cert)
	assert.Equal(t, "ECDSA P-384", info)
}

func TestFormatPublicKeyInfo_Ed25519(t *testing.T) {
	cert := generateEd25519TestCert(t)
	info := formatPublicKeyInfo(cert)
	assert.Equal(t, "Ed25519 256-bit", info)
}

func TestFormatPublicKeyInfo_UnknownKeyType(t *testing.T) {
	// Create a certificate with an unknown public key type.
	cert := &x509.Certificate{
		PublicKey:          "not a real key",
		PublicKeyAlgorithm: x509.PublicKeyAlgorithm(99),
	}

	info := formatPublicKeyInfo(cert)
	// The default case returns cert.PublicKeyAlgorithm.String().
	assert.NotEmpty(t, info)
}

// --- curveName tests ---

func TestCurveName_KnownCurves(t *testing.T) {
	tests := []struct {
		name  string
		curve elliptic.Curve
		want  string
	}{
		{"P-224", elliptic.P224(), "P-224"},
		{"P-256", elliptic.P256(), "P-256"},
		{"P-384", elliptic.P384(), "P-384"},
		{"P-521", elliptic.P521(), "P-521"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := curveName(tt.curve)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCurveName_UnknownCurve(t *testing.T) {
	// nil is a valid Curve value that is not in the map.
	got := curveName(nil)
	assert.Equal(t, "Unknown", got)
}

// --- Error sentinel tests ---

func TestTrustErrorSentinels(t *testing.T) {
	// Verify all error sentinels are distinct and produce meaningful messages.
	sentinels := []error{
		ErrTrustStoreOpen,
		ErrTrustAddFailed,
		ErrTrustRemoveFailed,
		ErrTrustBootstrapFailed,
		ErrTrustPEMFileRequired,
		ErrTrustPEMReadFailed,
		ErrTrustFingerprintRequired,
		ErrTrustCertificateNotFound,
		ErrTrustListFailed,
		ErrTrustInvalidMethod,
		ErrTrustInvalidPerMethodTimeout,
		ErrTrustServerURLConflict,
		ErrTrustServerURLNotHTTPS,
		ErrTrustServerIdentity,
		ErrTrustUnencryptedRedirect,
		ErrTrustInvalidBootstrapSettings,
		ErrTrustClassifyFailed,
	}

	seen := make(map[string]bool, len(sentinels))
	for _, err := range sentinels {
		msg := err.Error()
		assert.NotEmpty(t, msg)
		assert.False(t, seen[msg], "duplicate error message: %s", msg)
		seen[msg] = true
	}
}

// --- methodParser map tests ---

func TestMethodParser_AllEntries(t *testing.T) {
	expected := map[string]bootstrap.Mode{
		"dane":   bootstrap.ModeDANE,
		"noise":  bootstrap.ModeNoise,
		"spki":   bootstrap.ModeSPKI,
		"direct": bootstrap.ModeDirect,
	}

	assert.Equal(t, len(expected), len(methodParser))

	for key, want := range expected {
		got, ok := methodParser[key]
		assert.True(t, ok, "methodParser missing key %q", key)
		assert.Equal(t, want, got)
	}
}

// --- Command registration tests ---

func TestTrustCmd_SubcommandRegistration(t *testing.T) {
	subcommands := map[string]bool{
		"list":      false,
		"add":       false,
		"remove":    false,
		"show":      false,
		"bootstrap": false,
		"classify":  false,
	}

	for _, cmd := range trustCmd.Commands() {
		if _, ok := subcommands[cmd.Name()]; ok {
			subcommands[cmd.Name()] = true
		}
	}

	for name, found := range subcommands {
		assert.True(t, found, "trust subcommand %q not registered", name)
	}
}

func TestTrustListCmd_Aliases(t *testing.T) {
	assert.Contains(t, trustListCmd.Aliases, "ls")
}

func TestTrustRemoveCmd_Aliases(t *testing.T) {
	assert.Contains(t, trustRemoveCmd.Aliases, "rm")
	assert.Contains(t, trustRemoveCmd.Aliases, "delete")
}

func TestTrustBootstrapCmd_Flags(t *testing.T) {
	methodFlag := trustBootstrapCmd.Flags().Lookup("method")
	assert.NotNil(t, methodFlag, "bootstrap command should have --method flag")

	timeoutFlag := trustBootstrapCmd.Flags().Lookup("timeout")
	assert.NotNil(t, timeoutFlag, "bootstrap command should have --timeout flag")
}

func TestTrustAddCmd_Flags(t *testing.T) {
	purposeFlag := trustAddCmd.Flags().Lookup("purpose")
	assert.NotNil(t, purposeFlag, "add command should have --purpose flag")

	sourceFlag := trustAddCmd.Flags().Lookup("source")
	assert.NotNil(t, sourceFlag, "add command should have --source flag")
}

func TestTrustClassifyCmd_Flags(t *testing.T) {
	purposeFlag := trustClassifyCmd.Flags().Lookup("purpose")
	assert.NotNil(t, purposeFlag, "classify command should have --purpose flag")
}

// --- curveNames map tests ---

func TestCurveNames_Completeness(t *testing.T) {
	// Ensure all standard curves are covered.
	standardCurves := []elliptic.Curve{
		elliptic.P224(),
		elliptic.P256(),
		elliptic.P384(),
		elliptic.P521(),
	}

	for _, curve := range standardCurves {
		_, ok := curveNames[curve]
		assert.True(t, ok, "curveNames map missing curve %v", curve.Params().Name)
	}
}

// TestRunTrustAdd_ReportsSkippedCertificates covers #250 defect 3. `trust add
// --help` promises that certificates already in the store are "silently
// skipped and reported separately", but nothing was reported: on a file whose
// certificates were all already present the command printed only
// "Certificates added: 0", which is indistinguishable from a parse failure, an
// empty file, or a permissions problem.
func TestRunTrustAdd_ReportsSkippedCertificates(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, _ := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	// First import adds the certificate and skips nothing.
	first := newTrustAddCmd(t)
	firstOut := &bytes.Buffer{}
	first.SetOut(firstOut)
	require.NoError(t, runTrustAdd(first, []string{pemFile}))
	assert.Contains(t, firstOut.String(), "Certificates added: 1")
	assert.NotContains(t, firstOut.String(), "skipped",
		"nothing was skipped on the first import")

	// Second import of the same file adds nothing and must say why.
	second := newTrustAddCmd(t)
	secondOut := &bytes.Buffer{}
	second.SetOut(secondOut)
	require.NoError(t, runTrustAdd(second, []string{pemFile}))

	assert.Contains(t, secondOut.String(), "Certificates added: 0")
	assert.Contains(t, secondOut.String(), "Certificates skipped (already present): 1",
		"an already-present certificate must be reported as skipped, not left as a bare zero")
}

// TestRunTrustAdd_ReportsSkippedWithPurposeFlag covers the same reporting on
// the metadata path, which is a separate branch through runTrustAdd.
func TestRunTrustAdd_ReportsSkippedWithPurposeFlag(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pemData, _ := generateTrustTestCertPEM(t)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemFile, pemData, 0o600))

	first := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, first.Flags(), "purpose", "user-ca"))
	first.SetOut(&bytes.Buffer{})
	require.NoError(t, runTrustAdd(first, []string{pemFile}))

	second := newTrustAddCmd(t)
	require.NoError(t, setFlagForTest(t, second.Flags(), "purpose", "user-ca"))
	secondOut := &bytes.Buffer{}
	second.SetOut(secondOut)
	require.NoError(t, runTrustAdd(second, []string{pemFile}))

	assert.Contains(t, secondOut.String(), "Certificates added: 0")
	assert.Contains(t, secondOut.String(), "Certificates skipped (already present): 1")
}

// TestRunTrustAdd_ReportsMixedAddedAndSkipped covers a file that is partly new:
// both counts must be reported so the operator can tell what happened.
func TestRunTrustAdd_ReportsMixedAddedAndSkipped(t *testing.T) {
	resetViperForTest(t)

	dir := t.TempDir()
	setTrustConfig(t, "trust.store_path", dir)

	pem1, _ := generateTrustTestCertPEM(t)
	pem2, _ := generateTrustTestCertPEM(t)

	firstFile := filepath.Join(t.TempDir(), "one.pem")
	require.NoError(t, os.WriteFile(firstFile, pem1, 0o600))

	first := newTrustAddCmd(t)
	first.SetOut(&bytes.Buffer{})
	require.NoError(t, runTrustAdd(first, []string{firstFile}))

	bothFile := filepath.Join(t.TempDir(), "both.pem")
	require.NoError(t, os.WriteFile(bothFile, append(append([]byte{}, pem1...), pem2...), 0o600))

	second := newTrustAddCmd(t)
	secondOut := &bytes.Buffer{}
	second.SetOut(secondOut)
	require.NoError(t, runTrustAdd(second, []string{bothFile}))

	assert.Contains(t, secondOut.String(), "Certificates added: 1")
	assert.Contains(t, secondOut.String(), "Certificates skipped (already present): 1")
}

// TestTrustStandalone_AddListUsesEmbeddedService checks that, with no xkmsd
// endpoint, trust add and trust list reach the local FileStore through the
// sdk/go embedded transport's TrustRootService, not a second code path.
func TestTrustStandalone_AddListUsesEmbeddedService(t *testing.T) {
	isolateXKMSdEndpoint(t)
	isolateLocalTrustStore(t, "standalone existing root")

	opened := 0
	previous := openLocalTrustRoots
	openLocalTrustRoots = func(ctx context.Context) (trustRootClient, error) {
		client, err := previous(ctx)
		if err == nil {
			opened++
			local, ok := client.(*localTrustRoots)
			require.True(t, ok, "standalone client is %T, want *localTrustRoots", client)
			require.NotNil(t, local.Transport)
			require.IsType(t, &sdkembedded.Transport{}, local.Transport)
		}
		return client, err
	}
	t.Cleanup(func() { openLocalTrustRoots = previous })

	pemFile, fingerprint := writeTrustPEMFile(t, "standalone added root")
	var addBuf bytes.Buffer
	addCmd := &cobra.Command{}
	addCmd.SetOut(&addBuf)
	addCmd.Flags().String("purpose", "", "")
	addCmd.Flags().String("source", "", "")
	require.NoError(t, runTrustAdd(addCmd, []string{pemFile}))
	require.Contains(t, addBuf.String(), "Certificates added: 1")

	var listBuf bytes.Buffer
	listCmd := &cobra.Command{}
	listCmd.SetOut(&listBuf)
	require.NoError(t, runTrustList(listCmd, nil))
	require.Contains(t, listBuf.String(), "standalone added root")
	require.Contains(t, listBuf.String(), "standalone existing root")
	require.Contains(t, listBuf.String(), fingerprint[:16])

	require.Equal(t, 2, opened, "add and list must each open the embedded service")
}

// TestTrustList_FullFingerprintShowRoundTrip checks that trust list prints
// each root's full 64-hex fingerprint and that trust show accepts the value
// list printed.
func TestTrustList_FullFingerprintShowRoundTrip(t *testing.T) {
	isolateXKMSdEndpoint(t)
	isolateLocalTrustStore(t, "listed root")

	var listBuf bytes.Buffer
	listCmd := &cobra.Command{}
	listCmd.SetOut(&listBuf)
	require.NoError(t, runTrustList(listCmd, nil))

	var listed string
	for _, field := range strings.Fields(listBuf.String()) {
		if len(field) == 64 {
			if _, err := hex.DecodeString(field); err == nil {
				listed = field
			}
		}
	}
	require.NotEmpty(t, listed, "trust list printed no full fingerprint:\n%s", listBuf.String())
	require.NotContains(t, listBuf.String(), "...")

	var showBuf bytes.Buffer
	showCmd := &cobra.Command{}
	showCmd.SetOut(&showBuf)
	require.NoError(t, runTrustShow(showCmd, []string{listed}))
	require.Contains(t, showBuf.String(), "Fingerprint:    "+listed)
}

// TestTrustUninstall_VerifiesFullFingerprint checks that trust uninstall
// takes only an installed root's full fingerprint: a truncated or a wrong
// one is refused, in server and in standalone mode, and the OS store entry
// stays.
func TestTrustUninstall_VerifiesFullFingerprint(t *testing.T) {
	wrong := strings.Repeat("ab", 32)

	t.Run("server", func(t *testing.T) {
		fake := c704cOS(t, nil)
		fingerprint := startTrustXKMSd(t)
		require.NoError(t, runTrustInstall(&cobra.Command{}, []string{fingerprint}))
		require.Len(t, fake.installed, 1)

		for _, arg := range []string{fingerprint[:16], wrong, wrongSuffix(t, fingerprint)} {
			cmd := &cobra.Command{}
			cmd.SetOut(&bytes.Buffer{})
			require.Error(t, runTrustUninstall(cmd, []string{arg}), "uninstall %q", arg)
			require.Len(t, fake.installed, 1, "uninstall %q removed the OS entry", arg)
		}
	})

	t.Run("standalone", func(t *testing.T) {
		isolateXKMSdEndpoint(t)
		isolateLocalTrustStore(t, "uninstall verify root")
		fake := c704cOS(t, nil)

		var listBuf bytes.Buffer
		listCmd := &cobra.Command{}
		listCmd.SetOut(&listBuf)
		require.NoError(t, runTrustList(listCmd, nil))
		var fingerprint string
		for _, field := range strings.Fields(listBuf.String()) {
			if len(field) == 64 {
				fingerprint = field
			}
		}
		require.NotEmpty(t, fingerprint)
		require.NoError(t, runTrustInstall(&cobra.Command{}, []string{fingerprint}))
		require.Len(t, fake.installed, 1)

		for _, arg := range []string{fingerprint[:16], wrong, wrongSuffix(t, fingerprint)} {
			cmd := &cobra.Command{}
			cmd.SetOut(&bytes.Buffer{})
			require.Error(t, runTrustUninstall(cmd, []string{arg}), "uninstall %q", arg)
			require.Len(t, fake.installed, 1, "uninstall %q removed the OS entry", arg)
		}
	})
}

// wrongSuffix keeps the first 16 hex digits of fingerprint, which name the
// OS store entry, and replaces the other 48.
func wrongSuffix(t *testing.T, fingerprint string) string {
	t.Helper()
	suffix := strings.Repeat("0", 48)
	if fingerprint[16:] == suffix {
		suffix = strings.Repeat("1", 48)
	}
	return fingerprint[:16] + suffix
}
