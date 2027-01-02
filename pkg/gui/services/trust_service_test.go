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

package services

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// newTestFileStore creates a FileStore backed by a temporary directory.
// The caller does not need to clean up; t.TempDir() handles removal.
func newTestFileStore(t *testing.T) truststore.TrustStore {
	t.Helper()
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err, "NewFileStore must succeed with temp directory")
	return store
}

// seedAndGetFingerprint seeds embedded roots and returns the fingerprint
// of the first certificate in the store.
func seedAndGetFingerprint(t *testing.T, svc *TrustService) string {
	t.Helper()
	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)
	infos, err := svc.ListCertificates()
	require.NoError(t, err)
	require.NotEmpty(t, infos)
	return infos[0].Fingerprint
}

// TestTrustService_SeedEmbeddedRoots_RootAddedElsewhere has another store add
// the first root, with a purpose of its own, after the service opened its store.
func TestTrustService_SeedEmbeddedRoots_RootAddedElsewhere(t *testing.T) {
	roots := truststore.LoadEmbeddedRoots(truststore.PurposeAndroidHardware)
	require.Greater(t, len(roots), 1)
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer store.Close()
	svc := NewTrustService(store)
	other, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, other.AddCertificateWithOptions(roots[0], &truststore.AddCertificateOptions{Purpose: truststore.PurposeGeneral}))

	added, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))

	require.NoError(t, err)
	assert.Equal(t, len(roots)-1, added)
	count, err := svc.CertificateCount()
	require.NoError(t, err)
	assert.Equal(t, len(roots), count)
	assert.Equal(t, string(truststore.PurposeGeneral), purposeOf(t, svc, truststore.Fingerprint(roots[0])))
}

// oneAddStore adds one certificate and then fails.
type oneAddStore struct {
	truststore.TrustStore
	added bool
	err   error
}

func (s *oneAddStore) AddCertificateWithOptions(cert *x509.Certificate, opts *truststore.AddCertificateOptions) error {
	if s.added {
		return s.err
	}
	s.added = true
	return s.TrustStore.AddCertificateWithOptions(cert, opts)
}

func TestTrustService_SeedEmbeddedRoots_TellsWhatWasAddedBeforeAFailure(t *testing.T) {
	raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
	require.NoError(t, err)
	store := &oneAddStore{TrustStore: raw, err: errors.New("disk full")}
	defer store.Close()
	svc := NewTrustService(store)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	added, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))

	require.ErrorIs(t, err, store.err)
	assert.Equal(t, 1, added)
	assert.Equal(t, 1, mutations)
}

func TestTrustService_SeedEmbeddedRoots_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	assert.Equal(t, 0, count, "nil store should return 0 added")
}

func TestTrustService_SeedEmbeddedRoots_AndroidHardware(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	assert.Greater(t, count, 0, "should add at least one embedded root")

	// Verify the certificates are retrievable by purpose.
	certs, err := store.CertificatesByPurpose(truststore.PurposeAndroidHardware)
	require.NoError(t, err)
	assert.Equal(t, count, len(certs), "CertificatesByPurpose count must match seeded count")

	// Verify metadata has the expected source.
	for _, cert := range certs {
		fp := truststore.Fingerprint(cert)
		meta, metaErr := store.Metadata(fp)
		require.NoError(t, metaErr)
		assert.Equal(t, "embedded", meta.Source, "source must be 'embedded'")
		assert.Equal(t, truststore.PurposeAndroidHardware, meta.Purpose, "purpose must be android-hardware")
	}

	// Verify the total count in the store matches.
	total, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, count, total, "total store count must match seeded count")
}

func TestTrustService_SeedEmbeddedRoots_Idempotent(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// First seed.
	firstCount, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	assert.Greater(t, firstCount, 0, "first seed should add certificates")

	// Second seed should be a no-op.
	secondCount, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	assert.Equal(t, 0, secondCount, "second seed must add zero certificates (idempotent)")

	// Total count should remain the same.
	total, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, firstCount, total, "total store count must match first seed count after second seed")
}

func TestTrustService_SeedEmbeddedRoots_UnknownPurpose(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots("nonexistent-purpose")
	require.NoError(t, err)
	assert.Equal(t, 0, count, "unknown purpose should return 0 added")

	// Store should remain empty.
	total, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, 0, total, "store should remain empty for unknown purpose")
}

func TestTrustService_SeedEmbeddedRoots_CertsAreCA(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)

	// Every seeded certificate must be a CA root.
	certs, err := store.Certificates()
	require.NoError(t, err)
	for _, cert := range certs {
		assert.True(t, cert.IsCA, "seeded certificate %s must be a CA", cert.Subject.CommonName)
	}
}

func TestTrustService_SeedEmbeddedRoots_ListByPurpose(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)

	// Use the service-level ListCertificatesByPurpose to verify the full
	// round-trip from seeding through the GUI-facing API.
	infos, err := svc.ListCertificatesByPurpose(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	assert.Equal(t, count, len(infos), "ListCertificatesByPurpose must return seeded count")

	for _, info := range infos {
		assert.Equal(t, string(truststore.PurposeAndroidHardware), info.Purpose)
		assert.Equal(t, "embedded", info.Source)
		assert.True(t, info.IsCA, "seeded cert must be a CA")
		assert.NotEmpty(t, info.Fingerprint, "fingerprint must not be empty")
		assert.NotEmpty(t, info.Subject, "subject must not be empty")
	}
}

func TestTrustService_SeedEmbeddedRoots_ClosedStore(t *testing.T) {
	store := newTestFileStore(t)
	svc := NewTrustService(store)

	// Close the store before seeding.
	require.NoError(t, store.Close())

	_, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	assert.Error(t, err, "seeding a closed store must return an error")
}

func TestTrustService_SeedEmbeddedRoots_GeneralPurposeNoEmbedded(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// "general" purpose has no embedded roots configured.
	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeGeneral))
	require.NoError(t, err)
	assert.Equal(t, 0, count, "general purpose has no embedded roots")
}

// ---------------------------------------------------------------------------
// GetCertificatePEM tests
// ---------------------------------------------------------------------------

func TestTrustService_GetCertificatePEM_Success(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	fp := seedAndGetFingerprint(t, svc)

	pemStr, err := svc.GetCertificatePEM(fp)
	require.NoError(t, err)
	assert.True(t, strings.Contains(pemStr, "BEGIN CERTIFICATE"),
		"PEM output must contain BEGIN CERTIFICATE header")
	assert.True(t, strings.Contains(pemStr, "END CERTIFICATE"),
		"PEM output must contain END CERTIFICATE footer")
}

func TestTrustService_GetCertificatePEM_NotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Use a valid-format but nonexistent fingerprint (64 hex chars).
	badFP := strings.Repeat("ab", 32)
	_, err := svc.GetCertificatePEM(badFP)
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

func TestTrustService_GetCertificatePEM_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	_, err := svc.GetCertificatePEM("anything")
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

// ---------------------------------------------------------------------------
// ExportCertificatePEM tests
// ---------------------------------------------------------------------------

func TestTrustService_ExportCertificatePEM_Success(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	fp := seedAndGetFingerprint(t, svc)

	pemStr, err := svc.ExportCertificatePEM(fp)
	require.NoError(t, err)
	assert.True(t, strings.Contains(pemStr, "BEGIN CERTIFICATE"),
		"exported PEM must contain BEGIN CERTIFICATE header")
}

func TestTrustService_ExportCertificatePEM_NotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("cd", 32)
	_, err := svc.ExportCertificatePEM(badFP)
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

// ---------------------------------------------------------------------------
// ExportCertificateDER tests
// ---------------------------------------------------------------------------

func TestTrustService_ExportCertificateDER_Success(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	fp := seedAndGetFingerprint(t, svc)

	derBytes, err := svc.ExportCertificateDER(fp)
	require.NoError(t, err)
	assert.NotEmpty(t, derBytes, "DER bytes must not be empty")

	// Verify the DER bytes can be parsed as a valid x509 certificate.
	cert, parseErr := x509.ParseCertificate(derBytes)
	require.NoError(t, parseErr, "DER bytes must be parseable as x509 certificate")
	assert.NotEmpty(t, cert.Subject.String(), "parsed certificate must have a subject")
}

func TestTrustService_ExportCertificateDER_NotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("ef", 32)
	_, err := svc.ExportCertificateDER(badFP)
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

func TestTrustService_ExportCertificateDER_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	_, err := svc.ExportCertificateDER("anything")
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

// ---------------------------------------------------------------------------
// SetContext and SetElevator tests
// ---------------------------------------------------------------------------

func TestTrustService_SetContext(t *testing.T) {
	svc := NewTrustService(nil)

	// SetContext must not panic with a valid context.
	assert.NotPanics(t, func() {
		svc.SetContext(context.Background())
	})
}

func TestTrustService_SetElevator(t *testing.T) {
	svc := NewTrustService(nil)
	m := &mockElevator{available: true}

	// SetElevator must not panic with a valid elevator.
	assert.NotPanics(t, func() {
		svc.SetElevator(m)
	})
}

// ---------------------------------------------------------------------------
// InstallToSystem and RemoveFromSystem error path tests
// ---------------------------------------------------------------------------

func TestTrustService_InstallToSystem_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	err := svc.InstallToSystem("somefingerprint", "password")
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

func TestTrustService_InstallToSystem_CertNotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Seed the store so it has certificates, then use a bad fingerprint.
	_, seedErr := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, seedErr)

	badFP := strings.Repeat("00", 32)
	err := svc.InstallToSystem(badFP, "password")
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

func TestTrustService_RemoveFromSystem_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	err := svc.RemoveFromSystem("somefingerprint", "password")
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

// ---------------------------------------------------------------------------
// ListCertificates tests
// ---------------------------------------------------------------------------

func TestTrustService_ListCertificates_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	infos, err := svc.ListCertificates()
	assert.Nil(t, infos)
	assert.Nil(t, err)
}

func TestTrustService_ListCertificates_WithCerts(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)

	infos, err := svc.ListCertificates()
	require.NoError(t, err)
	assert.Equal(t, count, len(infos), "ListCertificates count must match seeded count")

	for _, info := range infos {
		assert.NotEmpty(t, info.Fingerprint)
		assert.NotEmpty(t, info.Subject)
	}
}

// ---------------------------------------------------------------------------
// CertificateCount tests
// ---------------------------------------------------------------------------

func TestTrustService_CertificateCount_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	count, err := svc.CertificateCount()
	assert.Equal(t, 0, count)
	assert.Nil(t, err)
}

// ---------------------------------------------------------------------------
// AddCertificatesPEM tests
// ---------------------------------------------------------------------------

func TestTrustService_AddCertificatesPEM_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	count, err := svc.AddCertificatesPEM("some pem data")
	assert.Equal(t, 0, count)
	assert.Nil(t, err)
}

// ---------------------------------------------------------------------------
// RemoveCertificate tests
// ---------------------------------------------------------------------------

func TestTrustService_RemoveCertificate_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	err := svc.RemoveCertificate("somefingerprint")
	assert.Nil(t, err)
}

func TestTrustService_SetStore(t *testing.T) {
	// Start with nil store - GetCertificatePEM returns ErrNilTrustStore.
	svc := NewTrustService(nil)
	_, err := svc.GetCertificatePEM("anything")
	assert.ErrorIs(t, err, ErrNilTrustStore)

	// Wire a real store.
	store, storeErr := truststore.NewFileStore(&truststore.FileStoreConfig{
		BaseDir: filepath.Join(t.TempDir(), "trust"),
	})
	require.NoError(t, storeErr)
	svc.SetStore(store)

	// Now listing should work.
	certs, err := svc.ListCertificates()
	assert.NoError(t, err)
	assert.Empty(t, certs)
}

// ---------------------------------------------------------------------------
// AddCertificatesPEM with valid PEM data
// ---------------------------------------------------------------------------

func TestTrustService_AddCertificatesPEM_ValidPEM(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Use generateTestCert from phone_service_test.go (same package).
	cert := generateTestCert(t)
	pemData := certToPEM(cert)

	count, err := svc.AddCertificatesPEM(pemData)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "should add exactly one certificate")

	total, err := svc.CertificateCount()
	require.NoError(t, err)
	assert.Equal(t, 1, total)
}

func TestTrustService_AddCertificatesPEM_InvalidPEM(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.AddCertificatesPEM("not valid pem data at all")
	// Invalid PEM should add zero certificates but may or may not error.
	assert.Equal(t, 0, count)
	_ = err
}

// ---------------------------------------------------------------------------
// RemoveCertificate with valid fingerprint
// ---------------------------------------------------------------------------

func TestTrustService_RemoveCertificate_ValidFingerprint(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	err := store.AddCertificate(cert)
	require.NoError(t, err)

	fp := truststore.Fingerprint(cert)

	err = svc.RemoveCertificate(fp)
	assert.NoError(t, err)

	// Verify it was removed.
	exists, err := store.Contains(fp)
	require.NoError(t, err)
	assert.False(t, exists, "certificate should be removed")
}

func TestTrustService_RemoveCertificate_NotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("ff", 32)
	err := svc.RemoveCertificate(badFP)
	// Removing a nonexistent cert should return ErrCertificateNotFound.
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

// ---------------------------------------------------------------------------
// CertificateCount with certs in store
// ---------------------------------------------------------------------------

func TestTrustService_CertificateCount_WithCerts(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	err := store.AddCertificate(cert)
	require.NoError(t, err)

	count, err := svc.CertificateCount()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

// ---------------------------------------------------------------------------
// ListCertificatesByPurpose with nil store
// ---------------------------------------------------------------------------

func TestTrustService_ListCertificatesByPurpose_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	infos, err := svc.ListCertificatesByPurpose(string(truststore.PurposeGeneral))
	assert.Nil(t, infos)
	assert.Nil(t, err)
}

// ---------------------------------------------------------------------------
// ListCertificatesByPurpose with empty store
// ---------------------------------------------------------------------------

func TestTrustService_ListCertificatesByPurpose_EmptyStore(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	infos, err := svc.ListCertificatesByPurpose(string(truststore.PurposeGeneral))
	require.NoError(t, err)
	assert.Empty(t, infos)
}

// ---------------------------------------------------------------------------
// ListCertificates populates metadata fields
// ---------------------------------------------------------------------------

func TestTrustService_ListCertificates_MetadataFields(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)

	infos, err := svc.ListCertificates()
	require.NoError(t, err)

	for _, info := range infos {
		assert.NotEmpty(t, info.Fingerprint, "fingerprint must be populated")
		assert.NotEmpty(t, info.Subject, "subject must be populated")
		assert.NotEmpty(t, info.Issuer, "issuer must be populated")
		assert.NotEmpty(t, info.Algorithm, "algorithm must be populated")
		assert.NotEmpty(t, info.NotBefore, "not_before must be populated")
		assert.NotEmpty(t, info.NotAfter, "not_after must be populated")
		assert.Equal(t, "embedded", info.Source)
		assert.Equal(t, string(truststore.PurposeAndroidHardware), info.Purpose)
	}
}

// ---------------------------------------------------------------------------
// ListCertificates IsExpired field
// ---------------------------------------------------------------------------

func TestTrustService_ListCertificates_IsExpiredField(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Embedded roots should not be expired.
	count, err := svc.SeedEmbeddedRoots(string(truststore.PurposeAndroidHardware))
	require.NoError(t, err)
	require.Greater(t, count, 0)

	infos, err := svc.ListCertificates()
	require.NoError(t, err)

	for _, info := range infos {
		// The embedded roots should have long validity periods.
		// At least verify the field is set to a boolean value.
		_ = info.IsExpired
	}
}

// ---------------------------------------------------------------------------
// RemoveFromSystem cert not found in store
// ---------------------------------------------------------------------------

func TestTrustService_RemoveFromSystem_CertNotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("aa", 32)
	err := svc.RemoveFromSystem(badFP, "password")
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

// ---------------------------------------------------------------------------
// IsSystemInstalled nil store
// ---------------------------------------------------------------------------

func TestTrustService_IsSystemInstalled_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	installed, err := svc.IsSystemInstalled(strings.Repeat("ab", 32))
	assert.False(t, installed)
	assert.NoError(t, err)
}

// ---------------------------------------------------------------------------
// IsSystemInstalled with store (exercises NewOSCertStore path)
// ---------------------------------------------------------------------------

func TestTrustService_IsSystemInstalled_WithStore(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	fp := strings.Repeat("ab", 32)
	// This exercises the code path where the store is not nil and
	// NewOSCertStore is called. The result depends on the OS, but
	// the function should not panic.
	installed, err := svc.IsSystemInstalled(fp)
	// On systems where the OS cert store is not available, an error
	// is expected but the function should not panic.
	if err != nil {
		assert.False(t, installed)
	}
}

func TestIsSystemInstalled_ShortFingerprint(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()

	for name, svc := range map[string]*TrustService{"store": NewTrustService(store), "no store": NewTrustService(nil)} {
		for _, fingerprint := range []string{"", "abc", strings.Repeat("a", osLabelFingerprintLen-1)} {
			installed, err := svc.IsSystemInstalled(fingerprint)
			require.ErrorIs(t, err, ErrFingerprintTooShort, "%s, fingerprint %q", name, fingerprint)
			assert.False(t, installed)
		}
	}
}

// ---------------------------------------------------------------------------
// findCertByFingerprint tests
// ---------------------------------------------------------------------------

func TestTrustService_FindCertByFingerprint_Found(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	err := store.AddCertificate(cert)
	require.NoError(t, err)

	fp := truststore.Fingerprint(cert)
	found, err := svc.findCertByFingerprint(fp)
	require.NoError(t, err)
	assert.Equal(t, cert.Subject.CommonName, found.Subject.CommonName)
}

func TestTrustService_FindCertByFingerprint_NotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("12", 32)
	_, err := svc.findCertByFingerprint(badFP)
	assert.ErrorIs(t, err, truststore.ErrCertificateNotFound)
}

func TestTrustService_FindCertByFingerprint_ClosedStore(t *testing.T) {
	store := newTestFileStore(t)
	svc := NewTrustService(store)
	require.NoError(t, store.Close())

	_, err := svc.findCertByFingerprint(strings.Repeat("ab", 32))
	assert.Error(t, err, "closed store should return an error")
}

// ---------------------------------------------------------------------------
// ImportCertificateFile nil store
// ---------------------------------------------------------------------------

func TestTrustService_ImportCertificateFile_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	count, err := svc.ImportCertificateFile()
	assert.Equal(t, 0, count)
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

// Regression: if the Wails context was never attached (SetContext not
// called), the file dialog cannot be opened. The error must be
// distinguishable from a nil-store error so the frontend can surface it.
func TestTrustService_ImportCertificateFile_NoContext(t *testing.T) {
	svc := NewTrustService(newTestFileStore(t))
	// Do not call SetContext — simulate a mis-wired service.

	count, err := svc.ImportCertificateFile()
	assert.Equal(t, 0, count)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Wails context",
		"error must identify the missing Wails context")
	assert.NotErrorIs(t, err, ErrNilTrustStore,
		"nil-context is a distinct failure from nil-store")
}

// ---------------------------------------------------------------------------
// ExportCertificatePEM nil store
// ---------------------------------------------------------------------------

func TestTrustService_ExportCertificatePEM_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	pemStr, err := svc.ExportCertificatePEM("anything")
	assert.Empty(t, pemStr)
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

// ---------------------------------------------------------------------------
// Error sentinel tests
// ---------------------------------------------------------------------------

func TestTrustServiceErrors_Distinct(t *testing.T) {
	assert.NotEqual(t, ErrNilTrustStore, ErrImportCancelled)
	assert.NotEqual(t, ErrNilTrustStore.Error(), ErrImportCancelled.Error())
}

// ---------------------------------------------------------------------------
// SetBrowserExport tests
// ---------------------------------------------------------------------------

func TestTrustService_SetBrowserExport_Enable(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)

	// Enable browser export.
	err := svc.SetBrowserExport(fp, true)
	require.NoError(t, err)

	// Verify the tag was added.
	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Contains(t, meta.Tags, TagBrowserExport)
}

func TestTrustService_SetBrowserExport_Disable(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)

	// Enable then disable browser export.
	require.NoError(t, svc.SetBrowserExport(fp, true))
	require.NoError(t, svc.SetBrowserExport(fp, false))

	// Verify the tag was removed.
	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.NotContains(t, meta.Tags, TagBrowserExport)
}

func TestTrustService_SetBrowserExport_PreservesOtherTags(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)

	// Set some existing tags first.
	require.NoError(t, store.SetTags(fp, []string{"custom-tag", "another-tag"}))

	// Enable browser export.
	require.NoError(t, svc.SetBrowserExport(fp, true))

	meta, err := store.Metadata(fp)
	require.NoError(t, err)
	assert.Contains(t, meta.Tags, "custom-tag", "existing tags must be preserved")
	assert.Contains(t, meta.Tags, "another-tag", "existing tags must be preserved")
	assert.Contains(t, meta.Tags, TagBrowserExport, "browser-export tag must be present")

	// Disable browser export; other tags remain.
	require.NoError(t, svc.SetBrowserExport(fp, false))

	meta, err = store.Metadata(fp)
	require.NoError(t, err)
	assert.Contains(t, meta.Tags, "custom-tag")
	assert.Contains(t, meta.Tags, "another-tag")
	assert.NotContains(t, meta.Tags, TagBrowserExport)
}

func TestTrustService_SetBrowserExport_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	err := svc.SetBrowserExport("anything", true)
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

func TestTrustService_SetBrowserExport_CertNotFound(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	badFP := strings.Repeat("ab", 32)
	err := svc.SetBrowserExport(badFP, true)
	assert.Error(t, err, "should error for nonexistent certificate")
}

func TestTrustService_SetBrowserExport_Idempotent(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)

	// Enable twice; tag should appear only once.
	require.NoError(t, svc.SetBrowserExport(fp, true))
	require.NoError(t, svc.SetBrowserExport(fp, true))

	meta, err := store.Metadata(fp)
	require.NoError(t, err)

	tagCount := 0
	for _, tag := range meta.Tags {
		if tag == TagBrowserExport {
			tagCount++
		}
	}
	assert.Equal(t, 1, tagCount, "browser-export tag must appear exactly once")
}

// ---------------------------------------------------------------------------
// ExportBrowserTrustBundle tests
// ---------------------------------------------------------------------------

func TestTrustService_ExportBrowserTrustBundle_WithTaggedCerts(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add two certificates; tag only one for browser export.
	cert1 := generateTestCert(t)
	cert2 := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert1))
	require.NoError(t, store.AddCertificate(cert2))

	fp1 := truststore.Fingerprint(cert1)
	require.NoError(t, svc.SetBrowserExport(fp1, true))

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "only the tagged certificate should be exported")

	// Verify the bundle file exists and contains a PEM certificate.
	data, readErr := os.ReadFile(bundlePath)
	require.NoError(t, readErr)
	assert.Contains(t, string(data), "BEGIN CERTIFICATE")
	assert.Contains(t, string(data), "END CERTIFICATE")
}

func TestTrustService_ExportBrowserTrustBundle_IncludesBootstrapCA(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add a certificate with bootstrap-ca purpose.
	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificateWithOptions(cert, &truststore.AddCertificateOptions{
		Purpose: truststore.PurposeBootstrapCA,
		Source:  "test",
	}))

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "bootstrap-ca cert should be auto-included")

	// Verify file was created.
	_, statErr := os.Stat(bundlePath)
	assert.NoError(t, statErr)
}

func TestTrustService_ExportBrowserTrustBundle_NoCerts(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add a cert but do not tag it.
	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")

	// Create a dummy file to verify it gets cleaned up.
	require.NoError(t, os.WriteFile(bundlePath, []byte("stale"), 0o600))

	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "no certificates should be exported")

	// Verify the stale bundle file was removed.
	_, statErr := os.Stat(bundlePath)
	assert.True(t, os.IsNotExist(statErr), "stale bundle file should be removed")
}

// readBundle returns the certificates of a PEM bundle and the fingerprints its
// manifest lists.
func readBundle(t *testing.T, bundlePath string) (certs, listed []string) {
	t.Helper()
	data, err := os.ReadFile(bundlePath)
	require.NoError(t, err)
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		require.NoError(t, parseErr)
		certs = append(certs, truststore.Fingerprint(cert))
	}
	data, err = os.ReadFile(filepath.Join(filepath.Dir(bundlePath), browserBundleManifestFile))
	require.NoError(t, err)
	var manifest bundleManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	require.Equal(t, len(manifest.Fingerprints), manifest.CertCount)
	return certs, manifest.Fingerprints
}

// TestExportBrowserTrustBundleFollowsTheTLSPurpose tags one certificate of
// every purpose and expects only the TLS anchors in the bundle and manifest.
func TestExportBrowserTrustBundleFollowsTheTLSPurpose(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	var want []string
	for purpose, anchors := range map[truststore.CertPurpose]bool{
		truststore.PurposeUserCA:          true,
		truststore.PurposeBootstrapCA:     true,
		truststore.PurposeGeneral:         true,
		truststore.PurposeSynced:          false,
		truststore.PurposeTPMManufacturer: false,
		truststore.PurposeAndroidHardware: false,
	} {
		cert := generateTestCert(t)
		require.NoError(t, store.AddCertificateWithOptions(cert, &truststore.AddCertificateOptions{
			Purpose: purpose,
			Tags:    []string{TagBrowserExport},
		}))
		if anchors {
			want = append(want, truststore.Fingerprint(cert))
		}
	}

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, len(want), count)
	certs, listed := readBundle(t, bundlePath)
	assert.ElementsMatch(t, want, certs)
	assert.ElementsMatch(t, want, listed)
	assert.False(t, svc.GetBrowserBundleStatus(bundlePath).Stale)
}

// interleavedStore runs between once, after the first list of certificates
// that a reader takes from it.
type interleavedStore struct {
	truststore.TrustStore
	between func()
}

func (s *interleavedStore) listed() {
	if between := s.between; between != nil {
		s.between = nil
		between()
	}
}

func (s *interleavedStore) Certificates() ([]*x509.Certificate, error) {
	defer s.listed()
	return s.TrustStore.Certificates()
}

func (s *interleavedStore) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	certs, err := s.TrustStore.CertificatesByPurpose(purpose)
	if len(certs) > 0 {
		s.listed()
	}
	return certs, err
}

// TestBundleCertificates_OneStateOfTheStore moves a certificate between two
// states that both keep it out of the bundle: a TLS purpose without the tag,
// and the tag without a TLS purpose. Only a mix of the two would let it in.
func TestBundleCertificates_OneStateOfTheStore(t *testing.T) {
	add := func(t *testing.T, store truststore.TrustStore) string {
		cert := generateTestCert(t)
		require.NoError(t, store.AddCertificateWithOptions(cert, &truststore.AddCertificateOptions{Purpose: truststore.PurposeUserCA}))
		return truststore.Fingerprint(cert)
	}
	// Each order of the two writes passes through the mixed state.
	tagged := func(fp string) func(store truststore.TrustStore) error {
		return func(store truststore.TrustStore) error {
			return errors.Join(store.SetTags(fp, []string{TagBrowserExport}), store.SetPurpose(fp, truststore.PurposeSynced))
		}
	}
	anchor := func(fp string) func(store truststore.TrustStore) error {
		return func(store truststore.TrustStore) error {
			return errors.Join(store.SetPurpose(fp, truststore.PurposeUserCA), store.SetTags(fp, nil))
		}
	}

	t.Run("changed by another process during the read", func(t *testing.T) {
		dir := t.TempDir()
		own, err := xkeytrust.Open(dir)
		require.NoError(t, err)
		defer own.Close()
		other, err := xkeytrust.Open(dir)
		require.NoError(t, err)
		defer other.Close()
		fp := add(t, own)

		store := &interleavedStore{TrustStore: own}
		svc := NewTrustService(store)
		store.between = func() {
			assert.NoError(t, other.Update(tagged(fp)))
			assert.NoError(t, own.Reload())
		}
		certs, err := svc.bundleCertificates()
		require.NoError(t, err)
		assert.Nil(t, store.between, "the change ran during the read")
		assert.Empty(t, certs)
	})

	t.Run("changed by this service at the same time", func(t *testing.T) {
		store := newTestFileStore(t)
		defer store.Close()
		fp := add(t, store)
		svc := NewTrustService(store)

		const rounds = 50
		var wg sync.WaitGroup
		wg.Go(func() {
			for range rounds {
				assert.NoError(t, svc.update(tagged(fp)))
				assert.NoError(t, svc.update(anchor(fp)))
			}
		})
		wg.Go(func() {
			for range rounds {
				certs, err := svc.bundleCertificates()
				assert.NoError(t, err)
				assert.Empty(t, certs)
			}
		})
		wg.Wait()
	})
}

// TestBundleCertificates_WhileCertificatesAreRemovedAndImported imports all
// certificates at once and removes them in order, so the store only ever holds
// the last ones of the list.
func TestBundleCertificates_WhileCertificatesAreRemovedAndImported(t *testing.T) {
	const held = 8
	var bundle []byte
	position := make(map[string]int, held)
	fingerprints := make([]string, 0, held)
	for i := range held {
		cert, certPEM := truststrapTestBundle(t, fmt.Sprintf("Bundle CA %d", i))
		bundle = append(bundle, certPEM...)
		fingerprints = append(fingerprints, truststore.Fingerprint(cert))
		position[fingerprints[i]] = i
	}
	srv := httptest.NewServer(truststrapBundleHandler(t, bundle))
	defer srv.Close()
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	const rounds = 25
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Go(func() {
		defer close(done)
		for range rounds {
			added, err := svc.ImportFromTrustStrap(TrustStrapImportRequest{Method: "direct", Server: srv.URL})
			assert.NoError(t, err)
			assert.Equal(t, held, added)
			for _, fingerprint := range fingerprints {
				assert.NoError(t, svc.RemoveCertificate(fingerprint))
			}
		}
	})
	wg.Go(func() {
		for {
			certs, err := svc.bundleCertificates()
			if !assert.NoError(t, err) {
				return
			}
			first := held
			for _, cert := range certs {
				first = min(first, position[truststore.Fingerprint(cert)])
			}
			if !assert.Len(t, certs, held-first, "the store never held this set") {
				return
			}
			select {
			case <-done:
				return
			default:
			}
		}
	})
	wg.Wait()
}

// viewLockStore reports each write that runs without the view lock of svc.
type viewLockStore struct {
	truststore.TrustStore
	t      *testing.T
	svc    *TrustService
	writes int
}

func (s *viewLockStore) written() {
	s.writes++
	if !assert.False(s.t, s.svc.viewMu.TryLock(), "the write does not hold the view lock") {
		s.svc.viewMu.Unlock()
	}
}

func (s *viewLockStore) AddCertificate(cert *x509.Certificate) error {
	s.written()
	return s.TrustStore.AddCertificate(cert)
}

func (s *viewLockStore) AddPEM(pemData []byte) (int, error) {
	s.written()
	return s.TrustStore.AddPEM(pemData)
}

func (s *viewLockStore) ImportPEM(pemData []byte, opts *truststore.AddCertificateOptions) (truststore.ImportResult, error) {
	s.written()
	return s.TrustStore.ImportPEM(pemData, opts)
}

func (s *viewLockStore) RemoveCertificate(fingerprint string) error {
	s.written()
	return s.TrustStore.RemoveCertificate(fingerprint)
}

// TestTrustService_WritesHoldTheViewLock covers every method that adds or
// removes a certificate.
func TestTrustService_WritesHoldTheViewLock(t *testing.T) {
	cert, certPEM := truststrapTestBundle(t, "View Lock CA")
	srv := httptest.NewServer(truststrapBundleHandler(t, certPEM))
	defer srv.Close()
	importFile := func(name string, data []byte) func(svc *TrustService) (int, error) {
		return func(svc *TrustService) (int, error) {
			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				return 0, err
			}
			return svc.importCertificatePath(path)
		}
	}

	for name, add := range map[string]func(svc *TrustService) (int, error){
		"PEM text": func(svc *TrustService) (int, error) { return svc.AddCertificatesPEM(string(certPEM)) },
		"PEM file": importFile("ca.pem", certPEM),
		"DER file": importFile("ca.der", cert.Raw),
		"server": func(svc *TrustService) (int, error) {
			return svc.ImportFromTrustStrap(TrustStrapImportRequest{Method: "direct", Server: srv.URL})
		},
	} {
		t.Run(name, func(t *testing.T) {
			files, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
			require.NoError(t, err)
			defer files.Close()
			store := &viewLockStore{TrustStore: files, t: t}
			svc := NewTrustService(store)
			store.svc = svc

			added, err := add(svc)
			require.NoError(t, err)
			assert.Equal(t, 1, added)
			require.NoError(t, svc.RemoveCertificate(truststore.Fingerprint(cert)))
			assert.Equal(t, 2, store.writes)
		})
	}
}

// TestBundleCertificates_DoesNotWaitForAnotherProcess reads while the lock of
// the store files is held.
func TestBundleCertificates_DoesNotWaitForAnotherProcess(t *testing.T) {
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer store.Close()
	svc := NewTrustService(store)
	unlock, err := xkeytrust.LockDir(dir)
	require.NoError(t, err)

	writer := make(chan error, 1)
	go func() { writer <- svc.update(func(truststore.TrustStore) error { return nil }) }()
	read := make(chan error, 1)
	go func() {
		_, err := svc.bundleCertificates()
		read <- err
	}()
	select {
	case err := <-read:
		assert.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Error("the read waits for the lock of the store files")
	}
	require.NoError(t, unlock())
	require.NoError(t, <-writer)
}

// TestExportBrowserTrustBundleReportsManifestItCannotRemove expects an error
// when no certificate qualifies and the old manifest stays.
func TestExportBrowserTrustBundleReportsManifestItCannotRemove(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, browserBundleManifestFile, "occupied"), 0o700))

	_, err := NewTrustService(store).ExportBrowserTrustBundle(filepath.Join(dir, "bundle.pem"))
	require.ErrorIs(t, err, ErrBrowserTrustBundleManifestWrite)
}

func TestTrustService_ExportBrowserTrustBundle_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	count, err := svc.ExportBrowserTrustBundle("/tmp/bundle.pem")
	assert.Equal(t, 0, count)
	assert.ErrorIs(t, err, ErrNilTrustStore)
}

func TestTrustService_ExportBrowserTrustBundle_CreatesDirectory(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)
	require.NoError(t, svc.SetBrowserExport(fp, true))

	// Use a nested path that does not exist.
	bundlePath := filepath.Join(t.TempDir(), "nested", "deep", "bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	_, statErr := os.Stat(bundlePath)
	assert.NoError(t, statErr, "bundle file should be created in nested directory")
}

func TestTrustService_ExportBrowserTrustBundle_FilePermissions(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)
	require.NoError(t, svc.SetBrowserExport(fp, true))

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	_, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)

	info, statErr := os.Stat(bundlePath)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(),
		"bundle file should be owner read/write only")
}

func TestTrustService_ExportBrowserTrustBundle_MultipleCerts(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add three certs; tag two for export.
	cert1 := generateTestCert(t)
	cert2 := generateTestCert(t)
	cert3 := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert1))
	require.NoError(t, store.AddCertificate(cert2))
	require.NoError(t, store.AddCertificate(cert3))

	require.NoError(t, svc.SetBrowserExport(truststore.Fingerprint(cert1), true))
	require.NoError(t, svc.SetBrowserExport(truststore.Fingerprint(cert3), true))

	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 2, count, "two tagged certificates should be exported")

	// Verify the PEM bundle contains two certificates.
	data, readErr := os.ReadFile(bundlePath)
	require.NoError(t, readErr)
	pemCount := strings.Count(string(data), "BEGIN CERTIFICATE")
	assert.Equal(t, 2, pemCount, "PEM bundle should contain exactly two certificates")
}

// ---------------------------------------------------------------------------
// TagBrowserExport constant
// ---------------------------------------------------------------------------

func TestTagBrowserExportConstant(t *testing.T) {
	assert.Equal(t, "browser-export", TagBrowserExport)
}

// ---------------------------------------------------------------------------
// GetBrowserBundleStatus tests
// ---------------------------------------------------------------------------

func TestGetBrowserBundleStatus_NoBundleFile(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Point to a nonexistent file.
	bundlePath := filepath.Join(t.TempDir(), "nonexistent", "trust-bundle.pem")
	status := svc.GetBrowserBundleStatus(bundlePath)

	assert.False(t, status.Exists, "Exists must be false for nonexistent bundle")
	assert.False(t, status.Stale, "Stale must be false when bundle does not exist")
}

func TestGetBrowserBundleStatus_BundleExistsNoManifest(t *testing.T) {
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "trust-bundle.pem")

	// Write a dummy PEM file with no accompanying manifest.
	require.NoError(t, os.WriteFile(bundlePath, []byte("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"), 0o600))

	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	status := svc.GetBrowserBundleStatus(bundlePath)

	assert.True(t, status.Exists, "Exists must be true when bundle file is on disk")
	assert.True(t, status.Stale, "Stale must be true when manifest is missing")
}

func TestGetBrowserBundleStatus_BundleFreshAfterExport(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add a cert and tag it for browser export.
	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)
	require.NoError(t, store.SetTags(fp, []string{TagBrowserExport}))

	// Export the bundle.
	bundlePath := filepath.Join(t.TempDir(), "trust-bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	// Check status immediately after export -- should be fresh.
	status := svc.GetBrowserBundleStatus(bundlePath)

	assert.True(t, status.Exists, "Exists must be true after export")
	assert.False(t, status.Stale, "Stale must be false immediately after export")
	assert.Greater(t, status.CertCount, 0, "CertCount must be > 0")
}

func TestGetBrowserBundleStatus_StaleAfterCertAdded(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add first cert tagged for export.
	cert1 := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert1))
	fp1 := truststore.Fingerprint(cert1)
	require.NoError(t, store.SetTags(fp1, []string{TagBrowserExport}))

	// Export the bundle.
	bundlePath := filepath.Join(t.TempDir(), "trust-bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	// Add a second cert tagged for export after the bundle was generated.
	cert2 := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert2))
	fp2 := truststore.Fingerprint(cert2)
	require.NoError(t, store.SetTags(fp2, []string{TagBrowserExport}))

	// Status should now report stale because the eligible set changed.
	status := svc.GetBrowserBundleStatus(bundlePath)

	assert.True(t, status.Exists, "Exists must be true")
	assert.True(t, status.Stale, "Stale must be true after adding a new eligible cert")
}

func TestExportBrowserTrustBundle_WritesManifest(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	// Add two certs tagged for export.
	cert1 := generateTestCert(t)
	cert2 := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert1))
	require.NoError(t, store.AddCertificate(cert2))
	fp1 := truststore.Fingerprint(cert1)
	fp2 := truststore.Fingerprint(cert2)
	require.NoError(t, store.SetTags(fp1, []string{TagBrowserExport}))
	require.NoError(t, store.SetTags(fp2, []string{TagBrowserExport}))

	// Export the bundle.
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "trust-bundle.pem")
	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 2, count)

	// Verify the manifest sidecar exists alongside the bundle.
	manifestPath := filepath.Join(dir, browserBundleManifestFile)
	manifestData, err := os.ReadFile(manifestPath)
	require.NoError(t, err, "manifest file must exist after export")

	// Unmarshal and validate the manifest contents.
	var manifest bundleManifest
	require.NoError(t, json.Unmarshal(manifestData, &manifest))

	assert.Equal(t, 2, manifest.CertCount, "manifest cert_count must match exported count")
	assert.Len(t, manifest.Fingerprints, 2, "manifest must contain two fingerprints")
	assert.False(t, manifest.GeneratedAt.IsZero(), "manifest generated_at must not be zero")

	// The manifest must have been generated within the last minute.
	assert.WithinDuration(t, time.Now().UTC(), manifest.GeneratedAt, time.Minute,
		"manifest generated_at must be recent")

	// Verify both fingerprints are present.
	fpSet := make(map[string]struct{}, len(manifest.Fingerprints))
	for _, fp := range manifest.Fingerprints {
		fpSet[fp] = struct{}{}
	}
	assert.Contains(t, fpSet, fp1, "manifest must contain fingerprint of cert1")
	assert.Contains(t, fpSet, fp2, "manifest must contain fingerprint of cert2")
}

func TestGetBrowserBundleStatus_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	// With a nil store, GetBrowserBundleStatus should return a default
	// status. Since no bundle file exists at a random path, Exists is false.
	bundlePath := filepath.Join(t.TempDir(), "nonexistent-bundle.pem")
	status := svc.GetBrowserBundleStatus(bundlePath)

	assert.False(t, status.Exists, "Exists must be false with nil store and no file")
	assert.Equal(t, bundlePath, status.BundlePath, "BundlePath must be set")
}

func TestImportFromTrustStrap_NilStore(t *testing.T) {
	svc := NewTrustService(nil)

	_, err := svc.ImportFromTrustStrap(TrustStrapImportRequest{
		Method: "direct",
		Server: "https://kms.example.com:8443",
	})
	require.ErrorIs(t, err, ErrNilTrustStore)
}

func TestImportFromTrustStrap_EmptyServer(t *testing.T) {
	svc := NewTrustService(newTestFileStore(t))

	_, err := svc.ImportFromTrustStrap(TrustStrapImportRequest{
		Method: "direct",
		Server: "   ",
	})
	require.ErrorIs(t, err, ErrTrustStrapEmptyServer)
}

func TestImportFromTrustStrap_UnsupportedMethod(t *testing.T) {
	svc := NewTrustService(newTestFileStore(t))

	_, err := svc.ImportFromTrustStrap(TrustStrapImportRequest{
		Method: "bogus",
		Server: "https://kms.example.com:8443",
	})
	require.ErrorIs(t, err, ErrTrustStrapUnsupportedMethod)
}

func TestImportFromTrustStrap_DispatchesByMethod(t *testing.T) {
	// Exercise the config builder for each supported method and
	// confirm the resulting bootstrap.Config carries the right Mode
	// and per-mode sub-config. The actual fetch is exercised in
	// xkms/pkg/trust/bootstrap tests; here we only assert the
	// GUI→library projection.
	svc := NewTrustService(newTestFileStore(t))

	cases := []struct {
		req      TrustStrapImportRequest
		wantMode xkms.TrustBootstrapMode
	}{
		{
			req:      TrustStrapImportRequest{Method: "dane", Server: "https://kms.example.com:8443"},
			wantMode: xkms.TrustBootstrapModeDANE,
		},
		{
			req: TrustStrapImportRequest{
				Method:          "noise",
				Server:          "kms.example.com:8445",
				ServerStaticKey: strings.Repeat("ab", 32),
			},
			wantMode: xkms.TrustBootstrapModeNoise,
		},
		{
			req: TrustStrapImportRequest{
				Method:        "spki",
				Server:        "https://kms.example.com:8443",
				SPKIPinSHA256: strings.Repeat("cd", 32),
			},
			wantMode: xkms.TrustBootstrapModeSPKI,
		},
		{
			req:      TrustStrapImportRequest{Method: "direct", Server: "https://kms.example.com:8443"},
			wantMode: xkms.TrustBootstrapModeDirect,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.req.Method, func(t *testing.T) {
			cfg, err := svc.buildBootstrapConfig(tc.req)
			require.NoError(t, err, "method %q must build a config", tc.req.Method)
			require.Equal(t, tc.wantMode, cfg.Mode)
			require.Equal(t, tc.req.Server, cfg.ServerURL)
		})
	}
}

// TestTrustService_ExportBrowserTrustBundle_ManifestWriteFailurePropagates is
// the failure-injection test for issue #687: the manifest sidecar write
// (`_ = os.WriteFile(manifestPath, ...)`) used to be discarded. It proves
// the failure now surfaces — wrapped in ErrBrowserTrustBundleManifestWrite —
// while the bundle export itself, which already succeeded and durably wrote
// the certificate data, is not undone: the returned count still reflects
// the certificates written, and the bundle file on disk is real.
func TestTrustService_ExportBrowserTrustBundle_ManifestWriteFailurePropagates(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)
	require.NoError(t, store.SetTags(fp, []string{TagBrowserExport}))

	bundleDir := t.TempDir()
	bundlePath := filepath.Join(bundleDir, "trust-bundle.pem")

	// Pre-create the manifest sidecar path as a directory so the write to
	// it fails (EISDIR) while the bundle file itself, a different path in
	// the same directory, writes normally.
	manifestPath := filepath.Join(bundleDir, browserBundleManifestFile)
	require.NoError(t, os.MkdirAll(manifestPath, 0o700))

	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.Error(t, err, "a discarded manifest write failure must now surface")
	assert.ErrorIs(t, err, ErrBrowserTrustBundleManifestWrite)
	assert.Equal(t, 1, count, "the bundle export itself succeeded and its count is still reported")

	data, readErr := os.ReadFile(bundlePath)
	require.NoError(t, readErr, "the bundle file must exist despite the manifest failure")
	assert.NotEmpty(t, data)
}

// TestTrustService_ExportBrowserTrustBundle_ManifestWriteSuccess proves the
// happy path writes both the bundle and its manifest without error.
func TestTrustService_ExportBrowserTrustBundle_ManifestWriteSuccess(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)

	cert := generateTestCert(t)
	require.NoError(t, store.AddCertificate(cert))
	fp := truststore.Fingerprint(cert)
	require.NoError(t, store.SetTags(fp, []string{TagBrowserExport}))

	bundleDir := t.TempDir()
	bundlePath := filepath.Join(bundleDir, "trust-bundle.pem")

	count, err := svc.ExportBrowserTrustBundle(bundlePath)
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	manifestPath := filepath.Join(bundleDir, browserBundleManifestFile)
	_, statErr := os.Stat(manifestPath)
	require.NoError(t, statErr, "the manifest sidecar must be written on success")
}

// ---------------------------------------------------------------------------
// UserCanManageTrustStore policy gate (#668).
// ---------------------------------------------------------------------------

func TestTrustService_AddCertificatesPEM_PolicyGate(t *testing.T) {
	tests := []struct {
		name    string
		policy  *config.PolicySection
		wantErr bool
	}{
		{"no policy (personal mode) allows", nil, false},
		{"UserCanManageTrustStore false denies", &config.PolicySection{UserCanManageTrustStore: false}, true},
		{"UserCanManageTrustStore true allows", &config.PolicySection{UserCanManageTrustStore: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestFileStore(t)
			defer store.Close()
			svc := NewTrustService(store)
			logger := &recordingAuditLogger{}
			svc.SetAuditLogger(logger)
			svc.SetPolicy(tt.policy)

			cert := generateTestCert(t)
			pemData := certToPEM(cert)

			count, err := svc.AddCertificatesPEM(pemData)

			if tt.wantErr {
				require.Error(t, err)
				var denied *PolicyDeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "user_can_manage_trust_store", denied.Field)
				assert.Equal(t, 0, count)
				assert.True(t, logger.hasPolicyDenial(), "denial must be audited")

				total, cerr := svc.CertificateCount()
				require.NoError(t, cerr)
				assert.Equal(t, 0, total, "the certificate must not be added when denied")
			} else {
				require.NoError(t, err)
				assert.Equal(t, 1, count)
				assert.False(t, logger.hasPolicyDenial())
			}
		})
	}
}

func TestTrustService_RemoveCertificate_PolicyGate(t *testing.T) {
	tests := []struct {
		name    string
		policy  *config.PolicySection
		wantErr bool
	}{
		{"no policy (personal mode) allows", nil, false},
		{"UserCanManageTrustStore false denies", &config.PolicySection{UserCanManageTrustStore: false}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestFileStore(t)
			defer store.Close()
			svc := NewTrustService(store)

			fp := seedAndGetFingerprint(t, svc)

			logger := &recordingAuditLogger{}
			svc.SetAuditLogger(logger)
			svc.SetPolicy(tt.policy)

			err := svc.RemoveCertificate(fp)

			if tt.wantErr {
				require.Error(t, err)
				var denied *PolicyDeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "user_can_manage_trust_store", denied.Field)
				assert.True(t, logger.hasPolicyDenial())

				_, gerr := svc.GetCertificatePEM(fp)
				assert.NoError(t, gerr, "the certificate must still be present when denied")
			} else {
				require.NoError(t, err)
				assert.False(t, logger.hasPolicyDenial())
			}
		})
	}
}

// purposeOf returns the purpose the service lists for fingerprint.
func purposeOf(t *testing.T, svc *TrustService, fingerprint string) string {
	t.Helper()
	infos, err := svc.ListCertificates()
	require.NoError(t, err)
	for _, info := range infos {
		if info.Fingerprint == fingerprint {
			return info.Purpose
		}
	}
	require.Fail(t, "certificate not listed", fingerprint)
	return ""
}

func TestTrustService_SetCertificatePurpose_Success(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	before, err := svc.CertificateCount()
	require.NoError(t, err)

	logger := &recordingAuditLogger{}
	svc.SetAuditLogger(logger)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	// The fingerprint is normalized the way the CLI normalizes it.
	require.NoError(t, svc.SetCertificatePurpose("  "+strings.ToUpper(fp)+"\n", string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)))

	assert.Equal(t, string(truststore.PurposeUserCA), purposeOf(t, svc, fp))
	infos, err := svc.ListCertificates()
	require.NoError(t, err)
	count, err := svc.CertificateCount()
	require.NoError(t, err)
	assert.Equal(t, before, count, "a purpose change must not add or remove a certificate")
	assert.Len(t, infos, count)
	assert.Equal(t, 1, mutations)

	require.Len(t, logger.entries, 2)
	id := logger.entries[0].Details["change_id"]
	assert.NotEmpty(t, id)
	for i, state := range []string{"pending", "committed"} {
		entry := logger.entries[i]
		assert.Equal(t, audit.OpTrustPurposeChanged, entry.Operation)
		assert.Equal(t, state == "committed", entry.Success, "only the outcome may say success")
		assert.False(t, entry.Timestamp.IsZero())
		assert.Equal(t, map[string]any{
			"change_id":   id,
			"state":       state,
			"fingerprint": fp,
			"old_purpose": string(truststore.PurposeAndroidHardware),
			"new_purpose": string(truststore.PurposeUserCA),
		}, entry.Details)
	}
}

func TestTrustService_SetCertificatePurpose_KeepsOtherProcessChanges(t *testing.T) {
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer store.Close()
	svc := NewTrustService(store)
	svc.SetAuditLogger(&recordingAuditLogger{})
	fp := seedAndGetFingerprint(t, svc)

	other, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, other.SetTags(fp, []string{"from-cli"}))

	require.NoError(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeGeneral)))

	require.NoError(t, other.Reload())
	meta, err := other.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeGeneral, meta.Purpose)
	assert.Equal(t, []string{"from-cli"}, meta.Tags)
}

func TestTrustService_SetCertificatePurpose_Errors(t *testing.T) {
	tests := []struct {
		name        string
		fingerprint string // empty means the seeded certificate
		purpose     string
		wantErr     error
	}{
		{"unknown purpose", "", "no-such-purpose", ErrInvalidCertPurpose},
		{"empty purpose", "", "", ErrInvalidCertPurpose},
		{"unknown fingerprint", strings.Repeat("0", 64), string(truststore.PurposeUserCA), truststore.ErrCertificateNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestFileStore(t)
			defer store.Close()
			svc := NewTrustService(store)
			seeded := seedAndGetFingerprint(t, svc)
			logger := &recordingAuditLogger{}
			svc.SetAuditLogger(logger)
			mutations := 0
			svc.SetOnMutate(func() { mutations++ })

			fp := tt.fingerprint
			if fp == "" {
				fp = seeded
			}
			require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), tt.purpose), tt.wantErr)

			assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, seeded))
			assert.Zero(t, mutations)
			assert.Empty(t, logger.entries)
		})
	}
}

func TestTrustService_SetCertificatePurpose_NilStore(t *testing.T) {
	svc := NewTrustService(nil)
	require.ErrorIs(t, svc.SetCertificatePurpose("abc", string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), ErrNilTrustStore)
}

func TestTrustService_SetCertificatePurpose_PolicyDenied(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	logger := &recordingAuditLogger{}
	svc.SetAuditLogger(logger)
	svc.SetPolicy(&config.PolicySection{UserCanManageTrustStore: false})
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	err := svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA))

	var denied *PolicyDeniedError
	require.ErrorAs(t, err, &denied)
	assert.Equal(t, "user_can_manage_trust_store", denied.Field)
	require.Len(t, logger.entries, 1)
	assert.Equal(t, audit.OpPolicyDenied, logger.entries[0].Operation)
	assert.Equal(t, "set_certificate_purpose", logger.entries[0].Details["operation"])
	assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, fp))
	assert.Zero(t, mutations)
}

func TestTrustService_SetCertificatePurpose_AuditFailureReturned(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	auditErr := errors.New("audit write failed")
	svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: auditErr})
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), auditErr)

	assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, fp), "no change without its record")
	assert.Zero(t, mutations)
}

// failingPurposeStore refuses to save a purpose.
type failingPurposeStore struct {
	truststore.TrustStore
	err error
}

func (f *failingPurposeStore) SetPurpose(string, truststore.CertPurpose) error { return f.err }

func TestTrustService_SetCertificatePurpose_FailedWriteIsRecorded(t *testing.T) {
	raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
	require.NoError(t, err)
	store := &failingPurposeStore{TrustStore: raw, err: errors.New("disk full")}
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	logger := &recordingAuditLogger{}
	svc.SetAuditLogger(logger)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), store.err)

	assert.Zero(t, mutations)
	require.Len(t, logger.entries, 2)
	assert.Equal(t, "pending", logger.entries[0].Details["state"])
	assert.False(t, logger.entries[0].Success)
	assert.Equal(t, "failed", logger.entries[1].Details["state"])
	assert.False(t, logger.entries[1].Success)
	assert.Contains(t, logger.entries[1].Error, "disk full")
	assert.Equal(t, logger.entries[0].Details["change_id"], logger.entries[1].Details["change_id"])
}

func TestTrustService_SetCertificatePurpose_NoAuditLog(t *testing.T) {
	for name, set := range map[string]func(*TrustService){
		"never set": func(*TrustService) {},
		"set to nil": func(svc *TrustService) {
			svc.SetAuditLogger(&recordingAuditLogger{})
			svc.SetAuditLogger(nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestFileStore(t)
			defer store.Close()
			svc := NewTrustService(store)
			set(svc)
			fp := seedAndGetFingerprint(t, svc)
			mutations := 0
			svc.SetOnMutate(func() { mutations++ })

			require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), ErrNoAuditLog)

			assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, fp))
			assert.Zero(t, mutations)
		})
	}
}

// failingOutcomeLogger records the first entry and refuses the later ones.
type failingOutcomeLogger struct {
	recordingAuditLogger
	err error
}

func (l *failingOutcomeLogger) Log(e audit.Entry) error {
	if len(l.entries) > 0 {
		return l.err
	}
	return l.recordingAuditLogger.Log(e)
}

func TestTrustService_SetCertificatePurpose_UnrecordedOutcomeIsUndone(t *testing.T) {
	store := newTestFileStore(t)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	logger := &failingOutcomeLogger{err: errors.New("audit write failed")}
	svc.SetAuditLogger(logger)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), logger.err)

	assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, fp))
	assert.Zero(t, mutations)
}

// onePurposeStore saves one purpose and refuses the later ones.
type onePurposeStore struct {
	failingPurposeStore
	saved bool
}

func (s *onePurposeStore) SetPurpose(fingerprint string, purpose truststore.CertPurpose) error {
	if s.saved {
		return s.err
	}
	s.saved = true
	return s.TrustStore.SetPurpose(fingerprint, purpose)
}

func TestTrustService_SetCertificatePurpose_FailedUndoIsTold(t *testing.T) {
	raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
	require.NoError(t, err)
	store := &onePurposeStore{failingPurposeStore: failingPurposeStore{TrustStore: raw, err: errors.New("disk full")}}
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	logger := &failingOutcomeLogger{err: errors.New("audit write failed")}
	svc.SetAuditLogger(logger)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	err = svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA))

	require.ErrorIs(t, err, logger.err)
	require.ErrorIs(t, err, store.err)
	assert.Equal(t, string(truststore.PurposeUserCA), purposeOf(t, svc, fp))
	assert.Equal(t, 1, mutations, "consumers must see the purpose the store holds")
}

// purposeChanges returns the purpose changes in log, oldest first.
func purposeChanges(t *testing.T, log audit.Store) []audit.Entry {
	t.Helper()
	entries, err := log.Query(audit.QueryFilter{Operation: audit.OpTrustPurposeChanged})
	require.NoError(t, err)
	return entries
}

// TestTrustService_ClosesInterruptedPurposeChange leaves a change pending, as a
// process does that stops in the middle of it. The outcome comes from what the
// store holds, at the next start and at the next change.
func TestTrustService_ClosesInterruptedPurposeChange(t *testing.T) {
	outcomes := []struct {
		name  string
		left  func(store truststore.TrustStore, fp string) error
		state string
		cause string
	}{
		{"change was saved", func(store truststore.TrustStore, fp string) error {
			return store.SetPurpose(fp, truststore.PurposeUserCA)
		}, "committed", ""},
		{"change was not saved", func(truststore.TrustStore, string) error { return nil }, "failed", "android-hardware"},
		{"purpose was changed again", func(store truststore.TrustStore, fp string) error {
			return store.SetPurpose(fp, truststore.PurposeGeneral)
		}, "unknown", string(truststore.PurposeGeneral)},
		{"certificate is gone", func(store truststore.TrustStore, fp string) error {
			return store.RemoveCertificate(fp)
		}, "failed", truststore.ErrCertificateNotFound.Error()},
	}
	triggers := map[string]func(t *testing.T, svc *TrustService, store truststore.TrustStore){
		"next start": func(_ *testing.T, svc *TrustService, store truststore.TrustStore) { svc.SetStore(store) },
		"next change": func(t *testing.T, svc *TrustService, _ truststore.TrustStore) {
			require.ErrorIs(t, svc.SetCertificatePurpose(strings.Repeat("0", 64), "", string(truststore.PurposeUserCA)), truststore.ErrCertificateNotFound)
		},
	}
	for _, outcome := range outcomes {
		for trigger, run := range triggers {
			t.Run(outcome.name+"/"+trigger, func(t *testing.T) {
				store := newTestFileStore(t)
				defer store.Close()
				svc := NewTrustService(store)
				log, err := audit.NewQRDBStartupStore(100)
				require.NoError(t, err)
				svc.SetAuditLogger(log)
				fp := seedAndGetFingerprint(t, svc)
				change := map[string]any{
					"change_id":   "interrupted",
					"fingerprint": fp,
					"old_purpose": string(truststore.PurposeAndroidHardware),
					"new_purpose": string(truststore.PurposeUserCA),
				}
				require.NoError(t, auditPurposeChange(log, change, purposeChangePending, nil))
				require.NoError(t, outcome.left(store, fp))

				run(t, svc, store)
				run(t, svc, store)

				entries := purposeChanges(t, log)
				require.Len(t, entries, 2, "one outcome closes the change")
				closed := entries[1]
				assert.Equal(t, "interrupted", closed.Details["change_id"])
				assert.Equal(t, outcome.state, closed.Details["state"])
				assert.Equal(t, outcome.state == "committed", closed.Success)
				assert.Contains(t, closed.Error, outcome.cause)
			})
		}
	}
}

// unreadableAuditStore cannot be read back.
type unreadableAuditStore struct {
	audit.Store
	err error
}

func (s unreadableAuditStore) Query(audit.QueryFilter) ([]audit.Entry, error) { return nil, s.err }

// unwritableAuditStore can be read back and takes no entry.
type unwritableAuditStore struct {
	audit.Store
	err error
}

func (s unwritableAuditStore) Log(audit.Entry) error { return s.err }

// TestTrustService_NoChangeWhileAnotherStaysOpen verifies that a change is
// refused when an interrupted one cannot be closed first.
func TestTrustService_NoChangeWhileAnotherStaysOpen(t *testing.T) {
	log, err := audit.NewQRDBStartupStore(100)
	require.NoError(t, err)
	failure := errors.New("audit log failed")
	for name, logger := range map[string]audit.Logger{
		"unreadable": unreadableAuditStore{log, failure},
		"unwritable": unwritableAuditStore{log, failure},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestFileStore(t)
			defer store.Close()
			svc := NewTrustService(store)
			fp := seedAndGetFingerprint(t, svc)
			require.NoError(t, auditPurposeChange(log, map[string]any{"change_id": name, "fingerprint": fp}, purposeChangePending, nil))
			svc.SetAuditLogger(logger)

			require.ErrorIs(t, svc.closeInterruptedPurposeChanges(), failure)
			svc.SetStore(store) // starts all the same
			require.ErrorIs(t, svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA)), failure)

			assert.Equal(t, string(truststore.PurposeAndroidHardware), purposeOf(t, svc, fp))
		})
	}
}

func TestTrustService_SetCertificatePurpose_StaleExpectedPurpose(t *testing.T) {
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	logger := &recordingAuditLogger{}
	svc.SetAuditLogger(logger)
	mutations := 0
	svc.SetOnMutate(func() { mutations++ })

	other, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, other.SetPurpose(fp, truststore.PurposeSynced))

	err = svc.SetCertificatePurpose(fp, string(truststore.PurposeAndroidHardware), string(truststore.PurposeUserCA))

	require.ErrorIs(t, err, ErrCertPurposeChanged)
	assert.Equal(t, string(truststore.PurposeSynced), purposeOf(t, svc, fp))
	assert.Empty(t, logger.entries)
	assert.Zero(t, mutations)
}

// TestTrustService_SetCertificatePurpose_Overlapping runs two services, each
// with its own store on the same files. Every audited change must start at the
// purpose where the change before it ended.
func TestTrustService_SetCertificatePurpose_Overlapping(t *testing.T) {
	dir := t.TempDir()
	logger := &recordingAuditLogger{}
	services := make([]*TrustService, 2)
	for i := range services {
		store, err := xkeytrust.Open(dir)
		require.NoError(t, err)
		defer store.Close()
		services[i] = NewTrustService(store)
		services[i].SetAuditLogger(logger)
	}
	fp := seedAndGetFingerprint(t, services[0])

	purposes := []truststore.CertPurpose{truststore.PurposeUserCA, truststore.PurposeGeneral}
	var wg sync.WaitGroup
	for i, svc := range services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				// Only the change that was shown the current purpose may pass.
				for _, shown := range []truststore.CertPurpose{truststore.PurposeAndroidHardware, truststore.PurposeUserCA, truststore.PurposeGeneral} {
					err := svc.SetCertificatePurpose(fp, string(shown), string(purposes[i]))
					if err != nil {
						assert.ErrorIs(t, err, ErrCertPurposeChanged)
					}
				}
			}
		}()
	}
	wg.Wait()

	require.NotEmpty(t, logger.entries)
	current := string(truststore.PurposeAndroidHardware)
	for i, entry := range logger.entries {
		if i%2 == 0 {
			require.Equal(t, "pending", entry.Details["state"], "entry %d", i)
			continue
		}
		require.Equal(t, "committed", entry.Details["state"], "entry %d", i)
		require.Equal(t, logger.entries[i-1].Details["change_id"], entry.Details["change_id"], "entry %d", i)
		require.Equal(t, current, entry.Details["old_purpose"], "change %d", i)
		current = entry.Details["new_purpose"].(string)
	}
	assert.Equal(t, current, purposeOf(t, services[0], fp))
}

// TestTrustService_WritesKeepOtherProcessChanges verifies that a write other
// than a purpose change does not undo a purpose set through another store.
func TestTrustService_WritesKeepOtherProcessChanges(t *testing.T) {
	dir := t.TempDir()
	store, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer store.Close()
	svc := NewTrustService(store)
	fp := seedAndGetFingerprint(t, svc)
	other, err := xkeytrust.Open(dir)
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, other.SetPurpose(fp, truststore.PurposeSynced))

	require.NoError(t, svc.SetBrowserExport(fp, true))

	require.NoError(t, other.Reload())
	meta, err := other.Metadata(fp)
	require.NoError(t, err)
	assert.Equal(t, truststore.PurposeSynced, meta.Purpose)
	assert.Equal(t, []string{TagBrowserExport}, meta.Tags)
}

// TestTrustService_LocksTheDefaultStoreFiles verifies that a write locks the
// directory "xkey trust" uses.
func TestTrustService_LocksTheDefaultStoreFiles(t *testing.T) {
	for name, open := range map[string]func(store truststore.TrustStore) func(t *testing.T){
		"constructor": func(store truststore.TrustStore) func(t *testing.T) {
			svc := NewTrustService(store)
			return func(t *testing.T) { seedAndGetFingerprint(t, svc) }
		},
		"SetStore": func(store truststore.TrustStore) func(t *testing.T) {
			svc := NewTrustService(nil)
			svc.SetStore(store)
			return func(t *testing.T) { seedAndGetFingerprint(t, svc) }
		},
		"TPM service": func(store truststore.TrustStore) func(t *testing.T) {
			svc := &TPMService{}
			svc.SetTrustStore(store)
			return func(t *testing.T) {
				roots := truststore.LoadEmbeddedRoots(truststore.PurposeAndroidHardware)
				require.NotEmpty(t, roots)
				require.NoError(t, svc.trustStore.AddCertificate(roots[0]))
			}
		},
	} {
		t.Run(name, func(t *testing.T) { checkDefaultStoreLock(t, open) })
	}
}

// checkDefaultStoreLock opens the default store, gives it to open and expects
// the write that open returns to lock the files of that store, although the
// xkey home has changed since.
func checkDefaultStoreLock(t *testing.T, open func(store truststore.TrustStore) func(t *testing.T)) {
	t.Setenv(xhome.EnvHome, t.TempDir())
	home, err := xhome.Resolve()
	require.NoError(t, err)
	dir := filepath.Join(home.DataDir(), "trust")
	raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer raw.Close()
	write := open(raw)
	// The directory was fixed when the store was set.
	other := t.TempDir()
	t.Setenv(xhome.EnvHome, other)

	write(t)

	entries, err := os.ReadDir(other)
	require.NoError(t, err)
	assert.Empty(t, entries)

	assert.FileExists(t, filepath.Join(dir, ".lock"))
}
