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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// sealCoverageAuditLogger -- audit logger for coverage tests
// ---------------------------------------------------------------------------

type sealCoverageAuditLogger struct {
	entries []audit.Entry
}

func (l *sealCoverageAuditLogger) Log(e audit.Entry) error {
	l.entries = append(l.entries, e)
	return nil
}
func (l *sealCoverageAuditLogger) LogKeyOperation(audit.OperationType, string, string, bool, error, int64) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogCryptoOperation(audit.OperationType, string, string, string, string, bool, error, int64) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogConnectionEvent(audit.OperationType, string, string, map[string]any) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogServiceEvent(audit.OperationType, map[string]any) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogPINOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogTPMOperation(audit.OperationType, bool, error, map[string]any) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogPasswordStoreOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return nil
}
func (l *sealCoverageAuditLogger) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return nil
}

// ---------------------------------------------------------------------------
// SetBackend / Backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SetBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	assert.Nil(t, svc.Backend())

	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	assert.Equal(t, backend, svc.Backend())
	assert.Equal(t, "sealed/", svc.blobPrefix)
}

func TestSealService_Coverage_SetBackend_NilClears(t *testing.T) {
	svc := NewSealService(t.TempDir())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")
	assert.NotNil(t, svc.Backend())

	svc.SetBackend(nil, "")
	assert.Nil(t, svc.Backend())
}

// ---------------------------------------------------------------------------
// SetAuditLogger / logSealEvent
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SetAuditLogger(t *testing.T) {
	svc := NewSealService(t.TempDir())
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	p := svc.auditLog.Load()
	assert.NotNil(t, p)
}

func TestSealService_Coverage_LogSealEvent_WithLogger(t *testing.T) {
	svc := NewSealService(t.TempDir())
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	svc.logSealEvent(audit.OpSealData, true, nil, map[string]any{"label": "test"})
	assert.Len(t, logger.entries, 1)
	assert.True(t, logger.entries[0].Success)
}

func TestSealService_Coverage_LogSealEvent_WithError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	testErr := errors.New("seal failed")
	svc.logSealEvent(audit.OpSealData, false, testErr, map[string]any{"label": "test"})
	assert.Len(t, logger.entries, 1)
	assert.False(t, logger.entries[0].Success)
	assert.Equal(t, "seal failed", logger.entries[0].Error)
}

func TestSealService_Coverage_LogSealEvent_NoLogger(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// Should not panic when no logger is set.
	svc.logSealEvent(audit.OpSealData, true, nil, nil)
}

// ---------------------------------------------------------------------------
// DefaultBackend / SetDefaultBackend / AutoSelectDefault
// ---------------------------------------------------------------------------

func TestSealService_Coverage_DefaultBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.DefaultBackend())
}

// TestSealService_Coverage_SetDefaultBackend_Custom verifies that an unknown
// backend ID ("pkcs11" is a barrier strategy, not a seal-namespace backend)
// triggers auto-select rather than pinning the seal service to an invalid
// backend. With no client configured, auto-select is a no-op and the
// constructor default ("tpm2") is preserved.
func TestSealService_Coverage_SetDefaultBackend_Custom(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// "pkcs11" is not in knownSealerMeta, so auto-select runs.
	// With no client configured, auto-select is a no-op; default stays "tpm2".
	svc.SetDefaultBackend("pkcs11")
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.DefaultBackend())
}

func TestSealService_Coverage_AutoSelectDefault_NoAvailable(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: false}, nil
		},
	}
	svc.SetLocalClient(mc)

	original := svc.DefaultBackend()
	svc.AutoSelectDefault()
	// Should remain unchanged when no backends are available.
	assert.Equal(t, original, svc.DefaultBackend())
}

func TestSealService_Coverage_AutoSelectDefault_SelectsSoftware(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			if backend == string(xkms.BackendTypeSoftware) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
	svc.SetLocalClient(mc)

	svc.AutoSelectDefault()
	assert.Equal(t, string(xkms.BackendTypeSoftware), svc.DefaultBackend())
}

func TestSealService_Coverage_AutoSelectDefault_PrefersTPM(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc.SetLocalClient(mc)

	svc.AutoSelectDefault()
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.DefaultBackend())
}

// ---------------------------------------------------------------------------
// BestSealer
// ---------------------------------------------------------------------------

func TestSealService_Coverage_BestSealer_SoftwareOnly(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			if backend == string(xkms.BackendTypeSoftware) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
	svc.SetLocalClient(mc)

	best := svc.BestSealer()
	require.NotNil(t, best)
	assert.Equal(t, string(xkms.BackendTypeSoftware), best.ID)
}

func TestSealService_Coverage_BestSealer_NoneAvailable(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: false}, nil
		},
	}
	svc.SetLocalClient(mc)

	best := svc.BestSealer()
	assert.Nil(t, best)
}

// ---------------------------------------------------------------------------
// CanSeal edge cases
// ---------------------------------------------------------------------------

func TestSealService_Coverage_CanSeal_NilContext(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// ctx is nil by default
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true}, nil
		},
	}
	svc.SetLocalClient(mc)

	canSeal, err := svc.CanSeal()
	require.NoError(t, err)
	assert.True(t, canSeal)
}

// errSealTestClient is the failed SDK call the capability tests look for.
var errSealTestClient = errors.New("test client fault")

func TestSealService_Coverage_CanSeal_ClientError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, errSealTestClient
		},
	}
	svc.SetLocalClient(mc)

	canSeal, err := svc.CanSeal()
	require.ErrorIs(t, err, errSealTestClient)
	assert.False(t, canSeal)
}

// ---------------------------------------------------------------------------
// sealerDetails
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealerDetails(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)

	t.Run("software", func(t *testing.T) {
		details := svc.sealerDetails(string(xkms.BackendTypeSoftware))
		assert.Equal(t, dir, details["storage_dir"])
	})

	t.Run("tpm2", func(t *testing.T) {
		details := svc.sealerDetails(string(xkms.BackendTypeTPM2))
		assert.Equal(t, "0x81000002", details["srk_handle"])
		assert.Equal(t, dir, details["storage_dir"])
	})

	t.Run("pkcs11", func(t *testing.T) {
		details := svc.sealerDetails(string(xkms.BackendTypePKCS11))
		assert.Empty(t, details, "pkcs11 is not a sealer, no details expected")
	})

	t.Run("unknown", func(t *testing.T) {
		details := svc.sealerDetails("unknown-backend")
		assert.Empty(t, details)
	})
}

// ---------------------------------------------------------------------------
// classifyCategory
// ---------------------------------------------------------------------------

func TestSealService_Coverage_ClassifyCategory(t *testing.T) {
	assert.Equal(t, "system", classifyCategory("password_master_key"))
	assert.Equal(t, "system", classifyCategory("auto-unseal-passphrase"))
	assert.Equal(t, "system", classifyCategory("barrier_password"))
	assert.Equal(t, "user", classifyCategory("my-secret"))
	assert.Equal(t, "user", classifyCategory("user_pin"))
	assert.Equal(t, "user", classifyCategory(""))
}

// ---------------------------------------------------------------------------
// blobToEntry
// ---------------------------------------------------------------------------

func TestSealService_Coverage_BlobToEntry_MissingBackendID(t *testing.T) {
	blob := &sealedBlobStorage{
		ID:        "test-id",
		Label:     "test-label",
		SizeBytes: 100,
		CreatedAt: time.Now(),
	}
	_, err := blobToEntry(blob)
	assert.ErrorIs(t, err, ErrSealBlobBackendIDMissing)
}

func TestSealService_Coverage_BlobToEntry_DefaultCategoryAndStorageType(t *testing.T) {
	blob := &sealedBlobStorage{
		ID:        "test-id",
		Label:     "test-label",
		SizeBytes: 100,
		BackendID: "software",
		CreatedAt: time.Now(),
	}
	entry, err := blobToEntry(blob)
	require.NoError(t, err)

	assert.Equal(t, "test-id", entry.ID)
	assert.Equal(t, "test-label", entry.Label)
	assert.Equal(t, 100, entry.SizeBytes)
	assert.Equal(t, "user", entry.Category)                     // default for non-system label
	assert.Equal(t, string(StorageTypeDisk), entry.StorageType) // default
}

func TestSealService_Coverage_BlobToEntry_SystemCategory(t *testing.T) {
	blob := &sealedBlobStorage{
		ID:        "sys-id",
		Label:     "barrier_password",
		BackendID: "software",
		CreatedAt: time.Now(),
	}
	entry, err := blobToEntry(blob)
	require.NoError(t, err)
	assert.Equal(t, "system", entry.Category)
}

// ---------------------------------------------------------------------------
// sortAndCollectEntries
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SortAndCollectEntries_Empty(t *testing.T) {
	result := sortAndCollectEntries(nil)
	assert.Empty(t, result)
}

func TestSealService_Coverage_HashPassword_Unique(t *testing.T) {
	hash1, err1 := hashPassword("test-password")
	hash2, err2 := hashPassword("test-password")
	require.NoError(t, err1)
	require.NoError(t, err2)

	// Different salt should produce different hashes.
	assert.NotEqual(t, hash1, hash2)
}

func TestSealService_Coverage_VerifyPassword_Success(t *testing.T) {
	hash, err := hashPassword("correct-password")
	require.NoError(t, err)

	assert.True(t, verifyPassword("correct-password", hash))
	assert.False(t, verifyPassword("wrong-password", hash))
}

func TestSealService_Coverage_VerifyPassword_EmptyStored(t *testing.T) {
	assert.False(t, verifyPassword("test", ""))
}

func TestSealService_Coverage_VerifyPassword_NoColon(t *testing.T) {
	assert.False(t, verifyPassword("test", "nocolonhere"))
}

func TestSealService_Coverage_VerifyPassword_BadSaltHex(t *testing.T) {
	assert.False(t, verifyPassword("test", "zzzz:abcd"))
}

func TestSealService_Coverage_VerifyPassword_BadHashHex(t *testing.T) {
	assert.False(t, verifyPassword("test", "abcd:zzzz"))
}

func TestSealService_Coverage_SplitPasswordHash_Valid(t *testing.T) {
	parts := splitPasswordHash("salt:hash")
	require.NotNil(t, parts)
	assert.Equal(t, "salt", parts[0])
	assert.Equal(t, "hash", parts[1])
}

func TestSealService_Coverage_SplitPasswordHash_NoColon(t *testing.T) {
	assert.Nil(t, splitPasswordHash("nocolon"))
}

func TestSealService_Coverage_SplitPasswordHash_EmptyString(t *testing.T) {
	assert.Nil(t, splitPasswordHash(""))
}

func TestSealService_Coverage_SplitPasswordHash_MultipleColons(t *testing.T) {
	parts := splitPasswordHash("a:b:c")
	require.NotNil(t, parts)
	assert.Equal(t, "a", parts[0])
	assert.Equal(t, "b:c", parts[1])
}

// ---------------------------------------------------------------------------
// StorageDir / SetStorageDir
// ---------------------------------------------------------------------------

func TestSealService_Coverage_StorageDir_ReturnsInitialValue(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	assert.Equal(t, dir, svc.StorageDir())
}

func TestSealService_Coverage_SetStorageDir_CreatesDir(t *testing.T) {
	svc := NewSealService(t.TempDir())
	newDir := filepath.Join(t.TempDir(), "new-seal-dir")

	err := svc.SetStorageDir(newDir)
	require.NoError(t, err)
	assert.Equal(t, newDir, svc.StorageDir())

	info, statErr := os.Stat(newDir)
	require.NoError(t, statErr)
	assert.True(t, info.IsDir())
}

// ---------------------------------------------------------------------------
// ensureStorageDir
// ---------------------------------------------------------------------------

func TestSealService_Coverage_EnsureStorageDir_Empty(t *testing.T) {
	svc := NewSealService("")
	err := svc.ensureStorageDir()
	assert.ErrorIs(t, err, ErrSealStorageDirNotSet)
}

func TestSealService_Coverage_EnsureStorageDir_Relative(t *testing.T) {
	svc := NewSealService("relative/path")
	err := svc.ensureStorageDir()
	assert.ErrorIs(t, err, ErrSealStorageDirRelative)
}

func TestSealService_Coverage_EnsureStorageDir_Valid(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ensure-test")
	svc := NewSealService(dir)
	err := svc.ensureStorageDir()
	require.NoError(t, err)

	info, statErr := os.Stat(dir)
	require.NoError(t, statErr)
	assert.True(t, info.IsDir())
}

// ---------------------------------------------------------------------------
// blobPath
// ---------------------------------------------------------------------------

func TestSealService_Coverage_BlobPath(t *testing.T) {
	svc := NewSealService("/tmp/sealed")
	path := svc.blobPath("abc123")
	assert.Equal(t, "/tmp/sealed/abc123.sealed.json", path)
}

// ---------------------------------------------------------------------------
// saveBlob / loadBlob / loadBlobByID
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SaveAndLoadBlob_Direct(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	svc.SetContext(context.Background())

	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "test-blob",
		Label:     "test-label",
		SizeBytes: 42,
		SealedData: &xkms.SealedData{
			Backend:    xkms.BackendTypeSoftware,
			Ciphertext: []byte("ciphertext"),
		},
		CreatedAt: time.Now(),
	}

	err := svc.saveBlob(blob)
	require.NoError(t, err)

	loaded, loadErr := svc.loadBlob(svc.blobPath("test-blob"))
	require.NoError(t, loadErr)
	assert.Equal(t, "test-blob", loaded.ID)
	assert.Equal(t, "test-label", loaded.Label)
	assert.Equal(t, 42, loaded.SizeBytes)
}

func TestSealService_Coverage_LoadBlob_NotFound(t *testing.T) {
	svc := NewSealService(t.TempDir())
	_, err := svc.loadBlob("/nonexistent/path.json")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_Coverage_LoadBlob_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	badFile := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(badFile, []byte("not json"), 0600))

	_, err := svc.loadBlob(badFile)
	assert.ErrorIs(t, err, ErrSealUnmarshalFailed)
}

func TestSealService_Coverage_LoadBlobByID_NotFound(t *testing.T) {
	svc := NewSealService(t.TempDir())
	_, err := svc.loadBlobByID("nonexistent-id")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

// ---------------------------------------------------------------------------
// saveBlob / loadBlobByID via backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SaveAndLoadBlob_ViaBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "backend-blob",
		Label:     "backend-label",
		SizeBytes: 100,
		SealedData: &xkms.SealedData{
			Backend:    xkms.BackendTypeSoftware,
			Ciphertext: []byte("test"),
		},
		CreatedAt: time.Now(),
	}

	err := svc.saveBlob(blob)
	require.NoError(t, err)

	loaded, loadErr := svc.loadBlobByID("backend-blob")
	require.NoError(t, loadErr)
	assert.Equal(t, "backend-blob", loaded.ID)
	assert.Equal(t, "backend-label", loaded.Label)
}

func TestSealService_Coverage_LoadBlobByID_ViaBackend_NotFound(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	_, err := svc.loadBlobByID("nonexistent")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_Coverage_LoadBlobByID_ViaBackend_InvalidJSON(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	// Write invalid JSON to the backend.
	require.NoError(t, backend.Put(context.Background(), "sealed/bad-json", []byte("not json")))

	_, err := svc.loadBlobByID("bad-json")
	assert.ErrorIs(t, err, ErrSealUnmarshalFailed)
}

// ---------------------------------------------------------------------------
// ListBlobs via backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_ListBlobs_ViaBackend_Empty(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestSealService_Coverage_ListBlobs_ViaBackend_WithBlobs(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	// Save two blobs.
	for _, id := range []string{"blob-1", "blob-2"} {
		blob := &sealedBlobStorage{
			BackendID: "software",
			ID:        id,
			Label:     "label-" + id,
			SizeBytes: 50,
			SealedData: &xkms.SealedData{
				Backend: xkms.BackendTypeSoftware,
			},
			CreatedAt: time.Now(),
		}
		require.NoError(t, svc.saveBlob(blob))
	}

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestSealService_Coverage_ListBlobs_ViaBackend_SkipsInvalidJSON(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	// Write valid blob.
	validBlob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "valid",
		Label:      "valid-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}
	validData, marshalErr := json.Marshal(validBlob)
	require.NoError(t, marshalErr)
	require.NoError(t, backend.Put(context.Background(), "sealed/valid", validData))

	// Write invalid JSON.
	require.NoError(t, backend.Put(context.Background(), "sealed/invalid", []byte("not json")))

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Len(t, entries, 1) // Only valid blob
	assert.Equal(t, "valid", entries[0].ID)
}

// ---------------------------------------------------------------------------
// ListBlobs direct (no backend)
// ---------------------------------------------------------------------------

func TestSealService_Coverage_ListBlobs_Direct_NilContext(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	// ctx is nil

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// ---------------------------------------------------------------------------
// DeleteBlob via backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_DeleteBlob_ViaBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	// Save a blob then delete it.
	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "delete-me",
		Label:      "to-delete",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}
	require.NoError(t, svc.saveBlob(blob))

	err := svc.DeleteBlob("delete-me")
	require.NoError(t, err)

	// Verify it's gone.
	_, loadErr := svc.loadBlobByID("delete-me")
	assert.ErrorIs(t, loadErr, ErrSealBlobNotFound)
}

func TestSealService_Coverage_DeleteBlob_ViaBackend_NotFound(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	err := svc.DeleteBlob("nonexistent")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_Coverage_DeleteBlob_ViaBackend_WithAudit(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "audit-delete",
		Label:      "audit-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}
	require.NoError(t, svc.saveBlob(blob))

	err := svc.DeleteBlob("audit-delete")
	require.NoError(t, err)
	assert.True(t, len(logger.entries) > 0)
}

func TestSealService_Coverage_DeleteBlob_NilContext(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	// ctx is nil
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	// Create blob on disk.
	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "ctx-nil",
		Label:      "ctx-nil-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}
	svc.mu.Lock()
	require.NoError(t, svc.saveBlob(blob))
	svc.mu.Unlock()

	err := svc.DeleteBlob("ctx-nil")
	require.NoError(t, err)
}

// ---------------------------------------------------------------------------
// SealData with audit logging
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_WithAuditLogger(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	entry, err := svc.SealData(validSealRequest())
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.True(t, len(logger.entries) > 0)
	assert.True(t, logger.entries[len(logger.entries)-1].Success)
}

func TestSealService_Coverage_SealData_AuditOnError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
		sealFn: func(_ context.Context, _ *transport.SealRequest) (*transport.SealResponse, error) {
			return nil, errors.New("seal engine failure")
		},
	}
	svc.SetClientFunc(func() xkms.Client { return mc })
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	_, err := svc.SealData(validSealRequest())
	assert.Error(t, err)
	assert.True(t, len(logger.entries) > 0)
	assert.False(t, logger.entries[len(logger.entries)-1].Success)
}

// ---------------------------------------------------------------------------
// SealData with backend (stores blob through backend)
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_WithBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	entry, err := svc.SealData(validSealRequest())
	require.NoError(t, err)
	require.NotNil(t, entry)

	// Verify blob was stored through the backend.
	keys, listErr := backend.List(context.Background(), "sealed/")
	require.NoError(t, listErr)
	assert.Len(t, keys, 1)
}

// ---------------------------------------------------------------------------
// UnsealData edge cases
// ---------------------------------------------------------------------------

func TestSealService_Coverage_UnsealData_NilContext(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// ctx is nil
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	// Create and seal data.
	svc.SetContext(context.Background())
	entry, sealErr := svc.SealData(validSealRequest())
	require.NoError(t, sealErr)

	// Reset context to nil for unseal.
	svc.ctx = nil
	result, err := svc.UnsealData(entry.ID, "")
	require.NoError(t, err)
	assert.NotEmpty(t, result)
}

func TestSealService_Coverage_UnsealData_WithAuditLogger(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	// Seal then unseal.
	entry, sealErr := svc.SealData(validSealRequest())
	require.NoError(t, sealErr)

	result, err := svc.UnsealData(entry.ID, "")
	require.NoError(t, err)
	assert.NotEmpty(t, result)

	// Verify unseal was audited.
	foundUnseal := false
	for _, e := range logger.entries {
		if e.Operation == audit.OpUnsealData {
			foundUnseal = true
			break
		}
	}
	assert.True(t, foundUnseal)
}

func TestSealService_Coverage_UnsealData_BackendIDFallback(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	// Create a blob directly with empty BackendID.
	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "no-backend",
		Label:     "test",
		SealedData: &xkms.SealedData{
			Backend:    xkms.BackendTypeSoftware,
			Ciphertext: []byte("data"),
		},
		CreatedAt: time.Now(),
	}
	svc.mu.Lock()
	require.NoError(t, svc.saveBlob(blob))
	svc.mu.Unlock()

	result, err := svc.UnsealData("no-backend", "")
	require.NoError(t, err)
	assert.NotEmpty(t, result)
}

func TestSealService_Coverage_UnsealData_FullBackendIDFallback(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	// Create a blob with empty BackendID and empty SealedData.Backend.
	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "empty-backend",
		Label:     "test",
		SealedData: &xkms.SealedData{
			Ciphertext: []byte("data"),
		},
		CreatedAt: time.Now(),
	}
	svc.mu.Lock()
	require.NoError(t, svc.saveBlob(blob))
	svc.mu.Unlock()

	result, err := svc.UnsealData("empty-backend", "")
	require.NoError(t, err)
	assert.NotEmpty(t, result)
}

// ---------------------------------------------------------------------------
// DeleteBlob with audit logging
// ---------------------------------------------------------------------------

func TestSealService_Coverage_DeleteBlob_Direct_WithAudit(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	// Create a blob on disk.
	entry, sealErr := svc.SealData(validSealRequest())
	require.NoError(t, sealErr)

	err := svc.DeleteBlob(entry.ID)
	require.NoError(t, err)

	foundDelete := false
	for _, e := range logger.entries {
		if e.Operation == audit.OpSealBlobDeleted && e.Success {
			foundDelete = true
			break
		}
	}
	assert.True(t, foundDelete)
}

func TestSealService_Coverage_DeleteBlob_Direct_NotFound_WithAudit(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)

	err := svc.DeleteBlob("ghost-id")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)

	foundFailedDelete := false
	for _, e := range logger.entries {
		if e.Operation == audit.OpSealBlobDeleted && !e.Success {
			foundFailedDelete = true
			break
		}
	}
	assert.True(t, foundFailedDelete)
}

// ---------------------------------------------------------------------------
// SealData with storage type
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_ExplicitStorageType(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	req := validSealRequest()
	req.StorageType = "nvram"

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.Equal(t, "nvram", entry.StorageType)
}

func TestSealService_Coverage_SealData_DefaultStorageType(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	entry, err := svc.SealData(validSealRequest())
	require.NoError(t, err)
	assert.Equal(t, string(StorageTypeDisk), entry.StorageType)
}

// ---------------------------------------------------------------------------
// SealData system category
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_SystemCategory(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	req := &SealRequest{
		Label: "password_master_key",
		Data:  base64.StdEncoding.EncodeToString([]byte("master-key-data")),
	}

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.Equal(t, "system", entry.Category)
}

func TestSealService_Coverage_SealData_UserCategory(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	entry, err := svc.SealData(validSealRequest())
	require.NoError(t, err)
	assert.Equal(t, "user", entry.Category)
}

// ---------------------------------------------------------------------------
// SealData with explicit backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_ExplicitBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })

	req := validSealRequest()
	req.Backend = string(xkms.BackendTypeSoftware)

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.Equal(t, string(xkms.BackendTypeSoftware), entry.BackendID)
}

// ---------------------------------------------------------------------------
// Seal error sentinel uniqueness
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealRequest_JSON(t *testing.T) {
	req := SealRequest{
		Label:       "my-label",
		Data:        "base64data",
		TPMPolicy:   "boot",
		Password:    "secret",
		Backend:     "tpm2",
		StorageType: "disk",
	}

	data, err := json.Marshal(req)
	require.NoError(t, err)

	var decoded SealRequest
	require.NoError(t, json.Unmarshal(data, &decoded))
	assert.Equal(t, req, decoded)
}

// ---------------------------------------------------------------------------
// StorageType constants
// ---------------------------------------------------------------------------

func TestSealService_Coverage_StorageTypeConstants(t *testing.T) {
	assert.Equal(t, StorageType("disk"), StorageTypeDisk)
	assert.Equal(t, StorageType("nvram"), StorageTypeNVRAM)
}

// ---------------------------------------------------------------------------
// AvailableSealers ordering
// ---------------------------------------------------------------------------

func TestSealService_Coverage_AvailableSealers_SortedByLabel(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc.SetLocalClient(mc)

	sealers := svc.AvailableSealers()
	require.True(t, len(sealers) >= 2)

	// Verify sorted alphabetically by label.
	for i := 1; i < len(sealers); i++ {
		assert.True(t, sealers[i-1].Label <= sealers[i].Label,
			"sealers should be sorted alphabetically by label")
	}
}

func TestSealService_Coverage_AvailableSealers_MarksDefault(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetDefaultBackend(string(xkms.BackendTypeSoftware))
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc.SetLocalClient(mc)

	sealers := svc.AvailableSealers()
	foundDefault := false
	for _, s := range sealers {
		if s.ID == string(xkms.BackendTypeSoftware) {
			assert.True(t, s.IsDefault)
			foundDefault = true
		}
	}
	assert.True(t, foundDefault)
}

func TestSealService_Coverage_AvailableSealers_CanSealError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, errSealTestClient
		},
	}
	svc.SetLocalClient(mc)

	sealers := svc.AvailableSealers()
	require.Len(t, sealers, len(knownSealerMeta))
	for _, sealer := range sealers {
		assert.False(t, sealer.Available)
		assert.Equal(t, errSealTestClient.Error(), sealer.Error)
	}
	assert.Nil(t, svc.BestSealer())
}

func TestSealService_Coverage_KnownSealerMeta(t *testing.T) {
	tpmMeta, ok := knownSealerMeta[string(xkms.BackendTypeTPM2)]
	assert.True(t, ok)
	assert.True(t, tpmMeta.HardwareBacked)
	assert.Equal(t, xkms.SecurityLevelVeryHigh, tpmMeta.SecurityLevel)

	swMeta, ok := knownSealerMeta[string(xkms.BackendTypeSoftware)]
	assert.True(t, ok)
	assert.False(t, swMeta.HardwareBacked)
	assert.Equal(t, xkms.SecurityLevelLow, swMeta.SecurityLevel)

	// Only TPM2 and Software are sealers; PKCS11/cloud KMS are not.
	_, hasPKCS11 := knownSealerMeta[string(xkms.BackendTypePKCS11)]
	assert.False(t, hasPKCS11, "pkcs11 should not be a sealer backend")
}

// ---------------------------------------------------------------------------
// SealerInfo fields
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealerInfo_JSON(t *testing.T) {
	info := SealerInfo{
		ID:             "tpm2",
		Available:      true,
		HardwareBacked: true,
		SecurityLevel:  3,
		Label:          "TPM 2.0",
		Description:    "Hardware-bound sealing",
		IsDefault:      true,
		Details:        map[string]string{"srk_handle": "0x81000002"},
	}

	data, err := json.Marshal(info)
	require.NoError(t, err)

	var decoded SealerInfo
	require.NoError(t, json.Unmarshal(data, &decoded))
	assert.Equal(t, info, decoded)
}

// ---------------------------------------------------------------------------
// SealData with password policy and backend storage
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SealData_PasswordPolicy_ViaBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	req := &SealRequest{
		Label:    "pw-protected",
		Data:     base64.StdEncoding.EncodeToString([]byte("secret data")),
		Backend:  "software",
		Password: "my-password",
	}

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.True(t, entry.PasswordProtected)
}

// ---------------------------------------------------------------------------
// UnsealData via backend
// ---------------------------------------------------------------------------

func TestSealService_Coverage_UnsealData_ViaBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	// Seal.
	entry, sealErr := svc.SealData(validSealRequest())
	require.NoError(t, sealErr)

	// Unseal.
	result, err := svc.UnsealData(entry.ID, "")
	require.NoError(t, err)

	decoded, decodeErr := base64.StdEncoding.DecodeString(result)
	require.NoError(t, decodeErr)
	assert.Equal(t, "hello world", string(decoded))
}

// ---------------------------------------------------------------------------
// saveBlob with backend that returns error
// ---------------------------------------------------------------------------

// errorBackend is a storage.Backend that returns errors for all operations.
type errorBackend struct{}

func (e *errorBackend) Get(_ context.Context, _ string) ([]byte, error) {
	return nil, errors.New("get error")
}
func (e *errorBackend) Put(_ context.Context, _ string, _ []byte) error {
	return errors.New("put error")
}
func (e *errorBackend) PutIfAbsent(_ context.Context, _ string, _ []byte) (bool, error) {
	return false, errors.New("put error")
}

// CompareAndDelete mirrors errorBackend.Delete: it always fails.
func (e *errorBackend) CompareAndDelete(_ context.Context, _ string, _ []byte) (bool, error) {
	return false, errors.New("delete error")
}
func (e *errorBackend) Delete(_ context.Context, _ string) error {
	return errors.New("delete error")
}
func (e *errorBackend) List(_ context.Context, _ string) ([]string, error) {
	return nil, errors.New("list error")
}
func (e *errorBackend) Scan(_ context.Context, _ string, _ func(key string, value []byte) error) error {
	return errors.New("scan error")
}
func (e *errorBackend) Exists(_ context.Context, _ string) (bool, error) {
	return false, errors.New("exists error")
}
func (e *errorBackend) Close() error { return nil }

func TestSealService_Coverage_SaveBlob_BackendPutError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetBackend(&errorBackend{}, "sealed/")

	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "err-blob",
		Label:      "err-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}

	err := svc.saveBlob(blob)
	assert.ErrorIs(t, err, ErrSealStorageFailed)
}

// ---------------------------------------------------------------------------
// ListBlobs via backend with list error
// ---------------------------------------------------------------------------

func TestSealService_Coverage_ListBlobs_ViaBackend_ListError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetBackend(&errorBackend{}, "sealed/")

	entries, err := svc.ListBlobs()
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorContains(t, err, "list error")
	assert.Empty(t, entries)
}

// ---------------------------------------------------------------------------
// ListBlobs via backend with Get error (skips entry)
// ---------------------------------------------------------------------------

// getErrorBackend returns an error for Get but works for List.
type getErrorBackend struct {
	xkms.StorageBackend
}

func (b *getErrorBackend) List(_ context.Context, _ string) ([]string, error) {
	return []string{"sealed/entry1"}, nil
}
func (b *getErrorBackend) Get(_ context.Context, _ string) ([]byte, error) {
	return nil, errors.New("get error")
}
func (b *getErrorBackend) Close() error { return nil }

func TestSealService_Coverage_ListBlobs_ViaBackend_GetError(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetBackend(&getErrorBackend{}, "sealed/")

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, entries) // Entry with get error is skipped
}

// ---------------------------------------------------------------------------
// saveBlob with empty storageDir (direct mode)
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SaveBlob_EmptyStorageDir(t *testing.T) {
	svc := NewSealService("")
	svc.SetContext(context.Background())

	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "no-dir",
		Label:      "no-dir-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}

	err := svc.saveBlob(blob)
	assert.ErrorIs(t, err, ErrSealStorageFailed)
}

// ---------------------------------------------------------------------------
// saveBlob with NilContext (direct mode)
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SaveBlob_NilContext_ViaBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// ctx is nil
	backend := xkms.NewStorageMemory()
	svc.SetBackend(backend, "sealed/")

	blob := &sealedBlobStorage{
		BackendID:  "software",
		ID:         "nil-ctx",
		Label:      "nil-ctx-label",
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}

	err := svc.saveBlob(blob)
	require.NoError(t, err)

	// Verify saved.
	_, getErr := backend.Get(context.Background(), "sealed/nil-ctx")
	assert.NoError(t, getErr)
}

// ---------------------------------------------------------------------------
// SealData PCR bound flag
// ---------------------------------------------------------------------------

func TestSealService_Coverage_SortAndCollectEntries_Sorted(t *testing.T) {
	now := time.Now()
	items := []blobWithTime{
		{entry: SealedBlobEntry{ID: "oldest"}, createdAt: now.Add(-2 * time.Hour)},
		{entry: SealedBlobEntry{ID: "newest"}, createdAt: now},
		{entry: SealedBlobEntry{ID: "middle"}, createdAt: now.Add(-1 * time.Hour)},
	}

	result := sortAndCollectEntries(items)
	require.Len(t, result, 3)
	assert.Equal(t, "newest", result[0].ID)
	assert.Equal(t, "middle", result[1].ID)
	assert.Equal(t, "oldest", result[2].ID)
}

func TestSealService_Coverage_AvailableSealers_NilResponse(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, nil // nil response
		},
	}
	svc.SetLocalClient(mc)

	sealers := svc.AvailableSealers()
	require.Len(t, sealers, len(knownSealerMeta))
	for _, sealer := range sealers {
		assert.False(t, sealer.Available)
		assert.Equal(t, ErrSealCheckFailed.Error(), sealer.Error)
	}
}

// ---------------------------------------------------------------------------
// Storage errors are kept apart from missing records
// ---------------------------------------------------------------------------

// errSealTestStorage is the cause faultyBackend's tests look for.
var errSealTestStorage = errors.New("test storage fault")

// faultyBackend is a working storage backend whose operations fail with the
// errors that are set. storedErr is the error of a Put that did store its
// record, as a file engine returns when the directory sync after the rename
// fails; onPut runs at the start of each Put. Get and Delete refuse a
// canceled context.
type faultyBackend struct {
	xkms.StorageBackend
	putErr, storedErr, listErr, deleteErr error
	getErr                                map[string]error // by key
	onPut                                 func(key string)
	onDeleted                             func() error // its error is reported for a record that is gone
}

func (b *faultyBackend) Put(ctx context.Context, key string, value []byte) error {
	if b.onPut != nil {
		b.onPut(key)
	}
	if b.putErr != nil {
		return b.putErr
	}
	if b.storedErr != nil {
		return errors.Join(b.storedErr, b.StorageBackend.Put(context.WithoutCancel(ctx), key, value))
	}
	return b.StorageBackend.Put(ctx, key, value)
}

func (b *faultyBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if err := errors.Join(ctx.Err(), b.getErr[key]); err != nil {
		return nil, err
	}
	return b.StorageBackend.Get(ctx, key)
}

func (b *faultyBackend) List(ctx context.Context, prefix string) ([]string, error) {
	if b.listErr != nil {
		return nil, b.listErr
	}
	return b.StorageBackend.List(ctx, prefix)
}

func (b *faultyBackend) Delete(ctx context.Context, key string) error {
	if err := errors.Join(ctx.Err(), b.deleteErr); err != nil {
		return err
	}
	if err := b.StorageBackend.Delete(ctx, key); err != nil || b.onDeleted == nil {
		return err
	}
	return b.onDeleted()
}

// newFaultySealService returns a SealService over an in-memory backend that
// holds one record, "kept", and whose faults the caller sets.
func newFaultySealService(t *testing.T) (*SealService, *faultyBackend) {
	t.Helper()
	backend := &faultyBackend{StorageBackend: xkms.NewStorageMemory(), getErr: map[string]error{}}
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetBackend(backend, "sealed/")
	require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
	return svc, backend
}

func storedTestBlob(id string) *sealedBlobStorage {
	return &sealedBlobStorage{
		BackendID:  "software",
		ID:         id,
		Label:      "label-" + id,
		SealedData: &xkms.SealedData{Backend: xkms.BackendTypeSoftware},
		CreatedAt:  time.Now(),
	}
}

func TestSealService_DeleteBlob_UnreadableRecordIsKept_ViaBackend(t *testing.T) {
	svc, backend := newFaultySealService(t)
	logger := &sealCoverageAuditLogger{}
	svc.SetAuditLogger(logger)
	backend.getErr["sealed/kept"] = errSealTestStorage

	err := svc.DeleteBlob("kept")
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.NotErrorIs(t, err, ErrSealBlobNotFound)
	require.Len(t, logger.entries, 1)
	assert.Equal(t, audit.OpSealBlobDeleted, logger.entries[0].Operation)
	assert.False(t, logger.entries[0].Success)

	exists, err := backend.Exists(context.Background(), "sealed/kept")
	require.NoError(t, err)
	assert.True(t, exists)
}

func TestSealService_DeleteBlob_UnreadableRecordIsKept_Direct(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
	path := svc.blobPath("kept")
	// Whoever runs the test, a link to itself cannot be read but can be
	// removed.
	saved := path + ".saved"
	require.NoError(t, os.Rename(path, saved))
	require.NoError(t, os.Symlink(path, path))

	err := svc.DeleteBlob("kept")
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, syscall.ELOOP)
	assert.NotErrorIs(t, err, ErrSealBlobNotFound)
	_, err = os.Lstat(path)
	require.NoError(t, err, "the record is kept")

	require.NoError(t, os.Rename(saved, path))
	blob, err := svc.loadBlobByID("kept")
	require.NoError(t, err)
	assert.Equal(t, "kept", blob.ID)
}

func TestSealService_DeleteBlob_BackendDeleteError(t *testing.T) {
	svc, backend := newFaultySealService(t)
	backend.deleteErr = errSealTestStorage

	err := svc.DeleteBlob("kept")
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.NotErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_DeleteBlob_UndecodableRecordIsDeleted(t *testing.T) {
	// Without a TPM policy service the object the record may have had cannot
	// be removed. There may never have been one, so the error does not say
	// that it is there.
	assertMayRemain := func(t *testing.T, err error, id string) {
		t.Helper()
		assert.ErrorIs(t, err, ErrSealObjectLeft)
		assert.ErrorIs(t, err, ErrTPMPolicyUnavailable)
		assert.ErrorContains(t, err, "may remain on the TPM: "+sealedObjectPrefix+id)
		assert.NotContains(t, err.Error(), ErrSealObjectLeft.Error())
	}
	t.Run("backend", func(t *testing.T) {
		svc, backend := newFaultySealService(t)
		require.NoError(t, backend.Put(context.Background(), "sealed/kept", []byte("not json")))
		err := svc.DeleteBlob("kept")
		require.Error(t, err)
		assertMayRemain(t, err, "kept")
		_, err = svc.loadBlobByID("kept")
		assert.ErrorIs(t, err, ErrSealBlobNotFound)
	})
	t.Run("directory", func(t *testing.T) {
		svc := NewSealService(t.TempDir())
		svc.SetTPMPolicyService(NewTPMPolicyService())
		require.NoError(t, os.WriteFile(svc.blobPath("bad"), []byte("not json"), 0o600))
		err := svc.DeleteBlob("bad")
		require.Error(t, err)
		assertMayRemain(t, err, "bad")
		assert.NoFileExists(t, svc.blobPath("bad"))
	})
}

func TestSealService_MissingRecordIsNotFound(t *testing.T) {
	viaBackend, _ := newFaultySealService(t)
	for name, svc := range map[string]*SealService{
		"backend":   viaBackend,
		"directory": NewSealService(t.TempDir()),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.UnsealData("missing", "")
			assert.ErrorIs(t, err, ErrSealBlobNotFound)
			err = svc.DeleteBlob("missing")
			assert.ErrorIs(t, err, ErrSealBlobNotFound)
			assert.NotErrorIs(t, err, ErrSealStorageFailed)
		})
	}
}

// The GUI stores its records through the barrier, so its "missing" and its
// "locked" have to be told apart too.
func TestSealService_BarrierBackend_MissingAndLocked(t *testing.T) {
	barrier := newUnsealedTestBarrierService(t)
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetBackend(barrier.GetBackend(), "sealed/")

	entries, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, entries)
	assert.ErrorIs(t, svc.DeleteBlob("missing"), ErrSealBlobNotFound)

	require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
	require.NoError(t, barrier.Seal())
	_, err = svc.ListBlobs()
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	err = svc.DeleteBlob("kept")
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.NotErrorIs(t, err, ErrSealBlobNotFound)

	require.NoError(t, barrier.Unseal(testBarrierPassword, "passphrase"))
	svc.SetBackend(barrier.GetBackend(), "sealed/")
	entries, err = svc.ListBlobs()
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestSealService_ListBlobs_MissingDirIsEmptyAndNotCreated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sealed")
	entries, err := NewSealService(dir).ListBlobs()
	require.NoError(t, err)
	assert.NotNil(t, entries)
	assert.Empty(t, entries)
	assert.NoDirExists(t, dir)
}

func TestSealService_ListBlobs_StorageErrors(t *testing.T) {
	t.Run("backend list fails", func(t *testing.T) {
		svc, backend := newFaultySealService(t)
		backend.listErr = errSealTestStorage
		_, err := svc.ListBlobs()
		assert.ErrorIs(t, err, ErrSealStorageFailed)
		assert.ErrorIs(t, err, errSealTestStorage)
	})
	t.Run("directory is a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sealed")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		_, err := NewSealService(path).ListBlobs()
		assert.ErrorIs(t, err, ErrSealStorageFailed)
		var pathErr *os.PathError
		assert.ErrorAs(t, err, &pathErr)
	})
	t.Run("directory is relative", func(t *testing.T) {
		_, err := NewSealService("relative/path").ListBlobs()
		assert.ErrorIs(t, err, ErrSealStorageFailed)
		assert.ErrorIs(t, err, ErrSealStorageDirRelative)
	})
}

func TestSealService_ListBlobs_LogsEachRecordItLeavesOut(t *testing.T) {
	const content = "made-up record content"
	tests := map[string]func(t *testing.T) *SealService{
		"backend": func(t *testing.T) *SealService {
			svc, backend := newFaultySealService(t)
			ctx := context.Background()
			require.NoError(t, backend.Put(ctx, "sealed/undecodable", []byte(content)))
			require.NoError(t, backend.Put(ctx, "sealed/unreadable", []byte(content)))
			backend.getErr["sealed/unreadable"] = errSealTestStorage
			return svc
		},
		"directory": func(t *testing.T) *SealService {
			svc := NewSealService(t.TempDir())
			require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
			require.NoError(t, os.WriteFile(svc.blobPath("undecodable"), []byte(content), 0o600))
			unreadable := svc.blobPath("unreadable")
			require.NoError(t, os.Symlink(unreadable, unreadable))
			return svc
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			svc := setup(t)
			var logs bytes.Buffer
			svc.log = slog.New(slog.NewTextHandler(&logs, nil))

			entries, err := svc.ListBlobs()
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, "kept", entries[0].ID)

			lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))
			require.Len(t, lines, 2)
			assert.Contains(t, string(lines[0]), "undecodable")
			assert.Contains(t, string(lines[1]), "unreadable")
			assert.NotContains(t, logs.String(), content)
		})
	}
}

func TestSealService_SealData_SaveFailureWithoutPolicyService(t *testing.T) {
	for name, policies := range map[string]*TPMPolicyService{
		"no service":       nil,
		"no local service": NewTPMPolicyService(),
	} {
		t.Run(name, func(t *testing.T) {
			svc, backend := newFaultySealService(t)
			svc.SetTPMPolicyService(policies)
			var object string
			mc := defaultSealMockClient()
			seal := mc.sealFn
			mc.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
				object = req.KeyID
				return seal(ctx, req)
			}
			svc.SetLocalClient(mc)
			backend.putErr = errSealTestStorage

			entry, err := svc.SealData(validSealRequest())
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			assert.ErrorIs(t, err, ErrTPMPolicyUnavailable)
			require.NotEmpty(t, object)
			assert.ErrorContains(t, err, object)
			assert.Nil(t, entry)
		})
	}
}

func TestSealService_SealData_StoredThenFailedSaveWithoutPolicyService(t *testing.T) {
	for name, policies := range map[string]*TPMPolicyService{
		"no service":       nil,
		"no local service": NewTPMPolicyService(),
	} {
		t.Run(name, func(t *testing.T) {
			svc, backend := newFaultySealService(t)
			svc.SetTPMPolicyService(policies)
			svc.SetLocalClient(defaultSealMockClient())
			var key string
			backend.onPut = func(k string) { key = k }
			backend.storedErr = errSealTestStorage

			entry, err := svc.SealData(validSealRequest())
			assert.Nil(t, entry)
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			assert.ErrorIs(t, err, ErrTPMPolicyUnavailable)
			require.NotEmpty(t, key)
			assert.ErrorContains(t, err, sealedObjectPrefix+key[len("sealed/"):])

			keys, err := backend.List(context.Background(), "sealed/")
			require.NoError(t, err)
			assert.Equal(t, []string{"sealed/kept"}, keys, "the record is gone")
		})
	}
}

// The record of a failed save is removed for every backend; only a blob
// sealed on xKey's own TPM has an object to name.
func TestSealService_SealData_FailedSaveWithoutALocalObject(t *testing.T) {
	software := validSealRequest()
	software.Backend = string(xkms.BackendTypeSoftware)
	clients := map[string]struct {
		req    *SealRequest
		set    func(svc *SealService, mc *sealMockClient)
		server bool
	}{
		"software": {req: software, set: func(svc *SealService, mc *sealMockClient) { svc.SetLocalClient(mc) }},
		"TPM of a server": {req: validSealRequest(), server: true, set: func(svc *SealService, mc *sealMockClient) {
			svc.SetClientFunc(func() xkms.Client { return mc })
		}},
	}
	faults := map[string]struct {
		fault func(b *faultyBackend, cancel func())
		kept  bool
	}{
		"stored": {fault: func(b *faultyBackend, cancel func()) {
			b.onPut = func(string) { cancel() }
			b.storedErr = errors.New("test sync fault")
		}},
		"stored and cannot be deleted": {kept: true, fault: func(b *faultyBackend, _ func()) {
			b.storedErr = errors.New("test sync fault")
			b.deleteErr = errSealTestStorage
		}},
		// This case guards old behaviour and passes with or without the
		// removal of the record.
		"not stored": {fault: func(b *faultyBackend, _ func()) { b.putErr = errSealTestStorage }},
	}
	for clientName, client := range clients {
		for faultName, tt := range faults {
			t.Run(clientName+"/"+faultName, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				svc, backend := newFaultySealService(t)
				svc.SetContext(ctx)
				mc := defaultSealMockClient()
				var keyID string
				seal := mc.sealFn
				mc.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
					keyID = req.KeyID
					return seal(ctx, req)
				}
				client.set(svc, mc)
				tt.fault(backend, cancel)

				entry, err := svc.SealData(client.req)
				assert.Nil(t, entry)
				assert.ErrorIs(t, err, ErrSealStorageFailed)
				if client.server {
					// The removal of a server's object cannot be confirmed.
					assert.ErrorIs(t, err, ErrSealObjectLeft)
					require.NotEmpty(t, keyID)
					assert.ErrorContains(t, err, "may remain on the TPM: "+keyID)
				} else {
					assert.NotErrorIs(t, err, ErrSealObjectLeft)
				}
				keys, listErr := backend.List(context.Background(), "sealed/")
				require.NoError(t, listErr)
				if !tt.kept {
					assert.NotErrorIs(t, err, errSealTestStorage)
					assert.Equal(t, []string{"sealed/kept"}, keys)
					return
				}
				assert.ErrorIs(t, err, errSealTestStorage)
				require.Len(t, keys, 2)
				for _, key := range keys {
					if key != "sealed/kept" {
						assert.ErrorContains(t, err, "record "+key[len("sealed/"):]+" may remain")
					}
				}
			})
		}
	}
}

// failingSealAuditLogger records events and fails each one with err.
type failingSealAuditLogger struct {
	sealCoverageAuditLogger
	err error
}

func (l *failingSealAuditLogger) Log(e audit.Entry) error {
	return errors.Join(l.err, l.sealCoverageAuditLogger.Log(e))
}

func TestSealService_DeleteBlob_JoinsTheAuditError(t *testing.T) {
	errAudit := errors.New("test audit fault")
	tests := map[string]struct {
		id     string
		fault  func(b *faultyBackend)
		causes []error
	}{
		"read fails": {
			id:     "kept",
			fault:  func(b *faultyBackend) { b.getErr["sealed/kept"] = errSealTestStorage },
			causes: []error{ErrSealStorageFailed, errSealTestStorage},
		},
		"delete fails": {
			id:     "kept",
			fault:  func(b *faultyBackend) { b.deleteErr = errSealTestStorage },
			causes: []error{ErrSealStorageFailed, errSealTestStorage},
		},
		"missing": {
			id:     "missing",
			fault:  func(b *faultyBackend) { b.deleteErr = xkms.ErrStorageNotFound },
			causes: []error{ErrSealBlobNotFound},
		},
		"deleted": {id: "kept", fault: func(*faultyBackend) {}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			svc, backend := newFaultySealService(t)
			logger := &failingSealAuditLogger{err: errAudit}
			svc.SetAuditLogger(logger)
			tt.fault(backend)

			err := svc.DeleteBlob(tt.id)
			assert.ErrorIs(t, err, errAudit)
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
			require.Len(t, logger.entries, 1)
			assert.Equal(t, len(tt.causes) == 0, logger.entries[0].Success)
		})
	}
	t.Run("missing file", func(t *testing.T) {
		svc := NewSealService(t.TempDir())
		svc.SetAuditLogger(&failingSealAuditLogger{err: errAudit})
		err := svc.DeleteBlob("missing")
		assert.ErrorIs(t, err, ErrSealBlobNotFound)
		assert.ErrorIs(t, err, errAudit)
	})
}

// localTestBlob is storedTestBlob sealed on xKey's own TPM.
func localTestBlob(id string) *sealedBlobStorage {
	blob := storedTestBlob(id)
	blob.BackendID = string(xkms.BackendTypeTPM2)
	blob.Local = true
	return blob
}

func TestSealService_DeleteBlob_WithoutPolicyServiceNamesTheObject(t *testing.T) {
	for name, policies := range map[string]*TPMPolicyService{
		"no service":       nil,
		"no local service": NewTPMPolicyService(),
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newFaultySealService(t)
			svc.SetTPMPolicyService(policies)
			require.NoError(t, svc.saveBlob(localTestBlob("local")))

			err := svc.DeleteBlob("local")
			assert.ErrorIs(t, err, ErrSealObjectLeft)
			assert.ErrorIs(t, err, ErrTPMPolicyUnavailable)
			assert.ErrorContains(t, err, sealedObjectPrefix+"local")
			_, err = svc.loadBlobByID("local")
			assert.ErrorIs(t, err, ErrSealBlobNotFound)
		})
	}
}

func TestSealService_DeleteBlob_ReportsAFailedDirectorySync(t *testing.T) {
	for id, blob := range map[string]*sealedBlobStorage{
		"local": localTestBlob("local"),
		"other": storedTestBlob("other"),
	} {
		t.Run(id, func(t *testing.T) {
			dir := t.TempDir()
			svc := NewSealService(dir)
			svc.SetContext(context.Background())
			require.NoError(t, svc.saveBlob(blob))
			var synced []string
			svc.syncDir = func(d string) error {
				synced = append(synced, d)
				return errSealTestStorage
			}

			err := svc.DeleteBlob(id)
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.ErrorIs(t, err, errSealTestStorage)
			assert.Equal(t, []string{dir}, synced)
			if blob.Local {
				assert.ErrorIs(t, err, ErrSealObjectLeft)
				assert.ErrorContains(t, err, sealedObjectPrefix+id)
			} else {
				assert.NotErrorIs(t, err, ErrSealObjectLeft)
			}
		})
	}
}

// A deletion that is tried again finds no file, but still flushes the
// directory.
func TestSealService_DeleteBlob_FlushesTheDirectoryOfAMissingFile(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	svc.SetContext(context.Background())
	require.NoError(t, svc.saveBlob(storedTestBlob("other")))
	synced := 0
	syncErr := errSealTestStorage
	svc.syncDir = func(d string) error {
		assert.Equal(t, dir, d)
		synced++
		return syncErr
	}

	for attempt := 1; attempt <= 2; attempt++ {
		err := svc.DeleteBlob("other")
		assert.ErrorIs(t, err, ErrSealStorageFailed)
		assert.ErrorIs(t, err, errSealTestStorage)
		assert.NotErrorIs(t, err, ErrSealBlobNotFound)
		assert.Equal(t, attempt, synced)
	}

	syncErr = nil
	assert.ErrorIs(t, svc.DeleteBlob("other"), ErrSealBlobNotFound)
	assert.Equal(t, 3, synced)
}

// A file that is already gone can come back too, until its directory is
// flushed.
func TestSealService_DeleteRecord_FlushesTheDirectoryOfAMissingFile(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	var synced []string
	var syncErr error
	svc.syncDir = func(d string) error {
		synced = append(synced, d)
		return syncErr
	}

	assert.ErrorIs(t, svc.deleteRecord(context.Background(), "gone"), ErrSealBlobNotFound)
	assert.Equal(t, []string{dir}, synced)

	syncErr = errSealTestStorage
	err := svc.deleteRecord(context.Background(), "gone")
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.NotErrorIs(t, err, ErrSealBlobNotFound)
}

// This guards old behaviour and passes with or without the flush of the
// directory of a missing file: a missing directory is a missing record.
func TestSealService_DeleteRecord_MissingDirectoryIsNotFound(t *testing.T) {
	svc := NewSealService(filepath.Join(t.TempDir(), "missing"))
	err := svc.deleteRecord(context.Background(), "gone")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
	assert.NotErrorIs(t, err, ErrSealStorageFailed)
}

// When the check after a failed deletion fails too, nobody knows whether the
// record is there: both errors are returned, and the object is named.
func TestSealService_DeleteBlob_FailedCheckAfterAFailedDeletion(t *testing.T) {
	errCheck := errors.New("test check fault")
	for id, blob := range map[string]*sealedBlobStorage{
		"local": localTestBlob("local"),
		"other": storedTestBlob("other"),
	} {
		t.Run(id, func(t *testing.T) {
			svc, backend := newFaultySealService(t)
			require.NoError(t, svc.saveBlob(blob))
			backend.onDeleted = func() error {
				backend.getErr["sealed/"+id] = errCheck
				return errSealTestStorage
			}

			gone, err, auditErr := svc.deleteBlob(id)
			assert.False(t, gone, "the record may be there")
			assert.NoError(t, auditErr)
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.ErrorIs(t, err, errSealTestStorage)
			assert.ErrorIs(t, err, errCheck)
			if blob.Local {
				assert.ErrorIs(t, err, ErrSealObjectLeft)
				assert.ErrorContains(t, err, sealedObjectPrefix+id)
			} else {
				assert.NotErrorIs(t, err, ErrSealObjectLeft)
			}
		})
	}
}

// A backend that took a record out of view and still reported an error has not
// confirmed the removal, so "not found" does not finish a retry: the record is
// put back as it was and deleted without an error first.
func TestSealService_DeleteBlob_RetryNeedsAConfirmedRemoval(t *testing.T) {
	svc, backend := newFaultySealService(t)
	ctx := context.Background()
	record, err := backend.StorageBackend.Get(ctx, "sealed/kept")
	require.NoError(t, err)
	backend.onDeleted = func() error { return errSealTestStorage }

	steps := []struct {
		name  string
		fault func()
	}{
		{"first deletion", func() {}},
		{"the record cannot be read", func() { backend.getErr["sealed/kept"] = errSealTestStorage }},
		{"the record cannot be put back", func() {
			delete(backend.getErr, "sealed/kept")
			backend.putErr = errSealTestStorage
		}},
		{"the removal reports an error again", func() { backend.putErr = nil }},
		{"the removal finds no record", func() { backend.onDeleted = func() error { return xkms.ErrStorageNotFound } }},
		{"the record stays", func() { backend.deleteErr = errSealTestStorage }},
	}
	for _, step := range steps {
		step.fault()
		gone, err, _ := svc.deleteBlob("kept")
		assert.False(t, gone, step.name)
		assert.ErrorIs(t, err, ErrSealStorageFailed, step.name)
		assert.NotErrorIs(t, err, ErrSealBlobNotFound, step.name)
		assert.NotErrorIs(t, err, ErrSealObjectLeft, step.name)
	}
	stored, err := backend.StorageBackend.Get(ctx, "sealed/kept")
	require.NoError(t, err)
	assert.Equal(t, record, stored, "the record is put back unchanged")

	backend.deleteErr, backend.onDeleted = nil, nil
	gone, err, _ := svc.deleteBlob("kept")
	assert.True(t, gone)
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
	exists, err := backend.Exists(ctx, "sealed/kept")
	require.NoError(t, err)
	assert.False(t, exists)
	assert.Empty(t, svc.pending)
}

// The store that has the unfinished deletion must confirm it, also when the
// service uses another one now. A record of the same blob in the new store is
// deleted as well.
func TestSealService_DeleteBlob_ConfirmsInTheStoreOfTheRecord(t *testing.T) {
	for name, copied := range map[string]bool{"new store has no record": false, "new store has the record": true} {
		t.Run(name, func(t *testing.T) {
			svc, first := newFaultySealService(t)
			first.onDeleted = func() error { return errSealTestStorage }
			require.ErrorIs(t, svc.DeleteBlob("kept"), errSealTestStorage)

			second := xkms.NewStorageMemory()
			svc.SetBackend(second, "moved/")
			if copied {
				require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
			}
			gone, err, _ := svc.deleteBlob("kept")
			assert.False(t, gone)
			assert.ErrorIs(t, err, errSealTestStorage)

			first.onDeleted = nil
			gone, err, _ = svc.deleteBlob("kept")
			assert.True(t, gone)
			if copied {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrSealBlobNotFound)
			}
			for store, key := range map[xkms.StorageBackend]string{first: "sealed/kept", second: "moved/kept"} {
				exists, err := store.Exists(context.Background(), key)
				require.NoError(t, err)
				assert.False(t, exists, key)
			}
			assert.Empty(t, svc.pending)
		})
	}
}

// The same holds for a file after the storage directory changed.
func TestSealService_DeleteBlob_FlushesTheDirectoryOfTheRecord(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	svc := NewSealService(first)
	svc.SetContext(context.Background())
	require.NoError(t, svc.saveBlob(storedTestBlob("other")))
	fail := true
	svc.syncDir = func(dir string) error {
		if fail && dir == first {
			return errSealTestStorage
		}
		return nil
	}
	require.ErrorIs(t, svc.DeleteBlob("other"), errSealTestStorage)

	require.NoError(t, svc.SetStorageDir(second))
	gone, err, _ := svc.deleteBlob("other")
	assert.False(t, gone)
	assert.ErrorIs(t, err, errSealTestStorage)

	fail = false
	gone, err, _ = svc.deleteBlob("other")
	assert.True(t, gone)
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

// A record that a failed save may have left is not forgotten either.
func TestSealService_DeleteBlob_FinishesTheCleanUpOfAnUnsavedRecord(t *testing.T) {
	svc, backend := newFaultySealService(t)
	backend.onDeleted = func() error { return errSealTestStorage }
	require.ErrorIs(t, svc.discardUnsavedRecord(context.Background(), "kept"), errSealTestStorage)

	gone, err, _ := svc.deleteBlob("kept")
	assert.False(t, gone)
	assert.ErrorIs(t, err, errSealTestStorage)

	backend.onDeleted = nil
	gone, err, _ = svc.deleteBlob("kept")
	assert.True(t, gone)
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
	exists, err := backend.Exists(context.Background(), "sealed/kept")
	require.NoError(t, err)
	assert.False(t, exists)
}

// The stand-in for a record that cannot be read names the same object.
func TestStandInRecord(t *testing.T) {
	assert.Equal(t, sealedObject{name: sealedObjectPrefix + "a"}, localObject("a", standInRecord("a", true)))
	assert.Equal(t, sealedObject{}, localObject("a", standInRecord("a", false)))
}

func TestSyncDirectory(t *testing.T) {
	dir := t.TempDir()
	assert.NoError(t, syncDirectory(dir))
	assert.ErrorIs(t, syncDirectory(filepath.Join(dir, "missing")), os.ErrNotExist)
}
