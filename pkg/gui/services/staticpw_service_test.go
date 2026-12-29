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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestPasswordStore opens a static password store over backend through a
// go-qrdb DAO factory.
func newTestPasswordStore(t *testing.T, backend xkms.StorageBackend) *staticpw.DAOStore {
	t.Helper()
	store, err := staticpw.NewBackendStore(backend)
	require.NoError(t, err)
	return store
}

// newTestStaticPWService creates a StaticPasswordService backed by an in-memory
// storage backend for testing.
func newTestStaticPWService(t *testing.T) (*StaticPasswordService, staticpw.Store) {
	t.Helper()
	backend := xkms.NewStorageMemory()
	store := newTestPasswordStore(t, backend)
	svc := NewStaticPasswordService(store)
	svc.SetContext(context.Background())
	return svc, store
}

func TestNewStaticPasswordService(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	assert.NotNil(t, svc)
}

func TestStaticPasswordService_SetContext(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())
}

// --- ListPasswords ---

func TestStaticPasswordService_ListPasswords(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add two passwords.
	_, err := svc.AddPassword(AddPasswordParams{Name: "BetaPass", Password: "secret1", Notes: "first note"})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{Name: "AlphaPass", Password: "secret2", Notes: "second note"})
	require.NoError(t, err)

	entries, err := svc.ListPasswords()
	require.NoError(t, err)
	require.Len(t, entries, 2)

	// The store returns sorted by name; AlphaPass should come first.
	assert.Equal(t, "AlphaPass", entries[0].Name)
	assert.Equal(t, "BetaPass", entries[1].Name)
}

func TestStaticPasswordService_ListPasswords_Empty(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	entries, err := svc.ListPasswords()
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestStaticPasswordService_ListPasswords_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.ListPasswords()
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrStaticPWStoreNotSet))
}

// --- AddPassword duplicate-name guard ---

func TestStaticPasswordService_AddPassword_Duplicate(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{Name: "UniqueEntry", Password: "pass1"})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{Name: "UniqueEntry", Password: "pass2"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordExists))
}

// --- GetPassword ---

func TestStaticPasswordService_GetPassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{Name: "LookupTest", Password: "pw123", Notes: "some notes"})
	require.NoError(t, err)

	// Get by ID.
	entry, err := svc.GetPassword(added.ID)
	require.NoError(t, err)
	assert.Equal(t, added.ID, entry.ID)
	assert.Equal(t, "LookupTest", entry.Name)
	assert.Equal(t, "pw123", entry.Password)
	assert.Equal(t, "some notes", entry.Notes)

	// Get by name.
	entry, err = svc.GetPassword("LookupTest")
	require.NoError(t, err)
	assert.Equal(t, added.ID, entry.ID)
}

func TestStaticPasswordService_GetPassword_NotFound(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.GetPassword("nonexistent")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordNotFound))
}

func TestStaticPasswordService_GetPassword_EmptyID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.GetPassword("")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrStaticPWInvalidID))
}

func TestStaticPasswordService_GetPassword_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.GetPassword("some-id")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrStaticPWStoreNotSet))
}

// --- UpdatePassword not-found guard ---

func TestStaticPasswordService_UpdatePassword_NotFound(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	err := svc.UpdatePassword(UpdatePasswordParams{ID: "nonexistent-id", Name: "Name", Password: "pw"}, "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordNotFound))
}

// --- DeletePassword ---

func TestStaticPasswordService_DeletePassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{Name: "ToDelete", Password: "delPW", Notes: ""})
	require.NoError(t, err)

	err = svc.DeletePassword(added.ID, added.UpdatedAt)
	require.NoError(t, err)

	// Verify it is gone.
	_, err = svc.GetPassword(added.ID)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordNotFound))
}

func TestStaticPasswordService_DeletePassword_ByName(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{Name: "DeleteByName", Password: "pw", Notes: ""})
	require.NoError(t, err)

	err = svc.DeletePassword("DeleteByName", "")
	require.NoError(t, err)

	_, err = svc.GetPassword("DeleteByName")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordNotFound))
}

func TestStaticPasswordService_DeletePassword_EmptyID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	err := svc.DeletePassword("", "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrStaticPWInvalidID))
}

func TestStaticPasswordService_DeletePassword_NotFound(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	err := svc.DeletePassword("nonexistent", "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrPasswordNotFound))
}

func TestStaticPasswordService_DeletePassword_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.DeletePassword("some-id", "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrStaticPWStoreNotSet))
}

// --- GeneratePassword ---

func TestStaticPasswordService_GeneratePassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	pw, err := svc.GeneratePassword(16, "alphanumeric")
	require.NoError(t, err)
	assert.Len(t, pw, 16)
}

func TestStaticPasswordService_GeneratePassword_DefaultLength(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	pw, err := svc.GeneratePassword(0, "")
	require.NoError(t, err)
	assert.Len(t, pw, staticpw.DefaultLength)
}

func TestStaticPasswordService_GeneratePassword_InvalidLength(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Too short.
	_, err := svc.GeneratePassword(3, "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrInvalidLength))

	// Too long.
	_, err = svc.GeneratePassword(200, "")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, staticpw.ErrInvalidLength))
}

func TestStaticPasswordService_GeneratePassword_NilStore(t *testing.T) {
	// GeneratePassword is a pure crypto function that does not require a store.
	svc := NewStaticPasswordService(nil)
	pw, err := svc.GeneratePassword(16, "")
	require.NoError(t, err)
	assert.Len(t, pw, 16)
}

func TestStaticPasswordService_GeneratePassword_AllCharset(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	pw, err := svc.GeneratePassword(32, "all")
	require.NoError(t, err)
	assert.Len(t, pw, 32)
}

// --- AddPassword ---

func TestStaticPasswordService_AddPassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	expires := time.Now().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:       "GitHub",
		Title:      "GitHub Enterprise",
		Username:   "user@example.com",
		Password:   "secret123",
		URL:        "https://github.com",
		Notes:      "Enterprise account",
		FolderPath: "Work",
		ExpiresAt:  expires,
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	// IDs are deterministic xxhash-based hex strings derived from name+folder.
	expectedID := staticpw.GenerateID("GitHub", "Work")
	assert.Equal(t, expectedID, entry.ID)
	assert.Equal(t, "GitHub", entry.Name)
	assert.Equal(t, "GitHub Enterprise", entry.Title)
	assert.Equal(t, "user@example.com", entry.Username)
	assert.Equal(t, "secret123", entry.Password)
	assert.Equal(t, "https://github.com", entry.URL)
	assert.Equal(t, "Enterprise account", entry.Notes)
	assert.Equal(t, "Work", entry.FolderPath)
	assert.NotEmpty(t, entry.ExpiresAt)
	assert.False(t, entry.IsExpired)
	assert.Greater(t, entry.DaysUntilExpiry, 0)
}

func TestStaticPasswordService_AddPassword_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.AddPassword(AddPasswordParams{
		Name:     "Test",
		Password: "pw",
	})
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

func TestStaticPasswordService_AddPassword_EmptyName(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	_, err := svc.AddPassword(AddPasswordParams{
		Password: "pw",
	})
	assert.ErrorIs(t, err, ErrStaticPWInvalidName)
}

func TestStaticPasswordService_AddPassword_InvalidExpiresAt(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	_, err := svc.AddPassword(AddPasswordParams{
		Name:      "Test",
		Password:  "pw",
		ExpiresAt: "not-a-date",
	})
	assert.ErrorIs(t, err, ErrStaticPWInvalidExpiresAt)
}

func TestStaticPasswordService_AddPassword_NoExpiry(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	entry, err := svc.AddPassword(AddPasswordParams{
		Name:     "NoExpiry",
		Password: "pw",
	})
	require.NoError(t, err)
	assert.Empty(t, entry.ExpiresAt)
	assert.False(t, entry.IsExpired)
	assert.Equal(t, -1, entry.DaysUntilExpiry)
}

func TestStaticPasswordService_AddPassword_ExpiredEntry(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Set expiry in the past.
	pastExpiry := time.Now().Add(-1 * time.Hour).Format(time.RFC3339)
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:      "Expired",
		Password:  "pw",
		ExpiresAt: pastExpiry,
	})
	require.NoError(t, err)
	assert.True(t, entry.IsExpired)
	assert.Equal(t, 0, entry.DaysUntilExpiry)
}

// --- UpdatePassword ---

func TestStaticPasswordService_UpdatePassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Original",
		Password: "pw1",
	})
	require.NoError(t, err)

	expires := time.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:         added.ID,
		Name:       "Updated",
		Title:      "Updated Title",
		Username:   "newuser",
		Password:   "newpw",
		URL:        "https://example.com",
		Notes:      "updated notes",
		FolderPath: "",
		ExpiresAt:  expires,
	}, added.UpdatedAt)
	require.NoError(t, err)

	// Name changed, so the store regenerated the ID. Look up by new name.
	got, err := svc.GetPassword("Updated")
	require.NoError(t, err)
	assert.Equal(t, "Updated", got.Name)
	assert.Equal(t, "Updated Title", got.Title)
	assert.Equal(t, "newuser", got.Username)
	assert.Equal(t, "newpw", got.Password)
	assert.Equal(t, "https://example.com", got.URL)
	assert.Equal(t, "updated notes", got.Notes)
	assert.NotEmpty(t, got.ExpiresAt)
}

func TestStaticPasswordService_UpdatePassword_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.UpdatePassword(UpdatePasswordParams{
		ID:       "id",
		Name:     "Test",
		Password: "pw",
	}, "")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

func TestStaticPasswordService_UpdatePassword_EmptyID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.UpdatePassword(UpdatePasswordParams{
		Name:     "Test",
		Password: "pw",
	}, "")
	assert.ErrorIs(t, err, ErrStaticPWInvalidID)
}

func TestStaticPasswordService_UpdatePassword_InvalidExpiresAt(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Test",
		Password: "pw",
	})
	require.NoError(t, err)

	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:        added.ID,
		Name:      "Test",
		Password:  "pw",
		ExpiresAt: "bad-date",
	}, added.UpdatedAt)
	assert.ErrorIs(t, err, ErrStaticPWInvalidExpiresAt)
}

func TestStaticPasswordService_UpdatePassword_ClearsExpiry(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	expires := time.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	added, err := svc.AddPassword(AddPasswordParams{
		Name:      "WithExpiry",
		Password:  "pw",
		ExpiresAt: expires,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, added.ExpiresAt)

	// Update without expiry to clear it.
	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:       added.ID,
		Name:     "WithExpiry",
		Password: "pw",
	}, added.UpdatedAt)
	require.NoError(t, err)

	got, err := svc.GetPassword(added.ID)
	require.NoError(t, err)
	assert.Empty(t, got.ExpiresAt)
	assert.Equal(t, -1, got.DaysUntilExpiry)
}

// --- ListFolders ---

func TestStaticPasswordService_ListFolders(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "Entry1", Password: "pw1", FolderPath: "Work",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "Entry2", Password: "pw2", FolderPath: "Work/Email",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "Entry3", Password: "pw3", FolderPath: "Personal",
	})
	require.NoError(t, err)

	folders, err := svc.ListFolders()
	require.NoError(t, err)
	assert.Equal(t, []string{"Personal", "Work", "Work/Email"}, folders)
}

func TestStaticPasswordService_ListFolders_Empty(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	folders, err := svc.ListFolders()
	require.NoError(t, err)
	assert.Empty(t, folders)
}

func TestStaticPasswordService_ListFolders_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.ListFolders()
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// --- CreateFolder ---

func TestStaticPasswordService_CreateFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	require.NoError(t, svc.CreateFolder("Work/Archive"))

	folders, err := svc.ListFolders()
	require.NoError(t, err)
	assert.Contains(t, folders, "Work/Archive")
}

func TestStaticPasswordService_CreateFolder_EmptyPath(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.CreateFolder("")
	assert.ErrorIs(t, err, ErrStaticPWInvalidFolderPath)
}

func TestStaticPasswordService_CreateFolder_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.CreateFolder("Work")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// --- ListPasswordsByFolder ---

func TestStaticPasswordService_ListPasswordsByFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "WorkItem", Password: "pw1", FolderPath: "Work",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "RootItem", Password: "pw2",
	})
	require.NoError(t, err)

	// List Work folder.
	entries, err := svc.ListPasswordsByFolder("Work")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "WorkItem", entries[0].Name)
}

func TestStaticPasswordService_ListPasswordsByFolder_Root(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "RootItem", Password: "pw1",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "FolderItem", Password: "pw2", FolderPath: "Work",
	})
	require.NoError(t, err)

	// ListByFolder("") returns ALL entries (root includes everything).
	entries, err := svc.ListPasswordsByFolder("")
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

func TestStaticPasswordService_ListPasswordsByFolder_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.ListPasswordsByFolder("Work")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// --- MovePassword ---

func TestStaticPasswordService_MovePassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{
		Name: "GitHub", Password: "secret",
	})
	require.NoError(t, err)

	err = svc.MovePassword(added.ID, "Work", added.UpdatedAt)
	require.NoError(t, err)

	// Moving regenerates the ID. Look up by name to find the moved entry.
	expectedID := staticpw.GenerateID("GitHub", "Work")
	got, err := svc.GetPassword("GitHub")
	require.NoError(t, err)
	assert.Equal(t, expectedID, got.ID)
	assert.Equal(t, "Work", got.FolderPath)

	// Exact new ID lookup should also work.
	gotByID, err := svc.GetPassword(expectedID)
	require.NoError(t, err)
	assert.Equal(t, "Work", gotByID.FolderPath)
}

func TestStaticPasswordService_MovePassword_EmptyID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.MovePassword("", "Work", "")
	assert.ErrorIs(t, err, ErrStaticPWInvalidID)
}

func TestStaticPasswordService_MovePassword_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.MovePassword("id", "Work", "")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// --- RenameFolder ---

func TestStaticPasswordService_RenameFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "Entry1", Password: "pw1", FolderPath: "OldName",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "Entry2", Password: "pw2", FolderPath: "OldName/Sub",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "Unaffected", Password: "pw3", FolderPath: "Other",
	})
	require.NoError(t, err)

	err = svc.RenameFolder("OldName", "NewName")
	require.NoError(t, err)

	// ListPasswordsByFolder is recursive: "NewName" includes "NewName" and
	// "NewName/Sub", so both renamed entries appear.
	entries, err := svc.ListPasswordsByFolder("NewName")
	require.NoError(t, err)
	require.Len(t, entries, 2)

	entries, err = svc.ListPasswordsByFolder("NewName/Sub")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "Entry2", entries[0].Name)

	// Old folder should be empty.
	entries, err = svc.ListPasswordsByFolder("OldName")
	require.NoError(t, err)
	assert.Empty(t, entries)

	// Unaffected entry should remain.
	entries, err = svc.ListPasswordsByFolder("Other")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "Unaffected", entries[0].Name)
}

func TestStaticPasswordService_RenameFolder_EmptyPath(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.RenameFolder("", "NewName")
	assert.ErrorIs(t, err, ErrStaticPWInvalidFolderPath)
}

func TestStaticPasswordService_RenameFolder_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.RenameFolder("Old", "New")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// --- DeleteFolder ---

func TestStaticPasswordService_DeleteFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "ToDelete1", Password: "pw1", FolderPath: "Trash",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "ToDelete2", Password: "pw2", FolderPath: "Trash/Sub",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name: "Keep", Password: "pw3", FolderPath: "Safe",
	})
	require.NoError(t, err)

	err = svc.DeleteFolder("Trash")
	require.NoError(t, err)

	// Trash entries should be gone.
	entries, err := svc.ListPasswordsByFolder("Trash")
	require.NoError(t, err)
	assert.Empty(t, entries)

	entries, err = svc.ListPasswordsByFolder("Trash/Sub")
	require.NoError(t, err)
	assert.Empty(t, entries)

	// Safe entry should remain.
	entries, err = svc.ListPasswordsByFolder("Safe")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "Keep", entries[0].Name)
}

func TestStaticPasswordService_DeleteFolder_EmptyPath(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.DeleteFolder("")
	assert.ErrorIs(t, err, ErrStaticPWInvalidFolderPath)
}

func TestStaticPasswordService_DeleteFolder_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.DeleteFolder("Folder")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

func TestStaticPasswordService_DeleteFolder_NonexistentFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Deleting a folder that doesn't exist should succeed (no entries to delete).
	err := svc.DeleteFolder("NonExistent")
	require.NoError(t, err)
}

// --- RenameFolder and DeleteFolder keep every entry ---

// Guarded storage writes, as failingBackend names them.
const (
	opCreate = "create"
	opUpdate = "update"
	opDelete = "delete"
)

var errTestStorage = errors.New("storage write failed")

// failingBackend is a storage backend whose writes of one kind fail: those
// with a number from failFrom up to and including failTo, counted from 1.
type failingBackend struct {
	xkms.StorageBackend
	op               string
	failFrom, failTo int
	calls            int
}

// failOn makes the calls first to last of op fail, counted from now on.
func (b *failingBackend) failOn(op string, first, last int) {
	b.op, b.failFrom, b.failTo, b.calls = op, first, last, 0
}

func (b *failingBackend) check(op string) error {
	if op != b.op {
		return nil
	}
	b.calls++
	if b.calls >= b.failFrom && b.calls <= b.failTo {
		return errTestStorage
	}
	return nil
}

func (b *failingBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if err := b.check(opCreate); err != nil {
		return false, err
	}
	return b.StorageBackend.PutIfAbsent(ctx, key, value)
}

func (b *failingBackend) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	if err := b.check(opUpdate); err != nil {
		return false, nil, err
	}
	return b.StorageBackend.(interface {
		CompareAndSwap(context.Context, string, []byte, []byte) (bool, []byte, error)
	}).CompareAndSwap(ctx, key, expected, next)
}

func (b *failingBackend) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if err := b.check(opDelete); err != nil {
		return false, err
	}
	return b.StorageBackend.(interface {
		CompareAndDelete(context.Context, string, []byte) (bool, error)
	}).CompareAndDelete(ctx, key, expected)
}

// newFailingBackendStore returns a real store over a failingBackend that does
// not fail yet.
func newFailingBackendStore(t *testing.T) (*failingBackend, staticpw.Store) {
	t.Helper()
	backend := &failingBackend{StorageBackend: xkms.NewStorageMemory()}
	return backend, newTestPasswordStore(t, backend)
}

// failingCreateFolderStore is a real store whose CreateFolder fails.
type failingCreateFolderStore struct {
	staticpw.Store
	err error
}

func (s *failingCreateFolderStore) CreateFolder(string) error { return s.err }

// failingRemoveFolderStore is a real store whose RemoveFolder fails for one
// folder.
type failingRemoveFolderStore struct {
	staticpw.Store
	folder string
	err    error
}

func (s *failingRemoveFolderStore) RemoveFolder(path string) error {
	if path == s.folder {
		return s.err
	}
	return s.Store.RemoveFolder(path)
}

// failingListFoldersStore is a real store whose ListFolders fails.
type failingListFoldersStore struct {
	staticpw.Store
	err error
}

func (s *failingListFoldersStore) ListFolders() ([]string, error) { return nil, s.err }

// addTestEntries adds one entry per "folder/name" key, with the value as its
// secret.
func addTestEntries(t *testing.T, store staticpw.Store, secrets map[string]string) {
	t.Helper()
	for path, secret := range secrets {
		cut := strings.LastIndex(path, "/")
		require.NoError(t, store.Add(&staticpw.StaticPassword{
			Name: path[cut+1:], FolderPath: path[:max(cut, 0)], Password: secret,
		}))
	}
}

// storedSecrets returns the secret of every entry in store by "folder/name".
func storedSecrets(t *testing.T, store staticpw.Store) map[string]string {
	t.Helper()
	all, err := store.List()
	require.NoError(t, err)
	secrets := make(map[string]string, len(all))
	for _, pw := range all {
		secrets[pw.FolderPath+"/"+pw.Name] = pw.Password
	}
	require.Len(t, secrets, len(all))
	return secrets
}

// requireStoreUnchanged runs change and requires the store's entries and
// folders to be the same before and after.
func requireStoreUnchanged(t *testing.T, store staticpw.Store, change func()) {
	t.Helper()
	entriesBefore, err := store.List()
	require.NoError(t, err)
	foldersBefore, err := store.ListFolders()
	require.NoError(t, err)

	change()

	entriesAfter, err := store.List()
	require.NoError(t, err)
	foldersAfter, err := store.ListFolders()
	require.NoError(t, err)
	require.ElementsMatch(t, entriesBefore, entriesAfter)
	require.Equal(t, foldersBefore, foldersAfter)
}

func TestStaticPasswordService_RenameFolder_FailedMoveKeepsEveryEntry(t *testing.T) {
	// A move creates the new record and then deletes the old one.
	for _, op := range []string{opCreate, opDelete} {
		t.Run(op, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			addTestEntries(t, store, map[string]string{
				"Old/a": "secret-a", "Old/b": "secret-b", "Old/Sub/c": "secret-c",
			})
			require.NoError(t, store.CreateFolder("Old/Empty"))

			backend.failOn(op, 2, 2)
			require.ErrorIs(t, NewStaticPasswordService(store).RenameFolder("Old", "New"), errTestStorage)

			// The entry that had moved is back, and storedSecrets fails when an
			// entry has a second copy.
			require.Equal(t, map[string]string{
				"Old/a": "secret-a", "Old/b": "secret-b", "Old/Sub/c": "secret-c",
			}, storedSecrets(t, store))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, []string{"Old", "Old/Empty", "Old/Sub"}, folders)

			require.NoError(t, NewStaticPasswordService(store).RenameFolder("Old", "New"))
			require.Equal(t, map[string]string{
				"New/a": "secret-a", "New/b": "secret-b", "New/Sub/c": "secret-c",
			}, storedSecrets(t, store))
			folders, err = store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, []string{"New", "New/Empty", "New/Sub"}, folders)
		})
	}
}

// TestStaticPasswordService_RenameFolder_FailedRenameCanBeRepeated fails one
// step of a rename. The failed rename is taken back, so a new service, which
// knows nothing of the failure, can repeat it.
func TestStaticPasswordService_RenameFolder_FailedRenameCanBeRepeated(t *testing.T) {
	renames := []struct {
		name, oldPath, newPath string
		before, after          map[string]string
		marker, movedMarker    string
	}{
		{
			name: "into own subfolder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			after:  map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
			marker: "A/Empty", movedMarker: "A/B/Empty",
		},
		{
			name: "into own parent", oldPath: "A/B", newPath: "A",
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
			after:  map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			marker: "A/B/Empty", movedMarker: "A/Empty",
		},
		{
			name: "to another folder", oldPath: "Old", newPath: "New",
			before: map[string]string{"Old/x": "secret-x", "Old/Sub/y": "secret-y"},
			after:  map[string]string{"New/x": "secret-x", "New/Sub/y": "secret-y"},
			marker: "Old/Empty", movedMarker: "New/Empty",
		},
	}
	// The two entries move first, then the marker.
	steps := []struct {
		name, op string
		call     int
	}{
		{"second entry not created", opCreate, 2},
		{"second entry not deleted", opDelete, 2},
		{"marker not created", opCreate, 3},
		{"marker not deleted", opDelete, 3},
	}
	for _, rename := range renames {
		for _, step := range steps {
			t.Run(rename.name+"/"+step.name, func(t *testing.T) {
				backend, store := newFailingBackendStore(t)
				addTestEntries(t, store, rename.before)
				require.NoError(t, store.CreateFolder(rename.marker))
				foldersBefore, err := store.ListFolders()
				require.NoError(t, err)

				backend.failOn(step.op, step.call, step.call)
				err = NewStaticPasswordService(store).RenameFolder(rename.oldPath, rename.newPath)
				require.ErrorIs(t, err, errTestStorage)
				require.Equal(t, rename.before, storedSecrets(t, store))
				folders, err := store.ListFolders()
				require.NoError(t, err)
				require.Equal(t, foldersBefore, folders)

				require.NoError(t, NewStaticPasswordService(store).RenameFolder(rename.oldPath, rename.newPath))
				require.Equal(t, rename.after, storedSecrets(t, store))
				folders, err = store.ListFolders()
				require.NoError(t, err)
				require.Contains(t, folders, rename.movedMarker)
				require.NotContains(t, folders, rename.marker)
			})
		}
	}
}

// TestStaticPasswordService_RenameFolder_FailedSpellingIsTakenBack fails one
// step of a rename that changes only the letter case of the folder. The entries
// are stored in place then, before the marker is created and the old one deleted.
func TestStaticPasswordService_RenameFolder_FailedSpellingIsTakenBack(t *testing.T) {
	tests := []struct {
		name, op string
		call     int
	}{
		{"second entry not stored", opUpdate, 2},
		{"marker not created", opCreate, 1},
		{"marker not deleted", opDelete, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			before := map[string]string{"work/x": "secret-x", "work/Sub/y": "secret-y"}
			addTestEntries(t, store, before)
			require.NoError(t, store.CreateFolder("work/Empty"))

			backend.failOn(tt.op, tt.call, tt.call)
			require.ErrorIs(t, NewStaticPasswordService(store).RenameFolder("work", "Work"), errTestStorage)
			require.Equal(t, before, storedSecrets(t, store))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, []string{"work", "work/Empty", "work/Sub"}, folders)
		})
	}
}

// TestStaticPasswordService_RenameFolder_LateSpellingUndo changes the entry whose
// folder has a new spelling while the failed rename waits to be taken back.
func TestStaticPasswordService_RenameFolder_LateSpellingUndo(t *testing.T) {
	id := staticpw.GenerateID("x", "work")
	tests := []struct {
		name   string
		change func(t *testing.T, svc *StaticPasswordService, store staticpw.Store)
		want   map[string]string
	}{
		{
			name: "edited",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, editLoaded(svc, "x", "secret-new"))
			},
			want: map[string]string{"work/x": "secret-new", "work/y": "secret-y"},
		},
		{
			name: "deleted",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.DeletePassword(id, loadedAt(svc, id)))
			},
			want: map[string]string{"work/y": "secret-y"},
		},
		{
			name: "replaced",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.DeletePassword(id, loadedAt(svc, id)))
				_, err := svc.AddPassword(AddPasswordParams{Name: "x", Password: "secret-other", FolderPath: "Work"})
				require.NoError(t, err)
			},
			want: map[string]string{"Work/x": "secret-other", "work/y": "secret-y"},
		},
		{
			name: "folder changed",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.UpdatePassword(UpdatePasswordParams{
					ID: id, Name: "x", Password: "secret-x", FolderPath: "WORK",
				}, loadedAt(svc, id)))
			},
			want: map[string]string{"WORK/x": "secret-x", "work/y": "secret-y"},
		},
		{
			name: "made read-only",
			change: func(t *testing.T, _ *StaticPasswordService, store staticpw.Store) {
				pw, err := store.Get(id)
				require.NoError(t, err)
				pw.ReadOnly = true
				require.NoError(t, store.Update(pw))
			},
			want: map[string]string{"Work/x": "secret-x", "work/y": "secret-y"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			failing := &failingGetStore{Store: store}
			svc := NewStaticPasswordService(failing)
			addTestEntries(t, store, map[string]string{"work/x": "secret-x", "work/y": "secret-y"})
			backend.failOn(opUpdate, 2, 1000)
			require.ErrorIs(t, svc.RenameFolder("work", "Work"), errTestStorage)
			require.Equal(t, map[string]string{"Work/x": "secret-x", "work/y": "secret-y"}, storedSecrets(t, store))
			backend.failOn("", 0, 0)
			tt.change(t, svc, store)

			// The step stays when the undo cannot read the entry.
			failing.id = id
			require.ErrorIs(t, svc.RenameFolder("None", "Other"), errTestStorage)

			// Any rename takes the failed one back first.
			require.NoError(t, svc.RenameFolder("None", "Other"))
			require.Equal(t, tt.want, storedSecrets(t, store))
		})
	}
}

// TestStaticPasswordService_RenameFolder_RepeatAfterStorageOutage makes the
// storage refuse every create from the second one on, so the failed rename
// cannot be taken back until the storage works again.
func TestStaticPasswordService_RenameFolder_RepeatAfterStorageOutage(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"})
	half := map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"}

	backend.failOn(opCreate, 2, 1000)
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	require.Equal(t, half, storedSecrets(t, store))
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	require.Equal(t, half, storedSecrets(t, store))

	backend.failOn("", 0, 0)
	require.NoError(t, svc.RenameFolder("A", "A/B"))
	require.Equal(t, map[string]string{
		"A/B/x": "secret-x", "A/B/B/y": "secret-y",
	}, storedSecrets(t, store))
}

// TestStaticPasswordService_RenameFolder_MovesOnlyStoredMarkers deletes the
// entries after the rename: only a folder with a marker is still listed then.
func TestStaticPasswordService_RenameFolder_MovesOnlyStoredMarkers(t *testing.T) {
	tests := []struct{ name, oldPath, newPath string }{
		{"new name", "work", "Home"},
		{"case only", "work", "Work"},
		{"into own subfolder", "work", "work/deep"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, map[string]string{
				"work/a": "secret-a", "work/sub/b": "secret-b", "work/marked/c": "secret-c",
			})
			require.NoError(t, store.CreateFolder("work/marked"))
			require.NoError(t, store.CreateFolder("work/empty"))

			require.NoError(t, svc.RenameFolder(tt.oldPath, tt.newPath))

			require.Equal(t, map[string]string{
				tt.newPath + "/a": "secret-a", tt.newPath + "/sub/b": "secret-b",
				tt.newPath + "/marked/c": "secret-c",
			}, storedSecrets(t, store))
			all, err := store.List()
			require.NoError(t, err)
			for _, pw := range all {
				require.NoError(t, store.Delete(pw.ID))
			}
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, []string{tt.newPath + "/empty", tt.newPath + "/marked"}, folders)
		})
	}
}

func TestStaticPasswordService_FolderWithReadOnlyEntryIsRefused(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Old/a": "secret-a", "Old/z": "secret-z"})
	require.NoError(t, store.Add(&staticpw.StaticPassword{
		Name: "locked", FolderPath: "Old/Sub", Password: "secret-locked", ReadOnly: true,
	}))
	require.NoError(t, store.CreateFolder("Old/Empty"))

	requireStoreUnchanged(t, store, func() {
		require.ErrorIs(t, svc.RenameFolder("Old", "New"), ErrStaticPWReadOnly)
	})
	requireStoreUnchanged(t, store, func() {
		require.ErrorIs(t, svc.DeleteFolder("Old"), ErrStaticPWReadOnly)
	})
}

func TestStaticPasswordService_DeleteFolder_RemovesEmptySubfolders(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Work/a": "secret-a"})
	for _, folder := range []string{"Work", "Work/Empty", "Work/Empty/Deep"} {
		require.NoError(t, store.CreateFolder(folder))
	}

	require.NoError(t, svc.DeleteFolder("Work"))

	require.Empty(t, storedSecrets(t, store))
	folders, err := svc.ListFolders()
	require.NoError(t, err)
	require.Empty(t, folders)
}

func TestStaticPasswordService_DeleteFolder_KeepsFolderWithSamePrefix(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Work/a": "secret-a", "Workshop/b": "secret-b"})
	for _, folder := range []string{"Work/Empty", "Workshop", "Workshop/Empty"} {
		require.NoError(t, store.CreateFolder(folder))
	}

	require.NoError(t, svc.DeleteFolder("Work"))

	require.Equal(t, map[string]string{"Workshop/b": "secret-b"}, storedSecrets(t, store))
	// Without its entry, Workshop is listed only when it still has its marker.
	require.NoError(t, store.Delete(staticpw.GenerateID("b", "Workshop")))
	folders, err := svc.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"Workshop", "Workshop/Empty"}, folders)
}

func TestStaticPasswordService_DeleteFolder_FailedMarkerDoesNotStopTheOthers(t *testing.T) {
	store := newTestPasswordStore(t, xkms.NewStorageMemory())
	addTestEntries(t, store, map[string]string{"Work/a": "secret-a"})
	for _, folder := range []string{"Work", "Work/A", "Work/B", "Work/C"} {
		require.NoError(t, store.CreateFolder(folder))
	}
	svc := NewStaticPasswordService(&failingRemoveFolderStore{
		Store: store, folder: "Work/B", err: errTestStorage,
	})

	require.ErrorIs(t, svc.DeleteFolder("Work"), errTestStorage)

	folders, err := store.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"Work/B"}, folders)

	// Repeating the delete removes the marker that is left.
	require.NoError(t, NewStaticPasswordService(store).DeleteFolder("Work"))
	folders, err = store.ListFolders()
	require.NoError(t, err)
	require.Empty(t, folders)
}

func TestStaticPasswordService_DeleteFolder_ReturnsListFoldersError(t *testing.T) {
	store := newTestPasswordStore(t, xkms.NewStorageMemory())
	addTestEntries(t, store, map[string]string{"Work/a": "secret-a", "Work/Sub/b": "secret-b"})
	require.NoError(t, store.CreateFolder("Work"))
	require.NoError(t, store.CreateFolder("Work/Empty"))
	svc := NewStaticPasswordService(&failingListFoldersStore{Store: store, err: errTestStorage})

	requireStoreUnchanged(t, store, func() {
		require.ErrorIs(t, svc.DeleteFolder("Work"), errTestStorage)
	})
}

// TestStaticPasswordService_DeleteFolder_SubfolderWithoutMarker is a guard: it
// passes also when the folders are listed after the deletes. A folder that is
// listed only because of its entry is gone with that entry, without an error.
func TestStaticPasswordService_DeleteFolder_SubfolderWithoutMarker(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Work/Sub/a": "secret-a"})

	require.NoError(t, svc.DeleteFolder("Work"))

	require.Empty(t, storedSecrets(t, store))
	folders, err := store.ListFolders()
	require.NoError(t, err)
	require.Empty(t, folders)
}

func TestStaticPasswordService_RenameFolder_RefusedBeforeAnyChange(t *testing.T) {
	tests := []struct {
		name    string
		newPath string
		wantErr error
	}{
		{"destination holds the name", "New", xkms.ErrStaticPasswordExists},
		{"destination holds the name in another case", "nEW", xkms.ErrStaticPasswordExists},
		{"empty new path", "", ErrStaticPWInvalidFolderPath},
		{"same path", "Old", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, map[string]string{
				"Old/a": "secret-a", "Old/b": "secret-b", "New/B": "secret-other",
			})
			requireStoreUnchanged(t, store, func() {
				require.ErrorIs(t, svc.RenameFolder("Old", tt.newPath), tt.wantErr)
			})
		})
	}
}

func TestStaticPasswordService_RenameFolder_MovesEmptySubfolder(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Old/a": "secret-a"})
	for _, folder := range []string{"Old", "Old/Empty", "Older"} {
		require.NoError(t, store.CreateFolder(folder))
	}

	require.NoError(t, svc.RenameFolder("Old", "New"))

	folders, err := svc.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"New", "New/Empty", "Older"}, folders)
}

func TestStaticPasswordService_RenameFolder_CaseOnly(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"work/a": "secret-a", "work/sub/b": "secret-b"})

	require.NoError(t, svc.RenameFolder("work", "Work"))

	require.Equal(t, map[string]string{
		"Work/a": "secret-a", "Work/sub/b": "secret-b",
	}, storedSecrets(t, store))
	folders, err := svc.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"Work", "Work/sub"}, folders)
}

// changeAfterListStore is a real store that runs change once, right after the
// first List has read the entries.
type changeAfterListStore struct {
	staticpw.Store
	change func()
}

func (s *changeAfterListStore) List() ([]*staticpw.StaticPassword, error) {
	all, err := s.Store.List()
	if change := s.change; change != nil {
		s.change = nil
		change()
	}
	return all, err
}

func TestStaticPasswordService_RenameFolder_CaseOnlyKeepsLaterChange(t *testing.T) {
	id := staticpw.GenerateID("a", "work")
	tests := []struct {
		name    string
		change  func(t *testing.T, store staticpw.Store)
		wantErr error
		want    map[string]string
	}{
		{
			name: "new secret",
			change: func(t *testing.T, store staticpw.Store) {
				pw, err := store.Get(id)
				require.NoError(t, err)
				pw.Password = "secret-new"
				require.NoError(t, store.Update(pw))
			},
			want: map[string]string{"Work/a": "secret-new"},
		},
		{
			name: "deleted",
			change: func(t *testing.T, store staticpw.Store) {
				require.NoError(t, store.Delete(id))
			},
			wantErr: staticpw.ErrPasswordNotFound,
			want:    map[string]string{},
		},
		{
			// The store's Get also finds an entry by its name.
			name: "deleted, another entry is named like its ID",
			change: func(t *testing.T, store staticpw.Store) {
				require.NoError(t, store.Delete(id))
				addTestEntries(t, store, map[string]string{"other/" + id: "secret-other"})
			},
			wantErr: staticpw.ErrPasswordNotFound,
			want:    map[string]string{"other/" + id: "secret-other"},
		},
		{
			name: "became read-only",
			change: func(t *testing.T, store staticpw.Store) {
				pw, err := store.Get(id)
				require.NoError(t, err)
				pw.ReadOnly = true
				require.NoError(t, store.Update(pw))
			},
			wantErr: staticpw.ErrPasswordReadOnly,
			want:    map[string]string{"work/a": "secret-a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, map[string]string{"work/a": "secret-a"})
			hooked := &changeAfterListStore{Store: store, change: func() { tt.change(t, store) }}
			svc.SetStore(hooked)

			require.ErrorIs(t, svc.RenameFolder("work", "Work"), tt.wantErr)

			require.Nil(t, hooked.change)
			require.Equal(t, tt.want, storedSecrets(t, store))
		})
	}
}

func TestStaticPasswordService_RenameFolder_IntoOwnSubfolder(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"})

	require.NoError(t, svc.RenameFolder("A", "A/B"))

	require.Equal(t, map[string]string{
		"A/B/x": "secret-x", "A/B/B/y": "secret-y",
	}, storedSecrets(t, store))
	folders, err := svc.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"A", "A/B", "A/B/B"}, folders)
}

// TestStaticPasswordService_RenameFolder_IntoOwnSubfolderWithMarker is a guard:
// it passes also without the changes made to RenameFolder together with it. The
// marker of A itself stays at A. This is a known limit of the store's folder
// listing, which does not tell a marker from a folder that is listed because of
// an entry in or beneath it. Neither the entry nor the marker may be lost.
func TestStaticPasswordService_RenameFolder_IntoOwnSubfolderWithMarker(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x"})
	require.NoError(t, store.CreateFolder("A"))

	require.NoError(t, svc.RenameFolder("A", "A/B"))

	require.Equal(t, map[string]string{"A/B/x": "secret-x"}, storedSecrets(t, store))
	// Without the entry, only a folder with a marker is still listed.
	require.NoError(t, store.Delete(staticpw.GenerateID("x", "A/B")))
	folders, err := store.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"A"}, folders)
}

func TestStaticPasswordService_RenameFolder_FailedMarkerKeepsEmptyFolder(t *testing.T) {
	_, store := newTestStaticPWService(t)
	require.NoError(t, store.CreateFolder("Old/Empty"))

	markerErr := errors.New("write failed")
	failing := NewStaticPasswordService(&failingCreateFolderStore{Store: store, err: markerErr})
	requireStoreUnchanged(t, store, func() {
		require.ErrorIs(t, failing.RenameFolder("Old", "New"), markerErr)
	})
}

// loadedAt returns the UpdatedAt of the entry with the ID, as a dialog loads it.
// Without the entry it returns "", which no change of an entry accepts.
func loadedAt(svc *StaticPasswordService, id string) string {
	entry, err := svc.GetPassword(id)
	if err != nil {
		return ""
	}
	return entry.UpdatedAt
}

// editLoaded loads the entry with the name and changes its password. It loads
// the entry again when a rename changed it between the two calls.
func editLoaded(svc *StaticPasswordService, name, password string) error {
	for {
		loaded, err := svc.GetPassword(name)
		if err == nil {
			err = svc.UpdatePassword(UpdatePasswordParams{
				ID: loaded.ID, Name: name, Password: password, FolderPath: loaded.FolderPath,
			}, loaded.UpdatedAt)
		}
		if !errors.Is(err, staticpw.ErrPasswordNotFound) && !errors.Is(err, errStaticPWEntryEdited) {
			return err
		}
	}
}

// TestStaticPasswordService_ChangesWaitForRename starts each change while a
// rename is reading the entries: it may not finish before the rename does.
func TestStaticPasswordService_ChangesWaitForRename(t *testing.T) {
	id := staticpw.GenerateID("other", "")
	dir := t.TempDir()
	csvFile := filepath.Join(dir, "import.csv")
	require.NoError(t, os.WriteFile(csvFile,
		[]byte("\"Title\",\"Username\",\"Password\"\n\"new\",\"user\",\"secret\"\n"), 0o600))
	backupFile := filepath.Join(dir, "backup.json")
	require.NoError(t, os.WriteFile(backupFile, []byte(`[{"name":"new","password":"secret"}]`), 0o600))

	changes := map[string]func(svc *StaticPasswordService) error{
		"AddPassword": func(svc *StaticPasswordService) error {
			_, err := svc.AddPassword(AddPasswordParams{Name: "new", Password: "secret"})
			return err
		},
		"UpdatePassword": func(svc *StaticPasswordService) error {
			return svc.UpdatePassword(UpdatePasswordParams{ID: id, Name: "other", Password: "secret-new"}, loadedAt(svc, id))
		},
		"DeletePassword":      func(svc *StaticPasswordService) error { return svc.DeletePassword(id, loadedAt(svc, id)) },
		"DeletePasswordForce": func(svc *StaticPasswordService) error { return svc.DeletePasswordForce(id, loadedAt(svc, id)) },
		"MovePassword":        func(svc *StaticPasswordService) error { return svc.MovePassword(id, "Moved", loadedAt(svc, id)) },
		"CreateFolder":        func(svc *StaticPasswordService) error { return svc.CreateFolder("Created") },
		"DeleteFolder":        func(svc *StaticPasswordService) error { return svc.DeleteFolder("Gone") },
		"RestorePasswords": func(svc *StaticPasswordService) error {
			_, err := svc.RestorePasswords(backupFile, false, "", "")
			return err
		},
		"ImportPasswords": func(svc *StaticPasswordService) error {
			_, err := svc.ImportPasswords(ImportParams{FilePath: csvFile})
			return err
		},
		"SaveCredential": func(svc *StaticPasswordService) error {
			autoFill, _ := newTestAutoFillService(t)
			autoFill.passwordSvc = svc
			_, err := autoFill.SaveCredential("new.example", "user", "secret", "new")
			return err
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, map[string]string{"other": "secret-other", "Old/a": "secret-a"})
			done := make(chan error, 1)
			overlapped := false
			svc.SetStore(&changeAfterListStore{Store: store, change: func() {
				go func() { done <- change(svc) }()
				select {
				case err := <-done:
					overlapped = true
					done <- err
				case <-time.After(200 * time.Millisecond):
				}
			}})

			require.NoError(t, svc.RenameFolder("Old", "New"))
			require.NoError(t, <-done)
			require.False(t, overlapped, "the change ran during the rename")
			require.Equal(t, "secret-a", storedSecrets(t, store)["New/a"])
		})
	}
}

// TestRestorePasswords_SameNameDifferentFolder restores a name that is in two
// folders. An entry is a duplicate only when its name and its folder both exist,
// and neither is case-sensitive.
func TestRestorePasswords_SameNameDifferentFolder(t *testing.T) {
	backupFile := filepath.Join(t.TempDir(), "backup.json")
	require.NoError(t, os.WriteFile(backupFile, []byte(`[
		{"name":"mail","folder_path":"Work","password":"backup-work"},
		{"name":"mail","folder_path":"Home","password":"backup-home"},
		{"name":"mail","password":"backup-root"},
		{"name":"Bank","folder_path":"home","password":"backup-bank"}
	]`), 0o600))
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"Work/mail": "kept-work", "Home/bank": "kept-bank"})

	imported, err := svc.RestorePasswords(backupFile, false, "", "")
	require.NoError(t, err)
	assert.Equal(t, 2, imported)
	want := map[string]string{
		"Work/mail": "kept-work", "Home/bank": "kept-bank", "Home/mail": "backup-home", "/mail": "backup-root",
	}
	assert.Equal(t, want, storedSecrets(t, store))

	imported, err = svc.RestorePasswords(backupFile, false, "", "")
	require.NoError(t, err)
	assert.Zero(t, imported)
	assert.Equal(t, want, storedSecrets(t, store))
}

// TestRestorePasswords_NamesRefusedEntries restores a backup of which the store
// refuses two entries, one for its content and one for a failed write.
func TestRestorePasswords_NamesRefusedEntries(t *testing.T) {
	backupFile := filepath.Join(t.TempDir(), "backup.json")
	require.NoError(t, os.WriteFile(backupFile, []byte(`[
		{"name":"empty","folder_path":"Work","username":"user-empty"},
		{"name":"failed","password":"secret-failed","notes":"note-failed"},
		{"name":"first","folder_path":"Work","password":"secret-first"},
		{"name":"second","password":"secret-second"}
	]`), 0o600))
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	backend.failOn(opCreate, 1, 1)

	imported, err := svc.RestorePasswords(backupFile, false, "", "")
	assert.Equal(t, 2, imported)
	assert.Equal(t, map[string]string{"Work/first": "secret-first", "/second": "secret-second"}, storedSecrets(t, store))
	require.ErrorIs(t, err, staticpw.ErrEmptyPassword)
	require.ErrorIs(t, err, errTestStorage)
	assert.ErrorContains(t, err, "restored 2, could not restore 2")
	assert.ErrorContains(t, err, `"Work/empty"`)
	assert.ErrorContains(t, err, `"failed"`)
	for _, absent := range []string{"first", "second", "secret-", "user-", "note-"} {
		assert.NotContains(t, err.Error(), absent)
	}
}

// changeBeforeUpdateStore is a real store that runs change once, right before
// the first Update writes.
type changeBeforeUpdateStore struct {
	staticpw.Store
	change func()
}

func (s *changeBeforeUpdateStore) Update(pw *staticpw.StaticPassword) error {
	if change := s.change; change != nil {
		s.change = nil
		change()
	}
	return s.Store.Update(pw)
}

// TestStaticPasswordService_RenameFolder_KeepsEditMadeMeanwhile edits an entry
// after a case-only rename has read it and before it writes it back.
func TestStaticPasswordService_RenameFolder_KeepsEditMadeMeanwhile(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"work/a": "secret-a"})
	done := make(chan error, 1)
	svc.SetStore(&changeBeforeUpdateStore{Store: store, change: func() {
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			done <- editLoaded(svc, "a", "secret-new")
		}()
		select {
		case <-finished:
		case <-time.After(200 * time.Millisecond):
		}
	}})

	require.NoError(t, svc.RenameFolder("work", "Work"))
	require.NoError(t, <-done)
	require.Equal(t, map[string]string{"Work/a": "secret-new"}, storedSecrets(t, store))
}

// TestStaticPasswordService_ConcurrentRenamesAndEdits renames a folder again
// and again while its entries are edited and the browser saves new ones.
func TestStaticPasswordService_ConcurrentRenamesAndEdits(t *testing.T) {
	const editors, rounds = 4, 30
	svc, store := newTestStaticPWService(t)
	names := make([]string, editors)
	for i := range names {
		names[i] = fmt.Sprintf("entry-%d", i)
		addTestEntries(t, store, map[string]string{"work/" + names[i]: "start"})
	}

	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() {
			for round := range rounds {
				assert.NoError(t, editLoaded(svc, name, fmt.Sprintf("%s-%d", name, round)))
			}
		})
	}
	autoFill, _ := newTestAutoFillService(t)
	autoFill.passwordSvc = svc
	policy := xkms.DefaultAutoFillPolicy()
	policy.MaxFillsPerMinute = rounds + 1 // every save counts
	require.NoError(t, autoFill.SetPolicy(policy))
	wg.Go(func() {
		for round := range rounds {
			result, err := autoFill.SaveCredential(fmt.Sprintf("site-%02d.example", round), "user", "saved", "")
			if assert.NoError(t, err) {
				assert.True(t, result.Saved)
			}
		}
	})
	wg.Go(func() {
		for range rounds {
			for _, paths := range [][2]string{{"work", "Work"}, {"Work", "Home"}, {"Home", "work"}} {
				assert.NoError(t, svc.RenameFolder(paths[0], paths[1]))
			}
		}
	})
	wg.Wait()

	all, err := store.List()
	require.NoError(t, err)
	require.Len(t, all, editors+rounds)
	for i, pw := range all[:editors] { // sorted by name
		require.Equal(t, names[i], pw.Name)
		require.Equal(t, fmt.Sprintf("%s-%d", names[i], rounds-1), pw.Password)
	}
	for round, pw := range all[editors:] {
		require.Equal(t, fmt.Sprintf("site-%02d.example (user)", round), pw.Name)
		require.Equal(t, "saved", pw.Password)
	}
}

// TestStaticPasswordService_RenameFolder_LateUndoMovesOnlyItsEntry changes the
// moved entry while a failed rename waits to be taken back.
func TestStaticPasswordService_RenameFolder_LateUndoMovesOnlyItsEntry(t *testing.T) {
	movedID := staticpw.GenerateID("x", "A/B")
	tests := []struct {
		name   string
		change func(t *testing.T, svc *StaticPasswordService)
		want   map[string]string
	}{
		{
			name: "edited",
			change: func(t *testing.T, svc *StaticPasswordService) {
				require.NoError(t, svc.UpdatePassword(UpdatePasswordParams{
					ID: movedID, Name: "x", Password: "secret-new", FolderPath: "A/B",
				}, loadedAt(svc, movedID)))
			},
			want: map[string]string{"A/x": "secret-new", "A/B/y": "secret-y"},
		},
		{
			name: "replaced",
			change: func(t *testing.T, svc *StaticPasswordService) {
				require.NoError(t, svc.DeletePassword(movedID, loadedAt(svc, movedID)))
				_, err := svc.AddPassword(AddPasswordParams{Name: "x", Password: "secret-other", FolderPath: "A/B"})
				require.NoError(t, err)
			},
			want: map[string]string{"A/B/x": "secret-other", "A/B/y": "secret-y"},
		},
		{
			// The store's Get also finds an entry by its name.
			name: "deleted, another entry is named like its ID",
			change: func(t *testing.T, svc *StaticPasswordService) {
				require.NoError(t, svc.DeletePassword(movedID, loadedAt(svc, movedID)))
				_, err := svc.AddPassword(AddPasswordParams{Name: movedID, Password: "secret-other", FolderPath: "other"})
				require.NoError(t, err)
			},
			want: map[string]string{"other/" + movedID: "secret-other", "A/B/y": "secret-y"},
		},
		{
			name: "old place taken",
			change: func(t *testing.T, svc *StaticPasswordService) {
				_, err := svc.AddPassword(AddPasswordParams{Name: "x", Password: "secret-other", FolderPath: "A"})
				require.NoError(t, err)
			},
			want: map[string]string{"A/x": "secret-other", "A/B/x": "secret-x", "A/B/y": "secret-y"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			svc := NewStaticPasswordService(store)
			addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"})
			backend.failOn(opCreate, 2, 1000)
			require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
			require.Equal(t, map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"}, storedSecrets(t, store))
			backend.failOn("", 0, 0)

			tt.change(t, svc)

			// Any rename takes the failed one back first.
			require.NoError(t, svc.RenameFolder("None", "Other"))
			require.Equal(t, tt.want, storedSecrets(t, store))
		})
	}
}

// TestStaticPasswordService_RenameFolder_RepeatAfterFailedDeletes makes every
// delete fail, also the one with which the store cleans up a failed move, so
// that an entry is left at both paths.
func TestStaticPasswordService_RenameFolder_RepeatAfterFailedDeletes(t *testing.T) {
	tests := []struct {
		name, oldPath, newPath string
		before, after          map[string]string
	}{
		{
			name: "new name", oldPath: "Old", newPath: "New",
			before: map[string]string{"Old/a": "secret-a", "Old/b": "secret-b"},
			after:  map[string]string{"New/a": "secret-a", "New/b": "secret-b"},
		},
		{
			name: "into own subfolder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			after:  map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "into own parent", oldPath: "A/B", newPath: "A",
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
			after:  map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
		},
	}
	for _, tt := range tests {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/new service %v", tt.name, restart), func(t *testing.T) {
				backend, store := newFailingBackendStore(t)
				svc := NewStaticPasswordService(store)
				addTestEntries(t, store, tt.before)

				backend.failOn(opDelete, 1, 1000)
				require.ErrorIs(t, svc.RenameFolder(tt.oldPath, tt.newPath), errTestStorage)
				require.Len(t, storedSecrets(t, store), len(tt.before)+1, "one entry is at both paths")
				backend.failOn("", 0, 0)

				if restart {
					// Nothing proves to a new service that one is a copy.
					requireStoreUnchanged(t, store, func() {
						err := NewStaticPasswordService(store).RenameFolder(tt.oldPath, tt.newPath)
						require.ErrorIs(t, err, errStaticPWRenameInterrupted)
					})
					return
				}
				require.NoError(t, svc.RenameFolder(tt.oldPath, tt.newPath))
				require.Equal(t, tt.after, storedSecrets(t, store))
			})
		}
	}
}

// TestStaticPasswordService_RenameFolder_EditedCopyIsKept edits one of the two
// copies that failed deletes left: neither may replace the other any more.
func TestStaticPasswordService_RenameFolder_EditedCopyIsKept(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"Old/a": "secret-a"})
	backend.failOn(opDelete, 1, 1000)
	require.ErrorIs(t, svc.RenameFolder("Old", "New"), errTestStorage)
	backend.failOn("", 0, 0)
	require.NoError(t, svc.UpdatePassword(UpdatePasswordParams{
		ID: staticpw.GenerateID("a", "Old"), Name: "a", Password: "secret-new", FolderPath: "Old",
	}, loadedAt(svc, staticpw.GenerateID("a", "Old"))))

	require.ErrorIs(t, svc.RenameFolder("Old", "New"), staticpw.ErrPasswordExists)
	require.Equal(t, map[string]string{"Old/a": "secret-new", "New/a": "secret-a"}, storedSecrets(t, store))
}

// TestStaticPasswordService_RenameFolder_InterruptedRenameIsRefused lets the
// deletes fail from the second entry on and then starts a new service, which
// has no undo steps: the first entry has moved, the second is at both paths. A
// repeat cannot know that the first one is not an entry it has to move.
func TestStaticPasswordService_RenameFolder_InterruptedRenameIsRefused(t *testing.T) {
	tests := []struct {
		name, oldPath, newPath string
		before, half           map[string]string
	}{
		{
			name: "into own subfolder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y", "A/y": "secret-y"},
		},
		{
			name: "into own parent", oldPath: "A/B", newPath: "A",
			before: map[string]string{"A/B/B/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y", "A/y": "secret-y"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			svc := NewStaticPasswordService(store)
			addTestEntries(t, store, tt.before)
			backend.failOn(opDelete, 2, 1000)
			require.ErrorIs(t, svc.RenameFolder(tt.oldPath, tt.newPath), errTestStorage)
			require.Equal(t, tt.half, storedSecrets(t, store))
			backend.failOn("", 0, 0)

			requireStoreUnchanged(t, store, func() {
				err := NewStaticPasswordService(store).RenameFolder(tt.oldPath, tt.newPath)
				require.ErrorIs(t, err, errStaticPWRenameInterrupted)
				require.ErrorIs(t, err, staticpw.ErrPasswordExists)
				require.ErrorContains(t, err, fmt.Sprintf(
					"an earlier rename of folder %q to %q was interrupted: entry \"y\" exists twice, as %q and as %q",
					tt.oldPath, tt.newPath, tt.oldPath+"/y", tt.newPath+"/y"))
				require.ErrorContains(t, err, "compare them before you delete either")
			})

			// The first service still has its undo steps and can finish.
			require.NoError(t, svc.RenameFolder(tt.oldPath, tt.newPath))
			require.Len(t, storedSecrets(t, store), len(tt.before))
		})
	}
}

// sameTimeStore is a real store that reports the same times for every entry.
type sameTimeStore struct {
	staticpw.Store
}

func (s *sameTimeStore) List() ([]*staticpw.StaticPassword, error) {
	all, err := s.Store.List()
	for _, pw := range all {
		pw.CreatedAt, pw.UpdatedAt = time.Unix(1, 0), time.Unix(1, 0)
	}
	return all, err
}

func (s *sameTimeStore) Get(idOrName string) (*staticpw.StaticPassword, error) {
	pw, err := s.Store.Get(idOrName)
	if err == nil {
		pw.CreatedAt, pw.UpdatedAt = time.Unix(1, 0), time.Unix(1, 0)
	}
	return pw, err
}

// TestStaticPasswordService_RenameFolder_EqualEntriesStay has two entries that
// were added independently and differ only in the folder: that they are equal
// does not make one of them a copy that a rename may delete.
func TestStaticPasswordService_RenameFolder_EqualEntriesStay(t *testing.T) {
	for _, newPath := range []string{"New", "Old/New"} {
		t.Run(newPath, func(t *testing.T) {
			_, store := newTestStaticPWService(t)
			addTestEntries(t, store, map[string]string{"Old/a": "secret", newPath + "/a": "secret"})
			svc := NewStaticPasswordService(&sameTimeStore{Store: store})

			requireStoreUnchanged(t, store, func() {
				err := svc.RenameFolder("Old", newPath)
				require.ErrorIs(t, err, errStaticPWRenameInterrupted)
				require.ErrorContains(t, err, fmt.Sprintf("as %q and as %q", "Old/a", newPath+"/a"))
			})
		})
	}
}

// TestStaticPasswordService_RenameFolder_CopyThatMovesItself leaves x at A/C
// and, as a copy, at A/B/C. A rename of A to A/B first removes that copy, and
// then moves the one entry.
func TestStaticPasswordService_RenameFolder_CopyThatMovesItself(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"A/C/x": "secret-x"})
	backend.failOn(opDelete, 1, 1000)
	require.ErrorIs(t, svc.RenameFolder("A/C", "A/B/C"), errTestStorage)
	backend.failOn("", 0, 0)

	require.Equal(t, map[string]string{"A/C/x": "secret-x", "A/B/C/x": "secret-x"}, storedSecrets(t, store))
	require.NoError(t, svc.RenameFolder("A", "A/B"))
	require.Equal(t, map[string]string{"A/B/C/x": "secret-x"}, storedSecrets(t, store))
}

// TestStaticPasswordService_SetStore_ForgetsFailedRename changes to another
// store after a failed rename: what is known of the old one says nothing there.
func TestStaticPasswordService_SetStore_ForgetsFailedRename(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x"})
	backend.failOn(opDelete, 1, 1000)
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	require.NotEmpty(t, svc.renameUndo)
	require.NotEmpty(t, svc.movedEntries)
	require.NotEmpty(t, svc.ownCopies)
	svc.lastRename = finishedRename{oldPath: "A", newPath: "A/B"}

	svc.SetStore(newTestPasswordStore(t, xkms.NewStorageMemory()))
	require.Empty(t, svc.renameUndo)
	require.Empty(t, svc.movedEntries)
	require.Empty(t, svc.ownCopies)
	require.Empty(t, svc.lastRename)
}

// TestStaticPasswordService_RenameFolder_RetryMovesNothingTwice changes the
// entry that a failed rename of A to A/B has moved, and then repeats the rename.
func TestStaticPasswordService_RenameFolder_RetryMovesNothingTwice(t *testing.T) {
	movedID := staticpw.GenerateID("x", "A/B")
	tests := []struct {
		name    string
		change  func(t *testing.T, svc *StaticPasswordService, store staticpw.Store)
		want    map[string]string
		wantErr string
	}{
		{
			name: "renamed",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.UpdatePassword(UpdatePasswordParams{
					ID: movedID, Name: "z", Password: "secret-x", FolderPath: "A/B",
				}, loadedAt(svc, movedID)))
			},
			want: map[string]string{"A/B/z": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "moved to a subfolder",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.MovePassword(movedID, "A/B/C", loadedAt(svc, movedID)))
			},
			want: map[string]string{"A/B/C/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "moved to a subfolder that is renamed",
			change: func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) {
				require.NoError(t, svc.MovePassword(movedID, "A/B/C", loadedAt(svc, movedID)))
				require.NoError(t, svc.RenameFolder("A/B/C", "A/B/D"))
			},
			want: map[string]string{"A/B/D/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "renamed by another process",
			change: func(t *testing.T, _ *StaticPasswordService, store staticpw.Store) {
				pw, err := store.Get(movedID)
				require.NoError(t, err)
				pw.Name = "z"
				require.NoError(t, store.Update(pw))
			},
			want:    map[string]string{"A/B/z": "secret-x", "A/B/y": "secret-y"},
			wantErr: `entry "A/B/z" may have been moved already`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			svc := NewStaticPasswordService(store)
			addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"})
			backend.failOn(opCreate, 2, 1000)
			require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
			require.Equal(t, map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"}, storedSecrets(t, store))
			backend.failOn("", 0, 0)
			tt.change(t, svc, store)

			err := svc.RenameFolder("A", "A/B")
			if tt.wantErr == "" {
				require.NoError(t, err)
				require.Empty(t, svc.movedEntries)
			} else {
				require.ErrorIs(t, err, errStaticPWRenameInterrupted)
				require.ErrorContains(t, err, tt.wantErr)
			}
			require.Equal(t, tt.want, storedSecrets(t, store))
		})
	}
}

// TestStaticPasswordService_RenameFolder_RepeatAfterSuccess repeats a rename
// between a folder and its own subfolder that has succeeded, as a caller does
// that has lost the answer. Only what has not arrived yet may move.
func TestStaticPasswordService_RenameFolder_RepeatAfterSuccess(t *testing.T) {
	into := [2]string{"A", "A/B"}
	out := [2]string{"A/B", "A"}
	tests := []struct {
		name                  string
		paths                 [2]string
		before, after         map[string]string
		folders, foldersAfter []string
	}{
		{
			name: "into own subfolder", paths: into,
			before:       map[string]string{"A/x": "secret-x", "A/B/y": "secret-y", "A/B/B/z": "secret-z"},
			after:        map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y", "A/B/B/B/z": "secret-z"},
			folders:      []string{"A/Empty", "A/B/Empty"},
			foldersAfter: []string{"A/B/Empty", "A/B/B/Empty"},
		},
		{
			name: "into own parent", paths: out,
			before:       map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y", "A/B/B/B/z": "secret-z"},
			after:        map[string]string{"A/x": "secret-x", "A/B/y": "secret-y", "A/B/B/z": "secret-z"},
			folders:      []string{"A/B/Empty", "A/B/B/Empty"},
			foldersAfter: []string{"A/Empty", "A/B/Empty"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, tt.before)
			for _, folder := range tt.folders {
				require.NoError(t, store.CreateFolder(folder))
			}
			require.NoError(t, svc.RenameFolder(tt.paths[0], tt.paths[1]))
			require.Equal(t, tt.after, storedSecrets(t, store))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Subset(t, folders, tt.foldersAfter)

			for range 2 {
				requireStoreUnchanged(t, store, func() {
					require.NoError(t, svc.RenameFolder(tt.paths[0], tt.paths[1]))
				})
			}
		})
	}
}

// TestStaticPasswordService_RenameFolder_RepeatAfterChange changes something
// between two renames with the same nested paths: the second one moves what is
// not in the new folder.
func TestStaticPasswordService_RenameFolder_RepeatAfterChange(t *testing.T) {
	id := staticpw.GenerateID
	into := [2]string{"A", "A/B"}
	out := [2]string{"A/B", "A"}
	add := func(folder string) func(*StaticPasswordService) error {
		return func(svc *StaticPasswordService) error {
			_, err := svc.AddPassword(AddPasswordParams{Name: "n", Password: "secret-n", FolderPath: folder})
			return errors.Join(err, svc.CreateFolder(folder+"/New"))
		}
	}
	rename := func(paths [2]string) func(*StaticPasswordService) error {
		return func(svc *StaticPasswordService) error { return svc.RenameFolder(paths[0], paths[1]) }
	}
	move := func(from, to string) func(*StaticPasswordService) error {
		return func(svc *StaticPasswordService) error {
			return svc.MovePassword(id("x", from), to, loadedAt(svc, id("x", from)))
		}
	}
	tests := []struct {
		name          string
		paths         [2]string
		before        map[string]string
		change        func(svc *StaticPasswordService) error
		after         map[string]string
		foldersAfter  []string
		foldersAbsent []string
	}{
		{
			name: "new entry and folder outside the subfolder", paths: into,
			before: map[string]string{"A/x": "secret-x"}, change: add("A"),
			after:        map[string]string{"A/B/x": "secret-x", "A/B/n": "secret-n"},
			foldersAfter: []string{"A/B/New"}, foldersAbsent: []string{"A/New", "A/B/B"},
		},
		{
			// Nothing tells it from what has arrived there, so it stays.
			name: "new entry and folder in the new folder", paths: into,
			before: map[string]string{"A/x": "secret-x"}, change: add("A/B"),
			after:        map[string]string{"A/B/x": "secret-x", "A/B/n": "secret-n"},
			foldersAfter: []string{"A/B/New"}, foldersAbsent: []string{"A/B/B/New"},
		},
		{
			name: "new entry and folder in the subfolder", paths: out,
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"}, change: add("A/B"),
			after:        map[string]string{"A/x": "secret-x", "A/B/y": "secret-y", "A/n": "secret-n"},
			foldersAfter: []string{"A/New"}, foldersAbsent: []string{"A/B/New"},
		},
		{
			name: "entry put back, own subfolder", paths: into,
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"}, change: move("A/B", "A"),
			after: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "entry put back, own parent", paths: out,
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"}, change: move("A", "A/B/C"),
			after: map[string]string{"A/C/x": "secret-x", "A/B/y": "secret-y"},
		},
		{
			name: "renamed back, own subfolder", paths: into,
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"}, change: rename(out),
			after: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "renamed back, own parent", paths: out,
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"}, change: rename(into),
			after: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
		},
		{
			name: "another folder renamed, own parent", paths: out,
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"}, change: rename([2]string{"C", "D"}),
			after: map[string]string{"A/x": "secret-x", "A/y": "secret-y"},
		},
		{
			name: "folder deleted and used again", paths: into,
			before: map[string]string{"A/x": "secret-x"},
			change: func(svc *StaticPasswordService) error {
				return errors.Join(svc.DeleteFolder("A"), add("A/B")(svc))
			},
			after:        map[string]string{"A/B/B/n": "secret-n"},
			foldersAfter: []string{"A/B/B/New"}, foldersAbsent: []string{"A/B/New"},
		},
		{
			name: "marker created again", paths: out,
			before: map[string]string{"A/B/x": "secret-x"},
			change: func(svc *StaticPasswordService) error {
				// "A/B/Empty" is what the first rename made of "A/B/B/Empty".
				return errors.Join(svc.DeleteFolder("A/B/Empty"), svc.CreateFolder("A/B/Empty"))
			},
			after:        map[string]string{"A/x": "secret-x"},
			foldersAfter: []string{"A/Empty"}, foldersAbsent: []string{"A/B/Empty"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			addTestEntries(t, store, tt.before)
			require.NoError(t, store.CreateFolder("A/B/B/Empty"))
			require.NoError(t, svc.RenameFolder(tt.paths[0], tt.paths[1]))
			require.NoError(t, tt.change(svc))

			// The last repeat finds nothing to move, whatever moved before it.
			require.NoError(t, svc.RenameFolder(tt.paths[0], tt.paths[1]))
			requireStoreUnchanged(t, store, func() {
				require.NoError(t, svc.RenameFolder(tt.paths[0], tt.paths[1]))
			})
			require.Equal(t, tt.after, storedSecrets(t, store))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Subset(t, folders, tt.foldersAfter)
			for _, folder := range tt.foldersAbsent {
				require.NotContains(t, folders, folder)
			}
		})
	}
}

// TestStaticPasswordService_RenameFolder_RefusedRepeatChangesNothing repeats a
// rename that could not be taken back, after a change that makes the repeat
// impossible. It is refused before the first entry moves back.
func TestStaticPasswordService_RenameFolder_RefusedRepeatChangesNothing(t *testing.T) {
	edit := func(t *testing.T, store staticpw.Store, id string, change func(pw *staticpw.StaticPassword)) {
		pw, err := store.Get(id)
		require.NoError(t, err)
		change(pw)
		require.NoError(t, store.Update(pw))
	}
	id := staticpw.GenerateID
	tests := []struct {
		name   string
		paths  [2]string
		next   [2]string // the refused rename, paths if empty
		before map[string]string
		op     string // fails from call on
		call   int
		half   map[string]string
		change func(t *testing.T, store staticpw.Store)
		want   error
	}{
		{
			name: "moved entry renamed by another process", paths: [2]string{"A", "A/B"},
			before: map[string]string{"A/x": "secret-x", "A/y": "secret-y", "A/B/z": "secret-z"},
			op:     opCreate, call: 3,
			half: map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y", "A/B/z": "secret-z"},
			change: func(t *testing.T, store staticpw.Store) {
				edit(t, store, id("x", "A/B"), func(pw *staticpw.StaticPassword) { pw.Name = "w" })
			},
			want: errStaticPWRenameInterrupted,
		},
		{
			name: "copy edited", paths: [2]string{"Old", "New"},
			before: map[string]string{"Old/a": "secret-a", "Old/b": "secret-b"},
			op:     opDelete, call: 2,
			half: map[string]string{"New/a": "secret-a", "New/b": "secret-b", "Old/b": "secret-b"},
			change: func(t *testing.T, store staticpw.Store) {
				edit(t, store, id("b", "Old"), func(pw *staticpw.StaticPassword) { pw.Password = "secret-new" })
			},
			want: errStaticPWRenameInterrupted,
		},
		{
			name: "moved entry made read-only", paths: [2]string{"A", "A/B"},
			before: map[string]string{"A/x": "secret-x", "A/y": "secret-y", "A/B/z": "secret-z"},
			op:     opCreate, call: 3,
			half: map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y", "A/B/z": "secret-z"},
			change: func(t *testing.T, store staticpw.Store) {
				edit(t, store, id("x", "A/B"), func(pw *staticpw.StaticPassword) { pw.ReadOnly = true })
			},
			want: ErrStaticPWReadOnly,
		},
		{
			// It cannot move back, so it is still in the folder to rename.
			name: "read-only entry, another rename", paths: [2]string{"A", "A/B"}, next: [2]string{"A/B", "C"},
			before: map[string]string{"A/x": "secret-x", "A/y": "secret-y", "A/B/z": "secret-z"},
			op:     opCreate, call: 3,
			half: map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y", "A/B/z": "secret-z"},
			change: func(t *testing.T, store staticpw.Store) {
				edit(t, store, id("x", "A/B"), func(pw *staticpw.StaticPassword) { pw.ReadOnly = true })
			},
			want: ErrStaticPWReadOnly,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.next == [2]string{} {
				tt.next = tt.paths
			}
			backend, store := newFailingBackendStore(t)
			svc := NewStaticPasswordService(store)
			addTestEntries(t, store, tt.before)
			backend.failOn(tt.op, tt.call, 1000)
			require.ErrorIs(t, svc.RenameFolder(tt.paths[0], tt.paths[1]), errTestStorage)
			require.Equal(t, tt.half, storedSecrets(t, store))
			backend.failOn("", 0, 0)
			tt.change(t, store)

			for range 2 {
				requireStoreUnchanged(t, store, func() {
					require.ErrorIs(t, svc.RenameFolder(tt.next[0], tt.next[1]), tt.want)
				})
			}
		})
	}
}

// TestStaticPasswordService_RenameFolder_FailedRepeatAfterSuccess lets the
// repeat of a rename that has succeeded fail. The next one still leaves what has
// arrived, for which A/B/B/x would be in the way.
func TestStaticPasswordService_RenameFolder_FailedRepeatAfterSuccess(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x"})
	require.NoError(t, svc.RenameFolder("A", "A/B"))
	addTestEntries(t, store, map[string]string{"A/B/B/x": "secret-z", "A/n": "secret-n", "A/o": "secret-o"})
	backend.failOn(opCreate, 2, 1000)
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	require.Equal(t, map[string]string{
		"A/B/x": "secret-x", "A/B/B/x": "secret-z", "A/B/n": "secret-n", "A/o": "secret-o",
	}, storedSecrets(t, store))
	backend.failOn("", 0, 0)

	require.NoError(t, svc.RenameFolder("A", "A/B"))
	require.Equal(t, map[string]string{
		"A/B/x": "secret-x", "A/B/B/x": "secret-z", "A/B/n": "secret-n", "A/B/o": "secret-o",
	}, storedSecrets(t, store))
}

// unlistableStore is a real store whose List fails.
type unlistableStore struct {
	staticpw.Store
}

func (s *unlistableStore) List() ([]*staticpw.StaticPassword, error) { return nil, errTestStorage }

// TestStaticPasswordService_RenameFolder_RepeatWithoutListing repeats a rename
// that could not be taken back while the entries cannot be listed: without the
// check nothing is taken back.
func TestStaticPasswordService_RenameFolder_RepeatWithoutListing(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	svc := NewStaticPasswordService(store)
	addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/y": "secret-y"})
	backend.failOn(opCreate, 2, 1000)
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	backend.failOn("", 0, 0)

	svc.store = &unlistableStore{Store: store}
	requireStoreUnchanged(t, store, func() {
		require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	})
	svc.store = store
	require.NoError(t, svc.RenameFolder("A", "A/B"))
	require.Equal(t, map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"}, storedSecrets(t, store))
}

// failingListingStore is a real store of which one List or ListFolders call
// fails: the one that finds its counter at 1.
type failingListingStore struct {
	staticpw.Store
	list, listFolders int
}

func (s *failingListingStore) List() ([]*staticpw.StaticPassword, error) {
	s.list--
	if s.list == 0 {
		return nil, errTestStorage
	}
	return s.Store.List()
}

func (s *failingListingStore) ListFolders() ([]string, error) {
	s.listFolders--
	if s.listFolders == 0 {
		return nil, errTestStorage
	}
	return s.Store.ListFolders()
}

// TestStaticPasswordService_RenameFolder_FailedListing verifies that a rename
// that cannot list the entries or the folders, before or after the entries have
// moved, leaves everything in place and can be repeated.
func TestStaticPasswordService_RenameFolder_FailedListing(t *testing.T) {
	tests := []struct {
		name              string
		list, listFolders int
	}{
		{name: "entries before the moves", list: 1},
		{name: "folders before the moves", listFolders: 1},
		{name: "entries after the moves", list: 2},
		{name: "folders after the moves", listFolders: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, store := newFailingBackendStore(t)
			svc := NewStaticPasswordService(store)
			addTestEntries(t, store, map[string]string{"A/x": "secret-x", "A/sub/y": "secret-y"})
			require.NoError(t, store.CreateFolder("A/empty"))
			folders, err := store.ListFolders()
			require.NoError(t, err)

			svc.store = &failingListingStore{Store: store, list: tt.list, listFolders: tt.listFolders}
			require.ErrorIs(t, svc.RenameFolder("A", "B"), errTestStorage)
			require.Equal(t, map[string]string{"A/x": "secret-x", "A/sub/y": "secret-y"}, storedSecrets(t, store))
			after, err := store.ListFolders()
			require.NoError(t, err)
			require.ElementsMatch(t, folders, after)

			require.NoError(t, svc.RenameFolder("A", "B"))
			require.Equal(t, map[string]string{"B/x": "secret-x", "B/sub/y": "secret-y"}, storedSecrets(t, store))
			after, err = store.ListFolders()
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"B", "B/sub", "B/empty"}, after)
		})
	}
}

// presetTimeStore is a real store that reports one creation time for all entries
// with a name of its own.
type presetTimeStore struct {
	staticpw.Store
	createdAt map[string]time.Time // by name
}

func (s *presetTimeStore) List() ([]*staticpw.StaticPassword, error) {
	all, err := s.Store.List()
	for _, pw := range all {
		s.preset(pw)
	}
	return all, err
}

func (s *presetTimeStore) Get(idOrName string) (*staticpw.StaticPassword, error) {
	pw, err := s.Store.Get(idOrName)
	if err == nil {
		s.preset(pw)
	}
	return pw, err
}

func (s *presetTimeStore) preset(pw *staticpw.StaticPassword) {
	if createdAt, ok := s.createdAt[pw.Name]; ok {
		pw.CreatedAt = createdAt
	}
}

// TestStaticPasswordService_RenameFolder_RetryWithEqualCreationTimes repeats a
// failed rename when x, which had moved, and y have the same creation time. The
// record of x says nothing about y, unless the entry of the record is missing.
func TestStaticPasswordService_RenameFolder_RetryWithEqualCreationTimes(t *testing.T) {
	id := staticpw.GenerateID
	remove := func(del func(svc *StaticPasswordService) error) func(*testing.T, *StaticPasswordService, staticpw.Store) {
		return func(t *testing.T, svc *StaticPasswordService, _ staticpw.Store) { require.NoError(t, del(svc)) }
	}
	tests := []struct {
		name, oldPath, newPath string
		before, half, after    map[string]string
		change                 func(t *testing.T, svc *StaticPasswordService, store staticpw.Store)
		wantErr                error
	}{
		{
			name: "x in a subfolder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return svc.MovePassword(id("x", "A/B"), "A/B/C", loadedAt(svc, id("x", "A/B")))
			}),
			after: map[string]string{"A/B/C/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "x outside the folder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return svc.MovePassword(id("x", "A/B"), "Z", loadedAt(svc, id("x", "A/B")))
			}),
			after: map[string]string{"Z/x": "secret-x", "A/B/B/y": "secret-y"},
		},
		{
			name: "x put back into the old folder", oldPath: "A/B", newPath: "A",
			before: map[string]string{"A/B/x": "secret-x", "A/B/B/y": "secret-y"},
			half:   map[string]string{"A/x": "secret-x", "A/B/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return svc.MovePassword(id("x", "A"), "A/B/C", loadedAt(svc, id("x", "A")))
			}),
			after: map[string]string{"A/C/x": "secret-x", "A/B/y": "secret-y"},
		},
		{
			name: "x deleted", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return svc.DeletePassword(id("x", "A/B"), loadedAt(svc, id("x", "A/B")))
			}),
			after: map[string]string{"A/B/B/y": "secret-y"},
		},
		{
			name: "x deleted by force", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return svc.DeletePasswordForce(id("x", "A/B"), loadedAt(svc, id("x", "A/B")))
			}),
			after: map[string]string{"A/B/B/y": "secret-y"},
		},
		{
			name: "x deleted with its folder", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: remove(func(svc *StaticPasswordService) error {
				return errors.Join(
					svc.MovePassword(id("x", "A/B"), "Z", loadedAt(svc, id("x", "A/B"))), svc.DeleteFolder("Z"))
			}),
			after: map[string]string{"A/B/B/y": "secret-y"},
		},
		{
			name: "x deleted by another process", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: func(t *testing.T, _ *StaticPasswordService, store staticpw.Store) {
				require.NoError(t, store.Delete(id("x", "A/B")))
			},
			after:   map[string]string{"A/B/y": "secret-y"},
			wantErr: errStaticPWRenameInterrupted,
		},
		{
			name: "x replaced by another process", oldPath: "A", newPath: "A/B",
			before: map[string]string{"A/x": "secret-x", "A/B/y": "secret-y"},
			half:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			change: func(t *testing.T, _ *StaticPasswordService, store staticpw.Store) {
				store.(*presetTimeStore).createdAt["x"] = time.Unix(2, 0)
			},
			after:   map[string]string{"A/B/x": "secret-x", "A/B/y": "secret-y"},
			wantErr: errStaticPWRenameInterrupted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, base := newFailingBackendStore(t)
			addTestEntries(t, base, tt.before)
			store := &presetTimeStore{Store: base, createdAt: map[string]time.Time{
				"x": time.Unix(1, 0), "y": time.Unix(1, 0),
			}}
			svc := NewStaticPasswordService(store)
			backend.failOn(opCreate, 2, 1000)
			require.ErrorIs(t, svc.RenameFolder(tt.oldPath, tt.newPath), errTestStorage)
			require.Equal(t, tt.half, storedSecrets(t, store))
			backend.failOn("", 0, 0)
			tt.change(t, svc, store)

			require.ErrorIs(t, svc.RenameFolder(tt.oldPath, tt.newPath), tt.wantErr)
			require.Equal(t, tt.after, storedSecrets(t, store))
		})
	}
}

// failingGetStore is a real store whose Get fails once for one ID.
type failingGetStore struct {
	staticpw.Store
	id string
}

func (s *failingGetStore) Get(idOrName string) (*staticpw.StaticPassword, error) {
	if idOrName == s.id {
		s.id = ""
		return nil, errTestStorage
	}
	return s.Store.Get(idOrName)
}

// TestStaticPasswordService_RenameFolder_UndoKeepsStepAfterFailedLookup leaves
// an entry at both paths and lets the undo fail to read one of the two.
func TestStaticPasswordService_RenameFolder_UndoKeepsStepAfterFailedLookup(t *testing.T) {
	for _, folder := range []string{"A", "A/B"} {
		t.Run(folder, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			failing := &failingGetStore{Store: store}
			svc := NewStaticPasswordService(failing)
			addTestEntries(t, store, map[string]string{"A/x": "secret-x"})
			backend.failOn(opDelete, 1, 1000)
			require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
			backend.failOn("", 0, 0)
			both := map[string]string{"A/x": "secret-x", "A/B/x": "secret-x"}
			require.Equal(t, both, storedSecrets(t, store))

			failing.id = staticpw.GenerateID("x", folder)
			require.ErrorIs(t, svc.RenameFolder("None", "Other"), errTestStorage)
			require.Equal(t, both, storedSecrets(t, store))

			require.NoError(t, svc.RenameFolder("None", "Other"))
			require.Equal(t, map[string]string{"A/x": "secret-x"}, storedSecrets(t, store))
		})
	}
}

// TestStaticPasswordService_RenameFolder_UndoOfFailedMoveAfterFailedLookup lets
// the undo of a move that never happened fail to read the entry. The step has to
// stay, or a repeat would take the entry for one that has moved.
func TestStaticPasswordService_RenameFolder_UndoOfFailedMoveAfterFailedLookup(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	failing := &failingGetStore{Store: store, id: staticpw.GenerateID("y", "A/B")}
	svc := NewStaticPasswordService(failing)
	addTestEntries(t, store, map[string]string{"A/B/y": "secret-y"})
	backend.failOn(opCreate, 1, 1)
	require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
	require.Empty(t, failing.id, "the undo has read the entry")
	require.Len(t, svc.renameUndo, 1)

	require.NoError(t, svc.RenameFolder("A", "A/B"))
	require.Equal(t, map[string]string{"A/B/B/y": "secret-y"}, storedSecrets(t, store))
}

// TestStaticPasswordService_RenameFolder_LateUndoKeepsUserFolders creates and
// deletes empty folders while a failed rename waits to be taken back. The
// rename has stored both new markers and removed the old one of E1 only.
func TestStaticPasswordService_RenameFolder_LateUndoKeepsUserFolders(t *testing.T) {
	tests := []struct {
		name    string
		deleted string
		created []string
		want    []string
	}{
		{"no change", "", nil, []string{"A/E1", "A/E2"}},
		{"created again", "A/B/E1", []string{"A/B/E1"}, []string{"A/B/E1", "A/E2"}},
		{"parent deleted, created again", "A/B", []string{"A/B/E1"}, []string{"A/B/E1", "A/E2"}},
		{"created over the new marker", "", []string{"A/B/E1"}, []string{"A/B/E1", "A/E2"}},
		{"deleted", "A/B/E1", nil, []string{"A/E2"}},
		{"parent created", "", []string{"A"}, []string{"A", "A/E1", "A/E2"}},
		{"parent created with a similar name", "", []string{"A/B/E"}, []string{"A/B/E", "A/E1", "A/E2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			require.NoError(t, store.CreateFolder("A/E1"))
			require.NoError(t, store.CreateFolder("A/E2"))
			svc := NewStaticPasswordService(&failingRemoveFolderStore{
				Store: store, folder: "A/E2", err: errTestStorage,
			})
			// The third create is the first step of the undo.
			backend.failOn(opCreate, 3, 1000)
			require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
			backend.failOn("", 0, 0)
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, []string{"A/B/E1", "A/B/E2", "A/E2"}, folders)

			if tt.deleted != "" {
				require.NoError(t, svc.DeleteFolder(tt.deleted))
			}
			for _, folder := range tt.created {
				require.NoError(t, svc.CreateFolder(folder))
			}

			// Any rename takes the failed one back first.
			require.NoError(t, svc.RenameFolder("None", "Other"))
			folders, err = store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, tt.want, folders)
		})
	}
}

// TestStaticPasswordService_DeleteFolder_FailureKeepsUndoSteps lets the deletion
// of a folder fail while a failed rename waits to be taken back: only a marker
// that was removed is not brought back.
func TestStaticPasswordService_DeleteFolder_FailureKeepsUndoSteps(t *testing.T) {
	tests := []struct {
		name string
		fail func(backend *failingBackend, folders *failingRemoveFolderStore)
		want []string
	}{
		{
			name: "first removal",
			fail: func(backend *failingBackend, _ *failingRemoveFolderStore) { backend.failOn(opDelete, 1, 1) },
			want: []string{"A", "A/B", "A/E1", "A/E2"},
		},
		{
			name: "later removal",
			fail: func(_ *failingBackend, folders *failingRemoveFolderStore) { folders.folder = "A/B/E2" },
			want: []string{"A/E2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			require.NoError(t, store.CreateFolder("A/E1"))
			require.NoError(t, store.CreateFolder("A/E2"))
			failing := &failingRemoveFolderStore{Store: store, folder: "A/E2", err: errTestStorage}
			svc := NewStaticPasswordService(failing)
			// The third create is the first step of the undo.
			backend.failOn(opCreate, 3, 1000)
			require.ErrorIs(t, svc.RenameFolder("A", "A/B"), errTestStorage)
			backend.failOn("", 0, 0)
			failing.folder = ""
			addTestEntries(t, store, map[string]string{"A/B/x": "secret-x"})

			tt.fail(backend, failing)
			require.ErrorIs(t, svc.DeleteFolder("A/B"), errTestStorage)
			backend.failOn("", 0, 0)
			failing.folder = ""

			// Any rename takes the failed one back first.
			require.NoError(t, svc.RenameFolder("None", "Other"))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, tt.want, folders)
		})
	}
}

// TestStaticPasswordService_DeleteFolder_StopsUndoBelowIt deletes the folder in
// which a failed rename has removed the marker E1: the undo, which waits to
// store that marker again, must not bring the folder back.
func TestStaticPasswordService_DeleteFolder_StopsUndoBelowIt(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	require.NoError(t, store.CreateFolder("A/B/E1"))
	require.NoError(t, store.CreateFolder("A/B/E2"))
	failing := &failingRemoveFolderStore{Store: store, folder: "A/B/E2", err: errTestStorage}
	svc := NewStaticPasswordService(failing)
	// The third create is the first step of the undo.
	backend.failOn(opCreate, 3, 1000)
	require.ErrorIs(t, svc.RenameFolder("A/B", "A"), errTestStorage)
	backend.failOn("", 0, 0)
	failing.folder = ""

	require.NoError(t, svc.DeleteFolder("A/B"))

	// Any rename takes the failed one back first.
	require.NoError(t, svc.RenameFolder("None", "Other"))
	folders, err := store.ListFolders()
	require.NoError(t, err)
	require.Equal(t, []string{"A/E1", "A/E2"}, folders)
}

// TestStaticPasswordService_CreateFolder_ReturnsStoreError also requires that a
// folder that was not created keeps the pending undo of a rename.
func TestStaticPasswordService_CreateFolder_ReturnsStoreError(t *testing.T) {
	store := newTestPasswordStore(t, xkms.NewStorageMemory())
	svc := NewStaticPasswordService(&failingCreateFolderStore{Store: store, err: errTestStorage})
	svc.renameUndo = []renameStep{{marker: []string{"A", "A/B"}}}

	require.ErrorIs(t, svc.CreateFolder("A"), errTestStorage)
	require.Len(t, svc.renameUndo, 1)
}

func TestStaticPasswordService_AddEntry_NilStore(t *testing.T) {
	err := NewStaticPasswordService(nil).addEntry(&staticpw.StaticPassword{Name: "a", Password: "secret"})
	require.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

// changesOfLoaded returns every change that a dialog can send for an entry it
// has loaded.
func changesOfLoaded() map[string]func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error {
	return map[string]func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error{
		"UpdatePassword": func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error {
			return svc.UpdatePassword(UpdatePasswordParams{
				ID: loaded.ID, Name: loaded.Name, Password: "secret-new", FolderPath: loaded.FolderPath,
			}, loaded.UpdatedAt)
		},
		"MovePassword": func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error {
			return svc.MovePassword(loaded.ID, "Moved", loaded.UpdatedAt)
		},
		"DeletePassword": func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error {
			return svc.DeletePassword(loaded.ID, loaded.UpdatedAt)
		},
		"DeletePasswordForce": func(svc *StaticPasswordService, loaded *StaticPasswordEntry) error {
			return svc.DeletePasswordForce(loaded.ID, loaded.UpdatedAt)
		},
	}
}

// TestStaticPasswordService_ChangedEntryIsRefused sends each change of a dialog
// that loaded an entry before it changed. The entry has the same ID as before.
func TestStaticPasswordService_ChangedEntryIsRefused(t *testing.T) {
	tests := map[string]func(t *testing.T, svc *StaticPasswordService, loaded *StaticPasswordEntry){
		"folder has a new spelling": func(t *testing.T, svc *StaticPasswordService, _ *StaticPasswordEntry) {
			require.NoError(t, svc.RenameFolder("work", "Work"))
		},
		"deleted and created again": func(t *testing.T, svc *StaticPasswordService, loaded *StaticPasswordEntry) {
			require.NoError(t, svc.DeletePassword(loaded.ID, loaded.UpdatedAt))
			_, err := svc.AddPassword(AddPasswordParams{Name: "a", Password: "secret-other", FolderPath: "work"})
			require.NoError(t, err)
		},
		"dialog sends no version": func(_ *testing.T, _ *StaticPasswordService, loaded *StaticPasswordEntry) {
			loaded.UpdatedAt = ""
		},
	}
	for name, before := range tests {
		for method, change := range changesOfLoaded() {
			t.Run(name+"/"+method, func(t *testing.T) {
				svc, store := newTestStaticPWService(t)
				addTestEntries(t, store, map[string]string{"work/a": "secret-a"})
				loaded, err := svc.GetPassword("a")
				require.NoError(t, err)
				before(t, svc, loaded)

				requireStoreUnchanged(t, store, func() {
					err := change(svc, loaded)
					require.ErrorIs(t, err, errStaticPWEntryEdited)
					require.ErrorContains(t, err, "load it again")
				})
				// The same change goes through after the entry is loaded again.
				loaded, err = svc.GetPassword("a")
				require.NoError(t, err)
				require.NoError(t, change(svc, loaded))
			})
		}
	}
}

// TestStaticPasswordService_OldIDNeverFindsAnotherEntry sends the ID that a
// dialog loaded before the entry's folder was renamed, while the name of another
// entry is this ID. The store's own lookup would find that other entry.
func TestStaticPasswordService_OldIDNeverFindsAnotherEntry(t *testing.T) {
	for name, change := range changesOfLoaded() {
		t.Run(name, func(t *testing.T) {
			svc, store := newTestStaticPWService(t)
			oldID := staticpw.GenerateID("a", "Old")
			addTestEntries(t, store, map[string]string{"Old/a": "secret-a", "Other/" + oldID: "secret-other"})
			loaded, err := svc.GetPassword(oldID)
			require.NoError(t, err)
			require.Equal(t, "a", loaded.Name)
			require.NoError(t, svc.RenameFolder("Old", "New"))

			requireStoreUnchanged(t, store, func() {
				err := change(svc, loaded)
				require.ErrorIs(t, err, errStaticPWEntryChanged)
				require.ErrorContains(t, err, "load it again")
			})
		})
	}
}

// TestStaticPasswordService_DeleteEntryNamedLikeAnID deletes, by its own ID, an
// entry whose name has the form of an ID.
func TestStaticPasswordService_DeleteEntryNamedLikeAnID(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	name := staticpw.GenerateID("a", "Old")
	addTestEntries(t, store, map[string]string{"Other/" + name: "secret-other"})

	require.ErrorIs(t, svc.DeletePassword(name, ""), errStaticPWEntryChanged)
	require.NoError(t, svc.DeletePassword(staticpw.GenerateID(name, "Other"), loadedAt(svc, staticpw.GenerateID(name, "Other"))))
	require.Empty(t, storedSecrets(t, store))
}

func TestStaticPasswordService_MovePassword_ReturnsStoreError(t *testing.T) {
	backend, store := newFailingBackendStore(t)
	addTestEntries(t, store, map[string]string{"Old/a": "secret-a"})
	backend.failOn(opCreate, 1, 1)
	requireStoreUnchanged(t, store, func() {
		svc, id := NewStaticPasswordService(store), staticpw.GenerateID("a", "Old")
		err := svc.MovePassword(id, "New", loadedAt(svc, id))
		require.ErrorIs(t, err, errTestStorage)
	})
}

// TestStaticPasswordService_UpdatePassword_StoresSubmittedFolder saves an edit
// that changes only the letter case of the folder, which keeps the ID, and one
// that changes the folder.
func TestStaticPasswordService_UpdatePassword_StoresSubmittedFolder(t *testing.T) {
	svc, store := newTestStaticPWService(t)
	addTestEntries(t, store, map[string]string{"work/sub/a": "secret-a"})
	save := UpdatePasswordParams{
		ID: staticpw.GenerateID("a", "work/sub"), Name: "a", Password: "secret-new", FolderPath: "Work/sub",
	}
	require.NoError(t, svc.UpdatePassword(save, loadedAt(svc, save.ID)))
	require.Equal(t, map[string]string{"Work/sub/a": "secret-new"}, storedSecrets(t, store))

	save.FolderPath = "Home"
	require.NoError(t, svc.UpdatePassword(save, loadedAt(svc, save.ID)))
	require.Equal(t, map[string]string{"Home/a": "secret-new"}, storedSecrets(t, store))
}

// TestStaticPasswordService_RenameFolder_UndoRemovesOnlyNewMarkers fails a
// rename after its markers are stored. The new path of one marker is listed at
// that moment: because of the entry that has moved there, or because it had a
// marker before.
func TestStaticPasswordService_RenameFolder_UndoRemovesOnlyNewMarkers(t *testing.T) {
	tests := []struct {
		name    string
		markers []string
	}{
		{"listed because of a moved entry", []string{"A/B/E"}},
		{"has a marker already", []string{"A/B/E", "A/E"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend, store := newFailingBackendStore(t)
			addTestEntries(t, store, map[string]string{"A/B/E/x": "secret-x"})
			for _, folder := range tt.markers {
				require.NoError(t, store.CreateFolder(folder))
			}

			// The first delete moves the entry, the second removes the old marker.
			backend.failOn(opDelete, 2, 2)
			require.ErrorIs(t, NewStaticPasswordService(store).RenameFolder("A/B", "A"), errTestStorage)

			require.Equal(t, map[string]string{"A/B/E/x": "secret-x"}, storedSecrets(t, store))
			// Without the entry, only a folder with a marker is still listed.
			require.NoError(t, store.Delete(staticpw.GenerateID("x", "A/B/E")))
			folders, err := store.ListFolders()
			require.NoError(t, err)
			require.Equal(t, tt.markers, folders)
		})
	}
}

// --- SearchPasswords ---

func TestStaticPasswordService_SearchPasswords(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name:     "GitHub",
		Title:    "GitHub Enterprise",
		Username: "user@github.com",
		Password: "pw1",
		URL:      "https://github.com",
		Notes:    "Enterprise SSO",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name:     "AWS",
		Title:    "Amazon Web Services",
		Username: "admin@aws.com",
		Password: "pw2",
		URL:      "https://aws.amazon.com",
		Notes:    "Root account",
	})
	require.NoError(t, err)

	_, err = svc.AddPassword(AddPasswordParams{
		Name:     "Netflix",
		Password: "pw3",
		Notes:    "Family plan",
	})
	require.NoError(t, err)

	// Search by title.
	results, err := svc.SearchPasswords("enterprise")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "GitHub", results[0].Name)

	// Search by username.
	results, err = svc.SearchPasswords("admin@aws")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "AWS", results[0].Name)

	// Search by URL.
	results, err = svc.SearchPasswords("github.com")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "GitHub", results[0].Name)

	// Search by notes.
	results, err = svc.SearchPasswords("family plan")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "Netflix", results[0].Name)

	// Search by name.
	results, err = svc.SearchPasswords("aws")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "AWS", results[0].Name)

	// Search matching nothing.
	results, err = svc.SearchPasswords("nonexistent-query")
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestStaticPasswordService_SearchPasswords_CaseInsensitive(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name:     "GitHub",
		Password: "pw1",
	})
	require.NoError(t, err)

	results, err := svc.SearchPasswords("GITHUB")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "GitHub", results[0].Name)
}

func TestStaticPasswordService_SearchPasswords_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	_, err := svc.SearchPasswords("test")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

func TestStaticPasswordService_SearchPasswords_EmptyQuery(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name: "Entry", Password: "pw",
	})
	require.NoError(t, err)

	// Empty query matches everything (empty string is contained in all strings).
	results, err := svc.SearchPasswords("")
	require.NoError(t, err)
	assert.Len(t, results, 1)
}

// --- staticPWToEntry ---

func TestStaticPWToEntry_AllFields(t *testing.T) {
	expires := time.Now().Add(10 * 24 * time.Hour)
	created := time.Now().Add(-24 * time.Hour)
	updated := time.Now()

	pw := &staticpw.StaticPassword{
		ID:         "work/github",
		Name:       "GitHub",
		Title:      "GitHub Enterprise",
		Username:   "user@example.com",
		Password:   "secret",
		URL:        "https://github.com",
		Notes:      "notes here",
		FolderPath: "Work",
		ExpiresAt:  expires,
		CreatedAt:  created,
		UpdatedAt:  updated,
	}

	entry := staticPWToEntry(pw)
	assert.Equal(t, "work/github", entry.ID)
	assert.Equal(t, "GitHub", entry.Name)
	assert.Equal(t, "GitHub Enterprise", entry.Title)
	assert.Equal(t, "user@example.com", entry.Username)
	assert.Equal(t, "secret", entry.Password)
	assert.Equal(t, "https://github.com", entry.URL)
	assert.Equal(t, "notes here", entry.Notes)
	assert.Equal(t, "Work", entry.FolderPath)
	assert.NotEmpty(t, entry.ExpiresAt)
	assert.NotEmpty(t, entry.CreatedAt)
	assert.NotEmpty(t, entry.UpdatedAt)
	assert.False(t, entry.IsExpired)
	assert.Greater(t, entry.DaysUntilExpiry, 0)
}

func TestStaticPWToEntry_NoExpiry(t *testing.T) {
	pw := &staticpw.StaticPassword{
		ID:       "test",
		Name:     "Test",
		Password: "pw",
	}

	entry := staticPWToEntry(pw)
	assert.Empty(t, entry.ExpiresAt)
	assert.False(t, entry.IsExpired)
	assert.Equal(t, -1, entry.DaysUntilExpiry)
}

func TestStaticPWToEntry_Expired(t *testing.T) {
	pw := &staticpw.StaticPassword{
		ID:        "test",
		Name:      "Test",
		Password:  "pw",
		ExpiresAt: time.Now().Add(-1 * time.Hour),
	}

	entry := staticPWToEntry(pw)
	assert.True(t, entry.IsExpired)
	assert.Equal(t, 0, entry.DaysUntilExpiry)
}

func TestStaticPWToEntry_DisplayTitleFallback(t *testing.T) {
	pw := &staticpw.StaticPassword{
		ID:       "test",
		Name:     "FallbackName",
		Password: "pw",
	}

	entry := staticPWToEntry(pw)
	assert.Equal(t, "FallbackName", entry.Title)
}

// --- ReadOnly: AddPassword ---

func TestAddPassword_ReadOnly(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add a read-only entry and verify ReadOnly=true is returned.
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:     "TPM Policy Auth",
		Password: "auto-generated-pw-xyz",
		ReadOnly: true,
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.True(t, entry.ReadOnly)
	assert.Equal(t, "TPM Policy Auth", entry.Name)
	assert.Equal(t, "auto-generated-pw-xyz", entry.Password)

	// Retrieve and verify the persisted value.
	got, err := svc.GetPassword(entry.ID)
	require.NoError(t, err)
	assert.True(t, got.ReadOnly)
}

func TestAddPassword_ReadOnly_DefaultFalse(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// When ReadOnly is not set, the entry should default to false.
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:     "Regular Entry",
		Password: "regular-pw",
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.False(t, entry.ReadOnly)
}

// --- ReadOnly: UpdatePassword blocked ---

func TestUpdatePassword_ReadOnlyBlocked(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add a read-only entry.
	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Immutable Entry",
		Password: "locked-pw",
		ReadOnly: true,
	})
	require.NoError(t, err)

	// Attempt to update the read-only entry.
	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:       added.ID,
		Name:     "Renamed",
		Password: "new-pw",
	}, added.UpdatedAt)
	assert.ErrorIs(t, err, ErrStaticPWReadOnly)

	// Verify the entry was not modified.
	got, err := svc.GetPassword(added.ID)
	require.NoError(t, err)
	assert.Equal(t, "Immutable Entry", got.Name)
	assert.Equal(t, "locked-pw", got.Password)
	assert.True(t, got.ReadOnly)
}

func TestUpdatePassword_NonReadOnly_Succeeds(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add a mutable entry (ReadOnly=false).
	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Mutable",
		Password: "old-pw",
	})
	require.NoError(t, err)

	// Update should succeed.
	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:       added.ID,
		Name:     "Mutable Updated",
		Password: "new-pw",
	}, added.UpdatedAt)
	require.NoError(t, err)

	// Name changed, so the store regenerated the ID. Look up by new name.
	got, err := svc.GetPassword("Mutable Updated")
	require.NoError(t, err)
	assert.Equal(t, "Mutable Updated", got.Name)
	assert.Equal(t, "new-pw", got.Password)
}

// --- ReadOnly: DeletePassword blocked ---

func TestDeletePassword_ReadOnlyBlocked(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add a read-only entry.
	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Protected Entry",
		Password: "do-not-delete",
		ReadOnly: true,
	})
	require.NoError(t, err)

	// Attempt to delete the read-only entry.
	err = svc.DeletePassword(added.ID, added.UpdatedAt)
	assert.ErrorIs(t, err, ErrStaticPWReadOnly)

	// Verify the entry still exists.
	got, err := svc.GetPassword(added.ID)
	require.NoError(t, err)
	assert.Equal(t, "Protected Entry", got.Name)
	assert.True(t, got.ReadOnly)
}

func TestDeletePassword_ReadOnlyBlocked_ByName(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	_, err := svc.AddPassword(AddPasswordParams{
		Name:     "NameProtected",
		Password: "locked-pw",
		ReadOnly: true,
	})
	require.NoError(t, err)

	// Attempt to delete by name.
	err = svc.DeletePassword("NameProtected", "")
	assert.ErrorIs(t, err, ErrStaticPWReadOnly)
}

func TestDeletePassword_NonReadOnly_Succeeds(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Deletable",
		Password: "bye-pw",
	})
	require.NoError(t, err)

	err = svc.DeletePassword(added.ID, added.UpdatedAt)
	require.NoError(t, err)

	// Verify it is gone.
	_, err = svc.GetPassword(added.ID)
	assert.ErrorIs(t, err, staticpw.ErrPasswordNotFound)
}

// --- ReadOnly: DeletePasswordForce ---

func TestDeletePasswordForce_ReadOnly(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Add a read-only entry.
	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Force Delete Target",
		Password: "auto-pw",
		ReadOnly: true,
	})
	require.NoError(t, err)

	// Force delete should bypass the read-only check.
	err = svc.DeletePasswordForce(added.ID, added.UpdatedAt)
	require.NoError(t, err)

	// Verify the entry is gone.
	_, err = svc.GetPassword(added.ID)
	assert.ErrorIs(t, err, staticpw.ErrPasswordNotFound)
}

func TestDeletePasswordForce_NonReadOnly(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Force delete also works on regular entries.
	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "Regular Force",
		Password: "pw",
	})
	require.NoError(t, err)

	err = svc.DeletePasswordForce(added.ID, added.UpdatedAt)
	require.NoError(t, err)

	_, err = svc.GetPassword(added.ID)
	assert.ErrorIs(t, err, staticpw.ErrPasswordNotFound)
}

func TestDeletePasswordForce_NilStore(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	err := svc.DeletePasswordForce("some-id", "")
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)
}

func TestDeletePasswordForce_EmptyID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.DeletePasswordForce("", "")
	assert.ErrorIs(t, err, ErrStaticPWInvalidID)
}

func TestDeletePasswordForce_NotFound(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	err := svc.DeletePasswordForce("nonexistent", "")
	assert.ErrorIs(t, err, staticpw.ErrPasswordNotFound)
}

// --- ReadOnly: staticPWToEntry mapping ---

func TestStaticPWToEntry_ReadOnly(t *testing.T) {
	pw := &staticpw.StaticPassword{
		ID:       "tpm-policy",
		Name:     "TPM Policy",
		Password: "auto-generated",
		ReadOnly: true,
	}

	entry := staticPWToEntry(pw)
	assert.True(t, entry.ReadOnly)
	assert.Equal(t, "tpm-policy", entry.ID)
	assert.Equal(t, "TPM Policy", entry.Name)
}

func TestStaticPWToEntry_ReadOnly_False(t *testing.T) {
	pw := &staticpw.StaticPassword{
		ID:       "regular",
		Name:     "Regular",
		Password: "pw",
		ReadOnly: false,
	}

	entry := staticPWToEntry(pw)
	assert.False(t, entry.ReadOnly)
}

func TestStaticPasswordService_SetStore(t *testing.T) {
	// Start with nil store.
	svc := NewStaticPasswordService(nil)
	_, err := svc.ListPasswords()
	assert.ErrorIs(t, err, ErrStaticPWStoreNotSet)

	// Wire a real store.
	backend, backendErr := xkms.NewFileStorageBackend(filepath.Join(t.TempDir(), "staticpw"))
	require.NoError(t, backendErr)
	store := newTestPasswordStore(t, backend)
	svc.SetStore(store)

	// Now listing should work.
	passwords, err := svc.ListPasswords()
	assert.NoError(t, err)
	assert.Empty(t, passwords)
}

// ---------------------------------------------------------------------------
// Mock transport client for server-side password store operations
// ---------------------------------------------------------------------------

// mockPasswordStoreClient implements the transport.PasswordService methods
// needed for testing. It embeds a nil transport.Client to satisfy the full
// interface while only implementing the PasswordStore methods.
type mockPasswordStoreClient struct {
	transport.Client // embed to satisfy interface; unused methods will panic

	unlockErr   error
	lockErr     error
	statusResp  *transport.PasswordStoreStatusResponse
	statusErr   error
	setModeErr  error
	generatePW  string
	generateErr error

	vaultStatusResp *transport.PasswordVaultStatusResponse
	vaultStatusErr  error
	vaultEnrollResp *transport.PasswordVaultEnrollResponse
	vaultEnrollErr  error
	vaultRemoveErr  error
	lastUnlockReq   *transport.PasswordStoreUnlockRequest
	lastMode        string
	lastGenReq      *transport.PasswordGenerateRequest
	lastEnrollReq   *transport.PasswordVaultEnrollRequest
	lastRotateReq   *transport.PasswordVaultRotateRequest
	lastRemoveReq   *transport.PasswordVaultRemoveFactorRequest
	lastRecoverReq  *transport.PasswordVaultRecoverRequest
}

func newMockPasswordStoreClient() *mockPasswordStoreClient {
	return &mockPasswordStoreClient{
		statusResp: &transport.PasswordStoreStatusResponse{
			AccessMode:    "pin",
			IsLocked:      true,
			AutoUnsealed:  false,
			PasswordCount: 5,
		},
		generatePW: "G3n3r@t3d!",
	}
}

func (m *mockPasswordStoreClient) PasswordStoreUnlock(_ context.Context, req *transport.PasswordStoreUnlockRequest) error {
	m.lastUnlockReq = req
	return m.unlockErr
}

func (m *mockPasswordStoreClient) PasswordVaultStatus(_ context.Context) (*transport.PasswordVaultStatusResponse, error) {
	return m.vaultStatusResp, m.vaultStatusErr
}

func (m *mockPasswordStoreClient) PasswordVaultEnroll(_ context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.lastEnrollReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

func (m *mockPasswordStoreClient) PasswordVaultRotate(_ context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.lastRotateReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

func (m *mockPasswordStoreClient) PasswordVaultRemoveFactor(_ context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	m.lastRemoveReq = req
	return m.vaultRemoveErr
}

func (m *mockPasswordStoreClient) PasswordVaultRecover(_ context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	m.lastRecoverReq = req
	return m.vaultEnrollResp, m.vaultEnrollErr
}

func (m *mockPasswordStoreClient) PasswordStoreLock(_ context.Context) error {
	return m.lockErr
}

func (m *mockPasswordStoreClient) PasswordStoreStatus(_ context.Context) (*transport.PasswordStoreStatusResponse, error) {
	return m.statusResp, m.statusErr
}

func (m *mockPasswordStoreClient) PasswordStoreSetAccessMode(_ context.Context, req *transport.PasswordStoreSetAccessModeRequest) error {
	m.lastMode = req.Mode
	return m.setModeErr
}

func (m *mockPasswordStoreClient) PasswordGenerate(_ context.Context, req *transport.PasswordGenerateRequest) (*transport.PasswordGenerateResponse, error) {
	m.lastGenReq = req
	if m.generateErr != nil {
		return nil, m.generateErr
	}
	return &transport.PasswordGenerateResponse{Password: m.generatePW}, nil
}

// newTestStaticPWServiceWithClient creates a service with both a local store
// and a transport client mock.
func newTestStaticPWServiceWithClient(t *testing.T) (*StaticPasswordService, *mockPasswordStoreClient) {
	t.Helper()
	backend := xkms.NewStorageMemory()
	store := newTestPasswordStore(t, backend)
	svc := NewStaticPasswordService(store)
	svc.SetContext(context.Background())
	mock := newMockPasswordStoreClient()
	svc.SetClient(mock)
	return svc, mock
}

// ---------------------------------------------------------------------------
// SetClient / getClient / getContext
// ---------------------------------------------------------------------------

func TestStaticPasswordService_SetClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	mock := newMockPasswordStoreClient()
	svc.SetClient(mock)

	client, err := svc.getClient()
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestStaticPasswordService_GetClient_Nil(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	client, err := svc.getClient()
	assert.Nil(t, client)
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_GetContext_Fallback(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	ctx := svc.getContext()
	assert.NotNil(t, ctx)
}

func TestStaticPasswordService_GetContext_Set(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	expected := context.Background()
	svc.SetContext(expected)
	assert.Equal(t, expected, svc.getContext())
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

func TestStaticPasswordService_Unlock(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)

	err := svc.Unlock("correct horse")
	require.NoError(t, err)
	require.NotNil(t, mock.lastUnlockReq)
	assert.Equal(t, "passphrase", mock.lastUnlockReq.Factor)
	assert.Equal(t, "correct horse", mock.lastUnlockReq.Passphrase)
}

func TestStaticPasswordService_Unlock_EmptyPassphrase(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)

	err := svc.Unlock("")
	assert.ErrorIs(t, err, ErrStaticPWPassphraseRequired)
	assert.Nil(t, mock.lastUnlockReq, "an empty passphrase must not reach the server")
}

func TestStaticPasswordService_Unlock_NoClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())

	err := svc.Unlock("1234")
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_Unlock_ClientError(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)
	mock.unlockErr = errors.New("credential rejected")

	err := svc.Unlock("wrong")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential rejected")
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

func TestStaticPasswordService_Lock(t *testing.T) {
	svc, _ := newTestStaticPWServiceWithClient(t)

	err := svc.Lock()
	require.NoError(t, err)
}

func TestStaticPasswordService_Lock_NoClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())

	err := svc.Lock()
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_Lock_ClientError(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)
	mock.lockErr = errors.New("lock failed")

	err := svc.Lock()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "lock failed")
}

// ---------------------------------------------------------------------------
// GetStoreStatus
// ---------------------------------------------------------------------------

func TestStaticPasswordService_GetStoreStatus(t *testing.T) {
	svc, _ := newTestStaticPWServiceWithClient(t)

	status, err := svc.GetStoreStatus()
	require.NoError(t, err)
	require.NotNil(t, status)

	assert.Equal(t, "pin", status.AccessMode)
	assert.True(t, status.IsLocked)
	assert.False(t, status.AutoUnsealed)
	assert.Equal(t, 5, status.PasswordCount)
}

func TestStaticPasswordService_GetStoreStatus_NoClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())

	_, err := svc.GetStoreStatus()
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_GetStoreStatus_ClientError(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)
	mock.statusErr = errors.New("status unavailable")

	_, err := svc.GetStoreStatus()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "status unavailable")
}

// ---------------------------------------------------------------------------
// SetAccessMode
// ---------------------------------------------------------------------------

func TestStaticPasswordService_SetAccessMode(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)

	err := svc.SetAccessMode("open")
	require.NoError(t, err)
	assert.Equal(t, "open", mock.lastMode)
}

func TestStaticPasswordService_SetAccessMode_EmptyMode(t *testing.T) {
	svc, _ := newTestStaticPWServiceWithClient(t)

	err := svc.SetAccessMode("")
	assert.ErrorIs(t, err, ErrStaticPWInvalidAccessMode)
}

func TestStaticPasswordService_SetAccessMode_NoClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())

	err := svc.SetAccessMode("pin")
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_SetAccessMode_ClientError(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)
	mock.setModeErr = errors.New("mode not supported")

	err := svc.SetAccessMode("invalid-mode")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "mode not supported")
}

// ---------------------------------------------------------------------------
// Generate
// ---------------------------------------------------------------------------

func TestStaticPasswordService_Generate(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)

	pw, err := svc.Generate(24, true, true, true, false)
	require.NoError(t, err)
	assert.Equal(t, "G3n3r@t3d!", pw)

	// Verify the request parameters were forwarded correctly.
	require.NotNil(t, mock.lastGenReq)
	assert.Equal(t, 24, mock.lastGenReq.Length)
	assert.True(t, mock.lastGenReq.Upper)
	assert.True(t, mock.lastGenReq.Lower)
	assert.True(t, mock.lastGenReq.Digits)
	assert.False(t, mock.lastGenReq.Symbols)
}

func TestStaticPasswordService_Generate_ZeroLength(t *testing.T) {
	svc, _ := newTestStaticPWServiceWithClient(t)

	_, err := svc.Generate(0, true, true, true, true)
	assert.ErrorIs(t, err, ErrStaticPWInvalidGenerateLength)
}

func TestStaticPasswordService_Generate_NegativeLength(t *testing.T) {
	svc, _ := newTestStaticPWServiceWithClient(t)

	_, err := svc.Generate(-5, true, true, true, true)
	assert.ErrorIs(t, err, ErrStaticPWInvalidGenerateLength)
}

func TestStaticPasswordService_Generate_NoClient(t *testing.T) {
	svc := NewStaticPasswordService(nil)
	svc.SetContext(context.Background())

	_, err := svc.Generate(16, true, true, true, true)
	assert.ErrorIs(t, err, ErrStaticPWNoClient)
}

func TestStaticPasswordService_Generate_ClientError(t *testing.T) {
	svc, mock := newTestStaticPWServiceWithClient(t)
	mock.generateErr = errors.New("generation failed")

	_, err := svc.Generate(16, true, true, true, true)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "generation failed")
}

// ---------------------------------------------------------------------------
// GeneratePassword - additional charset coverage
// ---------------------------------------------------------------------------

func TestStaticPasswordService_GeneratePassword_DefaultCharset(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Empty charset should default to "all" (CharsetAll).
	pw, err := svc.GeneratePassword(16, "")
	require.NoError(t, err)
	assert.Len(t, pw, 16)

	// Every character must be within CharsetAll.
	for _, c := range pw {
		assert.True(t, strings.ContainsRune(staticpw.CharsetAll, c),
			"unexpected character outside CharsetAll: %c", c)
	}
}

// ---------------------------------------------------------------------------
// AddPassword - additional field coverage
// ---------------------------------------------------------------------------

func TestStaticPasswordService_AddPassword_EmptyPassword(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	// Name is set but password is empty; the underlying store rejects it.
	_, err := svc.AddPassword(AddPasswordParams{
		Name: "EmptyPWEntry",
	})
	assert.Error(t, err)
	assert.ErrorIs(t, err, staticpw.ErrEmptyPassword)
}

func TestStaticPasswordService_AddPassword_WithFolder(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	entry, err := svc.AddPassword(AddPasswordParams{
		Name:       "FolderItem",
		Password:   "pw123",
		FolderPath: "Work/Engineering",
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.Equal(t, "Work/Engineering", entry.FolderPath)

	// The deterministic ID includes the folder path.
	expectedID := staticpw.GenerateID("FolderItem", "Work/Engineering")
	assert.Equal(t, expectedID, entry.ID)
}

func TestStaticPasswordService_AddPassword_WithExpiry(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	futureExpiry := time.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339)
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:      "ExpiringEntry",
		Password:  "pw",
		ExpiresAt: futureExpiry,
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.NotEmpty(t, entry.ExpiresAt)
	assert.False(t, entry.IsExpired)
	assert.Greater(t, entry.DaysUntilExpiry, 0)
}

func TestStaticPasswordService_AddPassword_WithMatchPatterns(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	patterns := []string{"*.github.com", "github.com/*"}
	entry, err := svc.AddPassword(AddPasswordParams{
		Name:          "GitHub",
		Password:      "secret",
		URL:           "https://github.com",
		MatchPatterns: patterns,
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.Equal(t, patterns, entry.MatchPatterns)

	// Retrieve and verify match patterns persisted through the store round-trip.
	got, err := svc.GetPassword(entry.ID)
	require.NoError(t, err)
	assert.Equal(t, patterns, got.MatchPatterns)
}

// ---------------------------------------------------------------------------
// UpdatePassword - rename changes deterministic ID
// ---------------------------------------------------------------------------

func TestStaticPasswordService_UpdatePassword_RenameChangesID(t *testing.T) {
	svc, _ := newTestStaticPWService(t)

	added, err := svc.AddPassword(AddPasswordParams{
		Name:     "OrigName",
		Password: "pw",
	})
	require.NoError(t, err)
	origID := added.ID

	// Rename the entry.
	err = svc.UpdatePassword(UpdatePasswordParams{
		ID:       origID,
		Name:     "RenamedEntry",
		Password: "pw",
	}, added.UpdatedAt)
	require.NoError(t, err)

	// The old ID should no longer resolve.
	_, err = svc.GetPassword(origID)
	assert.ErrorIs(t, err, staticpw.ErrPasswordNotFound)

	// The new deterministic ID should work.
	newExpectedID := staticpw.GenerateID("RenamedEntry", "")
	got, err := svc.GetPassword(newExpectedID)
	require.NoError(t, err)
	assert.Equal(t, "RenamedEntry", got.Name)
	assert.Equal(t, newExpectedID, got.ID)
}
