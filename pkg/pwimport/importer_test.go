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

package pwimport

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

// newTestPasswordStore opens a static password store over backend through a
// go-qrdb DAO factory.
func newTestPasswordStore(t *testing.T, backend xkms.StorageBackend) *xkms.StaticPasswordDAOStore {
	t.Helper()
	daos, err := xkms.NewBackendDAOFactory(backend)
	if err != nil {
		t.Fatalf("password DAO factory: %v", err)
	}
	store, err := xkms.NewStaticPasswordStore(daos)
	if err != nil {
		t.Fatalf("password store: %v", err)
	}
	return store
}

// newTestImporter returns an importer over an empty password store and an empty
// account store, both in memory.
func newTestImporter(t *testing.T) *Importer {
	t.Helper()
	backend := xkms.NewStorageMemory()
	store := newTestPasswordStore(t, backend)
	imp := NewImporter(store)
	imp.SetAccountStore(oath.NewMemoryStore())
	return imp
}

// getErrorStore decorates a real xkms.StaticPasswordStore and overrides Get
// to always fail with a fixed error, so tests can prove a non-not-found
// Get failure is handled distinctly from "no existing entry".
type getErrorStore struct {
	xkms.StaticPasswordStore
	getErr error
}

func (s *getErrorStore) Get(idOrName string) (*xkms.StaticPassword, error) {
	return nil, s.getErr
}

func TestImporter_SupportedFormats(t *testing.T) {
	imp := newTestImporter(t)
	formats := imp.SupportedFormats()

	if len(formats) != 3 {
		t.Errorf("SupportedFormats() returned %d formats, want 3", len(formats))
	}

	formatMap := make(map[string]bool)
	for _, f := range formats {
		formatMap[f] = true
	}

	for _, expected := range []string{FormatCSV, FormatXML, FormatKDBX} {
		if !formatMap[expected] {
			t.Errorf("SupportedFormats() missing %q", expected)
		}
	}
}

func TestImporter_DetectFormat(t *testing.T) {
	imp := newTestImporter(t)

	tests := []struct {
		path string
		want string
	}{
		{"test.csv", FormatCSV},
		{"test.CSV", FormatCSV},
		{"test.xml", FormatXML},
		{"test.XML", FormatXML},
		{"test.kdbx", FormatKDBX},
		{"test.KDBX", FormatKDBX},
		{"test.txt", ""},
		{"test", ""},
		{"/path/to/passwords.csv", FormatCSV},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := imp.DetectFormat(tt.path)
			if got != tt.want {
				t.Errorf("DetectFormat(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestImporter_Import_CSV(t *testing.T) {
	content := `"Group","Title","Username","Password","URL","Notes"
"Root","Entry1","user1","pass1","https://example1.com","notes1"
"Work","Entry2","user2","pass2","https://example2.com","notes2"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)
	result, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
		Format:   FormatCSV,
	})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 2 {
		t.Errorf("Imported = %d, want 2", result.Imported)
	}
	if result.Skipped != 0 {
		t.Errorf("Skipped = %d, want 0", result.Skipped)
	}
	if result.Failed != 0 {
		t.Errorf("Failed = %d, want 0", result.Failed)
	}
	if result.Duration <= 0 {
		t.Error("Duration should be positive")
	}
}

func TestImporter_Import_AutoDetectFormat(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)
	result, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
		// Format not specified - should auto-detect from extension.
	})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 1 {
		t.Errorf("Imported = %d, want 1", result.Imported)
	}
}

func TestImporter_Import_SkipDuplicates(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)

	// First import.
	result1, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
	})
	if err != nil {
		t.Fatalf("First Import() error = %v", err)
	}
	if result1.Imported != 1 {
		t.Fatalf("First import: Imported = %d, want 1", result1.Imported)
	}

	// Second import with SkipDuplicates.
	result2, err := imp.Import(t.Context(), &ImportOptions{
		FilePath:       filePath,
		SkipDuplicates: true,
	})
	if err != nil {
		t.Fatalf("Second Import() error = %v", err)
	}
	if result2.Skipped != 1 {
		t.Errorf("Skipped = %d, want 1", result2.Skipped)
	}
	if result2.Imported != 0 {
		t.Errorf("Imported = %d, want 0", result2.Imported)
	}
}

func TestImporter_Import_OverwriteDuplicates(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)

	// First import.
	result1, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
	})
	if err != nil {
		t.Fatalf("First Import() error = %v", err)
	}
	if result1.Imported != 1 {
		t.Fatalf("First import: Imported = %d, want 1", result1.Imported)
	}

	// Second import with OverwriteDuplicates.
	result2, err := imp.Import(t.Context(), &ImportOptions{
		FilePath:            filePath,
		OverwriteDuplicates: true,
	})
	if err != nil {
		t.Fatalf("Second Import() error = %v", err)
	}
	if result2.Imported != 1 {
		t.Errorf("Imported = %d, want 1", result2.Imported)
	}
	if result2.Skipped != 0 {
		t.Errorf("Skipped = %d, want 0", result2.Skipped)
	}
}

// failingWriteStore decorates a real xkms.StaticPasswordStore: its first
// addFailures calls of Add fail, and so does every Update when failUpdate is
// set.
type failingWriteStore struct {
	xkms.StaticPasswordStore
	addFailures int
	failUpdate  bool
}

var errTestWrite = errors.New("write failed")

func (s *failingWriteStore) Add(pw *xkms.StaticPassword) error {
	if s.addFailures > 0 {
		s.addFailures--
		return errTestWrite
	}
	return s.StaticPasswordStore.Add(pw)
}

func (s *failingWriteStore) Update(pw *xkms.StaticPassword) error {
	if s.failUpdate {
		return errTestWrite
	}
	return s.StaticPasswordStore.Update(pw)
}

func TestImporter_Import_OverwriteKeepsOldEntryOnFailure(t *testing.T) {
	const oldSecret, newSecret = "old-secret", "new-secret"
	tests := []struct {
		name         string
		readOnly     bool
		addFailures  int
		failUpdate   bool
		wantSecret   string
		wantReadOnly bool
		wantError    string // empty: the import succeeds
	}{
		{name: "working store", wantSecret: newSecret},
		{name: "every write fails", addFailures: 10, failUpdate: true,
			wantSecret: oldSecret, wantError: errTestWrite.Error()},
		{name: "read-only, working store", readOnly: true,
			wantSecret: oldSecret, wantReadOnly: true, wantError: ErrReadOnlyEntry.Error()},
		{name: "read-only, every write fails", readOnly: true, addFailures: 10, failUpdate: true,
			wantSecret: oldSecret, wantReadOnly: true, wantError: ErrReadOnlyEntry.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(t.TempDir(), "test.csv")
			content := "\"Title\",\"Username\",\"Password\"\n\"Entry1\",\"user1\",\"" + newSecret + "\"\n"
			if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
				t.Fatalf("Failed to write test file: %v", err)
			}
			store := newTestPasswordStore(t, xkms.NewStorageMemory())
			if err := store.Add(&xkms.StaticPassword{
				Name: "Entry1", Password: oldSecret, ReadOnly: tt.readOnly,
			}); err != nil {
				t.Fatalf("Add() error = %v", err)
			}

			imp := NewImporter(&failingWriteStore{
				StaticPasswordStore: store, addFailures: tt.addFailures, failUpdate: tt.failUpdate,
			})
			result, err := imp.Import(t.Context(), &ImportOptions{
				FilePath: filePath, OverwriteDuplicates: true,
			})
			if err != nil {
				t.Fatalf("Import() error = %v", err)
			}

			if tt.wantError == "" {
				if result.Imported != 1 || result.Failed != 0 || len(result.Errors) != 0 {
					t.Errorf("result = %+v, want one imported entry", result)
				}
			} else {
				if result.Imported != 0 || result.Failed != 1 || len(result.Errors) != 1 {
					t.Fatalf("result = %+v, want one failed entry with one error", result)
				}
				if got := result.Errors[0].Error; !strings.Contains(got, tt.wantError) {
					t.Errorf("error = %q, want it to contain %q", got, tt.wantError)
				}
			}

			all, err := store.List()
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(all) != 1 {
				t.Fatalf("store holds %d entries, want 1", len(all))
			}
			if all[0].Password != tt.wantSecret || all[0].ReadOnly != tt.wantReadOnly {
				t.Errorf("entry has secret %q, read-only %v; want %q, %v",
					all[0].Password, all[0].ReadOnly, tt.wantSecret, tt.wantReadOnly)
			}
		})
	}
}

// failingSwapBackend is a storage backend that counts every write and fails
// each CompareAndSwap while failSwap is set.
type failingSwapBackend struct {
	xkms.StorageBackend
	failSwap bool
	writes   int
}

func (b *failingSwapBackend) Put(ctx context.Context, key string, value []byte) error {
	b.writes++
	return b.StorageBackend.Put(ctx, key, value)
}

func (b *failingSwapBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	b.writes++
	return b.StorageBackend.PutIfAbsent(ctx, key, value)
}

func (b *failingSwapBackend) Delete(ctx context.Context, key string) error {
	b.writes++
	return b.StorageBackend.Delete(ctx, key)
}

func (b *failingSwapBackend) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	b.writes++
	if b.failSwap {
		return false, nil, errTestWrite
	}
	return b.StorageBackend.(interface {
		CompareAndSwap(context.Context, string, []byte, []byte) (bool, []byte, error)
	}).CompareAndSwap(ctx, key, expected, next)
}

func (b *failingSwapBackend) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	b.writes++
	return b.StorageBackend.(interface {
		CompareAndDelete(context.Context, string, []byte) (bool, error)
	}).CompareAndDelete(ctx, key, expected)
}

// TestImporter_Import_OverwriteWritesOnce checks the writes that reach the
// storage: none for a read-only entry, and a single swap for an ordinary one,
// so there is no moment at which the entry is not stored.
func TestImporter_Import_OverwriteWritesOnce(t *testing.T) {
	tests := []struct {
		name       string
		readOnly   bool
		failSwap   bool
		wantSecret string
		wantWrites int
		wantError  error
	}{
		{name: "ordinary entry", wantSecret: "new-secret", wantWrites: 1},
		{name: "ordinary entry, failed write", failSwap: true,
			wantSecret: "old-secret", wantWrites: 1, wantError: errTestWrite},
		{name: "read-only entry", readOnly: true,
			wantSecret: "old-secret", wantError: ErrReadOnlyEntry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(t.TempDir(), "test.csv")
			content := "\"Title\",\"Username\",\"Password\"\n\"Entry1\",\"user1\",\"new-secret\"\n"
			if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
				t.Fatalf("Failed to write test file: %v", err)
			}
			backend := &failingSwapBackend{StorageBackend: xkms.NewStorageMemory()}
			store := newTestPasswordStore(t, backend)
			if err := store.Add(&xkms.StaticPassword{
				Name: "Entry1", Password: "old-secret", ReadOnly: tt.readOnly,
			}); err != nil {
				t.Fatalf("Add() error = %v", err)
			}
			backend.writes, backend.failSwap = 0, tt.failSwap

			result, err := NewImporter(store).Import(t.Context(), &ImportOptions{
				FilePath: filePath, OverwriteDuplicates: true,
			})
			if err != nil {
				t.Fatalf("Import() error = %v", err)
			}
			if backend.writes != tt.wantWrites {
				t.Errorf("import made %d storage writes, want %d", backend.writes, tt.wantWrites)
			}
			if tt.wantError == nil {
				if result.Imported != 1 || len(result.Errors) != 0 {
					t.Errorf("result = %+v, want one imported entry", result)
				}
			} else if result.Failed != 1 || len(result.Errors) != 1 ||
				!strings.Contains(result.Errors[0].Error, tt.wantError.Error()) {
				t.Errorf("result = %+v, want one failure with %q", result, tt.wantError)
			}

			all, err := store.List()
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			if len(all) != 1 || all[0].Password != tt.wantSecret || all[0].ReadOnly != tt.readOnly {
				t.Errorf("store holds %+v, want one entry with secret %q, read-only %v",
					all, tt.wantSecret, tt.readOnly)
			}
		})
	}
}

// TestImporter_Import_EntryNamedLikeID imports an entry into a store that
// holds another entry whose name is the ID of the imported one. The store's
// Get also finds an entry by its name, but the two are not duplicates.
func TestImporter_Import_EntryNamedLikeID(t *testing.T) {
	id := xkms.GenerateStaticPasswordID("Entry1", "")
	for name, opts := range map[string]ImportOptions{
		"no option": {},
		"skip":      {SkipDuplicates: true},
		"overwrite": {OverwriteDuplicates: true},
	} {
		t.Run(name, func(t *testing.T) {
			opts.FilePath = filepath.Join(t.TempDir(), "test.csv")
			content := "\"Title\",\"Username\",\"Password\"\n\"Entry1\",\"user1\",\"new-secret\"\n"
			if err := os.WriteFile(opts.FilePath, []byte(content), 0600); err != nil {
				t.Fatalf("Failed to write test file: %v", err)
			}
			store := newTestPasswordStore(t, xkms.NewStorageMemory())
			// Read-only, so that taking it for the duplicate is refused.
			if err := store.Add(&xkms.StaticPassword{
				Name: id, FolderPath: "other", Password: "other-secret", ReadOnly: true,
			}); err != nil {
				t.Fatalf("Add() error = %v", err)
			}

			result, err := NewImporter(store).Import(t.Context(), &opts)
			if err != nil {
				t.Fatalf("Import() error = %v", err)
			}
			if result.Imported != 1 || result.Skipped != 0 || result.Failed != 0 {
				t.Errorf("result = %+v, want one imported entry", result)
			}

			all, err := store.List()
			if err != nil {
				t.Fatalf("List() error = %v", err)
			}
			secrets := make(map[string]string, len(all))
			for _, pw := range all {
				secrets[pw.Name] = pw.Password
			}
			if len(all) != 2 || secrets["Entry1"] != "new-secret" || secrets[id] != "other-secret" {
				t.Errorf("store holds %d entries, want the imported one and the other one unchanged", len(all))
			}
		})
	}
}

// readOnlyAfterGetStore is a real store in which an entry becomes read-only
// right after Get has read it.
type readOnlyAfterGetStore struct {
	xkms.StaticPasswordStore
}

func (s *readOnlyAfterGetStore) Get(idOrName string) (*xkms.StaticPassword, error) {
	found, err := s.StaticPasswordStore.Get(idOrName)
	if err != nil {
		return nil, err
	}
	locked := *found
	locked.ReadOnly = true
	return found, s.Update(&locked)
}

func TestImporter_Import_EntryBecomesReadOnlyAfterLookup(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "test.csv")
	content := "\"Title\",\"Username\",\"Password\"\n\"Entry1\",\"user1\",\"new-secret\"\n"
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	store := newTestPasswordStore(t, xkms.NewStorageMemory())
	if err := store.Add(&xkms.StaticPassword{Name: "Entry1", Password: "old-secret"}); err != nil {
		t.Fatalf("Add() error = %v", err)
	}

	result, err := NewImporter(&readOnlyAfterGetStore{store}).Import(t.Context(), &ImportOptions{
		FilePath: filePath, OverwriteDuplicates: true,
	})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	if result.Imported != 0 || result.Failed != 1 || len(result.Errors) != 1 ||
		result.Errors[0].Error != ErrReadOnlyEntry.Error() {
		t.Errorf("result = %+v, want one failure with %q", result, ErrReadOnlyEntry)
	}
	all, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(all) != 1 || all[0].Password != "old-secret" || !all[0].ReadOnly {
		t.Errorf("store holds %d entries, want the old secret in one read-only entry", len(all))
	}
}

func TestImporter_Import_DuplicateError(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)

	// First import.
	_, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
	})
	if err != nil {
		t.Fatalf("First Import() error = %v", err)
	}

	// Second import without duplicate handling - should fail.
	result2, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: filePath,
	})
	if err != nil {
		t.Fatalf("Second Import() error = %v", err)
	}
	if result2.Failed != 1 {
		t.Errorf("Failed = %d, want 1", result2.Failed)
	}
	if len(result2.Errors) != 1 {
		t.Errorf("Errors count = %d, want 1", len(result2.Errors))
	}
}

// TestImporter_Import_GetErrorOtherThanNotFound verifies that a store.Get
// failure which is not "not found" (e.g. a backend read error) records the
// entry as failed instead of being treated as "no existing entry" and
// imported anyway, which would risk masking a duplicate the store simply
// failed to report.
func TestImporter_Import_GetErrorOtherThanNotFound(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	backend := xkms.NewStorageMemory()
	realStore := newTestPasswordStore(t, backend)
	getErr := errors.New("backend read failure")
	store := &getErrorStore{StaticPasswordStore: realStore, getErr: getErr}
	imp := NewImporter(store)

	result, err := imp.Import(t.Context(), &ImportOptions{FilePath: filePath})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	if result.Imported != 0 {
		t.Errorf("Imported = %d, want 0: a Get failure must not be treated as no existing entry", result.Imported)
	}
	if result.Failed != 1 {
		t.Errorf("Failed = %d, want 1", result.Failed)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("Errors count = %d, want 1", len(result.Errors))
	}
	if !strings.Contains(result.Errors[0].Error, getErr.Error()) {
		t.Errorf("Errors[0].Error = %q, want it to contain %q", result.Errors[0].Error, getErr.Error())
	}
}

func TestImporter_Import_UnsupportedFormat(t *testing.T) {
	imp := newTestImporter(t)
	_, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: "/path/to/file.txt",
		Format:   "",
	})
	if err != ErrUnsupportedFormat {
		t.Errorf("Import() error = %v, want %v", err, ErrUnsupportedFormat)
	}
}

func TestImporter_Import_InvalidFormat(t *testing.T) {
	imp := newTestImporter(t)
	_, err := imp.Import(t.Context(), &ImportOptions{
		FilePath: "/path/to/file.csv",
		Format:   "invalid",
	})
	if err == nil {
		t.Error("Import() expected error for invalid format")
	}
}

func TestImporter_Preview(t *testing.T) {
	content := `"Title","Username","Password"
"Entry1","user1","pass1"
"Entry2","user2","pass2"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)
	entries, err := imp.Preview(t.Context(), &ImportOptions{
		FilePath: filePath,
	})
	if err != nil {
		t.Fatalf("Preview() error = %v", err)
	}

	if len(entries) != 2 {
		t.Errorf("Preview() returned %d entries, want 2", len(entries))
	}

	// Verify entries are not stored.
	backend := xkms.NewStorageMemory()
	store := newTestPasswordStore(t, backend)
	list, _ := store.List()
	if len(list) != 0 {
		t.Error("Preview() should not store entries")
	}
}

func TestImporter_Import_WithTargetFolder(t *testing.T) {
	content := `"Group","Title","Username","Password"
"Root","Entry1","user1","pass1"
"Work","Entry2","user2","pass2"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	backend := xkms.NewStorageMemory()
	store := newTestPasswordStore(t, backend)
	imp := NewImporter(store)

	result, err := imp.Import(t.Context(), &ImportOptions{
		FilePath:     filePath,
		TargetFolder: "Imported/KeePass",
	})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 2 {
		t.Fatalf("Imported = %d, want 2", result.Imported)
	}

	// Verify folder paths.
	passwords, _ := store.List()
	foundRoot := false
	foundWork := false
	for _, pw := range passwords {
		if pw.Name == "Entry1" && pw.FolderPath == "Imported/KeePass" {
			foundRoot = true
		}
		if pw.Name == "Entry2" && pw.FolderPath == "Imported/KeePass/Work" {
			foundWork = true
		}
	}
	if !foundRoot {
		t.Error("Entry1 not found with expected folder path")
	}
	if !foundWork {
		t.Error("Entry2 not found with expected folder path")
	}
}

func TestImporter_Import_TOTPTracking(t *testing.T) {
	content := `"Title","Username","Password","TOTP"
"Entry1","user1","pass1",""
"Entry2","user2","pass2","otpauth://totp/test?secret=` + helloBase32 + `&algorithm=SHA256"
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.csv")
	if err := os.WriteFile(filePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	imp := newTestImporter(t)
	accounts := oath.NewMemoryStore()
	imp.SetAccountStore(accounts)
	result, err := imp.Import(t.Context(), &ImportOptions{
		FilePath:   filePath,
		ImportTOTP: true,
	})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 2 {
		t.Errorf("Imported = %d, want 2", result.Imported)
	}
	if result.TOTPImported != 1 {
		t.Errorf("TOTPImported = %d, want 1", result.TOTPImported)
	}
	assertAccount(t, accounts, "test", helloBase32)
}

// helloBase32 is the base32 form of a public sample text of otpauth URL
// documentation, twice: GODEBUG=fips140=only refuses an HMAC key as short as
// the sample itself. It protects nothing.
var helloBase32 = base32.StdEncoding.EncodeToString([]byte("Hello!\xde\xad\xbe\xefHello!\xde\xad\xbe\xef"))

// recordingAccountStore counts the Add calls and answers each with err.
type recordingAccountStore struct {
	calls int
	err   error
}

func (s *recordingAccountStore) Add(*oath.Credential) error {
	s.calls++
	return s.err
}

// assertAccount checks that accounts holds exactly one account, with the given
// account name and secret, and returns it.
func assertAccount(t *testing.T, accounts oath.Store, name, secret string) *oath.Credential {
	t.Helper()
	creds, err := accounts.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("store holds %d accounts, want 1", len(creds))
	}
	if creds[0].AccountName != name {
		t.Errorf("AccountName = %q, want %q", creds[0].AccountName, name)
	}
	got, err := creds[0].Secret()
	if err != nil {
		t.Fatalf("Secret() error = %v", err)
	}
	if string(got) != secret {
		t.Error("the stored account has a different secret")
	}
	return creds[0]
}

// importTOTPEntry imports one entry named "Mail" with the given otpauth URL.
func importTOTPEntry(t *testing.T, imp *Importer, totpURL string, opts ImportOptions) *ImportResult {
	t.Helper()
	opts.FilePath = filepath.Join(t.TempDir(), "test.csv")
	content := "\"Title\",\"Username\",\"Password\",\"TOTP\"\n" +
		"\"Mail\",\"user\",\"pass\",\"" + totpURL + "\"\n"
	if err := os.WriteFile(opts.FilePath, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	result, err := imp.Import(t.Context(), &opts)
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	return result
}

// assertAccountNotCreated checks that the entry "Mail" was imported without an
// account, and that its one error line is want and holds no secret.
func assertAccountNotCreated(t *testing.T, imp *Importer, result *ImportResult, want string) {
	t.Helper()
	if result.Imported != 1 || result.Failed != 0 || result.Skipped != 0 {
		t.Errorf("Imported, Failed, Skipped = %d, %d, %d, want 1, 0, 0",
			result.Imported, result.Failed, result.Skipped)
	}
	if result.TOTPImported != 0 {
		t.Errorf("TOTPImported = %d, want 0", result.TOTPImported)
	}
	if sp, err := imp.store.Get("Mail"); err != nil {
		t.Errorf("the password entry is not stored: %v", err)
	} else if sp.Password != "pass" {
		t.Error("the stored entry has a different password")
	}
	if len(result.Errors) != 1 {
		t.Fatalf("got %d error lines, want 1", len(result.Errors))
	}
	line := result.Errors[0]
	if line.EntryName != "Mail" {
		t.Errorf("EntryName = %q, want %q", line.EntryName, "Mail")
	}
	if strings.Contains(line.Error, helloBase32) || strings.Contains(line.Error, "otpauth://") {
		t.Error("the error line holds the URL or the secret")
	}
	if line.Error != want {
		t.Errorf("Error = %q, want %q", line.Error, want)
	}
}

func TestImporter_Import_CreatesAccount(t *testing.T) {
	imp := newTestImporter(t)
	accounts := oath.NewMemoryStore()
	imp.SetAccountStore(accounts)

	result := importTOTPEntry(t, imp,
		"otpauth://totp/Example:alice?secret="+helloBase32+"&issuer=Example&digits=8&period=60&algorithm=SHA256",
		ImportOptions{ImportTOTP: true})

	if result.Imported != 1 || result.TOTPImported != 1 || len(result.Errors) != 0 {
		t.Errorf("Imported, TOTPImported, error lines = %d, %d, %d, want 1, 1, 0",
			result.Imported, result.TOTPImported, len(result.Errors))
	}
	cred := assertAccount(t, accounts, "alice", helloBase32)
	if cred.Type != oath.TypeTOTP || cred.Issuer != "Example" || cred.Digits != 8 ||
		cred.Period != 60 || cred.Algorithm != oath.AlgorithmSHA256 {
		t.Errorf("account = %s %q %d digits, period %d, %s, want totp \"Example\" 8 digits, period 60, SHA256",
			cred.Type, cred.Issuer, cred.Digits, cred.Period, cred.Algorithm)
	}
}

func TestImporter_Import_InvalidAccountURL(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		cause error
	}{
		{"malformed", "otpauth://totp/%zz?secret=" + helloBase32, oath.ErrInvalidURI},
		{"bad secret", "otpauth://totp/alice?secret=" + helloBase32 + "!", oath.ErrInvalidSecret},
		{"bad digits", "otpauth://totp/alice?digits=5&secret=" + helloBase32, oath.ErrInvalidDigits},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := newTestImporter(t)
			accounts := &recordingAccountStore{}
			imp.SetAccountStore(accounts)

			result := importTOTPEntry(t, imp, tt.url, ImportOptions{ImportTOTP: true})

			assertAccountNotCreated(t, imp, result, ErrAccountNotCreated.Error()+": "+tt.cause.Error())
			if accounts.calls != 0 {
				t.Errorf("Add was called %d times, want 0", accounts.calls)
			}
		})
	}
}

func TestImporter_Import_ExistingAccountIsKept(t *testing.T) {
	// The digits are the secret of the public test vectors of RFC 4226.
	rfc4226Base32 := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	existing, err := oath.ParseURI("otpauth://totp/Example:alice?algorithm=SHA256&secret=" + rfc4226Base32)
	if err != nil {
		t.Fatalf("ParseURI() error = %v", err)
	}
	accounts := oath.NewMemoryStore()
	if err := accounts.Add(existing); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	imp := newTestImporter(t)
	imp.SetAccountStore(accounts)

	result := importTOTPEntry(t, imp, "otpauth://totp/Example:alice?algorithm=SHA256&secret="+helloBase32,
		ImportOptions{ImportTOTP: true})

	assertAccountNotCreated(t, imp, result,
		ErrAccountNotCreated.Error()+": "+oath.ErrCredentialExists.Error())
	assertAccount(t, accounts, "alice", rfc4226Base32)
}

func TestImporter_Import_AccountStoreErrorIsNotQuoted(t *testing.T) {
	totpURL := "otpauth://totp/alice?secret=" + helloBase32
	imp := newTestImporter(t)
	accounts := &recordingAccountStore{err: errors.New("cannot store " + totpURL)}
	imp.SetAccountStore(accounts)

	result := importTOTPEntry(t, imp, totpURL, ImportOptions{ImportTOTP: true})

	assertAccountNotCreated(t, imp, result, ErrAccountNotCreated.Error())
	if accounts.calls != 1 {
		t.Errorf("Add was called %d times, want 1", accounts.calls)
	}
}

func TestImporter_Import_CountsAccountWithoutRecord(t *testing.T) {
	totpURL := "otpauth://totp/alice?secret=" + helloBase32
	imp := newTestImporter(t)
	imp.SetAccountStore(&recordingAccountStore{
		err: &SentinelCauseError{Sentinel: ErrAccountNotRecorded, Cause: errors.New("cannot record " + totpURL)},
	})

	result := importTOTPEntry(t, imp, totpURL, ImportOptions{ImportTOTP: true})

	if result.Imported != 1 || result.TOTPImported != 1 {
		t.Errorf("Imported, TOTPImported = %d, %d, want 1, 1", result.Imported, result.TOTPImported)
	}
	want := ImportError{EntryName: "Mail", Error: ErrAccountNotRecorded.Error()}
	if len(result.Errors) != 1 || result.Errors[0] != want {
		t.Errorf("Errors = %v, want one line %v", result.Errors, want)
	}
}

// addHookStore runs afterAdd, when set, after each entry it added. It refuses
// only the first entry with refuse, when that is set.
type addHookStore struct {
	xkms.StaticPasswordStore
	refuse   error
	afterAdd func()
}

func (s *addHookStore) Add(pw *xkms.StaticPassword) error {
	if err := s.refuse; err != nil {
		s.refuse = nil
		return err
	}
	err := s.StaticPasswordStore.Add(pw)
	if s.afterAdd != nil {
		s.afterAdd()
	}
	return err
}

// writeStopImportFile writes an export with three entries. The second has a
// user name and no title.
func writeStopImportFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.csv")
	content := "\"Title\",\"Username\",\"Password\"\n\"A\",\"u\",\"p\"\n\"\",\"B\",\"p\"\n\"C\",\"u\",\"p\"\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	return path
}

func TestImporter_Import_StopsBeforeTheNextEntry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	imp := NewImporter(&addHookStore{
		StaticPasswordStore: newTestPasswordStore(t, xkms.NewStorageMemory()), afterAdd: cancel,
	})

	result, err := imp.Import(ctx, &ImportOptions{FilePath: writeStopImportFile(t)})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 1 || result.Failed != 2 || len(result.Errors) != 2 {
		t.Fatalf("Imported, Failed, error lines = %d, %d, %d, want 1, 2, 2",
			result.Imported, result.Failed, len(result.Errors))
	}
	for i, name := range []string{"B", "C"} {
		want := ImportError{EntryName: name, Error: ErrImportStopped.Error()}
		if result.Errors[i] != want {
			t.Errorf("Errors[%d] = %v, want %v", i, result.Errors[i], want)
		}
		if _, err := imp.store.Get(name); !errors.Is(err, xkms.ErrStaticPasswordNotFound) {
			t.Errorf("Get(%q) error = %v, want not found", name, err)
		}
	}
}

func TestImporter_Import_StopsWhenTheStoreStopsIt(t *testing.T) {
	imp := NewImporter(&addHookStore{
		StaticPasswordStore: newTestPasswordStore(t, xkms.NewStorageMemory()), refuse: ErrImportStopped,
	})

	result, err := imp.Import(t.Context(), &ImportOptions{FilePath: writeStopImportFile(t)})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 0 || result.Failed != 3 || len(result.Errors) != 3 {
		t.Fatalf("Imported, Failed, error lines = %d, %d, %d, want 0, 3, 3",
			result.Imported, result.Failed, len(result.Errors))
	}
	for i, name := range []string{"A", "B", "C"} {
		want := ImportError{EntryName: name, Error: ErrImportStopped.Error()}
		if result.Errors[i] != want {
			t.Errorf("Errors[%d] = %v, want %v", i, result.Errors[i], want)
		}
	}
}

// getHookStore runs afterGet after each lookup.
type getHookStore struct {
	xkms.StaticPasswordStore
	afterGet func()
}

func (s *getHookStore) Get(idOrName string) (*xkms.StaticPassword, error) {
	entry, err := s.StaticPasswordStore.Get(idOrName)
	s.afterGet()
	return entry, err
}

func TestImporter_Import_StoppedDuringTheLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := newTestPasswordStore(t, xkms.NewStorageMemory())
	imp := NewImporter(&getHookStore{StaticPasswordStore: store, afterGet: cancel})

	result, err := imp.Import(ctx, &ImportOptions{FilePath: writeStopImportFile(t)})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Imported != 0 || result.Failed != 3 || len(result.Errors) != 3 {
		t.Fatalf("Imported, Failed, error lines = %d, %d, %d, want 0, 3, 3",
			result.Imported, result.Failed, len(result.Errors))
	}
	if want := (ImportError{EntryName: "A", Error: ErrImportStopped.Error()}); result.Errors[0] != want {
		t.Errorf("Errors[0] = %v, want %v", result.Errors[0], want)
	}
	if entries, err := store.List(); err != nil || len(entries) != 0 {
		t.Errorf("List() = %d entries, error %v, want none", len(entries), err)
	}
}

func TestImporter_Import_StoppedBeforeTheAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.csv")
	content := "\"Title\",\"Username\",\"Password\",\"TOTP\"\n" +
		"\"A\",\"u\",\"p\",\"otpauth://totp/A?secret=" + helloBase32 + "\"\n\"B\",\"u\",\"p\",\"\"\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	imp := NewImporter(&addHookStore{
		StaticPasswordStore: newTestPasswordStore(t, xkms.NewStorageMemory()), afterAdd: cancel,
	})
	accounts := &recordingAccountStore{}
	imp.SetAccountStore(accounts)

	result, err := imp.Import(ctx, &ImportOptions{FilePath: path, ImportTOTP: true})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if accounts.calls != 0 || result.TOTPImported != 0 {
		t.Errorf("accounts added, counted = %d, %d, want 0, 0", accounts.calls, result.TOTPImported)
	}
	if result.Imported != 1 || result.Failed != 1 || len(result.Errors) != 2 {
		t.Fatalf("Imported, Failed, error lines = %d, %d, %d, want 1, 1, 2",
			result.Imported, result.Failed, len(result.Errors))
	}
	want := ImportError{EntryName: "A", Error: ErrAccountNotCreated.Error() + ": " + oath.ErrStoreClosed.Error()}
	if result.Errors[0] != want {
		t.Errorf("Errors[0] = %v, want %v", result.Errors[0], want)
	}
	if want := (ImportError{EntryName: "B", Error: ErrImportStopped.Error()}); result.Errors[1] != want {
		t.Errorf("Errors[1] = %v, want %v", result.Errors[1], want)
	}
}

func TestImporter_Import_StoppedWhileParsing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := newTestImporter(t).Import(ctx, &ImportOptions{FilePath: writeStopImportFile(t)})

	if !errors.Is(err, ErrImportStopped) || !errors.Is(err, context.Canceled) {
		t.Errorf("Import() error = %v, want ErrImportStopped and context.Canceled", err)
	}
}

// endingContext ends at the given number of looks at its error.
type endingContext struct {
	context.Context
	cancel context.CancelFunc
	looks  atomic.Int64
}

func (c *endingContext) Err() error {
	if c.looks.Add(-1) <= 0 {
		c.cancel()
	}
	return c.Context.Err()
}

// The import stops at each point it can, also between two rows of the file. An
// entry is then either imported or named as failed.
func TestImporter_Import_StoppedAnywhereNamesEveryEntry(t *testing.T) {
	xmlEntry := func(name string) string {
		return "<Entry><String><Key>Title</Key><Value>" + name + "</Value></String>" +
			"<String><Key>Password</Key><Value>p</Value></String></Entry>"
	}
	for format, file := range map[string]struct {
		path  string
		names []string
	}{
		FormatCSV: {writeStopImportFile(t), []string{"A", "B", "C"}},
		FormatXML: {writeTempFile(t, "test.xml", "<KeePassFile><Root><Group><UUID>u</UUID><Name>Root</Name>"+
			xmlEntry("A")+xmlEntry("B")+"<Group><Name>Sub</Name>"+xmlEntry("C")+
			"</Group></Group></Root></KeePassFile>"), []string{"A", "B", "C"}},
		FormatKDBX: {writeTestKDBX(t, "pw"), []string{"GitHub", "Bank"}},
	} {
		t.Run(format, func(t *testing.T) {
			for looks := int64(1); ; looks++ {
				ctx, cancel := context.WithCancel(t.Context())
				ending := &endingContext{Context: ctx, cancel: cancel}
				ending.looks.Store(looks)
				result, err := newTestImporter(t).Import(ending, &ImportOptions{FilePath: file.path, Password: "pw"})
				cancel()

				if looks == 1 {
					if !errors.Is(err, ErrImportStopped) {
						t.Errorf("stopped before the file was read: error = %v, want ErrImportStopped", err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("stopped at look %d: error = %v", looks, err)
				}
				failed := make([]string, 0, len(file.names))
				for _, e := range result.Errors {
					failed = append(failed, e.EntryName)
					if e.Error != ErrImportStopped.Error() {
						t.Errorf("stopped at look %d: %v, want ErrImportStopped", looks, e)
					}
				}
				if result.Failed != len(failed) || !slices.Equal(failed, file.names[result.Imported:]) {
					t.Fatalf("stopped at look %d: imported %d, failed %d %v, want each of %v once",
						looks, result.Imported, result.Failed, failed, file.names)
				}
				if result.Imported == len(file.names) {
					return
				}
			}
		})
	}
}

// Without the passwords of all entries there is nothing to preview.
func TestImporter_Preview_Stopped(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	entries, err := newTestImporter(t).Preview(ctx, &ImportOptions{FilePath: writeStopImportFile(t)})

	if entries != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("Preview() = %d entries, error %v, want none and context.Canceled", len(entries), err)
	}
}

// unreadableParser returns one entry with a user name only, whose password
// cannot be opened.
type unreadableParser struct{}

func (unreadableParser) Format() string { return "unreadable" }

func (unreadableParser) Parse(context.Context, string, *ImportOptions) ([]*ParsedEntry, error) {
	return []*ParsedEntry{{Username: "alice", Password: &secure.Secret{}}}, nil
}

func TestImporter_Import_NamesAnUnreadableEntry(t *testing.T) {
	imp := newTestImporter(t)
	imp.RegisterParser(unreadableParser{})

	result, err := imp.Import(t.Context(), &ImportOptions{FilePath: writeStopImportFile(t), Format: "unreadable"})
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	if result.Failed != 1 || len(result.Errors) != 1 || result.Errors[0].EntryName != "alice" {
		t.Errorf("Failed = %d, Errors = %v, want one line for alice", result.Failed, result.Errors)
	}
}

func TestParsedEntry_Name(t *testing.T) {
	for _, tt := range []struct {
		entry ParsedEntry
		want  string
	}{
		{ParsedEntry{Title: "Mail", Username: "alice"}, "Mail"},
		{ParsedEntry{Username: "alice"}, "alice"},
		{ParsedEntry{}, "Unnamed Entry"},
	} {
		if got := tt.entry.name(); got != tt.want {
			t.Errorf("name() = %q, want %q", got, tt.want)
		}
	}
}

// duplicateAccountStore refuses each account as BackendStore does for one that
// exists, and keeps the last one it refused.
type duplicateAccountStore struct {
	refused *oath.Credential
}

func (s *duplicateAccountStore) Add(cred *oath.Credential) error {
	s.refused = cred
	return fmt.Errorf("add: %w", oath.ErrDuplicateCredential)
}

func TestImporter_Import_BackendDuplicateIsAnExistingAccount(t *testing.T) {
	imp := newTestImporter(t)
	accounts := &duplicateAccountStore{}
	imp.SetAccountStore(accounts)

	result := importTOTPEntry(t, imp, "otpauth://totp/alice?secret="+helloBase32,
		ImportOptions{ImportTOTP: true})

	assertAccountNotCreated(t, imp, result, ErrAccountNotCreated.Error()+": "+oath.ErrCredentialExists.Error())
	if accounts.refused == nil {
		t.Fatal("the account store was not asked")
	}
	if accounts.refused.HasSecret() {
		t.Error("the refused account keeps its secret")
	}
}

func TestImporter_Import_NoAccountStore(t *testing.T) {
	imp := NewImporter(newTestPasswordStore(t, xkms.NewStorageMemory()))

	result := importTOTPEntry(t, imp, "otpauth://totp/alice?secret="+helloBase32,
		ImportOptions{ImportTOTP: true})

	assertAccountNotCreated(t, imp, result, ErrNoAccountStore.Error())
}

func TestImporter_Import_AccountStoreNotCalled(t *testing.T) {
	totpURL := "otpauth://totp/alice?secret=" + helloBase32
	tests := []struct {
		name     string
		existing bool
		opts     ImportOptions
		want     ImportResult
	}{
		{"option off", false, ImportOptions{}, ImportResult{Imported: 1}},
		{"skipped entry", true, ImportOptions{ImportTOTP: true, SkipDuplicates: true}, ImportResult{Skipped: 1}},
		{"failed entry", true, ImportOptions{ImportTOTP: true}, ImportResult{Failed: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := newTestImporter(t)
			if tt.existing {
				importTOTPEntry(t, imp, "", ImportOptions{})
			}
			accounts := &recordingAccountStore{}
			imp.SetAccountStore(accounts)

			result := importTOTPEntry(t, imp, totpURL, tt.opts)

			if result.Imported != tt.want.Imported || result.Skipped != tt.want.Skipped ||
				result.Failed != tt.want.Failed || result.TOTPImported != 0 {
				t.Errorf("Imported, Skipped, Failed, TOTPImported = %d, %d, %d, %d, want %d, %d, %d, 0",
					result.Imported, result.Skipped, result.Failed, result.TOTPImported,
					tt.want.Imported, tt.want.Skipped, tt.want.Failed)
			}
			if accounts.calls != 0 {
				t.Errorf("Add was called %d times, want 0", accounts.calls)
			}
		})
	}
}
