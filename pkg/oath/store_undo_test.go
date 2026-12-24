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

package oath

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// undoOtherSecret is a valid secret that differs from rfcTestSecret.
const undoOtherSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// undoFixture is a file store with the accounts "a" (Alpha) and "b" (Beta).
type undoFixture struct {
	store *FileStore
	path  string
}

func newUndoFixture(t *testing.T) *undoFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, cred := range []*Credential{
		createTestCredential("a", "Alpha"),
		createTestCredential("b", "Beta"),
	} {
		if err := store.Add(cred); err != nil {
			t.Fatalf("Add(%q): %v", cred.ID, err)
		}
	}
	return &undoFixture{store: store, path: path}
}

// move renames the credential file and points the store at the new name.
func (f *undoFixture) move(t *testing.T, name string) {
	t.Helper()
	to := filepath.Join(filepath.Dir(f.store.path), name)
	if err := os.Rename(f.store.path, to); err != nil {
		t.Fatalf("rename: %v", err)
	}
	f.store.path = to
}

// breakSave makes every save fail while the file stays readable. The file
// name is as long as a name can be, so the longer name of the temporary file
// is refused, for root too.
func (f *undoFixture) breakSave(t *testing.T) {
	t.Helper()
	f.move(t, strings.Repeat("c", 250))
}

// repairSave makes saves work again.
func (f *undoFixture) repairSave(t *testing.T) {
	t.Helper()
	f.move(t, filepath.Base(f.path))
}

// requireSaveError checks that err is the error of the failed write.
func requireSaveError(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, fsutil.ErrWriteFile) {
		t.Fatalf("error = %v, want %v", err, fsutil.ErrWriteFile)
	}
}

// requireAccounts checks that store holds exactly the accounts in want (ID to
// name), each with the values createTestCredential gave it.
func requireAccounts(t *testing.T, store *FileStore, want map[string]string) {
	t.Helper()
	list, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != len(want) {
		t.Errorf("store has %d accounts, want %d", len(list), len(want))
	}
	for id, name := range want {
		cred, err := store.Get(id)
		if err != nil {
			t.Errorf("Get(%q): %v", id, err)
			continue
		}
		if cred.Name != name || cred.Digits != 6 || cred.Counter != 0 {
			t.Errorf("account %q = name %q, digits %d, counter %d; want %q, 6, 0",
				id, cred.Name, cred.Digits, cred.Counter, name)
		}
		secret, err := cred.Secret()
		if err != nil {
			t.Errorf("Secret of %q: %v", id, err)
		} else if string(secret) != rfcTestSecret {
			t.Errorf("account %q does not have its old secret", id)
		}
	}
}

// requireUnchanged checks the two accounts of the fixture in memory, after
// opening the file again, and after the next save that works.
func (f *undoFixture) requireUnchanged(t *testing.T) {
	t.Helper()
	want := map[string]string{"a": "Alpha", "b": "Beta"}
	requireAccounts(t, f.store, want)
	requireAccounts(t, f.reopen(t), want)

	f.repairSave(t)
	if err := f.store.Add(createTestCredential("c", "Gamma")); err != nil {
		t.Fatalf("Add once saving works again: %v", err)
	}
	want["c"] = "Gamma"
	requireAccounts(t, f.store, want)
	requireAccounts(t, f.reopen(t), want)
}

// reopen opens the credential file in a second store.
func (f *undoFixture) reopen(t *testing.T) *FileStore {
	t.Helper()
	store, err := NewFileStore(f.store.path)
	if err != nil {
		t.Fatalf("open again: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestFileStore_Add_SaveFails(t *testing.T) {
	f := newUndoFixture(t)
	f.breakSave(t)

	requireSaveError(t, f.store.Add(createTestCredential("new", "New")))

	f.requireUnchanged(t)
}

// checkAddAfterEnd checks that an account added under an ended context changes
// neither the store nor its file, and that it can be added later.
func checkAddAfterEnd(t *testing.T, add func(context.Context, *Credential) error, list func() ([]*Credential, error), path string) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := add(ctx, createTestCredential("c", "Gamma")); !errors.Is(err, context.Canceled) {
		t.Fatalf("AddContext after the end = %v, want context.Canceled", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(after) != string(before) {
		t.Error("the file was written")
	}
	if creds, err := list(); err != nil || len(creds) != 2 {
		t.Errorf("List = %d accounts, %v, want 2", len(creds), err)
	}
	if err := add(t.Context(), createTestCredential("c", "Gamma")); err != nil {
		t.Errorf("AddContext = %v", err)
	}
}

func TestFileStore_AddContext_AfterTheEnd(t *testing.T) {
	f := newUndoFixture(t)
	checkAddAfterEnd(t, f.store.AddContext, f.store.List, f.path)
}

func TestCompositeStore_AddContext_AfterTheEnd(t *testing.T) {
	f := newUndoFixture(t)
	store := NewCompositeStore("files")
	store.Register("files", f.store)
	checkAddAfterEnd(t, store.AddContext, store.List, f.path)
}

func TestCompositeStore_AddContext_AfterTheEndWithAnotherStore(t *testing.T) {
	store, first, _ := setupCompositeStore()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := store.AddContext(ctx, createTestCredential("c", "Gamma")); !errors.Is(err, context.Canceled) {
		t.Errorf("AddContext after the end = %v, want context.Canceled", err)
	}
	if creds, err := first.List(); err != nil || len(creds) != 0 {
		t.Errorf("List = %d accounts, %v, want none", len(creds), err)
	}
}

func TestFileStore_Add_AgainAfterSaveFails(t *testing.T) {
	f := newUndoFixture(t)
	cred := createTestCredential("new", "New")
	f.breakSave(t)
	requireSaveError(t, f.store.Add(cred))
	f.repairSave(t)

	if err := f.store.Add(cred); err != nil {
		t.Fatalf("second Add: %v", err)
	}

	want := map[string]string{"a": "Alpha", "b": "Beta", "new": "New"}
	requireAccounts(t, f.store, want)
	requireAccounts(t, f.reopen(t), want)
}

func TestFileStore_Update_SaveFails(t *testing.T) {
	f := newUndoFixture(t)
	cred := createTestCredential("a", "Changed")
	cred.Digits = 8
	f.breakSave(t)

	requireSaveError(t, f.store.Update(cred))

	f.requireUnchanged(t)
}

func TestFileStore_Update_SaveFails_StorePointer(t *testing.T) {
	f := newUndoFixture(t)
	cred, err := f.store.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	cred.Name = "Changed"
	cred.Counter++
	f.breakSave(t)

	requireSaveError(t, f.store.Update(cred))

	f.requireUnchanged(t)
}

func TestFileStore_Update_SaveFails_StorePointerLoaded(t *testing.T) {
	f := newUndoFixture(t)
	f.store = f.reopen(t)
	cred, err := f.store.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	cred.Counter++
	f.breakSave(t)

	requireSaveError(t, f.store.Update(cred))

	f.requireUnchanged(t)
}

func TestFileStore_Update_SaveFails_StorePointerNewSecret(t *testing.T) {
	f := newUndoFixture(t)
	cred, err := f.store.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	withSecret(cred, undoOtherSecret)
	f.breakSave(t)

	requireSaveError(t, f.store.Update(cred))

	f.requireUnchanged(t)
}

func TestFileStore_Delete_SaveFails(t *testing.T) {
	f := newUndoFixture(t)
	f.breakSave(t)

	requireSaveError(t, f.store.Delete("a"))

	f.requireUnchanged(t)
}

func TestFileStore_Delete_ByName_SaveFails(t *testing.T) {
	f := newUndoFixture(t)
	f.breakSave(t)

	requireSaveError(t, f.store.Delete("ALPHA"))

	f.requireUnchanged(t)
}
