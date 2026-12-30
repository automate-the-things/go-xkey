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
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// undoOtherSecret is a valid secret that differs from rfcTestSecret.
const undoOtherSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// undoFixture is a file store with the accounts "a" (Alpha) and "b" (Beta).
type undoFixture struct {
	store *FileStore
	path  string
}

// releaseSecretBuffers destroys every secret buffer that the test makes from
// now on when it ends. The tests do not release each credential they get, and
// the protected memory of the test process is limited.
func releaseSecretBuffers(t *testing.T) {
	t.Helper()
	old := newSecretBuffer
	var mu sync.Mutex
	var made []*secure.Buffer
	newSecretBuffer = func(b []byte) (*secure.Buffer, error) {
		buf, err := old(b)
		mu.Lock()
		defer mu.Unlock()
		made = append(made, buf)
		return buf, err
	}
	t.Cleanup(func() {
		newSecretBuffer = old
		for _, buf := range made {
			buf.Destroy()
		}
	})
}

func newUndoFixture(t *testing.T) *undoFixture {
	t.Helper()
	releaseSecretBuffers(t)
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

// breakFile makes the credential file impossible to read and to write, for
// root too: its directory is gone.
func (f *undoFixture) breakFile(t *testing.T) {
	t.Helper()
	dir := filepath.Dir(f.store.path)
	if err := os.Rename(dir, dir+"-away"); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

// get returns the account with the given ID.
func (f *undoFixture) get(t *testing.T, id string) *Credential {
	t.Helper()
	cred, err := f.store.Get(id)
	if err != nil {
		t.Fatalf("Get(%q): %v", id, err)
	}
	return cred
}

// errNoSecretBuffer is the error of a failed protected memory allocation.
var errNoSecretBuffer = errors.New("test: no protected memory")

// limitSecretBuffers lets n more secret buffers be made and refuses the rest,
// until the returned function is called.
func limitSecretBuffers(t *testing.T, n int) (restore func()) {
	t.Helper()
	old := newSecretBuffer
	restore = func() { newSecretBuffer = old }
	t.Cleanup(restore)
	newSecretBuffer = func(b []byte) (*secure.Buffer, error) {
		if n == 0 {
			return nil, errNoSecretBuffer
		}
		n--
		return old(b)
	}
	return restore
}

// codeAt returns the code of cred at a fixed time.
func codeAt(t *testing.T, cred *Credential) string {
	t.Helper()
	gen, err := NewGenerator(cred)
	if err != nil {
		t.Fatalf("NewGenerator: %v", err)
	}
	code, err := gen.GenerateAt(time.Unix(1111111109, 0))
	if err != nil {
		t.Fatalf("GenerateAt: %v", err)
	}
	return code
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
	add := func(ctx context.Context, cred *Credential) error {
		unlock, err := f.store.lockForAdd(false)
		if err != nil {
			return err
		}
		defer unlock()
		return f.store.add(ctx, cred)
	}
	checkAddAfterEnd(t, add, f.store.List, f.path)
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

// requireNoFile checks that a change failed because its directory is gone.
func requireNoFile(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want %v", err, os.ErrNotExist)
	}
}

func TestFileStore_Update_SaveFails_FileUnreadable(t *testing.T) {
	f := newUndoFixture(t)
	cred := f.get(t, "a")
	want := codeAt(t, cred)
	f.breakFile(t)
	withSecret(cred, undoOtherSecret)

	requireNoFile(t, f.store.Update(cred))

	if got := codeAt(t, f.get(t, "a")); got != want {
		t.Errorf("code = %s, want the code of the old secret %s", got, want)
	}
}

func TestFileStore_Update_SaveFails_ThenOldPointerChanges(t *testing.T) {
	for name, secret := range map[string]string{"replaced": undoOtherSecret, "cleared": ""} {
		t.Run(name, func(t *testing.T) {
			f := newUndoFixture(t)
			old := f.get(t, "a")
			old.Counter++
			f.breakSave(t)
			requireSaveError(t, f.store.Update(old))

			withSecret(old, secret)

			f.requireUnchanged(t)
		})
	}
}

func TestFileStore_Update_SaveFailsTwice_RestoredPointerChanges(t *testing.T) {
	f := newUndoFixture(t)
	f.breakFile(t)
	cred := f.get(t, "a")
	cred.Counter++
	requireNoFile(t, f.store.Update(cred))

	restored := f.get(t, "a")
	withSecret(restored, undoOtherSecret)
	requireNoFile(t, f.store.Update(restored))

	dir := filepath.Dir(f.path)
	if err := os.Rename(dir+"-away", dir); err != nil {
		t.Fatalf("rename: %v", err)
	}
	f.requireUnchanged(t)
}

func TestFileStore_Update_CounterRaisedWhileSaving(t *testing.T) {
	f := newUndoFixture(t)
	cred := f.get(t, "a")
	write := f.store.write
	f.store.write = func(path string, data []byte, perm os.FileMode) error {
		cred.Counter = 7
		return write(path, data, perm)
	}
	cred.Counter = 1
	if err := f.store.Update(cred); err != nil {
		t.Fatalf("Update: %v", err)
	}

	// The next change reads the file again, so look at both before it.
	requireStored(t, f.store, "Alpha", 1, rfcTestSecret)
	requireStored(t, f.reopen(t), "Alpha", 1, rfcTestSecret)

	f.breakSave(t)
	requireSaveError(t, f.store.Update(cred))

	inFile, err := f.reopen(t).Get("a")
	if err != nil {
		t.Fatalf("Get from the file: %v", err)
	}
	if got := f.get(t, "a").Counter; got != 1 || inFile.Counter != 1 {
		t.Errorf("counter = %d in the store and %d in the file, want 1 in both", got, inFile.Counter)
	}
}

func TestFileStore_Add_NoProtectedMemory(t *testing.T) {
	f := newUndoFixture(t)
	cred := createTestCredential("new", "New")
	restore := limitSecretBuffers(t, 0)

	err := f.store.Add(cred)

	restore()
	if !errors.Is(err, ErrProtectedMemory) || !errors.Is(err, errNoSecretBuffer) {
		t.Fatalf("Add error = %v, want %v", err, ErrProtectedMemory)
	}
	f.requireUnchanged(t)
}

func TestFileStore_Update_NoProtectedMemory(t *testing.T) {
	for name, change := range map[string]func(*Credential){
		"counter": func(cred *Credential) { cred.Counter++ },
		"secret":  func(cred *Credential) { withSecret(cred, undoOtherSecret) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newUndoFixture(t)
			cred := f.get(t, "a")
			cred.Name = "Changed"
			change(cred)
			restore := limitSecretBuffers(t, 0)

			err := f.store.Update(cred)

			restore()
			if !errors.Is(err, ErrProtectedMemory) {
				t.Fatalf("Update error = %v, want %v", err, ErrProtectedMemory)
			}
			f.requireUnchanged(t)
		})
	}
}

// requireAlive checks whether the secret buffer called name still exists.
func requireAlive(t *testing.T, name string, buf *secure.Buffer, want bool) {
	t.Helper()
	if got := buf.IsAlive(); got != want {
		t.Errorf("%s: alive = %v, want %v", name, got, want)
	}
}

func TestFileStore_DestroysOnlyItsOwnSecrets(t *testing.T) {
	f := newUndoFixture(t)
	copied, own := f.get(t, "a"), f.store.creds["a"].secret

	if err := f.store.Update(withSecret(createTestCredential("a", "Alpha"), undoOtherSecret)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	requireAlive(t, "secret of the store after it was replaced", own, false)
	requireAlive(t, "secret of a caller after Update", copied.secret, true)

	copied, own = f.get(t, "a"), f.store.creds["a"].secret
	if err := f.store.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	requireAlive(t, "secret of the store after Delete", own, false)
	requireAlive(t, "secret of a caller after Delete", copied.secret, true)

	copied, own = f.get(t, "b"), f.store.creds["b"].secret
	if err := f.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireAlive(t, "secret of the store after Close", own, false)
	requireAlive(t, "secret of a caller after Close", copied.secret, true)
}
