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
	"errors"
	"os"
	"path/filepath"
	"strings"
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
// now on when it ends. A store leaves the credentials it handed out alone, and
// the protected memory of the test process is limited.
func releaseSecretBuffers(t *testing.T) {
	t.Helper()
	old := newSecretBuffer
	var made []*secure.Buffer
	newSecretBuffer = func(b []byte) (*secure.Buffer, error) {
		buf, err := old(b)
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

func TestFileStore_Update_SaveFails_FileUnreadable(t *testing.T) {
	f := newUndoFixture(t)
	cred := f.get(t, "a")
	want := codeAt(t, cred)
	f.breakFile(t)
	withSecret(cred, undoOtherSecret)

	requireSaveError(t, f.store.Update(cred))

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
	requireSaveError(t, f.store.Update(cred))

	restored := f.get(t, "a")
	withSecret(restored, undoOtherSecret)
	requireSaveError(t, f.store.Update(restored))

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
	// The first buffer is for the copy to go back to, the second for the
	// record of the new secret.
	for name, buffers := range map[string]int{"copy to go back to": 0, "saved record": 1} {
		t.Run(name, func(t *testing.T) {
			f := newUndoFixture(t)
			cred := withSecret(createTestCredential("a", "Changed"), undoOtherSecret)
			restore := limitSecretBuffers(t, buffers)

			err := f.store.Update(cred)

			restore()
			if !errors.Is(err, ErrProtectedMemory) {
				t.Fatalf("Update error = %v, want %v", err, ErrProtectedMemory)
			}
			f.requireUnchanged(t)
		})
	}
}

func TestNewFileStore_NoProtectedMemoryForSavedRecord(t *testing.T) {
	f := newUndoFixture(t)
	limitSecretBuffers(t, 2) // the two accounts of the file

	if _, err := NewFileStore(f.path); !errors.Is(err, ErrProtectedMemory) {
		t.Fatalf("NewFileStore error = %v, want %v", err, ErrProtectedMemory)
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
	oldLive, oldSaved := f.get(t, "a"), f.store.saved["a"].secret

	if err := f.store.Update(withSecret(createTestCredential("a", "Alpha"), undoOtherSecret)); err != nil {
		t.Fatalf("Update: %v", err)
	}
	requireAlive(t, "saved secret after it was replaced", oldSaved, false)
	requireAlive(t, "secret of a caller after Update", oldLive.secret, true)

	live, saved := f.get(t, "a"), f.store.saved["a"].secret
	if err := f.store.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	requireAlive(t, "saved secret after Delete", saved, false)
	requireAlive(t, "secret of a caller after Delete", live.secret, true)

	live, saved = f.get(t, "b"), f.store.saved["b"].secret
	if err := f.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireAlive(t, "saved secret after Close", saved, false)
	requireAlive(t, "secret of a caller after Close", live.secret, true)
}
