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
	"sync"
	"testing"

	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// copyStores returns one empty store of each kind that keeps credentials in
// memory, by name.
func copyStores(t *testing.T) map[string]Store {
	t.Helper()
	releaseSecretBuffers(t)
	file, err := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	composite := NewCompositeStore("one")
	composite.Register("one", NewMemoryStore())
	composite.Register("two", NewMemoryStore())
	stores := map[string]Store{"file": file, "memory": NewMemoryStore(), "composite": composite}
	t.Cleanup(func() {
		for _, store := range stores {
			_ = store.Close()
		}
	})
	return stores
}

// countSecretBuffers records every secret buffer made from now on. The
// returned function says how many of them are not released.
func countSecretBuffers(t *testing.T) (alive func() int) {
	t.Helper()
	old := newSecretBuffer
	var made []*secure.Buffer
	newSecretBuffer = func(b []byte) (*secure.Buffer, error) {
		buf, err := old(b)
		if err == nil {
			made = append(made, buf)
		}
		return buf, err
	}
	t.Cleanup(func() { newSecretBuffer = old })
	return func() int {
		n := 0
		for _, buf := range made {
			if buf.IsAlive() {
				n++
			}
		}
		return n
	}
}

// mustAdd adds an account to store and returns the credential it passed in.
func mustAdd(t *testing.T, store Store, id, name string) *Credential {
	t.Helper()
	cred := createTestCredential(id, name)
	if err := store.Add(cred); err != nil {
		t.Fatalf("Add(%q): %v", id, err)
	}
	return cred
}

// requireStored checks the values of the account "a" in store.
func requireStored(t *testing.T, store Store, name string, counter uint64, secret string) {
	t.Helper()
	cred, err := store.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer cred.Destroy()
	got, err := cred.Secret()
	if err != nil {
		t.Fatalf("Secret: %v", err)
	}
	if cred.Name != name || cred.Counter != counter {
		t.Errorf("stored name %q, counter %d; want %q, %d", cred.Name, cred.Counter, name, counter)
	}
	if string(got) != secret {
		t.Error("the stored secret is not the expected one")
	}
}

func TestStore_CallerChangesDoNotReachTheStore(t *testing.T) {
	first := func(t *testing.T, store Store) *Credential {
		t.Helper()
		list, err := store.List()
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		return list[0]
	}
	get := func(t *testing.T, store Store, key string) *Credential {
		t.Helper()
		cred, err := store.Get(key)
		if err != nil {
			t.Fatalf("Get(%q): %v", key, err)
		}
		return cred
	}
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			added := mustAdd(t, store, "a", "Alpha")
			updated := createTestCredential("a", "Alpha")
			if err := store.Update(updated); err != nil {
				t.Fatalf("Update: %v", err)
			}
			for from, cred := range map[string]*Credential{
				"Add":         added,
				"Update":      updated,
				"Get by ID":   get(t, store, "a"),
				"Get by name": get(t, store, "ALPHA"),
				"List":        first(t, store),
			} {
				t.Run(from, func(t *testing.T) {
					cred.Name = "Changed"
					cred.Counter = 9
					withSecret(cred, undoOtherSecret)
					requireStored(t, store, "Alpha", 0, rfcTestSecret)

					cred.Destroy()
					requireStored(t, store, "Alpha", 0, rfcTestSecret)
				})
			}
		})
	}
}

func TestStore_UpdateStoresTheChangedCopy(t *testing.T) {
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			mustAdd(t, store, "a", "Alpha")
			cred, err := store.Get("a")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			cred.Counter = 3
			withSecret(cred, undoOtherSecret)

			if err := store.Update(cred); err != nil {
				t.Fatalf("Update: %v", err)
			}

			requireStored(t, store, "Alpha", 3, undoOtherSecret)
		})
	}
}

func TestStore_NoProtectedMemoryForTheCopy(t *testing.T) {
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			mustAdd(t, store, "a", "Alpha")
			mustAdd(t, store, "b", "Beta")
			changed, err := store.Get("a")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			changed.Name = "Changed"
			added := createTestCredential("c", "Gamma")
			alive := countSecretBuffers(t)

			for name, call := range map[string]struct {
				buffers int
				run     func() error
			}{
				"Get by ID":   {0, func() error { _, err := store.Get("a"); return err }},
				"Get by name": {0, func() error { _, err := store.Get("ALPHA"); return err }},
				"List":        {1, func() error { _, err := store.List(); return err }},
				"Add":         {0, func() error { return store.Add(added) }},
				"Update":      {0, func() error { return store.Update(changed) }},
			} {
				restore := limitSecretBuffers(t, call.buffers)
				err := call.run()
				restore()
				if !errors.Is(err, ErrProtectedMemory) {
					t.Errorf("%s error = %v, want %v", name, err, ErrProtectedMemory)
				}
			}

			if n := alive(); n != 0 {
				t.Errorf("%d secret buffers are not released", n)
			}
			requireStored(t, store, "Alpha", 0, rfcTestSecret)
			if _, err := store.Get("c"); !errors.Is(err, ErrCredentialNotFound) {
				t.Errorf("Get of the refused account: error = %v, want %v", err, ErrCredentialNotFound)
			}
		})
	}
}

// listFailStore is a store whose List fails.
type listFailStore struct{ Store }

func (listFailStore) List() ([]*Credential, error) { return nil, errNoSecretBuffer }

func TestCompositeStore_List_OneStoreFails(t *testing.T) {
	releaseSecretBuffers(t)
	// The order of the stores is random, so the failing one is not always
	// asked last.
	for range 50 {
		good := NewMemoryStore()
		mustAdd(t, good, "a", "Alpha")
		store := NewCompositeStore("good")
		store.Register("good", good)
		store.Register("bad", listFailStore{NewMemoryStore()})
		alive := countSecretBuffers(t)

		if _, err := store.List(); !errors.Is(err, errNoSecretBuffer) {
			t.Fatalf("List error = %v, want %v", err, errNoSecretBuffer)
		}

		if n := alive(); n != 0 {
			t.Fatalf("%d secret buffers are not released", n)
		}
	}
}

func TestStore_CounterRaisedWhileAnotherIsSaved(t *testing.T) {
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			hotp := createTestCredential("a", "Alpha")
			hotp.Type = TypeHOTP
			if err := store.Add(hotp); err != nil {
				t.Fatalf("Add: %v", err)
			}
			mustAdd(t, store, "b", "Beta")
			got, err := store.Get("a")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			other := createTestCredential("b", "Beta")

			var wg sync.WaitGroup
			for _, cred := range []*Credential{hotp, got} {
				gen, err := NewGenerator(cred)
				if err != nil {
					t.Fatalf("NewGenerator: %v", err)
				}
				wg.Go(func() {
					for range 1000 {
						gen.IncrementCounter()
					}
				})
			}
			for range 20 {
				if err := store.Update(other); err != nil {
					t.Errorf("Update: %v", err)
				}
				list, err := store.List()
				if err != nil {
					t.Errorf("List: %v", err)
				}
				destroyAll(list)
			}
			wg.Wait()

			requireStored(t, store, "Alpha", 0, rfcTestSecret)
		})
	}
}

func TestStore_ManyReadsReleaseTheirCopies(t *testing.T) {
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			mustAdd(t, store, "a", "Alpha")
			mustAdd(t, store, "b", "Beta")
			alive := countSecretBuffers(t)

			for i := range 1000 {
				cred, err := store.Get("a")
				if err != nil {
					t.Fatalf("Get %d: %v", i, err)
				}
				cred.Destroy()
				list, err := store.List()
				if err != nil {
					t.Fatalf("List %d: %v", i, err)
				}
				destroyAll(list)
			}

			if n := alive(); n != 0 {
				t.Errorf("%d secret buffers are not released", n)
			}
		})
	}
}

func TestStore_ChangesReleaseWhatTheyReplace(t *testing.T) {
	for kind, store := range copyStores(t) {
		t.Run(kind, func(t *testing.T) {
			one, two := createTestCredential("a", "Alpha"), createTestCredential("b", "Beta")
			alive := countSecretBuffers(t)
			for step, change := range []struct {
				run  func() error
				want int
			}{
				{func() error { return store.Add(one) }, 1},
				{func() error { return store.Add(two) }, 2},
				{func() error { return store.Update(one) }, 2},
				{func() error { return store.Delete("a") }, 1},
				{func() error { return store.Delete("BETA") }, 0},
				{func() error { return store.Add(one) }, 1},
				{store.Close, 0},
			} {
				if err := change.run(); err != nil {
					t.Fatalf("step %d: %v", step, err)
				}
				if n := alive(); n != change.want {
					t.Errorf("step %d: %d secret buffers alive, want %d", step, n, change.want)
				}
			}
		})
	}
}

func TestFileStore_FailedSaveReleasesTheCopy(t *testing.T) {
	f := newUndoFixture(t)
	added, updated := createTestCredential("c", "Gamma"), createTestCredential("a", "Changed")
	f.breakSave(t)
	alive := countSecretBuffers(t)

	requireSaveError(t, f.store.Add(added))
	requireSaveError(t, f.store.Update(updated))

	// Each change reads the file again, so the store holds two new ones.
	if n := alive(); n != 2 {
		t.Errorf("%d secret buffers alive, want the 2 of the store", n)
	}
	f.requireUnchanged(t)
}

// A change reads the file again, so a secret that the store lost in memory is
// neither lost in the file nor in the way of the change.
func TestFileStore_SecretThatCannotBeRead(t *testing.T) {
	f := newUndoFixture(t)
	f.store.creds["b"].Destroy()
	if _, err := f.store.Get("b"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("Get error = %v, want %v", err, ErrInvalidSecret)
	}

	if err := f.store.Update(createTestCredential("a", "Changed")); err != nil {
		t.Fatalf("Update: %v", err)
	}

	for kind, store := range map[string]*FileStore{"open": f.store, "reopened": f.reopen(t)} {
		requireAccounts(t, store, map[string]string{"a": "Changed", "b": "Beta"})
		if cred, err := store.Get("b"); err != nil {
			t.Errorf("%s store: Get: %v", kind, err)
		} else if got := codeAt(t, cred); got != codeAt(t, createTestCredential("b", "Beta")) {
			t.Errorf("%s store: the secret of Beta changed", kind)
		}
	}
}

func TestNewFileStore_LoadFailsReleasesSecrets(t *testing.T) {
	f := newUndoFixture(t)
	alive := countSecretBuffers(t)
	limitSecretBuffers(t, 1) // the first of the two accounts of the file

	if _, err := NewFileStore(f.path); !errors.Is(err, ErrProtectedMemory) {
		t.Fatalf("NewFileStore error = %v, want %v", err, ErrProtectedMemory)
	}

	if n := alive(); n != 0 {
		t.Errorf("%d secret buffers are not released", n)
	}
}

func TestNewFileStore_SameIDTwice(t *testing.T) {
	releaseSecretBuffers(t)
	path := filepath.Join(t.TempDir(), "credentials.json")
	data := `{"credentials":[{"id":"a","name":"Old","secret":"` + undoOtherSecret +
		`"},{"id":"a","name":"Alpha","secret":"` + rfcTestSecret + `"}]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	alive := countSecretBuffers(t)

	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	if n := alive(); n != 1 {
		t.Errorf("%d secret buffers alive, want 1", n)
	}
	requireStored(t, store, "Alpha", 0, rfcTestSecret)
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestCredential_Destroy(t *testing.T) {
	cred := createTestCredential("a", "Alpha")
	cred.Destroy()
	cred.Destroy()
	if _, err := cred.Secret(); !errors.Is(err, ErrInvalidSecret) {
		t.Errorf("Secret error = %v, want %v", err, ErrInvalidSecret)
	}
	if cred.Name != "Alpha" {
		t.Errorf("name = %q, want Alpha", cred.Name)
	}

	var none *Credential
	none.Destroy()
	(&Credential{}).Destroy()
}
