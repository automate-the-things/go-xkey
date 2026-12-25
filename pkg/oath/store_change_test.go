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
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// Two stores are open on one file. What the first one changes stays, whatever
// the second one, which read the file before, changes after it.
func TestFileStore_TwoStores_KeepEachOthersChanges(t *testing.T) {
	changes := map[string]struct {
		run  func(store *FileStore) error
		want func(accounts map[string]string)
	}{
		"add": {
			func(store *FileStore) error { return store.Add(createTestCredential("c", "Gamma")) },
			func(accounts map[string]string) { accounts["c"] = "Gamma" },
		},
		"update": {
			func(store *FileStore) error { return store.Update(createTestCredential("a", "Changed")) },
			func(accounts map[string]string) { accounts["a"] = "Changed" },
		},
		"delete": {
			func(store *FileStore) error { return store.Delete("b") },
			func(accounts map[string]string) { delete(accounts, "b") },
		},
	}
	for first, one := range changes {
		for second, two := range changes {
			if first == second {
				continue
			}
			t.Run(first+" then "+second, func(t *testing.T) {
				f := newUndoFixture(t)
				other := f.reopen(t)
				want := map[string]string{"a": "Alpha", "b": "Beta"}

				if err := one.run(f.store); err != nil {
					t.Fatalf("%s: %v", first, err)
				}
				if err := two.run(other); err != nil {
					t.Fatalf("%s: %v", second, err)
				}

				one.want(want)
				two.want(want)
				requireAccounts(t, other, want)
				requireAccounts(t, f.reopen(t), want)
			})
		}
	}
}

// A used counter and a new account of another store both stay, in both orders.
func TestFileStore_TwoStores_CounterAndNewAccount(t *testing.T) {
	use := func(t *testing.T, store *FileStore) {
		t.Helper()
		cred := hotpCredential()
		if err := store.UseCounter(cred); err != nil {
			t.Fatalf("UseCounter: %v", err)
		}
	}
	add := func(t *testing.T, store *FileStore) {
		t.Helper()
		mustAdd(t, store, "c", "Gamma")
	}
	for name, order := range map[string][2]func(*testing.T, *FileStore){
		"counter first": {use, add},
		"account first": {add, use},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCounterFixture(t)
			other := f.reopen(t)

			order[0](t, f.store)
			order[1](t, other)

			for _, store := range []*FileStore{other, f.reopen(t)} {
				requireStored(t, store, "Alpha", 1, rfcTestSecret)
				if _, err := store.Get("c"); err != nil {
					t.Errorf("Get the new account: %v", err)
				}
			}
		})
	}
}

// A store that read the file before the counter was used does not bring the
// old counter back with any of its changes.
func TestFileStore_TwoStores_CounterDoesNotComeBack(t *testing.T) {
	for name, change := range map[string]func(store *FileStore) error{
		"add":    func(store *FileStore) error { return store.Add(createTestCredential("c", "Gamma")) },
		"update": func(store *FileStore) error { return store.Update(hotpCredential()) },
		"delete": func(store *FileStore) error { return store.Delete("b") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newCounterFixture(t)
			mustAdd(t, f.store, "b", "Beta")
			other := f.reopen(t)
			if err := f.store.UseCounter(hotpCredential()); err != nil {
				t.Fatalf("UseCounter: %v", err)
			}

			if err := change(other); err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			requireStored(t, f.reopen(t), "Alpha", 1, rfcTestSecret)
			requireCounterError(t, other.UseCounter(hotpCredential()), 0, 1)
		})
	}
}

// The checks of a change look at the file, not at what the store read before.
func TestFileStore_TwoStores_ChecksUseTheFile(t *testing.T) {
	f := newUndoFixture(t)
	other := f.reopen(t)
	mustAdd(t, f.store, "c", "Gamma")
	if err := f.store.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if err := other.Add(createTestCredential("c", "Other")); !errors.Is(err, ErrCredentialExists) {
		t.Errorf("Add with a used ID: error = %v, want %v", err, ErrCredentialExists)
	}
	if err := other.Add(createTestCredential("d", "GAMMA")); !errors.Is(err, ErrCredentialExists) {
		t.Errorf("Add with a used name: error = %v, want %v", err, ErrCredentialExists)
	}
	if err := other.Update(createTestCredential("a", "Changed")); !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("Update: error = %v, want %v", err, ErrCredentialNotFound)
	}
	if err := other.Delete("a"); !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("Delete: error = %v, want %v", err, ErrCredentialNotFound)
	}
	requireAccounts(t, f.reopen(t), map[string]string{"b": "Beta", "c": "Gamma"})
}

// Several stores change one file at the same time: one uses the counter, the
// others add accounts and remove some of them again.
func TestFileStore_TwoStores_AtTheSameTime(t *testing.T) {
	const writers, accounts = 3, 10
	f := newCounterFixture(t)
	want := map[string]string{}
	var wg sync.WaitGroup
	for w := range writers {
		store := f.reopen(t)
		for n := range accounts / 2 {
			id := strconv.Itoa(w) + "-" + strconv.Itoa(2*n)
			want[id] = "Account " + id
		}
		wg.Go(func() {
			for n := range accounts {
				id := strconv.Itoa(w) + "-" + strconv.Itoa(n)
				if err := store.Add(createTestCredential(id, "Account "+id)); err != nil {
					t.Errorf("Add(%q): %v", id, err)
				}
				if n%2 == 0 {
					continue
				}
				if err := store.Delete(id); err != nil {
					t.Errorf("Delete(%q): %v", id, err)
				}
			}
		})
	}
	wg.Go(func() {
		cred := hotpCredential()
		for range accounts {
			if err := f.store.UseCounter(cred); err != nil {
				t.Errorf("UseCounter: %v", err)
			}
		}
	})
	wg.Wait()

	store := f.reopen(t)
	requireStored(t, store, "Alpha", accounts, rfcTestSecret)
	if err := store.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	requireAccounts(t, store, want)
}

// fileChanges is every method of a file store that changes the file.
var fileChanges = map[string]func(store *FileStore) error{
	"add":     func(store *FileStore) error { return store.Add(createTestCredential("c", "Gamma")) },
	"update":  func(store *FileStore) error { return store.Update(createTestCredential("a", "Changed")) },
	"counter": func(store *FileStore) error { return store.UseCounter(createTestCredential("a", "Alpha")) },
	"delete":  func(store *FileStore) error { return store.Delete("a") },
}

func TestFileStore_NoLockNoChange(t *testing.T) {
	for name, change := range fileChanges {
		t.Run(name, func(t *testing.T) {
			f := newUndoFixture(t)
			if err := os.Remove(f.path + ".lock"); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			if err := os.Mkdir(f.path+".lock", 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}

			var pathErr *os.PathError
			if err := change(f.store); !errors.As(err, &pathErr) || pathErr.Path != f.path+".lock" {
				t.Fatalf("error = %v, want the error of the lock file", err)
			}

			want := map[string]string{"a": "Alpha", "b": "Beta"}
			requireAccounts(t, f.store, want)
			requireAccounts(t, f.reopen(t), want)
		})
	}
}

func TestFileStore_EmptyEntry(t *testing.T) {
	const entry = `{"id":"a","name":"New","secret":"` + undoOtherSecret + `"}`
	for place, data := range map[string]string{
		"last":  `{"credentials":[` + entry + `,null]}`,
		"first": `{"credentials":[null,` + entry + `]}`,
		"only":  `{"credentials":[null]}`,
	} {
		for name, change := range fileChanges {
			t.Run(place+" "+name, func(t *testing.T) {
				f := newUndoFixture(t)
				if err := os.WriteFile(f.path, []byte(data), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				alive := countSecretBuffers(t)

				if err := change(f.store); !errors.Is(err, errEmptyEntry) {
					t.Fatalf("error = %v, want %v", err, errEmptyEntry)
				}
				if _, err := NewFileStore(f.path); !errors.Is(err, errEmptyEntry) {
					t.Fatalf("NewFileStore error = %v, want %v", err, errEmptyEntry)
				}

				// The credential that change passed in is not the store's.
				passed := 1
				if name == "delete" {
					passed = 0
				}
				if n := alive(); n != passed {
					t.Errorf("%d secret buffers alive, want %d", n, passed)
				}
				requireAccounts(t, f.store, map[string]string{"a": "Alpha", "b": "Beta"})
				got, err := os.ReadFile(f.path)
				if err != nil || string(got) != data {
					t.Errorf("the file changed (error %v)", err)
				}
			})
		}
	}
}

// counterStores returns one empty store of each kind that can save a counter.
func counterStores(t *testing.T) map[string]Store {
	t.Helper()
	stores := copyStores(t)
	lock := filepath.Join(t.TempDir(), "lock")
	stores["backend"] = newLockedBackendStore(t, xkms.NewStorageMemory(), lock)
	stores["backend without a conditional write"] = newLockedBackendStore(t,
		&plainBackend{StorageBackend: xkms.NewStorageMemory()}, lock)
	return stores
}

// Two copies of one account: a code is made with the first, the second is
// saved with a new name. The next code comes from the next counter.
func TestStore_Update_KeepsTheUsedCounter(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			if err := store.Add(hotpCredential()); err != nil {
				t.Fatalf("Add: %v", err)
			}
			get := func() *Credential {
				cred, err := store.Get("a")
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				return cred
			}
			first, second := get(), get()
			if err := store.UseCounter(first); err != nil {
				t.Fatalf("UseCounter: %v", err)
			}
			second.Name = "Renamed"
			if err := store.Update(second); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if second.Counter != 0 {
				t.Errorf("Update changed the counter of the caller's copy to %d", second.Counter)
			}
			requireStored(t, store, "Renamed", 1, rfcTestSecret)

			requireCounterError(t, store.UseCounter(second), 0, 1)
			if err := store.UseCounter(get()); err != nil {
				t.Fatalf("UseCounter again: %v", err)
			}
			requireStored(t, store, "Renamed", 2, rfcTestSecret)

			ahead := get()
			ahead.Counter = 9
			if err := store.Update(ahead); err != nil {
				t.Fatalf("Update to a higher counter: %v", err)
			}
			requireStored(t, store, "Renamed", 9, rfcTestSecret)

			// Another secret is another account, with its own counter.
			other := withSecret(get(), undoOtherSecret)
			other.Counter = 0
			if err := store.Update(other); err != nil {
				t.Fatalf("Update to another secret: %v", err)
			}
			requireStored(t, store, "Renamed", 0, undoOtherSecret)
		})
	}
}

// A code of an account that was enrolled again under the same ID and counter
// is refused; an account that got another name is still the same.
func TestStore_UseCounter_EnrolledAgain(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			for change, enroll := range map[string]func(cred *Credential){
				"secret":    func(cred *Credential) { withSecret(cred, undoOtherSecret) },
				"type":      func(cred *Credential) { cred.Type = TypeTOTP },
				"algorithm": func(cred *Credential) { cred.Algorithm = AlgorithmSHA512 },
				"digits":    func(cred *Credential) { cred.Digits = 8 },
			} {
				old, again := hotpCredential(), hotpCredential()
				old.Counter, again.Counter = 3, 3
				enroll(again)
				if err := store.Add(again); err != nil {
					t.Fatalf("%s: Add: %v", change, err)
				}

				err := store.UseCounter(old)

				var counterErr *counterError
				if !errors.Is(err, ErrCounterChanged) || errors.As(err, &counterErr) {
					t.Errorf("%s: error = %v, want %v", change, err, ErrCounterChanged)
				}
				if old.Counter != 3 {
					t.Errorf("%s: a refused counter changed the credential to %d", change, old.Counter)
				}
				secret, err := again.Secret()
				if err != nil {
					t.Fatalf("%s: Secret: %v", change, err)
				}
				requireStored(t, store, "Alpha", 3, string(secret))
				if err := store.Delete("a"); err != nil {
					t.Fatalf("%s: Delete: %v", change, err)
				}
			}

			renamed := hotpCredential()
			renamed.Name, renamed.Issuer, renamed.AccountName = "Renamed", "New", "new@example.com"
			if err := store.Add(renamed); err != nil {
				t.Fatalf("Add: %v", err)
			}
			if err := store.UseCounter(hotpCredential()); err != nil {
				t.Fatalf("UseCounter after a new name: %v", err)
			}
			requireStored(t, store, "Renamed", 1, rfcTestSecret)
		})
	}
}

func TestStore_UseCounter_LastCounter(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			cred := hotpCredential()
			cred.Counter = math.MaxUint64
			if err := store.Add(cred); err != nil {
				t.Fatalf("Add: %v", err)
			}

			if err := store.UseCounter(cred); !errors.Is(err, errCounterExhausted) {
				t.Fatalf("error = %v, want %v", err, errCounterExhausted)
			}

			if cred.Counter != math.MaxUint64 {
				t.Errorf("counter of the credential = %d, want the largest", cred.Counter)
			}
			requireStored(t, store, "Alpha", math.MaxUint64, rfcTestSecret)
		})
	}
}

func TestStore_SecretInAnotherForm(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			if err := store.Add(hotpCredential()); err != nil {
				t.Fatalf("Add: %v", err)
			}
			cred := withSecret(hotpCredential(), strings.ToLower(rfcTestSecret)+"==")

			if err := store.UseCounter(cred); err != nil {
				t.Fatalf("UseCounter: %v", err)
			}
			cred.Counter = 0
			if err := store.Update(cred); err != nil {
				t.Fatalf("Update: %v", err)
			}

			got, err := store.Get("a")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if got.Counter != 1 {
				t.Errorf("counter = %d, want 1", got.Counter)
			}
		})
	}
}

// The last character of a Base32 secret can have bits that are not part of the
// key. Two such texts make the same codes, so they are one account.
func TestStore_Update_KeepsTheUsedCounter_OtherLastBits(t *testing.T) {
	const stored, given = "JBSWY3DPEHPK3PXPJBSWY3DPEA", "JBSWY3DPEHPK3PXPJBSWY3DPEB"
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			if err := store.Add(withSecret(hotpCredential(), stored)); err != nil {
				t.Fatalf("Add: %v", err)
			}
			cred := withSecret(hotpCredential(), given)
			cred.Name = "Renamed"
			if err := store.UseCounter(withSecret(hotpCredential(), stored)); err != nil {
				t.Fatalf("UseCounter: %v", err)
			}

			if err := store.Update(cred); err != nil {
				t.Fatalf("Update: %v", err)
			}

			requireStored(t, store, "Renamed", 1, given)
		})
	}
}

// An account whose stored secret is not Base32 makes no code. An update still
// gives it a new secret, and it is not taken for another account.
func TestUpdatedCopy_StoredSecretIsNotBase32(t *testing.T) {
	releaseSecretBuffers(t)
	stored := withSecret(hotpCredential(), "not*base32")
	stored.Counter = 4

	for secret, want := range map[string]uint64{rfcTestSecret: 0, "NOT-*base32": 4} {
		updated, err := updatedCopy(stored, withSecret(hotpCredential(), secret))
		if err != nil {
			t.Fatalf("updatedCopy: %v", err)
		}
		if updated.Counter != want {
			t.Errorf("counter = %d, want %d", updated.Counter, want)
		}
	}
}

func TestChangedCredential_SecretCannotBeRead(t *testing.T) {
	releaseSecretBuffers(t)
	good, bad := hotpCredential(), hotpCredential()
	bad.Destroy()

	for name, pair := range map[string][2]*Credential{"stored": {bad, good}, "given": {good, bad}} {
		if err := useCounter(pair[0], pair[1]); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("%s: useCounter error = %v, want %v", name, err, ErrInvalidSecret)
		}
		if _, err := updatedCopy(pair[0], pair[1]); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("%s: updatedCopy error = %v, want %v", name, err, ErrInvalidSecret)
		}
	}
	if good.Counter != 0 || bad.Counter != 0 {
		t.Errorf("counters = %d, %d; want 0", good.Counter, bad.Counter)
	}

	limitSecretBuffers(t, 0)
	if _, err := updatedCopy(good, good); !errors.Is(err, ErrProtectedMemory) {
		t.Errorf("updatedCopy error = %v, want %v", err, ErrProtectedMemory)
	}
}

// A backend store without the shared lock file makes no promise about a code,
// so it refuses to save the counter.
func TestBackendStore_UseCounter_NoSharedLock(t *testing.T) {
	releaseSecretBuffers(t)
	for name, backend := range map[string]xkms.StorageBackend{
		"conditional write":    xkms.NewStorageMemory(),
		"no conditional write": &plainBackend{StorageBackend: xkms.NewStorageMemory()},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := OpenStores(backend, "", []string{DefaultBackendID}, DefaultBackendID)
			if err != nil {
				t.Fatalf("OpenStores: %v", err)
			}
			cred := hotpCredential()
			if err := store.Add(cred); err != nil {
				t.Fatalf("Add: %v", err)
			}

			if err := store.UseCounter(cred); !errors.Is(err, errNoSharedLock) {
				t.Fatalf("error = %v, want %v", err, errNoSharedLock)
			}

			if cred.Counter != 0 {
				t.Errorf("counter of the credential = %d, want 0", cred.Counter)
			}
			requireStored(t, store, "Alpha", 0, rfcTestSecret)
		})
	}
}

// The stores of a barrier wait for the lock file that the file store at the
// same path uses, one file for each backend.
// A store without the shared lock file does not change an account when the
// backend cannot tell it that another store has written: its Update could
// write back a counter that was used meanwhile.
func TestBackendStore_NoLockNoConditionalWrite(t *testing.T) {
	backend := &plainBackend{StorageBackend: xkms.NewStorageMemory()}
	locked := newCounterBackendStore(t, backend)
	unlocked, err := NewBackendStore(backend, "oath/")
	if err != nil {
		t.Fatalf("NewBackendStore: %v", err)
	}
	// The counter is used between the read and the write of the Update.
	reads := 0
	backend.afterGet = func() {
		if reads++; reads == 1 {
			if err := locked.UseCounter(hotpCredential()); err != nil {
				t.Errorf("UseCounter: %v", err)
			}
		}
	}

	for name, err := range map[string]error{
		"Update": unlocked.Update(hotpCredential()),
		"Delete": unlocked.Delete("a"),
	} {
		if !errors.Is(err, errNoSharedLock) {
			t.Errorf("%s: error = %v, want %v", name, err, errNoSharedLock)
		}
	}

	// Nothing was read so far, so the counter is used after this read.
	if _, err := unlocked.Get("a"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	requireStored(t, locked, "Alpha", 1, rfcTestSecret)
}

// With a conditional write the store needs no lock file for an Update.
func TestBackendStore_Update_ConditionalWriteKeepsTheUsedCounter(t *testing.T) {
	memory := xkms.NewStorageMemory()
	locked := newCounterBackendStore(t, memory)
	unlocked, err := NewBackendStore(&swapBackend{
		StorageBackend: memory,
		before:         func() error { return locked.UseCounter(hotpCredential()) },
	}, "oath/")
	if err != nil {
		t.Fatalf("NewBackendStore: %v", err)
	}
	cred := hotpCredential()
	cred.Name = "Renamed"

	if err := unlocked.Update(cred); err != nil {
		t.Fatalf("Update: %v", err)
	}

	requireStored(t, locked, "Renamed", 1, rfcTestSecret)
}

// lateAddBackend runs add after the check whether an entry is there.
type lateAddBackend struct {
	xkms.StorageBackend
	add func() error
	err error
}

func (b *lateAddBackend) Exists(ctx context.Context, key string) (bool, error) {
	exists, err := b.StorageBackend.Exists(ctx, key)
	return exists, errors.Join(err, b.add())
}

func (b *lateAddBackend) List(context.Context, string) ([]string, error) { return nil, nil }

func (b *lateAddBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if b.err != nil {
		return false, b.err
	}
	return b.StorageBackend.PutIfAbsent(ctx, key, value)
}

func TestBackendStore_Add_AddedByAnotherStore(t *testing.T) {
	releaseSecretBuffers(t)
	errWrite := errors.New("test: the write fails")
	for _, want := range []error{ErrDuplicateCredential, errWrite} {
		memory := xkms.NewStorageMemory()
		other := newLockedBackendStore(t, memory, filepath.Join(t.TempDir(), "lock"))
		backend := &lateAddBackend{StorageBackend: memory, add: func() error {
			return errors.Join(other.Add(hotpCredential()), other.UseCounter(hotpCredential()))
		}}
		if want == errWrite {
			backend.err = errWrite
		}
		store, err := NewBackendStore(backend, "oath/")
		if err != nil {
			t.Fatalf("NewBackendStore: %v", err)
		}

		if err := store.Add(hotpCredential()); !errors.Is(err, want) {
			t.Errorf("Add error = %v, want %v", err, want)
		}

		requireStored(t, other, "Alpha", 1, rfcTestSecret)
	}
}

func TestOpenStores_BarrierTakesTheLockFile(t *testing.T) {
	releaseSecretBuffers(t)
	path := filepath.Join(t.TempDir(), "oath.json")
	memory := xkms.NewStorageMemory()
	for _, id := range []string{DefaultBackendID, "token1"} {
		stores, err := OpenStores(memory, path, []string{id}, id)
		if err != nil {
			t.Fatalf("OpenStores: %v", err)
		}
		cred := hotpCredential()
		cred.BackendID = id
		partition, err := FilePartitionPath(path, id)
		if err != nil {
			t.Fatalf("FilePartitionPath: %v", err)
		}
		if err := os.Mkdir(partition+".lock", 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		store, err := NewBackendStore(memory, keyPrefix(id))
		if err != nil {
			t.Fatalf("NewBackendStore: %v", err)
		}
		requireNoLock := func(name string, err error) {
			t.Helper()
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) || pathErr.Path != partition+".lock" {
				t.Errorf("%s in %q: error = %v, want the error of the lock file", name, id, err)
			}
		}

		requireNoLock("Add", stores.Add(cred))
		if err := store.Add(cred); err != nil {
			t.Fatalf("Add without a lock file: %v", err)
		}
		requireNoLock("Update", stores.Update(cred))
		requireNoLock("UseCounter", stores.UseCounter(cred))
		requireNoLock("Delete", stores.Delete("a"))
		requireStored(t, store, "Alpha", 0, rfcTestSecret)
		if err := store.Delete("a"); err != nil {
			t.Fatalf("Delete without a lock file: %v", err)
		}
	}
}

func TestOpenStores_BarrierWithAnInvalidPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oath@one.json")
	_, err := OpenStores(xkms.NewStorageMemory(), path, []string{DefaultBackendID}, DefaultBackendID)
	if !errors.Is(err, ErrInvalidStorePath) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidStorePath)
	}
}
