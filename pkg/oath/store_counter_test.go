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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

// hotpCredential returns the HOTP account "a" (Alpha) at counter 0.
func hotpCredential() *Credential {
	cred := createTestCredential("a", "Alpha")
	cred.Type = TypeHOTP
	return cred
}

// requireCounterError checks that err reports the counter of "a" as changed.
func requireCounterError(t *testing.T, err error, used, stored uint64) {
	t.Helper()
	var changed *counterError
	if !errors.As(err, &changed) || !errors.Is(err, ErrCounterChanged) {
		t.Fatalf("error = %v, want a counter error", err)
	}
	if want := (counterError{used: used, stored: stored}); *changed != want {
		t.Fatalf("error = %+v, want %+v", *changed, want)
	}
}

// newCounterFixture is newUndoFixture with the HOTP account "a" only.
func newCounterFixture(t *testing.T) *undoFixture {
	t.Helper()
	f := newUndoFixture(t)
	for _, id := range []string{"a", "b"} {
		if err := f.store.Delete(id); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	}
	if err := f.store.Add(hotpCredential()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	return f
}

func TestFileStore_UseCounter_TwoStoresOnOneFile(t *testing.T) {
	f := newCounterFixture(t)
	other := f.reopen(t)
	alive := countSecretBuffers(t)
	first := f.get(t, "a")
	second, err := other.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	if err := f.store.UseCounter(first); err != nil {
		t.Fatalf("UseCounter: %v", err)
	}
	if first.Counter != 1 {
		t.Errorf("counter of the credential = %d, want 1", first.Counter)
	}
	requireCounterError(t, other.UseCounter(second), 0, 1)
	if second.Counter != 0 {
		t.Errorf("a refused counter changed the credential to %d", second.Counter)
	}
	requireStored(t, f.reopen(t), "Alpha", 1, rfcTestSecret)

	// The refused store has the counter of the file now.
	again, err := other.Get("a")
	if err != nil {
		t.Fatalf("Get again: %v", err)
	}
	if err := other.UseCounter(again); err != nil {
		t.Fatalf("UseCounter again: %v", err)
	}
	requireStored(t, f.reopen(t), "Alpha", 2, rfcTestSecret)

	destroyAll([]*Credential{first, second, again})
	_ = f.store.Close()
	_ = other.Close()
	if n := alive(); n != 2 {
		t.Errorf("%d secret buffers are alive, want the 2 of the reopened stores", n)
	}
}

func TestCounterError_Error(t *testing.T) {
	err := &counterError{used: 3, stored: 5}
	const want = "oath: the account or its counter changed since the code was made: used 3, stored 5"
	if got := err.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestFileStore_UseCounter_AtTheSameTime(t *testing.T) {
	const stores, codes = 4, 10
	f := newCounterFixture(t)

	var mu sync.Mutex
	var used []uint64
	var wg sync.WaitGroup
	for range stores {
		store := f.reopen(t)
		wg.Go(func() {
			for n := 0; n < codes; {
				cred, err := store.Get("a")
				if err != nil {
					t.Errorf("Get: %v", err)
					return
				}
				counter := cred.Counter
				err = store.UseCounter(cred)
				cred.Destroy()
				if errors.Is(err, ErrCounterChanged) {
					continue
				}
				if err != nil {
					t.Errorf("UseCounter: %v", err)
					return
				}
				mu.Lock()
				used = append(used, counter)
				mu.Unlock()
				n++
			}
		})
	}
	wg.Wait()

	slices.Sort(used)
	for i, counter := range used {
		if counter != uint64(i) {
			t.Fatalf("used counters %v, want each of 0 to %d once", used, stores*codes-1)
		}
	}
	requireStored(t, f.reopen(t), "Alpha", stores*codes, rfcTestSecret)
}

func TestFileStore_UseCounter_Fails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, f *undoFixture)
		check  func(t *testing.T, err error)
	}{
		{"save fails", func(t *testing.T, f *undoFixture) { f.breakSave(t) }, requireSaveError},
		{"no lock", func(t *testing.T, f *undoFixture) {
			if err := os.Remove(f.path + ".lock"); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			if err := os.Mkdir(f.path+".lock", 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
		}, func(t *testing.T, err error) {
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) || pathErr.Path == "" {
				t.Fatalf("error = %v, want the error of the lock file", err)
			}
		}},
		{"file is damaged", func(t *testing.T, f *undoFixture) {
			if err := os.WriteFile(f.path, []byte("{"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}, func(t *testing.T, err error) {
			var syntaxErr *json.SyntaxError
			if !errors.As(err, &syntaxErr) {
				t.Fatalf("error = %v, want a syntax error", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCounterFixture(t)
			cred := f.get(t, "a")
			tc.damage(t, f)
			alive := countSecretBuffers(t)

			tc.check(t, f.store.UseCounter(cred))

			if cred.Counter != 0 {
				t.Errorf("counter of the credential = %d, want 0", cred.Counter)
			}
			requireStored(t, f.store, "Alpha", 0, rfcTestSecret)
			_ = f.store.Close()
			if n := alive(); n != 0 {
				t.Errorf("%d secret buffers are not released", n)
			}
		})
	}
}

func TestFileStore_UseCounter_RemovedByAnotherStore(t *testing.T) {
	f := newCounterFixture(t)
	cred := f.get(t, "a")
	if err := f.reopen(t).Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if err := f.store.UseCounter(cred); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("error = %v, want %v", err, ErrCredentialNotFound)
	}
	requireAccounts(t, f.reopen(t), map[string]string{})
}

// plainBackend is a storage backend without a conditional write.
type plainBackend struct {
	xkms.StorageBackend
	getErr error
	putErr error

	// afterGet, when set, runs after each read.
	afterGet func()
}

func (b *plainBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.getErr != nil {
		return nil, b.getErr
	}
	value, err := b.StorageBackend.Get(ctx, key)
	if b.afterGet != nil {
		b.afterGet()
	}
	return value, err
}

func (b *plainBackend) Put(ctx context.Context, key string, value []byte) error {
	if b.putErr != nil {
		return b.putErr
	}
	return b.StorageBackend.Put(ctx, key, value)
}

// swapBackend runs before right before its first conditional write.
type swapBackend struct {
	xkms.StorageBackend
	before func() error
}

func (b *swapBackend) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	if before := b.before; before != nil {
		b.before = nil
		if err := before(); err != nil {
			return false, nil, err
		}
	}
	return b.StorageBackend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, next)
}

// newLockedBackendStore returns a store on backend that takes the lock file.
func newLockedBackendStore(t *testing.T, backend xkms.StorageBackend, lockPath string) *BackendStore {
	t.Helper()
	store, err := NewBackendStore(backend, "oath/")
	if err != nil {
		t.Fatalf("NewBackendStore: %v", err)
	}
	store.lockPath = lockPath
	return store
}

// newCounterBackendStore returns a store on backend with the account "a".
func newCounterBackendStore(t *testing.T, backend xkms.StorageBackend) *BackendStore {
	t.Helper()
	releaseSecretBuffers(t)
	store := newLockedBackendStore(t, backend, filepath.Join(t.TempDir(), "lock"))
	if err := store.Add(hotpCredential()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	return store
}

func TestStore_UseCounter(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			if err := store.Add(hotpCredential()); err != nil {
				t.Fatalf("Add: %v", err)
			}
			cred := hotpCredential()
			stale := hotpCredential()
			alive := countSecretBuffers(t)

			if err := store.UseCounter(cred); err != nil {
				t.Fatalf("UseCounter: %v", err)
			}
			if cred.Counter != 1 {
				t.Errorf("counter of the credential = %d, want 1", cred.Counter)
			}
			requireCounterError(t, store.UseCounter(stale), 0, 1)
			if stale.Counter != 0 {
				t.Errorf("a refused counter changed the credential to %d", stale.Counter)
			}
			requireStored(t, store, "Alpha", 1, rfcTestSecret)

			missing := createTestCredential("none", "None")
			if err := store.UseCounter(missing); !errors.Is(err, ErrCredentialNotFound) {
				t.Errorf("missing: error = %v, want %v", err, ErrCredentialNotFound)
			}
			invalid := hotpCredential()
			invalid.Name = ""
			if err := store.UseCounter(invalid); err == nil {
				t.Error("an invalid credential is accepted")
			}
			missing.Destroy()
			invalid.Destroy()

			if err := store.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if err := store.UseCounter(cred); err == nil {
				t.Error("a closed store saved a counter")
			}
			if n := alive(); n != 0 {
				t.Errorf("%d secret buffers are not released", n)
			}
		})
	}
}

// A TOTP account has no counter to use, so nothing changes.
func TestStore_UseCounter_TOTP(t *testing.T) {
	for kind, store := range counterStores(t) {
		t.Run(kind, func(t *testing.T) {
			releaseSecretBuffers(t)
			cred := mustAdd(t, store, "a", "Alpha")
			if cred.Type != TypeTOTP {
				t.Fatalf("type = %q, want %q", cred.Type, TypeTOTP)
			}

			if err := store.UseCounter(cred); !errors.Is(err, errNotHOTP) {
				t.Errorf("error = %v, want %v", err, errNotHOTP)
			}
			if cred.Counter != 0 || cred.Type != TypeTOTP {
				t.Errorf("the credential changed to type %q, counter %d", cred.Type, cred.Counter)
			}
			requireStored(t, store, "Alpha", 0, rfcTestSecret)
			stored, err := store.Get("a")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if stored.Type != TypeTOTP {
				t.Errorf("stored type = %q, want %q", stored.Type, TypeTOTP)
			}
		})
	}
}

// The caller's copy changes while the store saves. The store goes back to the
// counter it held, not to the one in the copy.
func TestFileStore_UseCounter_CopyChangedWhileSaving(t *testing.T) {
	f := newCounterFixture(t)
	cred := f.get(t, "a")
	write := f.store.write
	errWrite := errors.New("test: the write fails")
	f.store.write = func(string, []byte, os.FileMode) error {
		cred.Counter = 7
		return errWrite
	}

	if err := f.store.UseCounter(cred); !errors.Is(err, errWrite) {
		t.Fatalf("error = %v, want %v", err, errWrite)
	}
	requireStored(t, f.store, "Alpha", 0, rfcTestSecret)
	requireStored(t, f.reopen(t), "Alpha", 0, rfcTestSecret)

	f.store.write = func(path string, data []byte, perm os.FileMode) error {
		cred.Counter = 7
		return write(path, data, perm)
	}
	cred.Counter = 0
	if err := f.store.UseCounter(cred); err != nil {
		t.Fatalf("UseCounter: %v", err)
	}
	if cred.Counter != 1 {
		t.Errorf("counter of the credential = %d, want 1", cred.Counter)
	}
	requireStored(t, f.store, "Alpha", 1, rfcTestSecret)
}

func TestBackendStore_UseCounter_CopyChangedWhileSaving(t *testing.T) {
	backend := &swapBackend{StorageBackend: xkms.NewStorageMemory()}
	store := newCounterBackendStore(t, backend)
	cred := hotpCredential()
	backend.before = func() error {
		cred.Counter = 7
		return nil
	}

	if err := store.UseCounter(cred); err != nil {
		t.Fatalf("UseCounter: %v", err)
	}
	if cred.Counter != 1 {
		t.Errorf("counter of the credential = %d, want 1", cred.Counter)
	}
	requireStored(t, store, "Alpha", 1, rfcTestSecret)
}

func TestCompositeStore_UseCounter_UnknownBackend(t *testing.T) {
	cred := hotpCredential()
	cred.BackendID = "none"
	if err := NewCompositeStore("one").UseCounter(cred); !errors.Is(err, ErrStoreNotFound) {
		t.Fatalf("error = %v, want %v", err, ErrStoreNotFound)
	}
}

func TestBackendStore_UseCounter_ChangedBeforeTheWrite(t *testing.T) {
	errSwap := errors.New("test: the write fails")
	for _, tc := range []struct {
		name   string
		change func(other *BackendStore) error
		check  func(t *testing.T, store *BackendStore, err error)
	}{
		{"counter used", func(other *BackendStore) error {
			return other.UseCounter(hotpCredential())
		}, func(t *testing.T, store *BackendStore, err error) {
			requireCounterError(t, err, 0, 1)
			requireStored(t, store, "Alpha", 1, rfcTestSecret)
		}},
		{"renamed", func(other *BackendStore) error {
			cred := hotpCredential()
			cred.Name = "Renamed"
			return other.Update(cred)
		}, func(t *testing.T, store *BackendStore, err error) {
			if err != nil {
				t.Fatalf("UseCounter: %v", err)
			}
			requireStored(t, store, "Renamed", 1, rfcTestSecret)
		}},
		{"removed", func(other *BackendStore) error {
			return other.Delete("a")
		}, func(t *testing.T, _ *BackendStore, err error) {
			if !errors.Is(err, ErrCredentialNotFound) {
				t.Fatalf("error = %v, want %v", err, ErrCredentialNotFound)
			}
		}},
		{"write fails", func(*BackendStore) error {
			return errSwap
		}, func(t *testing.T, store *BackendStore, err error) {
			if !errors.Is(err, errSwap) {
				t.Fatalf("error = %v, want %v", err, errSwap)
			}
			requireStored(t, store, "Alpha", 0, rfcTestSecret)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memory := xkms.NewStorageMemory()
			backend := &swapBackend{StorageBackend: memory}
			store := newCounterBackendStore(t, backend)
			// Another lock file: a program that the first store's lock does
			// not hold out.
			other := newLockedBackendStore(t, memory, filepath.Join(t.TempDir(), "lock"))
			backend.before = func() error { return tc.change(other) }

			tc.check(t, store, store.UseCounter(hotpCredential()))
		})
	}
}

func TestBackendStore_UseCounter_Fails(t *testing.T) {
	errBackend := errors.New("test: the backend fails")
	for _, tc := range []struct {
		name   string
		damage func(b *plainBackend) error
		is     func(err error) bool
	}{
		{"read fails", func(b *plainBackend) error { b.getErr = errBackend; return nil },
			func(err error) bool { return errors.Is(err, errBackend) }},
		{"write fails", func(b *plainBackend) error { b.putErr = errBackend; return nil },
			func(err error) bool { return errors.Is(err, errBackend) }},
		{"entry is damaged", func(b *plainBackend) error {
			return b.Put(context.Background(), "oath/a.json", []byte("{"))
		}, func(err error) bool {
			var syntaxErr *json.SyntaxError
			return errors.As(err, &syntaxErr)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &plainBackend{StorageBackend: xkms.NewStorageMemory()}
			store := newCounterBackendStore(t, backend)
			if err := tc.damage(backend); err != nil {
				t.Fatalf("break: %v", err)
			}
			cred := hotpCredential()

			if err := store.UseCounter(cred); !tc.is(err) {
				t.Fatalf("unexpected error %v", err)
			}
			if cred.Counter != 0 {
				t.Errorf("counter of the credential = %d, want 0", cred.Counter)
			}
		})
	}
}
