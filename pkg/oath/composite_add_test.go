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
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// partitionIDs are the backends of the store sets in these tests.
var partitionIDs = []string{DefaultBackendID, "token1", "token2"}

// openStoreSets returns n store sets on the same files, and n on the same
// barrier entries. dir holds the files of the first and the lock files of both.
func openStoreSets(t *testing.T, dir string, n int) map[string][]*CompositeStore {
	t.Helper()
	releaseSecretBuffers(t)
	memory := xkms.NewStorageMemory()
	sets := map[string][]*CompositeStore{}
	for kind, storage := range map[string]xkms.StorageBackend{"file": nil, "barrier": memory} {
		for range n {
			store, err := OpenStores(storage, filepath.Join(dir, kind+".json"), partitionIDs, DefaultBackendID)
			if err != nil {
				t.Fatalf("OpenStores: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			sets[kind] = append(sets[kind], store)
		}
	}
	return sets
}

// credentialOn returns a new account for a backend.
func credentialOn(backendID, id, name string) *Credential {
	cred := createTestCredential(id, name)
	cred.BackendID = backendID
	return cred
}

// Another store set added an account to one partition after this one was
// opened. Its ID and its name are taken in every other partition too.
func TestCompositeStore_Add_AddedByAnotherStoreSet(t *testing.T) {
	for kind, sets := range openStoreSets(t, t.TempDir(), 2) {
		t.Run(kind, func(t *testing.T) {
			if err := sets[0].Add(credentialOn("token1", "a", "Alpha")); err != nil {
				t.Fatalf("Add: %v", err)
			}

			for _, id := range partitionIDs {
				for what, cred := range map[string]*Credential{
					"ID":   credentialOn(id, "a", "Other"),
					"name": credentialOn(id, "b", "ALPHA"),
				} {
					if err := sets[1].Add(cred); !errors.Is(err, ErrCredentialExists) {
						t.Errorf("Add the same %s to %q: error = %v, want %v", what, id, err, ErrCredentialExists)
					}
				}
			}
			invalid := credentialOn("token2", "c", "Gamma")
			invalid.Digits = 0
			if err := sets[1].Add(invalid); !errors.Is(err, ErrInvalidDigits) {
				t.Errorf("Add an invalid account: error = %v, want %v", err, ErrInvalidDigits)
			}
			if err := sets[1].Add(credentialOn("token2", "b", "Beta")); err != nil {
				t.Errorf("Add another account: %v", err)
			}
		})
	}
}

// Store sets add accounts with one name to different partitions at the same
// time. One of them gets it, and none waits for ever.
func TestCompositeStore_Add_AtTheSameTime(t *testing.T) {
	const rounds = 25
	for kind, sets := range openStoreSets(t, t.TempDir(), len(partitionIDs)) {
		t.Run(kind, func(t *testing.T) {
			for round := range rounds {
				name := "Account " + strconv.Itoa(round)
				start := make(chan struct{})
				errs := make([]error, len(sets))
				var wg sync.WaitGroup
				for i, store := range sets {
					cred := credentialOn(partitionIDs[i], strconv.Itoa(round)+"-"+partitionIDs[i], name)
					wg.Go(func() {
						<-start
						errs[i] = store.Add(cred)
					})
				}
				close(start)
				wg.Wait()

				added := 0
				for _, err := range errs {
					if err == nil {
						added++
					} else if !errors.Is(err, ErrCredentialExists) {
						t.Fatalf("Add: %v", err)
					}
				}
				if added != 1 {
					t.Fatalf("%d store sets added %q, want 1", added, name)
				}
			}
		})
	}
}

// One store under two backend IDs, and two stores on one file, take the lock
// of the file once.
func TestCompositeStore_Add_StoresOnOneFile(t *testing.T) {
	f := newUndoFixture(t)
	composite := NewCompositeStore("one")
	composite.Register("one", f.store)
	composite.Register("same store", f.store)
	composite.Register("same file", f.reopen(t))

	for id, name := range map[string]string{"one": "One", "same store": "Two", "same file": "Three"} {
		if err := composite.Add(credentialOn(id, id, name)); err != nil {
			t.Fatalf("Add to %q: %v", id, err)
		}
	}

	requireAccounts(t, f.reopen(t), map[string]string{
		"a": "Alpha", "b": "Beta", "one": "One", "same store": "Two", "same file": "Three",
	})
}

// When one partition cannot be locked or read, the account is not added. The
// locks of the other partitions are free again.
func TestCompositeStore_Add_PartitionCannotBeUsed(t *testing.T) {
	dir := t.TempDir()
	for kind, sets := range openStoreSets(t, dir, 1) {
		t.Run(kind, func(t *testing.T) {
			store, file := sets[0], filepath.Join(dir, kind+"@token2.json")
			add := func() error { return store.Add(credentialOn(DefaultBackendID, "a", "Alpha")) }

			if err := os.Mkdir(file+".lock", 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			var pathErr *os.PathError
			if err := add(); !errors.As(err, &pathErr) || pathErr.Path != file+".lock" {
				t.Errorf("error = %v, want the error of the lock file", err)
			}
			if err := os.Remove(file + ".lock"); err != nil {
				t.Fatalf("Remove: %v", err)
			}

			if kind == "file" {
				if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				var syntaxErr *json.SyntaxError
				if err := add(); !errors.As(err, &syntaxErr) {
					t.Errorf("error = %v, want a syntax error", err)
				}
				if err := os.Remove(file); err != nil {
					t.Fatalf("Remove: %v", err)
				}
			}

			if err := add(); err != nil {
				t.Fatalf("Add when the partition can be used again: %v", err)
			}
			if err := store.Delete("a"); err != nil {
				t.Fatalf("Delete: %v", err)
			}

			if err := store.stores["token2"].Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if err := add(); !errors.Is(err, ErrStoreClosed) && !errors.Is(err, ErrBackendStoreClosed) {
				t.Errorf("error = %v, want the error of the closed store", err)
			}
			if _, err := store.stores[DefaultBackendID].Get("a"); !errors.Is(err, ErrCredentialNotFound) {
				t.Errorf("Get error = %v, want %v", err, ErrCredentialNotFound)
			}
		})
	}
}

// failBackend fails to read or to add an entry.
type failBackend struct {
	xkms.StorageBackend
	get, put error
}

func (b *failBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.get != nil {
		return nil, b.get
	}
	return b.StorageBackend.Get(ctx, key)
}

func (b *failBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if b.put != nil {
		return false, b.put
	}
	return b.StorageBackend.PutIfAbsent(ctx, key, value)
}

// An account is not added when a barrier entry cannot be read or written, or
// when the account has no name.
func TestCompositeStore_Add_BackendFails(t *testing.T) {
	releaseSecretBuffers(t)
	backend := &failBackend{StorageBackend: xkms.NewStorageMemory()}
	store, err := OpenStores(backend, filepath.Join(t.TempDir(), "oath.json"), partitionIDs, DefaultBackendID)
	if err != nil {
		t.Fatalf("OpenStores: %v", err)
	}
	add := func(name string) error { return store.Add(credentialOn("token1", "a", name)) }

	backend.get = errors.New("test: the read fails")
	if err := add("Alpha"); !errors.Is(err, backend.get) {
		t.Errorf("error = %v, want %v", err, backend.get)
	}
	backend.get = nil
	backend.put = errors.New("test: the write fails")
	if err := add("Alpha"); !errors.Is(err, backend.put) {
		t.Errorf("error = %v, want %v", err, backend.put)
	}
	backend.put = nil
	if err := add(""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("error = %v, want %v", err, ErrInvalidCredential)
	}

	list, err := store.List()
	if err != nil || len(list) != 0 {
		t.Errorf("List = %d accounts, error %v, want none", len(list), err)
	}
}

// The accounts that a barrier store reads to find a name are released again.
func TestBackendStore_ScanReleasesTheAccounts(t *testing.T) {
	releaseSecretBuffers(t)
	store := newLockedBackendStore(t, xkms.NewStorageMemory(), filepath.Join(t.TempDir(), "lock"))
	mustAdd(t, store, "a", "Alpha")
	mustAdd(t, store, "b", "Beta")
	added := createTestCredential("c", "Gamma")
	alive := countSecretBuffers(t)

	if _, err := store.Get("Delta"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("Get error = %v, want %v", err, ErrCredentialNotFound)
	}
	if n := alive(); n != 0 {
		t.Errorf("Get left %d secret buffers, want 0", n)
	}
	if err := store.Add(added); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if n := alive(); n != 0 {
		t.Errorf("Add left %d secret buffers, want 0", n)
	}
	if err := store.Delete("beta"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if n := alive(); n != 0 {
		t.Errorf("Delete left %d secret buffers, want 0", n)
	}
}

// A store without a lock file, such as a MemoryStore, is checked as well.
func TestCompositeStore_Add_StoreWithoutALockFile(t *testing.T) {
	f := newUndoFixture(t)
	composite := NewCompositeStore("file")
	composite.Register("file", f.store)
	composite.Register("memory", NewMemoryStore())

	if err := composite.Add(credentialOn("memory", "c", "Gamma")); err != nil {
		t.Fatalf("Add to the memory store: %v", err)
	}
	if err := composite.Add(credentialOn("file", "d", "gamma")); !errors.Is(err, ErrCredentialExists) {
		t.Errorf("error = %v, want %v", err, ErrCredentialExists)
	}
	if err := composite.Add(credentialOn("memory", "d", "alpha")); !errors.Is(err, ErrCredentialExists) {
		t.Errorf("error = %v, want %v", err, ErrCredentialExists)
	}
}

// blockingBackend blocks the read of one kind until its context ends or the
// test releases it.
type blockingBackend struct {
	xkms.StorageBackend
	blockGet, blockList atomic.Bool
	blocked, release    chan struct{}
	deaf                bool // waits for the release only
}

func (b *blockingBackend) wait(ctx context.Context, block *atomic.Bool) error {
	if !block.CompareAndSwap(true, false) {
		return nil
	}
	b.blocked <- struct{}{}
	done := ctx.Done()
	if b.deaf {
		done = nil
	}
	select {
	case <-done:
		return ctx.Err()
	case <-b.release:
		return nil
	}
}

func (b *blockingBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if err := b.wait(ctx, &b.blockGet); err != nil {
		return nil, err
	}
	return b.StorageBackend.Get(context.WithoutCancel(ctx), key)
}

func (b *blockingBackend) Exists(ctx context.Context, key string) (bool, error) {
	return b.StorageBackend.Exists(context.WithoutCancel(ctx), key)
}

func (b *blockingBackend) List(ctx context.Context, prefix string) ([]string, error) {
	if err := b.wait(ctx, &b.blockList); err != nil {
		return nil, err
	}
	return b.StorageBackend.List(context.WithoutCancel(ctx), prefix)
}

// A lookup of a barrier-backed store hangs. The end of the context frees the
// add, and nothing is written.
func TestCompositeStore_AddContext_EndsABlockedLookup(t *testing.T) {
	for kind, block := range map[string]func(*blockingBackend) *atomic.Bool{
		"by ID":   func(b *blockingBackend) *atomic.Bool { return &b.blockGet },
		"by name": func(b *blockingBackend) *atomic.Bool { return &b.blockList },
	} {
		for file, path := range map[string]string{"": "", " with a lock file": filepath.Join(t.TempDir(), "oath.json")} {
			t.Run(kind+file, func(t *testing.T) {
				releaseSecretBuffers(t)
				backend := &blockingBackend{
					StorageBackend: xkms.NewStorageMemory(), blocked: make(chan struct{}, 1), release: make(chan struct{}),
				}
				store, err := OpenStores(backend, path, partitionIDs, DefaultBackendID)
				if err != nil {
					t.Fatalf("OpenStores: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				block(backend).Store(true)
				added := make(chan error, 1)
				go func() { added <- store.AddContext(ctx, credentialOn("token1", "a", "Alpha")) }()
				<-backend.blocked

				cancel()
				select {
				case err = <-added:
				case <-time.After(5 * time.Second):
					t.Error("the add still waits for the lookup")
					close(backend.release)
					err = <-added
				}
				if !errors.Is(err, context.Canceled) {
					t.Errorf("AddContext = %v, want context.Canceled", err)
				}
				if list, err := store.List(); err != nil || len(list) != 0 {
					t.Errorf("List = %d accounts, error %v, want none", len(list), err)
				}
			})
		}
	}
}

// A backend that does not look at the context answers late. The add must not
// begin its write then.
func TestCompositeStore_AddContext_LateLookupWritesNothing(t *testing.T) {
	for name, path := range map[string]string{
		"without a lock file": "", "with a lock file": filepath.Join(t.TempDir(), "oath.json"),
	} {
		t.Run(name, func(t *testing.T) {
			releaseSecretBuffers(t)
			backend := &blockingBackend{
				StorageBackend: xkms.NewStorageMemory(), deaf: true,
				blocked: make(chan struct{}, 1), release: make(chan struct{}),
			}
			store, err := OpenStores(backend, path, partitionIDs, DefaultBackendID)
			if err != nil {
				t.Fatalf("OpenStores: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			backend.blockGet.Store(true)
			added := make(chan error, 1)
			go func() { added <- store.AddContext(ctx, credentialOn("token1", "a", "Alpha")) }()
			<-backend.blocked
			cancel()
			close(backend.release)

			if err := <-added; !errors.Is(err, context.Canceled) {
				t.Errorf("AddContext = %v, want context.Canceled", err)
			}
			if list, err := store.List(); err != nil || len(list) != 0 {
				t.Errorf("List = %d accounts, error %v, want none", len(list), err)
			}
		})
	}
}
