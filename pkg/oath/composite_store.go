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
	"slices"
	"sort"
	"strings"
	"sync"
)

// CompositeStore errors.
var (
	ErrStoreNotFound = errors.New("oath: store not found for backend")
)

// Compile-time interface check.
var _ Store = (*CompositeStore)(nil)

// CompositeStore aggregates multiple OATH stores and routes operations
// by Credential.BackendID. List operations merge results from all stores.
type CompositeStore struct {
	mu           sync.RWMutex
	stores       map[string]Store // backendID -> store
	defaultStore string           // used for Add when BackendID is empty
}

// partition is a store whose data other programs change too, under a lock file
// that all of them take.
type partition interface {
	Store

	// lockFilePath names the lock file, "" when the store has none.
	lockFilePath() string

	// lockForAdd locks the store and makes get and add use what is saved now.
	// With fileLocked the caller has the lock file already.
	lockForAdd(fileLocked bool) (unlock func(), err error)

	get(ctx context.Context, idOrName string) (*Credential, error)
	add(ctx context.Context, cred *Credential) error
}

// contextStore is a store without a lock file whose lookups end with ctx, and
// that asks ctx just before it writes.
type contextStore interface {
	getContext(ctx context.Context, idOrName string) (*Credential, error)
	addContext(ctx context.Context, cred *Credential) error
}

// NewCompositeStore creates a CompositeStore with the given default store ID.
func NewCompositeStore(defaultStore string) *CompositeStore {
	return &CompositeStore{
		stores:       make(map[string]Store),
		defaultStore: defaultStore,
	}
}

// Register adds a store for a backend ID.
func (c *CompositeStore) Register(backendID string, store Store) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stores[backendID] = store
}

// Unregister removes a store for a backend ID.
func (c *CompositeStore) Unregister(backendID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.stores, backendID)
}

// SetDefault changes the default store used when a credential has no BackendID.
func (c *CompositeStore) SetDefault(backendID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.defaultStore = backendID
}

// Add routes the credential to the store identified by cred.BackendID.
// If BackendID is empty, the default store is used and BackendID is set
// on the credential before delegating.
func (c *CompositeStore) Add(cred *Credential) error {
	return c.AddContext(context.Background(), cred)
}

// AddContext is Add for a credential that must not be written once ctx has
// ended: it then returns the error of ctx, and no store has changed. The stores
// of this package ask ctx just before they write; for any other store it is
// asked before the credential goes to it.
func (c *CompositeStore) AddContext(ctx context.Context, cred *Credential) error {
	// The write lock spans the duplicate check and the insertion, so two
	// concurrent Adds of one ID or name to different backends cannot both
	// pass the check. The lock files do the same between two composites.
	c.mu.Lock()
	defer c.mu.Unlock()

	backendID := cred.BackendID
	if backendID == "" {
		backendID = c.defaultStore
		cred.BackendID = backendID
	}

	store, ok := c.stores[backendID]
	if !ok {
		return &BackendError{Err: ErrStoreNotFound, BackendID: backendID}
	}

	partitions, unlock, err := c.lockPartitions()
	if err != nil {
		return err
	}
	defer unlock()

	// Get and Delete look a credential up by ID or name across every
	// backend, so an ID or name may be held by only one of them.
	if err := c.checkDuplicate(ctx, cred, partitions); err != nil {
		return err
	}

	partition, ok := partitions[backendID]
	if !ok {
		if s, ok := store.(contextStore); ok {
			return s.addContext(ctx, cred)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return store.Add(cred)
	}
	if err := cred.Validate(); err != nil {
		return err
	}
	return partition.add(ctx, cred)
}

// Get searches all registered stores for a credential matching the given
// ID or name. The first match is returned with its BackendID populated.
func (c *CompositeStore) Get(idOrName string) (*Credential, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for backendID, store := range c.stores {
		cred, err := store.Get(idOrName)
		if err != nil {
			if errors.Is(err, ErrCredentialNotFound) {
				continue
			}
			return nil, err
		}
		if cred.BackendID == "" {
			cred.BackendID = backendID
		}
		return cred, nil
	}

	return nil, ErrCredentialNotFound
}

// List merges credentials from all registered stores, sorted by name.
// BackendID is populated on each credential based on which store it came from.
func (c *CompositeStore) List() ([]*Credential, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var all []*Credential

	for backendID, store := range c.stores {
		creds, err := store.List()
		if err != nil {
			destroyAll(all)
			return nil, err
		}
		for _, cred := range creds {
			if cred.BackendID == "" {
				cred.BackendID = backendID
			}
			all = append(all, cred)
		}
	}

	sort.Slice(all, func(i, j int) bool {
		return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name)
	})

	return all, nil
}

// Update routes the credential to the store identified by cred.BackendID.
// If BackendID is empty, it searches all stores to find the credential first,
// then delegates the update to the store that owns it.
func (c *CompositeStore) Update(cred *Credential) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	store, err := c.route(cred)
	if err != nil {
		return err
	}
	return store.Update(cred)
}

// UseCounter routes the credential to its store as Update does.
func (c *CompositeStore) UseCounter(cred *Credential) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	store, err := c.route(cred)
	if err != nil {
		return err
	}
	return store.UseCounter(cred)
}

// route returns the store that owns cred, and sets cred.BackendID when it is
// empty. Must be called with at least a read lock held.
func (c *CompositeStore) route(cred *Credential) (Store, error) {
	backendID := cred.BackendID
	if backendID == "" {
		// Find which store owns this credential.
		found, err := c.findOwner(cred.ID)
		if err != nil {
			return nil, err
		}
		backendID = found
		cred.BackendID = backendID
	}

	store, ok := c.stores[backendID]
	if !ok {
		return nil, &BackendError{Err: ErrStoreNotFound, BackendID: backendID}
	}
	return store, nil
}

// Delete searches all registered stores and deletes the first credential
// matching the given ID or name. Returns ErrCredentialNotFound if no
// store contains the credential.
func (c *CompositeStore) Delete(idOrName string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, store := range c.stores {
		err := store.Delete(idOrName)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrCredentialNotFound) {
			return err
		}
	}

	return ErrCredentialNotFound
}

// Close closes all registered stores. All errors are collected; the first
// error encountered is returned.
func (c *CompositeStore) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var firstErr error
	for _, store := range c.stores {
		if err := store.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// findOwner searches all stores for a credential with the given ID and returns
// the backendID that owns it. Must be called with at least a read lock held.
func (c *CompositeStore) findOwner(idOrName string) (string, error) {
	for backendID, store := range c.stores {
		cred, err := store.Get(idOrName)
		if err == nil {
			cred.Destroy()
			return backendID, nil
		}
		if !errors.Is(err, ErrCredentialNotFound) {
			return "", err
		}
	}
	return "", ErrCredentialNotFound
}

// lockPartitions locks every partition for one change and returns them by
// backend ID. The other stores have no lock file and are not among them.
// All programs take the lock files in the order of their paths, so none waits
// for a file while it holds one that comes later. Callers must hold c.mu.
func (c *CompositeStore) lockPartitions() (map[string]partition, func(), error) {
	partitions := make(map[string]partition, len(c.stores))
	var order []partition
	for backendID, store := range c.stores {
		p, ok := store.(partition)
		if !ok || p.lockFilePath() == "" {
			continue
		}
		partitions[backendID] = p
		// One store may be registered for several backends.
		if !slices.Contains(order, p) {
			order = append(order, p)
		}
	}
	slices.SortFunc(order, func(a, b partition) int {
		return strings.Compare(a.lockFilePath(), b.lockFilePath())
	})

	unlocks := make([]func(), 0, len(order))
	unlockAll := func() {
		for _, unlock := range slices.Backward(unlocks) {
			unlock()
		}
	}
	for i, p := range order {
		// Two stores on one file share its lock.
		fileLocked := i > 0 && order[i-1].lockFilePath() == p.lockFilePath()
		unlock, err := p.lockForAdd(fileLocked)
		if err != nil {
			unlockAll()
			return nil, nil, err
		}
		unlocks = append(unlocks, unlock)
	}
	return partitions, unlockAll, nil
}

// checkDuplicate returns ErrCredentialExists when any registered store
// already holds a credential with cred's ID or name. Callers must hold c.mu
// and the locks of partitions.
func (c *CompositeStore) checkDuplicate(ctx context.Context, cred *Credential, partitions map[string]partition) error {
	for _, key := range []string{cred.ID, cred.Name} {
		if key == "" {
			continue
		}
		for backendID, store := range c.stores {
			get := store.Get
			if p, ok := partitions[backendID]; ok {
				get = func(key string) (*Credential, error) { return p.get(ctx, key) }
			} else if s, ok := store.(contextStore); ok {
				get = func(key string) (*Credential, error) { return s.getContext(ctx, key) }
			}
			found, err := get(key)
			if err == nil {
				found.Destroy()
				return ErrCredentialExists
			}
			if !errors.Is(err, ErrCredentialNotFound) {
				return err
			}
		}
	}
	return nil
}
