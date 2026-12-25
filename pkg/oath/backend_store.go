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
	"sort"
	"strings"
	"sync"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

// BackendStore errors.
var (
	ErrNilBackend          = errors.New("oath: nil storage backend")
	ErrBackendStoreClosed  = errors.New("oath: backend store is closed")
	ErrDuplicateCredential = errors.New("oath: duplicate credential")

	errNoSharedLock = errors.New("oath: the store has no lock that other programs share, so it cannot change an account safely")
)

// BackendStore implements Store using a xkms.StorageBackend for persistence.
// Each credential is stored as an individual JSON entry keyed by its ID,
// enabling encrypted storage when backed by a barrier.
type BackendStore struct {
	mu      sync.RWMutex
	backend xkms.StorageBackend
	prefix  string
	closed  bool

	// lockPath is the lock file that every opener of the same data takes for a
	// change. The backend itself orders only the users of one opened backend.
	// OpenStores sets it.
	lockPath string
}

// NewBackendStore creates a new BackendStore using the given storage backend.
// The prefix is prepended to all storage keys (e.g., "oath/" produces keys
// like "oath/cred-id.json"). The store knows no lock file, so its UseCounter
// always fails, and so do Update and Delete when the backend has no
// conditional write; OpenStores opens stores that can do all of them.
func NewBackendStore(backend xkms.StorageBackend, prefix string) (*BackendStore, error) {
	if backend == nil {
		return nil, ErrNilBackend
	}
	return &BackendStore{
		backend: backend,
		prefix:  prefix,
	}, nil
}

// credKey returns the storage key for a credential ID.
func (s *BackendStore) credKey(id string) string {
	return s.prefix + id + ".json"
}

// lock takes the lock file that the openers of the data share. Without one it
// takes nothing.
func (s *BackendStore) lock() (func(), error) {
	if s.lockPath == "" {
		return func() {}, nil
	}
	return lockFile(s.lockPath)
}

// lockFilePath returns the lock file of the store, "" when it knows none.
func (s *BackendStore) lockFilePath() string {
	return s.lockPath
}

// lockForAdd locks the store, and its lock file unless the caller has that
// already. The caller then uses get and add, and calls the returned function at
// the end.
func (s *BackendStore) lockForAdd(fileLocked bool) (func(), error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrBackendStoreClosed
	}
	unlock := func() {}
	if !fileLocked {
		var err error
		if unlock, err = s.lock(); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	return func() {
		unlock()
		s.mu.Unlock()
	}, nil
}

// lockEntry is lock for a change of an entry that is there. Without a lock
// file only a conditional write sees what another store saved meanwhile, so
// it refuses a backend that has none.
func (s *BackendStore) lockEntry() (func(), error) {
	if s.lockPath == "" {
		if _, ok := s.backend.(storage.CompareAndSwapper); !ok {
			return nil, errNoSharedLock
		}
	}
	return s.lock()
}

// Add adds a new credential to the store.
func (s *BackendStore) Add(cred *Credential) error {
	return s.addContext(context.Background(), cred)
}

// addContext is Add for a credential that must not be written once ctx has
// ended.
func (s *BackendStore) addContext(ctx context.Context, cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrBackendStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	return s.add(ctx, cred)
}

// add writes a new entry for cred, unless ctx has ended by then: it then writes
// nothing and returns an error. Must be called with the store locked for a
// change.
func (s *BackendStore) add(ctx context.Context, cred *Credential) error {
	// Check for duplicate by ID
	exists, err := s.backend.Exists(ctx, s.credKey(cred.ID))
	if err != nil {
		return err
	}
	if exists {
		return ErrDuplicateCredential
	}

	// Check for duplicate by name (case-insensitive)
	if err := s.checkDuplicateName(ctx, cred.Name, ""); err != nil {
		return err
	}

	data, err := json.Marshal(cred)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	// A store that does not take the same lock may have added the ID since the
	// check. A write that has begun is not cut off: the caller could not tell
	// whether the entry is there.
	stored, err := s.backend.PutIfAbsent(context.WithoutCancel(ctx), s.credKey(cred.ID), data)
	if err != nil {
		return err
	}
	if !stored {
		return ErrDuplicateCredential
	}
	return nil
}

// Get retrieves a credential by ID or name (case-insensitive).
func (s *BackendStore) Get(idOrName string) (*Credential, error) {
	return s.getContext(context.Background(), idOrName)
}

// getContext is Get for a lookup that ends with ctx.
func (s *BackendStore) getContext(ctx context.Context, idOrName string) (*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrBackendStoreClosed
	}
	return s.get(ctx, idOrName)
}

// get is Get for a caller that holds the lock.
func (s *BackendStore) get(ctx context.Context, idOrName string) (*Credential, error) {
	// Try direct lookup by ID
	data, err := s.backend.Get(ctx, s.credKey(idOrName))
	if err == nil {
		var cred Credential
		if unmarshalErr := json.Unmarshal(data, &cred); unmarshalErr != nil {
			return nil, unmarshalErr
		}
		return &cred, nil
	}

	// If the error is not "not found", propagate it
	if !errors.Is(err, xkms.ErrStorageNotFound) {
		return nil, err
	}

	// Scan all credentials to find by name or case-insensitive ID
	return s.findByNameOrID(ctx, idOrName)
}

// List returns all credentials sorted by name.
func (s *BackendStore) List() ([]*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrBackendStoreClosed
	}

	keys, err := s.backend.List(context.Background(), s.prefix)
	if err != nil {
		return nil, err
	}

	creds := make([]*Credential, 0, len(keys))
	for _, key := range keys {
		data, err := s.backend.Get(context.Background(), key)
		if err != nil {
			// Skip entries that disappeared between List and Get
			if errors.Is(err, xkms.ErrStorageNotFound) {
				continue
			}
			destroyAll(creds)
			return nil, err
		}

		var cred Credential
		if err := json.Unmarshal(data, &cred); err != nil {
			destroyAll(creds)
			return nil, err
		}
		creds = append(creds, &cred)
	}

	sort.Slice(creds, func(i, j int) bool {
		return strings.ToLower(creds[i].Name) < strings.ToLower(creds[j].Name)
	})

	return creds, nil
}

// Update updates an existing credential.
func (s *BackendStore) Update(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrBackendStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	unlock, err := s.lockEntry()
	if err != nil {
		return err
	}
	defer unlock()

	return s.replace(cred.ID, func(stored *Credential) (*Credential, error) {
		return updatedCopy(stored, cred)
	})
}

// UseCounter saves that a code was made from cred.Counter. It needs the lock
// file that all openers of the data share, and fails without one.
func (s *BackendStore) UseCounter(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrBackendStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	if s.lockPath == "" {
		return errNoSharedLock
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	var raised uint64
	err = s.replace(cred.ID, func(stored *Credential) (*Credential, error) {
		if err := useCounter(stored, cred); err != nil {
			return nil, err
		}
		raised = stored.Counter
		return stored.clone()
	})
	if err != nil {
		return err
	}
	cred.Counter = raised
	return nil
}

// replace writes the credential that change makes from the stored one. With a
// conditional write, a change that did not take the lock file is seen too, and
// change runs again on the new entry.
func (s *BackendStore) replace(id string, change func(stored *Credential) (*Credential, error)) error {
	ctx := context.Background()
	key := s.credKey(id)
	current, err := s.backend.Get(ctx, key)
	if errors.Is(err, xkms.ErrStorageNotFound) {
		return ErrCredentialNotFound
	}
	if err != nil {
		return err
	}

	swapper, ok := s.backend.(storage.CompareAndSwapper)
	if !ok {
		next, err := changedEntry(current, change)
		if err != nil {
			return err
		}
		return s.backend.Put(ctx, key, next)
	}

	for {
		next, err := changedEntry(current, change)
		if err != nil {
			return err
		}
		swapped, found, err := swapper.CompareAndSwap(ctx, key, current, next)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
		if found == nil {
			return ErrCredentialNotFound
		}
		// Another store wrote first.
		current = found
	}
}

// changedEntry returns the entry that replaces the stored one.
func changedEntry(entry []byte, change func(stored *Credential) (*Credential, error)) ([]byte, error) {
	var stored Credential
	if err := json.Unmarshal(entry, &stored); err != nil {
		return nil, err
	}
	defer stored.Destroy()

	next, err := change(&stored)
	if err != nil {
		return nil, err
	}
	defer next.Destroy()
	return json.Marshal(next)
}

// Delete removes a credential by ID or name.
func (s *BackendStore) Delete(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrBackendStoreClosed
	}

	unlock, err := s.lockEntry()
	if err != nil {
		return err
	}
	defer unlock()

	// Try direct delete by ID
	err = s.backend.Delete(context.Background(), s.credKey(idOrName))
	if err == nil {
		return nil
	}

	// If the error is not "not found", propagate it
	if !errors.Is(err, xkms.ErrStorageNotFound) {
		return err
	}

	// Scan to find by name or case-insensitive ID
	cred, findErr := s.findByNameOrID(context.Background(), idOrName)
	if findErr != nil {
		return findErr
	}
	defer cred.Destroy()

	return s.backend.Delete(context.Background(), s.credKey(cred.ID))
}

// Close marks the store as closed. It does NOT close the backend
// since it may be shared with other components.
func (s *BackendStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	return nil
}

// findByNameOrID scans all credentials to find one matching the given
// string by case-insensitive name or ID. Must be called with at least
// a read lock held.
func (s *BackendStore) findByNameOrID(ctx context.Context, idOrName string) (*Credential, error) {
	keys, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, err
	}

	lower := strings.ToLower(idOrName)
	for _, key := range keys {
		data, err := s.backend.Get(ctx, key)
		if err != nil {
			if errors.Is(err, xkms.ErrStorageNotFound) {
				continue
			}
			return nil, err
		}

		var cred Credential
		if err := json.Unmarshal(data, &cred); err != nil {
			return nil, err
		}

		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			return &cred, nil
		}
		cred.Destroy()
	}

	return nil, ErrCredentialNotFound
}

// checkDuplicateName scans all credentials to check if a name already exists
// (case-insensitive). The excludeID parameter allows excluding a specific
// credential from the check (used during updates). Must be called with the
// write lock held.
func (s *BackendStore) checkDuplicateName(ctx context.Context, name, excludeID string) error {
	keys, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return err
	}

	lowerName := strings.ToLower(name)
	for _, key := range keys {
		data, err := s.backend.Get(ctx, key)
		if err != nil {
			if errors.Is(err, xkms.ErrStorageNotFound) {
				continue
			}
			return err
		}

		var cred Credential
		if err := json.Unmarshal(data, &cred); err != nil {
			return err
		}
		// Only the ID and the name are compared.
		cred.Destroy()

		if cred.ID == excludeID {
			continue
		}

		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.Name) == lowerName {
			return ErrDuplicateCredential
		}
	}

	return nil
}
