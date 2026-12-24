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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// Store errors.
var (
	ErrStoreNotInitialized = errors.New("oath: store not initialized")
	ErrStoreClosed         = errors.New("oath: store is closed")
)

// Store defines the interface for OATH credential persistence.
//
// A store and its callers share no credential: Add and Update store a copy,
// and Get and List return copies. A change to a credential reaches the store
// only through Update. The caller releases each copy, and each credential it
// passed in, with Credential.Destroy.
type Store interface {
	// Add adds a copy of a new credential to the store.
	Add(cred *Credential) error

	// Get retrieves a copy of a credential by ID or name.
	Get(idOrName string) (*Credential, error)

	// List returns a copy of every credential in the store.
	List() ([]*Credential, error)

	// Update replaces an existing credential with a copy of cred.
	Update(cred *Credential) error

	// Delete removes a credential by ID or name.
	Delete(idOrName string) error

	// Close closes the store and releases resources.
	Close() error
}

// FileStore implements Store using a JSON file for persistence.
type FileStore struct {
	mu     sync.RWMutex
	path   string
	closed bool

	// creds holds the credentials as they are in the file, by ID. The store
	// never hands them out.
	creds map[string]*Credential

	// write replaces the file. Tests set it to act while a save runs.
	write func(path string, data []byte, perm os.FileMode) error
}

// storeData is the JSON structure for the credential file.
type storeData struct {
	Credentials []*Credential `json:"credentials"`
}

// NewFileStore creates a new file-based credential store.
// If the file doesn't exist, an empty store is created.
func NewFileStore(path string) (*FileStore, error) {
	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}

	store := &FileStore{
		path:  path,
		creds: make(map[string]*Credential),
		write: fsutil.WriteFileAtomic,
	}

	// Load existing credentials if file exists
	if _, err := os.Stat(path); err == nil {
		if err := store.load(); err != nil {
			return nil, err
		}
	}

	return store, nil
}

// Add adds a new credential to the store.
func (s *FileStore) Add(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	// Check if credential already exists
	if _, exists := s.creds[cred.ID]; exists {
		return ErrCredentialExists
	}

	// Also check by name (case-insensitive)
	for _, existing := range s.creds {
		if strings.EqualFold(existing.Name, cred.Name) {
			return ErrCredentialExists
		}
	}

	added, err := cred.clone()
	if err != nil {
		return err
	}

	s.creds[added.ID] = added
	if err := s.save(); err != nil {
		delete(s.creds, added.ID)
		added.Destroy()
		return err
	}
	return nil
}

// Get retrieves a credential by ID or name (case-insensitive).
func (s *FileStore) Get(idOrName string) (*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	// Try exact ID match first
	if cred, exists := s.creds[idOrName]; exists {
		return cred.clone()
	}

	// Try case-insensitive name match
	lower := strings.ToLower(idOrName)
	for _, cred := range s.creds {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			return cred.clone()
		}
	}

	return nil, ErrCredentialNotFound
}

// List returns all credentials sorted by name.
func (s *FileStore) List() ([]*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	return cloneSorted(s.creds)
}

// Update replaces an existing credential. When the change cannot be saved, the
// store keeps the credential it had.
func (s *FileStore) Update(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	old, exists := s.creds[cred.ID]
	if !exists {
		return ErrCredentialNotFound
	}

	updated, err := cred.clone()
	if err != nil {
		return err
	}

	s.creds[updated.ID] = updated
	if err := s.save(); err != nil {
		s.creds[old.ID] = old
		updated.Destroy()
		return err
	}
	old.Destroy()
	return nil
}

// Delete removes a credential by ID or name.
func (s *FileStore) Delete(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	// Try exact ID match first
	if _, exists := s.creds[idOrName]; exists {
		return s.deleteAndSave(idOrName)
	}

	// Try case-insensitive name match
	lower := strings.ToLower(idOrName)
	for id, cred := range s.creds {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			return s.deleteAndSave(id)
		}
	}

	return ErrCredentialNotFound
}

// deleteAndSave removes the credential with the given map key and saves. When
// the save fails, the credential is put back. Must be called with the write
// lock held.
func (s *FileStore) deleteAndSave(id string) error {
	cred := s.creds[id]
	delete(s.creds, id)
	if err := s.save(); err != nil {
		s.creds[id] = cred
		return err
	}
	cred.Destroy()
	return nil
}

// Close closes the store.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	for _, cred := range s.creds {
		cred.Destroy()
	}
	s.creds = nil
	return nil
}

// load reads credentials from the file.
func (s *FileStore) load() error {
	creds, err := s.read()
	if err != nil {
		return err
	}

	s.creds = make(map[string]*Credential, len(creds))
	for _, cred := range creds {
		// Of two entries with the same ID, the last one counts.
		s.creds[cred.ID].Destroy()
		s.creds[cred.ID] = cred
	}
	return nil
}

// read returns the credentials that are in the file.
func (s *FileStore) read() ([]*Credential, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}

	var sd storeData
	if err := json.Unmarshal(data, &sd); err != nil {
		// The entries before the one that failed have their secret already.
		destroyAll(sd.Credentials)
		return nil, err
	}

	return sd.Credentials, nil
}

// save writes the credentials to the file.
func (s *FileStore) save() error {
	creds := make([]*Credential, 0, len(s.creds))
	for _, cred := range s.creds {
		creds = append(creds, cred)
	}

	// Sort for consistent output
	sort.Slice(creds, func(i, j int) bool {
		return creds[i].ID < creds[j].ID
	})

	data, err := json.MarshalIndent(storeData{Credentials: creds}, "", "  ")
	if err != nil {
		return err
	}
	return s.write(s.path, data, 0600)
}

// MemoryStore implements Store using in-memory storage (no persistence).
type MemoryStore struct {
	mu     sync.RWMutex
	creds  map[string]*Credential
	closed bool
}

// NewMemoryStore creates a new in-memory credential store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		creds: make(map[string]*Credential),
	}
}

// Add adds a new credential to the store.
func (s *MemoryStore) Add(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	if _, exists := s.creds[cred.ID]; exists {
		return ErrCredentialExists
	}

	added, err := cred.clone()
	if err != nil {
		return err
	}
	s.creds[added.ID] = added
	return nil
}

// Get retrieves a credential by ID or name.
func (s *MemoryStore) Get(idOrName string) (*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	if cred, exists := s.creds[idOrName]; exists {
		return cred.clone()
	}

	lower := strings.ToLower(idOrName)
	for _, cred := range s.creds {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			return cred.clone()
		}
	}

	return nil, ErrCredentialNotFound
}

// List returns all credentials.
func (s *MemoryStore) List() ([]*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	return cloneSorted(s.creds)
}

// Update updates an existing credential.
func (s *MemoryStore) Update(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	// FileStore.Add, FileStore.Update and MemoryStore.Add all validate; this
	// one did not, which made it the odd implementation out in the Store
	// contract regardless of FIPS. It also falsified the invariant stated on
	// Credential.Validate -- under FIPS a caller could add an approved SHA-256
	// credential and then update the same ID to SHA-1, and it was stored.
	if err := cred.Validate(); err != nil {
		return err
	}

	old, exists := s.creds[cred.ID]
	if !exists {
		return ErrCredentialNotFound
	}

	updated, err := cred.clone()
	if err != nil {
		return err
	}
	s.creds[updated.ID] = updated
	old.Destroy()
	return nil
}

// Delete removes a credential.
func (s *MemoryStore) Delete(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if cred, exists := s.creds[idOrName]; exists {
		delete(s.creds, idOrName)
		cred.Destroy()
		return nil
	}

	lower := strings.ToLower(idOrName)
	for id, cred := range s.creds {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			delete(s.creds, id)
			cred.Destroy()
			return nil
		}
	}

	return ErrCredentialNotFound
}

// Close closes the store.
func (s *MemoryStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, cred := range s.creds {
		cred.Destroy()
	}
	s.creds = nil
	return nil
}
