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
type Store interface {
	// Add adds a new credential to the store.
	Add(cred *Credential) error

	// Get retrieves a credential by ID or name.
	Get(idOrName string) (*Credential, error)

	// List returns all credentials in the store.
	List() ([]*Credential, error)

	// Update updates an existing credential.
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
	creds  map[string]*Credential
	closed bool

	// saved holds the values of each credential as they are in the file.
	// Get and List hand out the pointers in creds, so a caller can change a
	// credential before it calls Update; saved is what a failed Update goes
	// back to. Each record has its own secret buffer, which the store never
	// hands out, so nothing a caller does can destroy it.
	saved map[string]*Credential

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

	s.creds[cred.ID] = cred
	if err := s.save(); err != nil {
		delete(s.creds, cred.ID)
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
		return cred, nil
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
			return cred, nil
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

	creds := make([]*Credential, 0, len(s.creds))
	for _, cred := range s.creds {
		creds = append(creds, cred)
	}

	// Sort by name
	sort.Slice(creds, func(i, j int) bool {
		return strings.ToLower(creds[i].Name) < strings.ToLower(creds[j].Name)
	})

	return creds, nil
}

// Update updates an existing credential. When the change cannot be saved, the
// store goes back to the saved values in a new Credential, so a pointer the
// caller got from the store before is no longer the one the store holds.
func (s *FileStore) Update(cred *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if err := cred.Validate(); err != nil {
		return err
	}

	if _, exists := s.creds[cred.ID]; !exists {
		return ErrCredentialNotFound
	}

	// The copy to go back to is made first: once the save has failed, there
	// may be no protected memory left for it.
	undo, err := s.saved[cred.ID].clone(nil)
	if err != nil {
		return err
	}

	s.creds[cred.ID] = cred
	if err := s.save(); err != nil {
		s.creds[cred.ID] = undo
		return err
	}
	undo.secret.Destroy()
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
	return nil
}

// snapshot copies the current values of every credential. A record takes the
// secret buffer of the saved record when the secret did not change, so a save
// needs new protected memory only for a new secret.
func (s *FileStore) snapshot() (map[string]*Credential, error) {
	records := make(map[string]*Credential, len(s.creds))
	for id, cred := range s.creds {
		record, err := cred.clone(s.saved[id])
		if err != nil {
			destroySecrets(records, s.saved)
			return nil, err
		}
		records[id] = record
	}
	return records, nil
}

// destroySecrets destroys the secret of each record, except the buffers that
// the record with the same ID in keep uses.
func destroySecrets(records, keep map[string]*Credential) {
	for id, record := range records {
		if kept, ok := keep[id]; ok && kept.secret == record.secret {
			continue
		}
		record.secret.Destroy()
	}
}

// Close closes the store.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	// The credentials in creds are not destroyed: a caller may hold them.
	destroySecrets(s.saved, nil)
	s.saved = nil
	return nil
}

// load reads credentials from the file.
func (s *FileStore) load() error {
	creds, err := s.read()
	if err != nil {
		return err
	}

	s.creds = make(map[string]*Credential)
	for _, cred := range creds {
		s.creds[cred.ID] = cred
	}
	s.saved, err = s.snapshot()
	return err
}

// read returns the credentials that are in the file.
func (s *FileStore) read() ([]*Credential, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}

	var sd storeData
	if err := json.Unmarshal(data, &sd); err != nil {
		return nil, err
	}

	return sd.Credentials, nil
}

// save writes the credentials to the file. It takes their values once: the
// values it writes are the ones it keeps as saved, also when a caller changes
// a credential while the save runs.
func (s *FileStore) save() error {
	records, err := s.snapshot()
	if err != nil {
		return err
	}

	creds := make([]*Credential, 0, len(records))
	for _, record := range records {
		creds = append(creds, record)
	}

	// Sort for consistent output
	sort.Slice(creds, func(i, j int) bool {
		return creds[i].ID < creds[j].ID
	})

	sd := storeData{Credentials: creds}
	data, err := json.MarshalIndent(sd, "", "  ")
	if err == nil {
		err = s.write(s.path, data, 0600)
	}
	if err != nil {
		destroySecrets(records, s.saved)
		return err
	}

	destroySecrets(s.saved, records)
	s.saved = records
	return nil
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

	s.creds[cred.ID] = cred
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
		return cred, nil
	}

	lower := strings.ToLower(idOrName)
	for _, cred := range s.creds {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(cred.ID) == lower || strings.ToLower(cred.Name) == lower {
			return cred, nil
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

	creds := make([]*Credential, 0, len(s.creds))
	for _, cred := range s.creds {
		creds = append(creds, cred)
	}

	sort.Slice(creds, func(i, j int) bool {
		return strings.ToLower(creds[i].Name) < strings.ToLower(creds[j].Name)
	})

	return creds, nil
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

	if _, exists := s.creds[cred.ID]; !exists {
		return ErrCredentialNotFound
	}

	s.creds[cred.ID] = cred
	return nil
}

// Delete removes a credential.
func (s *MemoryStore) Delete(idOrName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrStoreClosed
	}

	if _, exists := s.creds[idOrName]; exists {
		delete(s.creds, idOrName)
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
	return nil
}
