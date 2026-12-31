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

// Package sharecustody keeps the shares of a split unseal or recovery key for
// the person who holds them.
//
// A holding is the sealed envelope that a server gave out, with what a view
// needs to name it. The store keeps holdings in a storage backend, which is
// the barrier's: the command line and the window use the same store. An opened
// share is never stored.
package sharecustody

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// BarrierPrefix is the namespace of the holdings in the barrier.
const BarrierPrefix = "shares/"

// holdingRecord is the stored form of a holding, the only one that has the
// envelope.
type holdingRecord struct {
	Holding
	Envelope []byte `json:"envelope"`
}

// encodeHolding returns the stored form of h.
func encodeHolding(h *Holding) ([]byte, error) {
	return json.Marshal(holdingRecord{Holding: *h, Envelope: h.Envelope()})
}

// decodeHolding reads the stored form of the holding that name was stored
// under.
func decodeHolding(name string, data []byte) (*Holding, error) {
	var record holdingRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, &HoldingError{Name: name, Err: &UnreadableError{Cause: err}}
	}
	h := record.Holding
	h.envelope = sealedEnvelope(record.Envelope)
	if err := h.Validate(); err != nil {
		return nil, &HoldingError{Name: name, Err: &UnreadableError{Cause: err}}
	}
	if h.Name != name {
		return nil, &HoldingError{Name: name, Err: ErrHoldingUnreadable}
	}
	return &h, nil
}

// sortHoldings orders holdings by name.
func sortHoldings(holdings []*Holding) {
	sort.Slice(holdings, func(i, j int) bool { return holdings[i].Name < holdings[j].Name })
}

// ShareStore keeps the holdings of this xkey, one for each name.
type ShareStore interface {
	// Save stores a new holding. A second holding of one name is refused with
	// ErrHoldingExists, and the first one stays as it is.
	Save(ctx context.Context, holding *Holding) error
	// Load returns the holding of the given name, or ErrHoldingNotFound.
	Load(ctx context.Context, name string) (*Holding, error)
	// List returns every holding, ordered by name.
	List(ctx context.Context) ([]*Holding, error)
	// Delete removes the holding of the given name, or returns
	// ErrHoldingNotFound.
	Delete(ctx context.Context, name string) error
	// Close releases the underlying storage backend.
	Close() error
}

// backendShareStore implements ShareStore over a storage backend. Each holding
// is a JSON document under a key made from its name, so Load and Delete are
// direct lookups and List is a prefix scan.
type backendShareStore struct {
	backend xkms.StorageBackend
	prefix  string
}

// NewBackendShareStore returns a ShareStore backed by the given storage
// backend. The prefix namespaces the store's keys within the backend (it may
// be empty when the backend is already scoped, e.g. a PrefixBackend).
func NewBackendShareStore(backend xkms.StorageBackend, prefix string) (ShareStore, error) {
	if backend == nil {
		return nil, ErrNilStorage
	}
	return &backendShareStore{backend: backend, prefix: prefix}, nil
}

// key builds the storage key of a name. The name is base64url-encoded, so that
// it cannot contain a path separator.
func (s *backendShareStore) key(name string) string {
	return s.prefix + base64.RawURLEncoding.EncodeToString([]byte(name))
}

// nameOf returns the name that key was built from, or the key itself when it
// was not built by the store.
func (s *backendShareStore) nameOf(key string) string {
	name, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(key, s.prefix))
	if err != nil {
		return key
	}
	return string(name)
}

func (s *backendShareStore) Save(ctx context.Context, holding *Holding) error {
	if err := holding.Validate(); err != nil {
		return err
	}
	data, err := encodeHolding(holding)
	if err != nil {
		return err
	}
	stored, err := s.backend.PutIfAbsent(ctx, s.key(holding.Name), data)
	if err != nil {
		return err
	}
	if !stored {
		return &HoldingError{Name: holding.Name, Err: ErrHoldingExists}
	}
	return nil
}

func (s *backendShareStore) Load(ctx context.Context, name string) (*Holding, error) {
	data, err := s.backend.Get(ctx, s.key(name))
	if err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return nil, &HoldingError{Name: name, Err: ErrHoldingNotFound}
		}
		return nil, err
	}
	return decodeHolding(name, data)
}

func (s *backendShareStore) List(ctx context.Context) ([]*Holding, error) {
	var holdings []*Holding
	err := s.backend.Scan(ctx, s.prefix, func(key string, value []byte) error {
		holding, err := decodeHolding(s.nameOf(key), value)
		if err != nil {
			return err
		}
		holdings = append(holdings, holding)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sortHoldings(holdings)
	return holdings, nil
}

func (s *backendShareStore) Delete(ctx context.Context, name string) error {
	k := s.key(name)
	exists, err := s.backend.Exists(ctx, k)
	if err != nil {
		return err
	}
	if !exists {
		return &HoldingError{Name: name, Err: ErrHoldingNotFound}
	}
	return s.backend.Delete(ctx, k)
}

// Close releases the underlying storage backend.
func (s *backendShareStore) Close() error {
	return s.backend.Close()
}

// memoryShareStore is an in-memory ShareStore for tests and ephemeral use.
type memoryShareStore struct {
	mu       sync.RWMutex
	holdings map[string]*Holding
}

// NewMemoryShareStore returns an in-memory ShareStore. It is intended for
// tests and ephemeral use; nothing is persisted.
func NewMemoryShareStore() ShareStore {
	return &memoryShareStore{holdings: make(map[string]*Holding)}
}

func (m *memoryShareStore) Save(_ context.Context, holding *Holding) error {
	if err := holding.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.holdings[holding.Name]; ok {
		return &HoldingError{Name: holding.Name, Err: ErrHoldingExists}
	}
	clone := *holding
	m.holdings[holding.Name] = &clone
	return nil
}

func (m *memoryShareStore) Load(_ context.Context, name string) (*Holding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	holding, ok := m.holdings[name]
	if !ok {
		return nil, &HoldingError{Name: name, Err: ErrHoldingNotFound}
	}
	clone := *holding
	return &clone, nil
}

func (m *memoryShareStore) List(_ context.Context) ([]*Holding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	holdings := make([]*Holding, 0, len(m.holdings))
	for _, h := range m.holdings {
		clone := *h
		holdings = append(holdings, &clone)
	}
	sortHoldings(holdings)
	return holdings, nil
}

func (m *memoryShareStore) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.holdings[name]; !ok {
		return &HoldingError{Name: name, Err: ErrHoldingNotFound}
	}
	delete(m.holdings, name)
	return nil
}

// Close is a no-op for the in-memory store.
func (m *memoryShareStore) Close() error { return nil }
