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

// Package truststore opens the trust store that the CLI and the GUI share, so
// that every writer, in this process or another, takes its turn.
package truststore

import (
	"crypto/x509"
	"errors"
	"path/filepath"
	"sync"

	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// lockName is the lock file inside the directory of a file store.
const lockName = ".lock"

var (
	// ErrNoDirectory indicates a file store that was shared without the
	// directory of its files, so its lock cannot be taken.
	ErrNoDirectory = errors.New("truststore: the directory of the file store is not known")

	// ErrLock indicates that the lock of a file store cannot be taken.
	ErrLock = errors.New("truststore: cannot lock the trust store")

	// ErrNoTLSRoots indicates a store that cannot list its TLS roots.
	ErrNoTLSRoots = errors.New("truststore: the store does not list TLS roots")
)

// processMu serialises the writers of this process, whatever their store.
var processMu sync.Mutex

// LockDir takes the lock of the files in dir, which must exist, and waits for
// the holder, in this process or another. It must not be called while the lock
// of the same directory is held.
func LockDir(dir string) (unlock func() error, err error) {
	unlock, err = lockFile(filepath.Join(dir, lockName))
	if err != nil {
		return nil, errors.Join(ErrLock, err)
	}
	return unlock, nil
}

// Store is a trust store whose every write is one locked update of a store
// that was just reloaded. The underlying store writes its whole index back
// from its cache, so a write through a store opened earlier would otherwise
// undo what another writer changed since.
type Store struct {
	raw truststore.TrustStore
	// dir holds the files of raw. Only a file store has it.
	dir string
}

var _ truststore.TrustStore = (*Store)(nil)

// Open opens the file store in dir, which it creates when it is missing.
func Open(dir string) (*Store, error) {
	raw, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	if err != nil {
		return nil, err
	}
	return &Store{raw: raw, dir: dir}, nil
}

// Share returns store with locked writes. dir is the directory of a file
// store; without it that store refuses every write. Another kind of store has
// no files to lock, so its writers take turns within this process only.
func Share(store truststore.TrustStore, dir string) *Store {
	if shared, ok := store.(*Store); ok {
		return shared
	}
	return &Store{raw: store, dir: dir}
}

// Update runs fn while no other writer of the same store runs, and hands it
// the store that was just reloaded. fn changes only that store: a write through
// s would wait for itself. When fn fails the store is reloaded, so its cache
// keeps nothing that was never saved.
func (s *Store) Update(fn func(store truststore.TrustStore) error) (err error) {
	processMu.Lock()
	defer processMu.Unlock()

	if _, ok := s.raw.(*truststore.FileStore); ok {
		if s.dir == "" {
			return ErrNoDirectory
		}
		unlock, lockErr := LockDir(s.dir)
		if lockErr != nil {
			return lockErr
		}
		defer func() {
			if unlockErr := unlock(); unlockErr != nil {
				err = errors.Join(err, unlockErr)
			}
		}()
	}
	if err := s.raw.Reload(); err != nil {
		return err
	}
	if err := fn(s.raw); err != nil {
		if reloadErr := s.raw.Reload(); reloadErr != nil {
			return errors.Join(err, reloadErr)
		}
		return err
	}
	return nil
}

// AddCertificate implements truststore.TrustStore as one Update.
func (s *Store) AddCertificate(cert *x509.Certificate) error {
	return s.Update(func(store truststore.TrustStore) error { return store.AddCertificate(cert) })
}

// AddCertificateWithOptions implements truststore.TrustStore as one Update.
func (s *Store) AddCertificateWithOptions(cert *x509.Certificate, opts *truststore.AddCertificateOptions) error {
	return s.Update(func(store truststore.TrustStore) error { return store.AddCertificateWithOptions(cert, opts) })
}

// AddPEM implements truststore.TrustStore as one Update.
func (s *Store) AddPEM(pemData []byte) (added int, err error) {
	err = s.Update(func(store truststore.TrustStore) (addErr error) {
		added, addErr = store.AddPEM(pemData)
		return addErr
	})
	return added, err
}

// ImportPEM implements truststore.TrustStore as one Update.
func (s *Store) ImportPEM(pemData []byte, opts *truststore.AddCertificateOptions) (result truststore.ImportResult, err error) {
	err = s.Update(func(store truststore.TrustStore) (importErr error) {
		result, importErr = store.ImportPEM(pemData, opts)
		return importErr
	})
	return result, err
}

// RemoveCertificate implements truststore.TrustStore as one Update.
func (s *Store) RemoveCertificate(fingerprint string) error {
	return s.Update(func(store truststore.TrustStore) error { return store.RemoveCertificate(fingerprint) })
}

// SetPurpose implements truststore.TrustStore as one Update.
func (s *Store) SetPurpose(fingerprint string, purpose truststore.CertPurpose) error {
	return s.Update(func(store truststore.TrustStore) error { return store.SetPurpose(fingerprint, purpose) })
}

// SetSource implements truststore.TrustStore as one Update.
func (s *Store) SetSource(fingerprint, source string) error {
	return s.Update(func(store truststore.TrustStore) error { return store.SetSource(fingerprint, source) })
}

// SetSystemInstalled implements truststore.TrustStore as one Update.
func (s *Store) SetSystemInstalled(fingerprint string, installed bool) error {
	return s.Update(func(store truststore.TrustStore) error { return store.SetSystemInstalled(fingerprint, installed) })
}

// SetTags implements truststore.TrustStore as one Update.
func (s *Store) SetTags(fingerprint string, tags []string) error {
	return s.Update(func(store truststore.TrustStore) error { return store.SetTags(fingerprint, tags) })
}

// Certificates implements truststore.TrustStore.
func (s *Store) Certificates() ([]*x509.Certificate, error) { return s.raw.Certificates() }

// CertificatesByPurpose implements truststore.TrustStore.
func (s *Store) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	return s.raw.CertificatesByPurpose(purpose)
}

// CertPool implements truststore.TrustStore.
func (s *Store) CertPool() (*x509.CertPool, error) { return s.raw.CertPool() }

// Contains implements truststore.TrustStore.
func (s *Store) Contains(fingerprint string) (bool, error) { return s.raw.Contains(fingerprint) }

// Count implements truststore.TrustStore.
func (s *Store) Count() (int, error) { return s.raw.Count() }

// Metadata implements truststore.TrustStore.
func (s *Store) Metadata(fingerprint string) (*truststore.CertMetadata, error) {
	return s.raw.Metadata(fingerprint)
}

// TLSRoots returns the certificates whose purpose allows a TLS anchor.
func (s *Store) TLSRoots() ([]*x509.Certificate, error) {
	lister, ok := s.raw.(interface {
		TLSRoots() ([]*x509.Certificate, error)
	})
	if !ok {
		return nil, ErrNoTLSRoots
	}
	return lister.TLSRoots()
}

// Reload implements truststore.TrustStore.
func (s *Store) Reload() error { return s.raw.Reload() }

// Close implements truststore.TrustStore.
func (s *Store) Close() error { return s.raw.Close() }
