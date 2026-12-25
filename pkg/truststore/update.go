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

// Package truststore holds the write operations that the CLI and the GUI share
// on one trust store, so that writers in two processes do not overlap.
package truststore

import (
	"errors"
	"io/fs"
	"path/filepath"
	"sync"

	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// lockName is the lock file inside the directory of a file store.
const lockName = ".lock"

// processMu serialises the writers of this process, whatever their store.
var processMu sync.Mutex

// Update runs fn, which reads and changes store, while no other caller of
// Update on the same files runs. The store is reloaded first: it writes its
// whole index back, so a stale cache would undo what another process changed.
//
// dir is the directory of the files of a file store. An empty dir, or one that
// does not exist, has no other writer; other kinds of store are locked in this
// process only. fn must not call Update.
func Update(store truststore.TrustStore, dir string, fn func() error) (err error) {
	processMu.Lock()
	defer processMu.Unlock()

	if _, ok := store.(*truststore.FileStore); ok && dir != "" {
		unlock, lockErr := lockFile(filepath.Join(dir, lockName))
		switch {
		case lockErr == nil:
			defer func() { err = errors.Join(err, unlock()) }()
		case !errors.Is(lockErr, fs.ErrNotExist):
			return lockErr
		}
	}
	if err := store.Reload(); err != nil {
		return err
	}
	return fn()
}

// SetPurpose changes the purpose of a certificate as one Update. before, which
// may be nil, gets the purpose the change replaces; its error stops the change.
// When the write fails the store is reloaded, so its cache does not keep a
// purpose that was never saved.
func SetPurpose(store truststore.TrustStore, dir, fingerprint string, purpose truststore.CertPurpose, before func(old truststore.CertPurpose) error) error {
	return Update(store, dir, func() error {
		meta, err := store.Metadata(fingerprint)
		if err != nil {
			return err
		}
		if before != nil {
			if err := before(meta.Purpose); err != nil {
				return err
			}
		}
		if err := store.SetPurpose(fingerprint, purpose); err != nil {
			return errors.Join(err, store.Reload())
		}
		return nil
	})
}
