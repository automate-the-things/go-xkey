// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cmd

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrFIDO2StoreInUse indicates that another running daemon owns the passkey
// store. Two daemons on one store can set a signature counter back, and a
// relying party refuses a passkey whose counter went back.
var ErrFIDO2StoreInUse = errors.New("fido2: another daemon uses this passkey store; stop it first")

// fido2StoreLockName is the file in the store's directory that the daemon keeps
// locked. It holds no data and stays when the daemon ends.
const fido2StoreLockName = "fido2-daemon.lock"

// fido2StoreLock is one daemon's ownership of a passkey store. The system
// drops it when the process ends, also after a kill.
type fido2StoreLock struct {
	file *os.File
}

// lockConfiguredFIDO2Store locks the store cfg names. The daemon calls it
// before it opens the store, because opening a barrier writes to it, and once
// more after that when it got no lock: a store no daemon has used has no lock
// file yet, and the storage engine refuses a new directory that already holds
// a file. The lock is nil then, and with memory storage, which belongs to its
// process.
func lockConfiguredFIDO2Store(cfg *FIDO2Config, opened bool) (*fido2StoreLock, error) {
	var dir string
	switch cfg.StorageType {
	case FIDO2StorageTypeFile:
		dir = cfg.StoragePath
	case FIDO2StorageTypeBarrier:
		var err error
		if dir, err = fido2BarrierDataDir(); err != nil {
			return nil, err
		}
	default:
		return nil, nil
	}
	if opened {
		return lockFIDO2Store(dir, os.O_RDWR|os.O_CREATE)
	}
	lock, err := lockFIDO2Store(dir, os.O_RDWR)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return lock, err
}

// lockFIDO2Store opens the lock file in dir with flags and makes the caller the
// only daemon on the store there, or fails with ErrFIDO2StoreInUse.
func lockFIDO2Store(dir string, flags int) (*fido2StoreLock, error) {
	path := filepath.Join(dir, fido2StoreLockName)
	file, err := os.OpenFile(path, flags, 0o600) // #nosec G304 -- the operator's own store directory
	if err != nil {
		return nil, err
	}
	locked, err := tryLockFile(file)
	if err != nil {
		return nil, errors.Join(&os.PathError{Op: "lock", Path: path, Err: err}, file.Close())
	}
	if !locked {
		return nil, errors.Join(&DetailError{Err: ErrFIDO2StoreInUse, Detail: ": " + dir}, file.Close())
	}
	return &fido2StoreLock{file: file}, nil
}

// release gives the store free. A nil lock holds nothing.
func (l *fido2StoreLock) release() error {
	if l == nil {
		return nil
	}
	return l.file.Close()
}
