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
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ErrFIDO2StoreInUse indicates that another running daemon owns the passkey
// store. Two daemons on one store can set a signature counter back, and a
// relying party refuses a passkey whose counter went back.
var ErrFIDO2StoreInUse = errors.New("fido2: another daemon uses this passkey store; stop it first")

// fido2StoreLockSuffix makes the name of the file the daemon keeps locked from
// the path of the store's directory. The file holds no data and stays when the
// daemon ends.
const fido2StoreLockSuffix = ".fido2-daemon.lock"

// fido2StoreLock is one daemon's ownership of a passkey store. The system
// drops it when the process ends, also after a kill.
type fido2StoreLock struct {
	file *os.File
}

// lockConfiguredFIDO2Store locks the store cfg names. The daemon calls it
// before it opens the store, because opening a store writes to it. The lock is
// nil with memory storage, which belongs to its process.
func lockConfiguredFIDO2Store(cfg *FIDO2Config) (*fido2StoreLock, error) {
	switch cfg.StorageType {
	case FIDO2StorageTypeFile:
		return lockFIDO2Store(cfg.StoragePath)
	case FIDO2StorageTypeBarrier:
		dir, err := fido2BarrierDataDir()
		if err != nil {
			return nil, err
		}
		return lockFIDO2Store(dir)
	default:
		return nil, nil
	}
}

// lockFIDO2Store makes the caller the only daemon on the store in dir, or fails
// with ErrFIDO2StoreInUse. It creates dir when it is missing.
func lockFIDO2Store(dir string) (*fido2StoreLock, error) {
	file, err := openFIDO2StoreLockFile(dir)
	if err != nil {
		return nil, err
	}
	return holdLockFile(file, dir, ErrFIDO2StoreInUse)
}

// holdLockFile takes the lock on file, or closes it and fails: with inUse and
// dir, the directory the lock protects, when another holder has the lock.
func holdLockFile(file *os.File, dir string, inUse error) (*fido2StoreLock, error) {
	locked, err := tryLockFile(file)
	if err != nil {
		return nil, errors.Join(&os.PathError{Op: "lock", Path: file.Name(), Err: err}, file.Close())
	}
	if !locked {
		return nil, errors.Join(&DetailError{Err: inUse, Detail: ": " + dir}, file.Close())
	}
	return &fido2StoreLock{file: file}, nil
}

// openFIDO2StoreLockFile opens the lock file of the store in dir. It lies
// beside the directory, because the storage engine takes a new directory only
// when it is empty. Symbolic links are resolved first: every path to one store
// has to lead to one lock file.
//
// A directory that is a mount point can have a parent the daemon cannot write
// to. The file then lies in the directory if that holds a store already. A new
// store has no place for it, and the daemon does not start.
func openFIDO2StoreLockFile(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	store, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if store, err = filepath.Abs(store); err != nil {
		return nil, err
	}
	file, err := createFIDO2StoreLockFile(store + fido2StoreLockSuffix)
	if !errors.Is(err, fs.ErrPermission) && !errors.Is(err, syscall.EROFS) {
		return file, err
	}
	entries, readErr := os.ReadDir(store)
	if readErr != nil || len(entries) == 0 {
		return nil, errors.Join(err, readErr)
	}
	return createFIDO2StoreLockFile(filepath.Join(store, fido2StoreLockSuffix))
}

func createFIDO2StoreLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- the operator's own store directory
}

// release gives the store free. A nil lock holds nothing.
func (l *fido2StoreLock) release() error {
	if l == nil {
		return nil
	}
	return errors.Join(releaseLockFile(l.file), l.file.Close())
}
