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

//go:build !unix && !windows

package cmd

import (
	"errors"
	"os"
)

// errFIDO2StoreLockUnsupported is returned where no advisory file lock exists
// to keep a second daemon off a passkey store.
var errFIDO2StoreLockUnsupported = errors.New("fido2: the passkey store lock needs unix or Windows")

// tryLockFile refuses on platforms without such a lock, so two daemons never share a
// store unnoticed.
func tryLockFile(_ *os.File) (bool, error) {
	return false, errFIDO2StoreLockUnsupported
}

// releaseLockFile has nothing to drop: tryLockFile gives no lock.
func releaseLockFile(_ *os.File) error { return nil }
