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

//go:build !unix && !windows

package nativemsg

import (
	"path/filepath"
	"sync"
)

var (
	fileLocksMu sync.Mutex
	fileLocks   = map[string]*sync.Mutex{}
)

// lockFile on platforms without flock(2) or LockFileEx serialises the
// verifiers of this process only: there is no portable cross-process lock.
func lockFile(path string) (func() error, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fileLocksMu.Lock()
	mu, ok := fileLocks[abs]
	if !ok {
		mu = new(sync.Mutex)
		fileLocks[abs] = mu
	}
	fileLocksMu.Unlock()
	mu.Lock()
	return func() error { mu.Unlock(); return nil }, nil
}
