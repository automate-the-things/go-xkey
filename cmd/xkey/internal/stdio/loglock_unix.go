//go:build unix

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

package stdio

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// readFlags open the log for reading. A pipe that has taken its name must not make
// the open wait for a writer.
const readFlags = os.O_RDONLY | unix.O_NONBLOCK

// tryLock takes the flock(2) of f, or returns errLockHeld. The lock belongs to the
// open file description, so a second open conflicts whether it comes from this
// process or another one.
func tryLock(f, _ *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errLockHeld
	}
	return err
}

// unlock releases what tryLock took.
func unlock(f, _ *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
