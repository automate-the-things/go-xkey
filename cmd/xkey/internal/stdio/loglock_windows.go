//go:build windows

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

	"golang.org/x/sys/windows"
)

// readFlags open the log for reading.
const readFlags = os.O_RDONLY

// errNoReader is returned by tryLock for a log that is not open for reading.
var errNoReader = errors.New("the log cannot be opened for reading")

// lockedByte returns the place of the byte that stands for the log. Windows
// enforces a lock on a range, so the byte is one that no log reaches.
func lockedByte() *windows.Overlapped {
	return &windows.Overlapped{Offset: 0, OffsetHigh: 0x7fffffff}
}

// tryLock takes a LockFileEx lock, or returns errLockHeld. It uses end, because a
// file that is open for appending only cannot be locked. The lock belongs to the
// file handle, so a second open conflicts whether it comes from this process or
// another one.
func tryLock(_, end *os.File) error {
	if end == nil {
		return errNoReader
	}
	err := windows.LockFileEx(windows.Handle(end.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, lockedByte())
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLockHeld
	}
	return err
}

// unlock releases what tryLock took.
func unlock(_, end *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(end.Fd()), 0, 1, 0, lockedByte())
}
