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

//go:build unix

package datadir

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openDir opens the directory at the path dir. Anything else there is an error at
// once: without O_DIRECTORY the open of a named pipe waits for a writer.
func openDir(dir string) (*os.File, error) {
	return os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
}

// lockShared takes a shared flock(2) on f without waiting. The lock belongs to
// the open file, so it holds against other processes and other opens in this one.
func lockShared(f *os.File) error { return tryFlock(f, unix.LOCK_SH) }

// tryLockExclusive takes an exclusive flock(2) on f without waiting.
func tryLockExclusive(f *os.File) error { return tryFlock(f, unix.LOCK_EX) }

// lockExclusive waits for an exclusive flock(2) on f.
func lockExclusive(f *os.File) error { return flock(f, unix.LOCK_EX) }

// tryFlock is flock without the wait: it returns ErrLocked in its place.
func tryFlock(f *os.File, how int) error {
	err := flock(f, how|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}

func flock(f *os.File, how int) error {
	for {
		err := unix.Flock(int(f.Fd()), how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
