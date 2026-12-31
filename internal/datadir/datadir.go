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

// Package datadir locks a data directory between processes and tells two data
// directories apart. The lock is an advisory one on the directory itself, so it
// leaves no file behind: who writes below the directory holds the shared one for
// the time of the write, who copies the directory and removes the original holds
// the exclusive one from before the copy until after the removal.
package datadir

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrLocked reports that another process or another open file holds the
// exclusive lock.
var ErrLocked = errors.New("datadir: the directory is being moved or removed")

// Shared opens dir and takes its shared lock. It does not wait: it returns
// ErrLocked while the exclusive lock is held. Closing the file ends the lock.
// The directory at the path can be another one by the time Shared returns.
func Shared(dir string) (*os.File, error) {
	f, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	if err := lockShared(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// retryInterval is the time between two tries of ExclusiveContext.
const retryInterval = 100 * time.Millisecond

// Exclusive opens dir and waits until it holds its exclusive lock. The file it
// returns is the directory at the path at that time. Closing it ends the lock.
func Exclusive(dir string) (*os.File, error) {
	return exclusive(dir, lockExclusive)
}

// ExclusiveContext is Exclusive with an end to the wait: when ctx ends before
// the lock is taken, it returns an error that wraps the one of ctx. It calls
// waiting once, before the first wait, and not at all when the lock is free.
func ExclusiveContext(ctx context.Context, dir string, waiting func()) (*os.File, error) {
	waits := false
	ended := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("datadir: no exclusive lock on %s: %w", dir, err)
		}
		return nil
	}
	return exclusive(dir, func(f *os.File) error {
		for {
			if err := ended(); err != nil {
				return err
			}
			if err := tryLockExclusive(f); err == nil {
				// ctx can have ended since the look above.
				return ended()
			} else if !errors.Is(err, ErrLocked) {
				return err
			}
			if !waits {
				waits = true
				waiting()
			}
			select {
			case <-ctx.Done():
			case <-time.After(retryInterval):
			}
		}
	})
}

// exclusive opens dir and locks it with lock, again when the directory at the
// path is another one by then. What is no directory by then is an error.
func exclusive(dir string, lock func(*os.File) error) (*os.File, error) {
	for {
		f, err := openDir(dir)
		if err != nil {
			return nil, err
		}
		if err := lock(f); err != nil {
			return nil, errors.Join(err, f.Close())
		}
		// The holder before can have replaced the directory.
		info, err := f.Stat()
		now, nowErr := os.Stat(dir)
		if err == nil && nowErr == nil && os.SameFile(info, now) {
			return f, nil
		}
		if err := errors.Join(err, nowErr, f.Close()); err != nil {
			return nil, err
		}
	}
}
