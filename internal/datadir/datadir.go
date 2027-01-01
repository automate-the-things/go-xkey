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

// ErrReplaced reports that the path leads to another directory than the locked
// one.
var ErrReplaced = errors.New("datadir: the directory was replaced by another one")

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
	return exclusive(dir, lockContext(ctx, dir, waiting))
}

// ExclusiveContextOnce is ExclusiveContext for a caller that limits the tries
// itself: when the directory at the path is another one after the lock was
// taken, it does not lock that one, but returns an error that wraps ErrReplaced.
func ExclusiveContextOnce(ctx context.Context, dir string, waiting func()) (*os.File, error) {
	return exclusiveOnce(dir, lockContext(ctx, dir, waiting))
}

// lockContext returns the lock function of ExclusiveContext. It calls waiting
// once, however often it is used.
func lockContext(ctx context.Context, dir string, waiting func()) func(*os.File) error {
	waits := false
	ended := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("datadir: no exclusive lock on %s: %w", dir, err)
		}
		return nil
	}
	return func(f *os.File) error {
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
	}
}

// exclusive opens dir and locks it with lock, again when the directory at the
// path is another one by then. What is no directory by then is an error.
func exclusive(dir string, lock func(*os.File) error) (*os.File, error) {
	for {
		f, err := exclusiveOnce(dir, lock)
		if !errors.Is(err, ErrReplaced) {
			return f, err
		}
	}
}

// exclusiveOnce is one try of exclusive.
func exclusiveOnce(dir string, lock func(*os.File) error) (*os.File, error) {
	f, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	// The holder before can have replaced the directory.
	if err := CheckPath(dir, f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// CheckPath returns nil when the path dir leads to the directory locked, and an
// error that wraps ErrReplaced when it leads to another one. The answer is the
// one of the time of the call: a system call that takes the path afterwards can
// still find another directory there.
func CheckPath(dir string, locked *os.File) error {
	want, err := locked.Stat()
	if err != nil {
		return err
	}
	now, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !os.SameFile(want, now) {
		return fmt.Errorf("%w: %s", ErrReplaced, dir)
	}
	return nil
}
