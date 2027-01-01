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
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// notWaiting is the callback of a call that must not wait.
func notWaiting(t *testing.T) func() {
	t.Helper()
	return func() { t.Error("the call waits for a lock that it must not wait for") }
}

func TestExclusiveContext_FreeLock(t *testing.T) {
	dir := t.TempDir()

	held, err := ExclusiveContext(t.Context(), dir, notWaiting(t))
	require.NoError(t, err)

	_, err = Shared(dir)
	assert.ErrorIs(t, err, ErrLocked)
	require.NoError(t, held.Close())
}

func TestExclusiveContext_TakesTheReleasedLock(t *testing.T) {
	dir := t.TempDir()
	writing, err := Shared(dir)
	require.NoError(t, err)

	waits := 0
	held, err := ExclusiveContext(t.Context(), dir, func() {
		waits++
		assert.NoError(t, writing.Close())
	})
	require.NoError(t, err)

	assert.Equal(t, 1, waits)
	_, err = Shared(dir)
	assert.ErrorIs(t, err, ErrLocked)
	require.NoError(t, held.Close())
}

// TestExclusiveContext_FollowsThePath replaces the directory during the wait:
// the lock is the one of the directory that is at the path afterwards.
func TestExclusiveContext_FollowsThePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0700))
	writing, err := Shared(dir)
	require.NoError(t, err)

	held, err := ExclusiveContext(t.Context(), dir, func() {
		assert.NoError(t, os.Rename(dir, dir+".old"))
		assert.NoError(t, os.Mkdir(dir, 0700))
		assert.NoError(t, writing.Close())
	})
	require.NoError(t, err)

	got, err := held.Stat()
	require.NoError(t, err)
	want, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, os.SameFile(want, got))
	require.NoError(t, held.Close())
}

// TestExclusiveContextOnce_ReportsAReplacement replaces the directory during the
// wait: the call locks neither directory, and the next one locks the new one.
func TestExclusiveContextOnce_ReportsAReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0700))
	writing, err := Shared(dir)
	require.NoError(t, err)

	held, err := ExclusiveContextOnce(t.Context(), dir, func() {
		assert.NoError(t, os.Rename(dir, dir+".old"))
		assert.NoError(t, os.Mkdir(dir, 0700))
		assert.NoError(t, writing.Close())
	})
	require.ErrorIs(t, err, ErrReplaced)
	assert.ErrorContains(t, err, dir)
	assert.Nil(t, held)

	for _, path := range []string{dir, dir + ".old"} {
		after, err := ExclusiveContextOnce(t.Context(), path, notWaiting(t))
		require.NoError(t, err, "an open file would still hold the lock")
		require.NoError(t, CheckPath(path, after))
		require.NoError(t, after.Close())
	}
}

func TestCheckPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0700))
	held, err := Exclusive(dir)
	require.NoError(t, err)

	require.NoError(t, CheckPath(dir, held))
	require.NoError(t, os.Rename(dir, dir+".old"))
	require.ErrorIs(t, CheckPath(dir, held), os.ErrNotExist)
	require.NoError(t, os.Mkdir(dir, 0700))
	require.ErrorIs(t, CheckPath(dir, held), ErrReplaced)

	require.NoError(t, held.Close())
	require.ErrorIs(t, CheckPath(dir, held), os.ErrClosed)
}

// TestExclusiveContext_Deadline waits for more than one interval, and still
// reports the wait once.
func TestExclusiveContext_Deadline(t *testing.T) {
	dir := t.TempDir()
	writing, err := Shared(dir)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 3*retryInterval)
	defer cancel()

	waits := 0
	held, err := ExclusiveContext(ctx, dir, func() { waits++ })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Nil(t, held)
	assert.Equal(t, 1, waits)

	// The ended wait left no lock behind.
	require.NoError(t, writing.Close())
	after, err := ExclusiveContext(t.Context(), dir, notWaiting(t))
	require.NoError(t, err)
	require.NoError(t, after.Close())
}

func TestExclusiveContext_Canceled(t *testing.T) {
	dir := t.TempDir()
	writing, err := Shared(dir)
	require.NoError(t, err)
	defer func() { assert.NoError(t, writing.Close()) }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	held, err := ExclusiveContext(ctx, dir, cancel)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, held)

	_, err = ExclusiveContext(ctx, dir, notWaiting(t))
	require.ErrorIs(t, err, context.Canceled)
}

// endsAfterFirstLook is a context that ends right after the first look at its
// error, which is the one before the try that takes the lock.
type endsAfterFirstLook struct {
	context.Context
	end context.CancelFunc
}

func (c endsAfterFirstLook) Err() error {
	defer c.end()
	return c.Context.Err()
}

func TestExclusiveContext_EndsWhileTheLockIsTaken(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	held, err := ExclusiveContext(endsAfterFirstLook{ctx, cancel}, dir, notWaiting(t))
	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, dir)
	assert.Nil(t, held)

	// An open file would still hold the lock.
	after, err := Shared(dir)
	require.NoError(t, err)
	require.NoError(t, after.Close())
}

func TestExclusiveContext_NoDirectory(t *testing.T) {
	_, err := ExclusiveContext(t.Context(), filepath.Join(t.TempDir(), "none"), notWaiting(t))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// endsSoon runs call, which must not block on the named pipe at path, and
// returns its error.
func endsSoon(t *testing.T, path string, call func() error) error {
	t.Helper()
	ended := make(chan error, 1)
	go func() { ended <- call() }()
	select {
	case err := <-ended:
		return err
	case <-time.After(10 * time.Second):
		// A writer ends the open that blocks.
		writer, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
		require.NoError(t, err)
		<-ended
		require.NoError(t, writer.Close())
		t.Fatal("the call blocks on the named pipe")
		return nil
	}
}

// TestExclusiveContext_NamedPipeDuringTheWait replaces the directory with a
// named pipe during the wait: its open would block, whatever ctx says.
func TestExclusiveContext_NamedPipeDuringTheWait(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0700))
	writing, err := Shared(dir)
	require.NoError(t, err)

	err = endsSoon(t, dir, func() error {
		held, err := ExclusiveContext(t.Context(), dir, func() {
			assert.NoError(t, os.Rename(dir, dir+".old"))
			assert.NoError(t, unix.Mkfifo(dir, 0600))
			assert.NoError(t, writing.Close())
		})
		assert.Nil(t, held)
		return err
	})
	require.ErrorIs(t, err, unix.ENOTDIR)
}

// TestLock_NoDirectoryAtThePath has something else than a directory at the path
// from the start.
func TestLock_NoDirectoryAtThePath(t *testing.T) {
	calls := map[string]func(path string) (*os.File, error){
		"shared":    Shared,
		"exclusive": Exclusive,
	}
	for name, put := range map[string]func(path string) error{
		"file":       func(path string) error { return os.WriteFile(path, nil, 0600) },
		"named pipe": func(path string) error { return unix.Mkfifo(path, 0600) },
	} {
		for lock, call := range calls {
			t.Run(name+", "+lock, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "data")
				require.NoError(t, put(path))

				err := endsSoon(t, path, func() error {
					held, err := call(path)
					assert.Nil(t, held)
					return err
				})
				require.ErrorIs(t, err, unix.ENOTDIR)
			})
		}
	}
}
