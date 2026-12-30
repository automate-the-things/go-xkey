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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
