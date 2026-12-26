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

package datadir

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestShared(t *testing.T) {
	dir := t.TempDir()
	first, err := Shared(dir)
	require.NoError(t, err)
	second, err := Shared(dir)
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())

	exclusive, err := Exclusive(dir)
	require.NoError(t, err)
	_, err = Shared(dir)
	require.ErrorIs(t, err, ErrLocked)
	require.NoError(t, exclusive.Close())
	third, err := Shared(dir)
	require.NoError(t, err)
	require.NoError(t, third.Close())
}

// TestExclusive_WaitsAndFollowsThePath replaces the directory while an exclusive
// lock waits for it. The lock must then be on the new one.
func TestExclusive_WaitsAndFollowsThePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0o700))
	writing, err := Shared(dir)
	require.NoError(t, err)
	type result struct {
		f   *os.File
		err error
	}
	locked := make(chan result, 1)
	go func() {
		f, err := Exclusive(dir)
		locked <- result{f, err}
	}()
	select {
	case <-locked:
		t.Fatal("the exclusive lock did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, writing.Close())

	got := <-locked
	require.NoError(t, got.err)
	defer func() { _ = got.f.Close() }()
	_, err = Shared(dir)
	require.ErrorIs(t, err, ErrLocked)
}

func TestExclusive_DirectoryRemovedMeanwhile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.Mkdir(dir, 0o700))
	writing, err := Shared(dir)
	require.NoError(t, err)
	locked := make(chan error, 1)
	go func() {
		_, err := Exclusive(dir)
		locked <- err
	}()
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, writing.Close())

	require.ErrorIs(t, <-locked, os.ErrNotExist)
}

func TestNoDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	_, err := Shared(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = Exclusive(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestClosedFile(t *testing.T) {
	f, err := os.Open(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, f.Close())

	require.ErrorIs(t, lockShared(f), unix.EBADF)
	require.ErrorIs(t, lockExclusive(f), unix.EBADF)
	_, err = Identity(f)
	require.ErrorIs(t, err, unix.EBADF)
}

func TestIdentity(t *testing.T) {
	identity := func(path string) string {
		dir, err := os.Open(path)
		require.NoError(t, err)
		defer func() { _ = dir.Close() }()
		id, err := Identity(dir)
		require.NoError(t, err)
		return id
	}
	one, two := t.TempDir(), t.TempDir()
	assert.Equal(t, identity(one), identity(one))
	assert.NotEqual(t, identity(one), identity(two))
}

func TestName(t *testing.T) {
	volume := name([2]int32{-1, 2}, 7, 2)
	assert.Equal(t, volume, name([2]int32{-1, 2}, 8, 2), "the same volume as another device")
	assert.NotEqual(t, volume, name([2]int32{-1, 3}, 7, 2), "another volume as the same device")
	assert.NotEqual(t, volume, name([2]int32{-1, 2}, 7, 3), "another directory")
	assert.NotEqual(t, name([2]int32{}, 7, 2), name([2]int32{}, 8, 2), "no ID")
}
