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

package truststore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestLockFile_RootGivesTheLockToTheDirectoryOwner runs the root path with the
// owner of the test as the owner of the directory. The ownership change goes
// to the open lock file, and an ordinary write takes the lock after it.
func TestLockFile_RootGivesTheLockToTheDirectoryOwner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, lockName)
	var dirStat unix.Stat_t
	require.NoError(t, unix.Stat(dir, &dirStat))

	calls := 0
	unlock, err := lockFileAs(path, 0, func(fd, uid, gid int) error {
		calls++
		assert.Equal(t, int(dirStat.Uid), uid)
		assert.Equal(t, int(dirStat.Gid), gid)
		var open, named unix.Stat_t
		assert.NoError(t, unix.Fstat(fd, &open))
		assert.NoError(t, unix.Lstat(path, &named))
		assert.Equal(t, named.Ino, open.Ino)
		return unix.Fchown(fd, uid, gid)
	})
	require.NoError(t, err)
	require.NoError(t, unlock())
	assert.Equal(t, 1, calls)

	unlock, err = lockFileAs(path, os.Getuid()+1, func(int, int, int) error {
		t.Error("an ordinary write changed the owner")
		return nil
	})
	require.NoError(t, err)
	require.NoError(t, unlock())
}

func TestLockFile_Errors(t *testing.T) {
	neverChown := func(int, int, int) error {
		t.Error("the owner was changed")
		return nil
	}

	t.Run("owner cannot be changed", func(t *testing.T) {
		refused := errors.New("refused")
		_, err := lockFileAs(filepath.Join(t.TempDir(), lockName), 0, func(int, int, int) error { return refused })
		require.ErrorIs(t, err, refused)
	})
	t.Run("link is not followed", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "target")
		require.NoError(t, os.Symlink(target, filepath.Join(dir, lockName)))
		_, err := lockFileAs(filepath.Join(dir, lockName), 0, neverChown)
		require.Error(t, err)
		assert.NoFileExists(t, target)
	})
	t.Run("second name of another file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		require.NoError(t, os.WriteFile(target, nil, 0o600))
		require.NoError(t, os.Link(target, filepath.Join(dir, lockName)))
		_, err := lockFileAs(filepath.Join(dir, lockName), 0, neverChown)
		require.ErrorIs(t, err, errNotALock)
	})
	t.Run("lock of another user", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root opens every file")
		}
		// A file without permissions refuses this user as a root lock does.
		path := filepath.Join(t.TempDir(), lockName)
		require.NoError(t, os.WriteFile(path, nil, 0o000))
		_, err := lockFile(path)
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.ErrorContains(t, err, "chown -h "+strconv.Itoa(os.Getuid())+":")
		assert.ErrorContains(t, err, path)
	})
}
