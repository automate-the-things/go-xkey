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
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	unlock, err := lockFileAs(path, 0, unix.Openat, func(fd, uid, gid int) error {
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

	unlock, err = lockFileAs(path, os.Getuid()+1, unix.Openat, func(int, int, int) error {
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
		_, err := lockFileAs(filepath.Join(t.TempDir(), lockName), 0, unix.Openat, func(int, int, int) error { return refused })
		require.ErrorIs(t, err, refused)
	})
	t.Run("link is not followed", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "target")
		require.NoError(t, os.Symlink(target, filepath.Join(dir, lockName)))
		_, err := lockFileAs(filepath.Join(dir, lockName), 0, unix.Openat, neverChown)
		require.Error(t, err)
		assert.NoFileExists(t, target)
	})
	t.Run("second name of another file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		require.NoError(t, os.WriteFile(target, nil, 0o600))
		require.NoError(t, os.Link(target, filepath.Join(dir, lockName)))
		_, err := lockFileAs(filepath.Join(dir, lockName), 0, unix.Openat, neverChown)
		require.ErrorIs(t, err, errNotALock)
	})
	t.Run("lock of another user", func(t *testing.T) {
		// The refused open stands for a lock of another user: a permission bit
		// would not refuse root.
		dir := t.TempDir()
		path := filepath.Join(dir, lockName)
		var owner unix.Stat_t
		require.NoError(t, unix.Stat(dir, &owner))
		hint := fmt.Sprintf("chown -h %d:%d '%s'", owner.Uid, owner.Gid, path)
		for _, euid := range []int{0, 1000} {
			calls := 0
			_, err := lockFileAs(path, euid, func(_ int, name string, _ int, _ uint32) (int, error) {
				calls++
				assert.Equal(t, lockName, name)
				return -1, unix.EACCES
			}, neverChown)
			require.ErrorIs(t, err, fs.ErrPermission)
			var openErr *fs.PathError
			require.ErrorAs(t, err, &openErr)
			assert.Equal(t, path, openErr.Path)
			assert.ErrorContains(t, err, hint)
			assert.Equal(t, 1, calls)
		}
	})
}

// TestLockFile_HintIsReadByAShell gives the arguments of the hint to a shell,
// which must read the path of the lock and nothing else.
func TestLockFile_HintIsReadByAShell(t *testing.T) {
	for _, name := range []string{"plain", "it's $HOME", "a  b", `"$(id)" \ *`, "new\nline"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.Mkdir(dir, 0o700))
			path := filepath.Join(dir, lockName)
			_, err := lockFileAs(path, 1000, func(int, string, int, uint32) (int, error) {
				return -1, unix.EACCES
			}, func(int, int, int) error { return nil })
			require.ErrorIs(t, err, fs.ErrPermission)

			_, args, found := strings.Cut(err.Error(), "run as root: chown ")
			require.True(t, found, "the error holds the hint")
			cmd := exec.Command("sh")
			cmd.Stdin = strings.NewReader(`printf '%s\0' ` + args + "\n")
			out, err := cmd.Output()
			require.NoError(t, err)
			words := strings.Split(string(out), "\x00")
			require.Len(t, words, 4, "the option, the owner, the path and the end")
			assert.Equal(t, "-h", words[0])
			assert.Equal(t, path, words[2])
		})
	}
}
