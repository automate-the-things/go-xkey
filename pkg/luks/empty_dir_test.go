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

package luks

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireSameDir checks that the directory at the path is the one of before.
func requireSameDir(t *testing.T, dir string, before os.FileInfo) {
	t.Helper()
	now, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, now), "another directory is at the path")
}

func TestEmptyDirExcept_KeepsTheDirectory(t *testing.T) {
	for name, tt := range map[string]struct {
		container string // below dir, empty for one outside
		left      []string
	}{
		"container outside":     {"", nil},
		"container inside":      {"box", []string{"box"}},
		"container in a subdir": {"deep/box", []string{"deep", "deep/box"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, container := exceptDir(t)
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "deep", "er"), 0700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "deep", "er", "key"), []byte("payload"), 0600))
			if tt.container != "" {
				inside := filepath.Join(dir, tt.container)
				require.NoError(t, os.Rename(container, inside))
				container = inside
			}
			before, err := os.Stat(dir)
			require.NoError(t, err)

			require.NoError(t, EmptyDirExcept(dir, container))

			requireSameDir(t, dir, before)
			assert.Equal(t, tt.left, pathsBelow(t, dir))
			content, err := os.ReadFile(container)
			require.NoError(t, err)
			assert.Equal(t, "container", string(content))
			require.NoError(t, EmptyDirExcept(dir, container), "an empty directory needs no removal")
		})
	}
}

func TestEmptyDirExcept_NamesThePathLeft(t *testing.T) {
	obeyFileModes(t)
	dir, container := exceptDir(t)
	sub := filepath.Join(dir, "stuck")
	key := filepath.Join(sub, "key")
	require.NoError(t, os.Mkdir(sub, 0700))
	require.NoError(t, os.WriteFile(key, nil, 0600))
	require.NoError(t, os.Chmod(sub, 0500))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(sub, 0700)) })

	err := EmptyDirExcept(dir, container)

	var left *DataLeftError
	require.ErrorAs(t, err, &left)
	assert.Equal(t, []string{key}, left.Paths)
	require.ErrorIs(t, err, fs.ErrPermission)
	assert.Equal(t, []string{"stuck", "stuck/key"}, pathsBelow(t, dir), "the other contents are gone")
	assert.FileExists(t, container)
}

func TestEmptyDirExcept_DirectoryIsGone(t *testing.T) {
	dir, container := exceptDir(t)
	require.NoError(t, os.RemoveAll(dir))

	require.ErrorIs(t, EmptyDirExcept(dir, container), fs.ErrNotExist)
	assert.NoDirExists(t, dir)
	assert.FileExists(t, container)
}

func TestEmptyDirExcept_UnknownContainerChangesNothing(t *testing.T) {
	dir, container := exceptDir(t)
	require.NoError(t, os.Remove(container))

	require.ErrorIs(t, EmptyDirExcept(dir, container), fs.ErrNotExist)
	assert.Equal(t, []string{"secret.txt"}, pathsBelow(t, dir))
}
