// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkey.
//
// go-xkey is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build linux

package services

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func identityOf(t *testing.T, path string) dirIdentity {
	t.Helper()
	dir, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, dir.Close()) }()
	id, err := identifyDir(dir)
	require.NoError(t, err)
	return id
}

// TestDirIdentity_Comparison compares states that share the device and the inode
// number, so that it does not depend on the system giving a number out again.
func TestDirIdentity_Comparison(t *testing.T) {
	birth := dirIdentity{dev: 1, ino: 2, hasBirth: true, birthSec: 10, birthNsec: 20}
	generation := dirIdentity{dev: 1, ino: 2, hasGeneration: true, generation: 30}
	plain := dirIdentity{dev: 1, ino: 2}
	change := func(id dirIdentity, do func(id *dirIdentity)) dirIdentity {
		do(&id)
		return id
	}
	for _, tt := range []struct {
		name string
		a, b dirIdentity
		same bool
	}{
		{"same birth time", birth, birth, true},
		{"other second", birth, change(birth, func(id *dirIdentity) { id.birthSec++ }), false},
		{"other nanosecond", birth, change(birth, func(id *dirIdentity) { id.birthNsec++ }), false},
		{"same generation", generation, generation, true},
		{"other generation", generation, change(generation, func(id *dirIdentity) { id.generation++ }), false},
		{"neither value", plain, plain, true},
		{"other inode", plain, change(plain, func(id *dirIdentity) { id.ino++ }), false},
		{"other device", plain, change(plain, func(id *dirIdentity) { id.dev++ }), false},
	} {
		assert.Equal(t, tt.same, tt.a.same(tt.b), tt.name)
	}
	assert.True(t, birth.certain())
	assert.True(t, generation.certain())
	assert.False(t, plain.certain())
}

// TestIdentifyDir checks that the identity of a directory stays the same while
// its content, its mode and its times change.
func TestIdentifyDir(t *testing.T) {
	path := t.TempDir()
	id := identityOf(t, path)
	require.NoError(t, os.WriteFile(filepath.Join(path, "file"), nil, 0o600))
	require.NoError(t, os.Chmod(path, 0o500))
	require.NoError(t, os.Chmod(path, 0o700))
	require.NoError(t, os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)))
	assert.Equal(t, id, identityOf(t, path))

	dir, err := os.Open(path)
	require.NoError(t, err)
	require.NoError(t, dir.Close())
	_, err = identifyDir(dir)
	require.ErrorIs(t, err, unix.EBADF)
}

// waitForLaterBirth returns when a directory made now is younger than old. Two
// made within one tick of the clock can have the same birth time.
func waitForLaterBirth(t *testing.T, old dirIdentity) {
	t.Helper()
	parent := t.TempDir()
	require.Eventually(t, func() bool {
		path, err := os.MkdirTemp(parent, "")
		if err != nil {
			return false
		}
		id := identityOf(t, path)
		return id.birthSec != old.birthSec || id.birthNsec != old.birthNsec
	}, 10*time.Second, time.Millisecond)
}

// TestStaticPasswordService_ChangeRefusedInANewDataDir removes the directory of
// a store whose volume cannot be looked at, and makes a new one at its path. Each
// change is refused, also when the new directory has the inode number of the old
// one, which the test asks for a few times but does not need.
func TestStaticPasswordService_ChangeRefusedInANewDataDir(t *testing.T) {
	v := newPlainImportDir(t)
	v.storage.mounted = func() (bool, error) { return false, errors.ErrUnsupported }
	require.ErrorIs(t, BindImportDir(v.storage, v.dir), errors.ErrUnsupported)
	one := fillStore(t, v.svc)
	old := identityOf(t, v.dir)
	if old.hasBirth {
		waitForLaterBirth(t, old)
	}

	for range 20 {
		require.NoError(t, os.RemoveAll(v.dir))
		require.NoError(t, os.Mkdir(v.dir, 0o700))
		now := identityOf(t, v.dir)
		reused := now.dev == old.dev && now.ino == old.ino
		if reused && !old.certain() {
			t.Log("the filesystem gives nothing that tells the two directories apart")
			return
		}
		requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
		if reused {
			return
		}
	}
	t.Log("the inode number was not given out again")
}

// TestStaticPasswordService_ChangeRefusedWithTheNumbersOfTheOldDir makes the
// store remember an older directory with the device and the inode number of the
// one at the path, as after a removal that gave the number out again.
func TestStaticPasswordService_ChangeRefusedWithTheNumbersOfTheOldDir(t *testing.T) {
	v := newPlainImportDir(t)
	v.storage.mounted = func() (bool, error) { return false, errors.ErrUnsupported }
	require.ErrorIs(t, BindImportDir(v.storage, v.dir), errors.ErrUnsupported)
	one := fillStore(t, v.svc)

	old := identityOf(t, v.dir)
	switch {
	case old.hasBirth:
		old.birthSec--
	case old.hasGeneration:
		old.generation--
	default:
		t.Log("the filesystem gives nothing that tells the two directories apart")
		return
	}
	v.svc.imports.unsure.look = lookForChange(old, v.storage.lookAtDataDir)
	requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
}

// TestLookForChange_MountedVolume looks at a directory on a mounted volume. The
// directories of /proc have neither a birth time nor a generation.
func TestLookForChange_MountedVolume(t *testing.T) {
	mounted := func(*os.File) (homeState, error) { return homeState{usable: true, volume: "volume"}, nil }
	for _, path := range []string{t.TempDir(), "/proc/sys"} {
		id := identityOf(t, path)
		dir, err := os.Open(path)
		require.NoError(t, err)
		state, err := lookForChange(id, mounted)(dir)
		require.NoError(t, dir.Close())
		require.NoError(t, err)
		assert.Equal(t, id.certain(), state.usable, path)
	}
	assert.False(t, identityOf(t, "/proc/sys").certain())
}
