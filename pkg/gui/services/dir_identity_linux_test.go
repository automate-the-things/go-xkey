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
}

// TestUsableForChange decides about a directory with identities made here, so that
// it does not depend on what the filesystem of the test gives.
func TestUsableForChange(t *testing.T) {
	full := dirIdentity{
		dev: 1, ino: 2, hasBirth: true, birthSec: 10, birthNsec: 20,
		hasGeneration: true, generation: 30, hasMount: true, mount: 40,
	}
	change := func(do func(id *dirIdentity)) dirIdentity {
		id := full
		do(&id)
		return id
	}
	noBirth := change(func(id *dirIdentity) { id.hasBirth, id.birthSec, id.birthNsec = false, 0, 0 })
	noMount := change(func(id *dirIdentity) { id.hasMount, id.mount = false, 0 })
	noGeneration := change(func(id *dirIdentity) { id.hasGeneration, id.generation = false, 0 })
	plain := dirIdentity{dev: 1, ino: 2}
	otherMount := change(func(id *dirIdentity) { id.mount++ })
	otherGeneration := change(func(id *dirIdentity) { id.generation++ })
	otherInode := change(func(id *dirIdentity) { id.ino++ })

	for _, tt := range []struct {
		name        string
		opened, now dirIdentity
		mounted     bool // the outcome on a mounted volume
		otherwise   bool // the outcome without a volume, and when the look fails again
	}{
		{"all values", full, full, true, true},
		{"no birth time", noBirth, noBirth, true, true},
		{"no mount ID", noMount, noMount, false, true},
		{"no mount ID when opened", noMount, full, false, true},
		{"no mount ID now", full, noMount, false, true},
		{"no generation", noGeneration, noGeneration, false, true},
		{"neither", plain, plain, false, true},
		{"other mount ID", full, otherMount, false, true},
		{"other generation", full, otherGeneration, false, false},
		{"other inode", full, otherInode, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			usable := func(state homeState, err error) bool {
				return usableForChange(tt.opened, tt.now, func() (homeState, error) { return state, err })
			}
			assert.Equal(t, tt.mounted, usable(homeState{usable: true, volume: "volume"}, nil), "mounted volume")
			assert.False(t, usable(homeState{volume: "volume"}, nil), "volume that is not mounted")
			assert.Equal(t, tt.otherwise, usable(homeState{usable: true}, nil), "no volume")
			assert.Equal(t, tt.otherwise, usable(homeState{}, errors.New("look failed")), "the look fails again")
		})
	}
}

// TestIdentifyDir_Probes compares each value of an identity with a system call
// made here. A value that the system does not give must be reported as not known.
func TestIdentifyDir_Probes(t *testing.T) {
	// FS_IOC_GETVERSION, with the size and the direction of FS_IOC_GETFLAGS.
	const getVersion = unix.FS_IOC_GETFLAGS&^0xffff | 'v'<<8 | 1

	for _, path := range []string{t.TempDir(), ".", "/proc/sys"} {
		t.Run(path, func(t *testing.T) {
			var want dirIdentity
			var st unix.Stat_t
			require.NoError(t, unix.Stat(path, &st))
			want.dev, want.ino = uint64(st.Dev), st.Ino

			var birth, mount unix.Statx_t
			if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BTIME, &birth); err == nil && birth.Mask&unix.STATX_BTIME != 0 {
				want.hasBirth, want.birthSec, want.birthNsec = true, birth.Btime.Sec, birth.Btime.Nsec
			}
			if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID_UNIQUE, &mount); err == nil && mount.Mask&unix.STATX_MNT_ID_UNIQUE != 0 {
				want.hasMount, want.mount = true, mount.Mnt_id
			}
			fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			require.NoError(t, err)
			generation, err := unix.IoctlGetUint32(fd, getVersion)
			require.NoError(t, unix.Close(fd))
			if err == nil {
				want.hasGeneration, want.generation = true, generation
			}

			t.Logf("birth time %t, generation %t, mount ID %t", want.hasBirth, want.hasGeneration, want.hasMount)
			assert.Equal(t, want, identityOf(t, path))
		})
	}
}

// TestDirIdentity_AddStatx gives results of statx as of kernels that do not know
// each value.
func TestDirIdentity_AddStatx(t *testing.T) {
	for _, tt := range []struct {
		name string
		mask uint32
		want dirIdentity
	}{
		{"nothing", 0, dirIdentity{}},
		{"birth time", unix.STATX_BTIME, dirIdentity{hasBirth: true, birthSec: 10, birthNsec: 20}},
		{"unique mount ID", unix.STATX_MNT_ID_UNIQUE, dirIdentity{hasMount: true, mount: 40}},
		{"mount ID that is given out again", unix.STATX_MNT_ID, dirIdentity{}},
	} {
		var id dirIdentity
		id.addStatx(&unix.Statx_t{Mask: tt.mask, Btime: unix.StatxTimestamp{Sec: 10, Nsec: 20}, Mnt_id: 40})
		assert.Equal(t, tt.want, id, tt.name)
	}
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
		if reused && !old.hasBirth && !old.hasGeneration {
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

// TestStaticPasswordService_ChangeRefusedOnAnotherMount makes the store remember
// its own directory on another mount, while a volume is mounted. Both mount IDs
// are known and all else is equal, so only the mount can refuse the changes. With
// the mount it has, a change goes on.
func TestStaticPasswordService_ChangeRefusedOnAnotherMount(t *testing.T) {
	v := newPlainImportDir(t)
	v.storage.mounted = func() (bool, error) { return false, errors.ErrUnsupported }
	require.ErrorIs(t, BindImportDir(v.storage, v.dir), errors.ErrUnsupported)
	one := fillStore(t, v.svc)

	mounted := func(*os.File) (homeState, error) { return homeState{usable: true, volume: "volume"}, nil }
	lookFrom := func(opened dirIdentity) func(*os.File) (homeState, error) { return lookForChange(opened, mounted) }
	opened := identityOf(t, v.dir)
	if !opened.hasMount || !opened.hasGeneration {
		t.Logf("mount ID %t, generation %t: the test adds what is missing, and does not go through lookForChange",
			opened.hasMount, opened.hasGeneration)
		complete := func(id dirIdentity) dirIdentity {
			if !id.hasMount {
				id.hasMount, id.mount = true, 40
			}
			if !id.hasGeneration {
				id.hasGeneration, id.generation = true, 30
			}
			return id
		}
		opened = complete(opened)
		lookFrom = func(opened dirIdentity) func(*os.File) (homeState, error) {
			return func(dir *os.File) (homeState, error) {
				now, err := identifyDir(dir)
				if err != nil {
					return homeState{}, err
				}
				again := func() (homeState, error) { return mounted(dir) }
				return homeState{usable: usableForChange(opened, complete(now), again)}, nil
			}
		}
	}

	other := opened
	other.mount++
	v.svc.imports.unsure.look = lookFrom(other)
	requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)

	v.svc.imports.unsure.look = lookFrom(opened)
	before := contentOf(t, v.svc)
	require.NoError(t, v.svc.UpdatePassword(UpdatePasswordParams{
		ID: one.ID, Name: one.Name, FolderPath: one.FolderPath, Password: "changed",
	}, one.UpdatedAt))
	require.NotEqual(t, before, contentOf(t, v.svc))
}

// TestLookForChange_MountedVolume looks at a directory on a mounted volume, with
// the identity it has and with one that lacks a part of the proof. The directories
// of /proc have no generation, so a change there is always refused.
func TestLookForChange_MountedVolume(t *testing.T) {
	mounted := func(*os.File) (homeState, error) { return homeState{usable: true, volume: "volume"}, nil }
	usable := func(path string, opened dirIdentity) bool {
		dir, err := os.Open(path)
		require.NoError(t, err)
		state, err := lookForChange(opened, mounted)(dir)
		require.NoError(t, dir.Close())
		require.NoError(t, err)
		return state.usable
	}

	for _, path := range []string{t.TempDir(), "."} {
		id := identityOf(t, path)
		assert.Equal(t, id.hasMount && id.hasGeneration, usable(path, id), path)
		id.hasMount, id.mount = false, 0
		assert.False(t, usable(path, id), "%s without a mount ID", path)
	}
	proc := identityOf(t, "/proc/sys")
	assert.False(t, proc.hasGeneration)
	assert.False(t, usable("/proc/sys", proc))
}
