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
	"os"

	"golang.org/x/sys/unix"
)

// fsIocGetVersion is FS_IOC_GETVERSION, _IOR('v', 1, long), which x/sys does not
// have. It is FS_IOC_GETFLAGS, _IOR('f', 1, long), with another type, so that it
// is right on each architecture.
const fsIocGetVersion = unix.FS_IOC_GETFLAGS + ('v'-'f')<<8

// dirIdentity tells a directory from another one that has its device and inode
// number, which the system gives out again after a removal. It needs no open
// handle.
type dirIdentity struct {
	dev, ino uint64

	// The time the directory was made, where the filesystem records it.
	hasBirth  bool
	birthSec  int64
	birthNsec uint32

	// The generation of the inode, where the filesystem gives one. It also
	// differs between two directories made within one tick of the clock.
	hasGeneration bool
	generation    uint32

	// The unique ID of the mount the directory was opened on. The kernel never
	// gives it out again before a restart, unlike a device number.
	hasMount bool
	mount    uint64
}

// identifyDir returns the identity of the directory open as dir. A value that the
// filesystem or the kernel does not give is no error: the identity is then
// without it.
func identifyDir(dir *os.File) (dirIdentity, error) {
	fd := int(dir.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return dirIdentity{}, err
	}
	id := dirIdentity{dev: uint64(st.Dev), ino: st.Ino}

	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME|unix.STATX_MNT_ID_UNIQUE, &stx); err == nil {
		id.addStatx(&stx)
	}
	if generation, err := unix.IoctlGetUint32(fd, fsIocGetVersion); err == nil {
		id.hasGeneration, id.generation = true, generation
	}
	return id, nil
}

// addStatx adds the values that the mask of stx marks as given. The mount ID of
// STATX_MNT_ID is left out, because the kernel gives it out again.
func (id *dirIdentity) addStatx(stx *unix.Statx_t) {
	if stx.Mask&unix.STATX_BTIME != 0 {
		id.hasBirth, id.birthSec, id.birthNsec = true, stx.Btime.Sec, stx.Btime.Nsec
	}
	if stx.Mask&unix.STATX_MNT_ID_UNIQUE != 0 {
		id.hasMount, id.mount = true, stx.Mnt_id
	}
}

// same reports whether nothing tells the two directories apart. It does not
// compare the mounts: a directory stays the same one when its filesystem is
// mounted again. Without a birth time and a generation it is the comparison of
// os.SameFile, which takes a new directory with the numbers of a removed one for
// that one.
func (id dirIdentity) same(other dirIdentity) bool {
	id.hasMount, id.mount = other.hasMount, other.mount
	return id == other
}

// certainlySame reports whether it is proven that both are one directory on one
// mount. The unique mount ID proves the mount, and the inode number with its
// generation proves the directory within it. A birth time proves neither: two
// directories made within one tick of the clock share it, and so do two copies of
// one filesystem.
func (id dirIdentity) certainlySame(other dirIdentity) bool {
	return id.hasMount && id.hasGeneration && id == other
}
