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
}

// identifyDir returns the identity of the directory open as dir. A filesystem or
// a kernel that gives neither a birth time nor a generation is no error: the
// identity is then the device and the inode number alone.
func identifyDir(dir *os.File) (dirIdentity, error) {
	fd := int(dir.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return dirIdentity{}, err
	}
	id := dirIdentity{dev: uint64(st.Dev), ino: st.Ino}

	var stx unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx); err == nil && stx.Mask&unix.STATX_BTIME != 0 {
		id.hasBirth, id.birthSec, id.birthNsec = true, stx.Btime.Sec, stx.Btime.Nsec
	}
	if generation, err := unix.IoctlGetUint32(fd, fsIocGetVersion); err == nil {
		id.hasGeneration, id.generation = true, generation
	}
	return id, nil
}

// same reports whether both are the identity of one directory. Without a birth
// time and a generation it is the comparison of os.SameFile, which takes a new
// directory with the numbers of a removed one for that one.
func (id dirIdentity) same(other dirIdentity) bool { return id == other }

// certain reports whether the identity holds more than the device and the inode
// number, which another directory can have too.
func (id dirIdentity) certain() bool { return id.hasBirth || id.hasGeneration }
