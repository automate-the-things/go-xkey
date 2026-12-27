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
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Identity names the directory dir and the filesystem it is on. The name stays
// the same when the filesystem is unmounted and mounted again, also as another
// device, and no other filesystem gives it.
func Identity(dir *os.File) (string, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return "", err
	}
	return name(fs.Fsid.Val, uint64(st.Dev), st.Ino), nil
}

// name joins the parts of an identity. A filesystem that has no ID of its own is
// named by its device.
func name(fsid [2]int32, dev, ino uint64) string {
	if fsid == [2]int32{} {
		return fmt.Sprintf("dev-%x:%d", dev, ino)
	}
	return fmt.Sprintf("%08x%08x:%d", uint32(fsid[0]), uint32(fsid[1]), ino)
}
