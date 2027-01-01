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
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// errNotALock indicates that something else is in the place of the lock file.
var errNotALock = errors.New("not a regular file with one name")

// lockFile takes an exclusive advisory flock(2) on path, waiting for the
// holder to release it. The kernel releases it when the holder exits.
func lockFile(path string) (func() error, error) {
	return lockFileAs(path, os.Geteuid(), unix.Openat, unix.Fchown)
}

// lockFileAs is lockFile for a process with the effective user euid. Root
// gives the lock to the owner of its directory: a first write with sudo would
// otherwise leave a lock that the owner of the store cannot open. openat and
// chown are the system calls that open the lock and change its owner.
func lockFileAs(
	path string,
	euid int,
	openat func(dirfd int, name string, flags int, mode uint32) (int, error),
	chown func(fd, uid, gid int) error,
) (func() error, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	var owner unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &owner); err != nil {
		return nil, &os.PathError{Op: "stat", Path: dir.Name(), Err: err}
	}

	// A link in the place of the lock is refused, not followed.
	fd, err := openat(int(dir.Fd()), filepath.Base(path), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		openErr := &os.PathError{Op: "open", Path: path, Err: err}
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("%w: the lock file must belong to the owner of its directory; run as root: chown -h %d:%d %s",
				openErr, owner.Uid, owner.Gid, shellQuote(path))
		}
		return nil, openErr
	}
	f := os.NewFile(uintptr(fd), path)
	if err := prepareLock(f, &owner, euid, chown); err != nil {
		return nil, errors.Join(&os.PathError{Op: "lock", Path: path, Err: err}, f.Close())
	}
	// Closing the only descriptor of the lock releases it.
	return f.Close, nil
}

// shellQuote returns path as one word that a POSIX shell reads as exactly path.
func shellQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// prepareLock checks the open lock file, gives it the owner of its directory
// when this process is root, and then waits for the lock.
func prepareLock(f *os.File, owner *unix.Stat_t, euid int, chown func(fd, uid, gid int) error) error {
	fd := int(f.Fd())
	var lock unix.Stat_t
	if err := unix.Fstat(fd, &lock); err != nil {
		return err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Nlink != 1 {
		return errNotALock
	}
	if euid == 0 {
		if err := chown(fd, int(owner.Uid), int(owner.Gid)); err != nil {
			return err
		}
	}
	for {
		if err := unix.Flock(fd, unix.LOCK_EX); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
