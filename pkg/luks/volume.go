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

// Package luks provides xkey's desktop/CLI-facing LUKS volume glue: a thin
// Volume wrapper around go-xkms's canonical LUKS implementation
// (sdk/go/luks, backed by pkg/luks's go-luks2 Executor), plus the
// privilege-drop (sudo/pkexec chown) and secure-wipe behavior that is
// genuinely specific to xkey's desktop UX. The LUKS lifecycle itself --
// loop device attach/detach, format, unlock, mount -- lives once, in
// go-xkms/pkg/luks (go-xkms#917); this package never duplicates it.
package luks

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	sdkluks "github.com/jeremyhahn/go-xkms/sdk/go/luks"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// volumeExecutor is the shared, production LUKS Executor every Volume
// operation drives the kernel through. It is a package variable so unit
// tests can substitute a fake instead of requiring a real loop device,
// dm-crypt mapping or mount; the fault-injection coverage of the
// production implementation itself lives in go-xkms/pkg/luks's own test
// suite.
var volumeExecutor sdkluks.Executor = sdkluks.NewLibExecutor()

// Volume represents a LUKS encrypted volume.
type Volume struct {
	LUKSPath   string // Path to the .luks file
	MountPoint string // Where to mount the volume
	MapperName string // device-mapper name
}

// NewVolume creates a new Volume instance with paths resolved through
// xhome.Resolve.
func NewVolume() (*Volume, error) {
	h, err := xhome.Resolve()
	if err != nil {
		return nil, err
	}
	return NewVolumeFromHome(h), nil
}

// NewVolumeWithPaths creates a Volume with custom paths. A mount point with a
// "..", absolute or relative to the working directory, is resolved when it
// exists: the system lists a mount by that path, and under another spelling it
// looks as not mounted.
func NewVolumeWithPaths(luksPath, mountPoint string) *Volume {
	mountPoint = ExpandPath(mountPoint)
	if hasParentName(mountPoint) {
		full := mountPoint
		if workDir, err := os.Getwd(); err == nil && !filepath.IsAbs(full) {
			// filepath.Join would remove the ".." before the links are followed.
			full = workDir + string(filepath.Separator) + full
		}
		if resolved, err := filepath.EvalSymlinks(full); err == nil {
			mountPoint = resolved
		}
	}
	return &Volume{
		LUKSPath:   ExpandPath(luksPath),
		MountPoint: mountPoint,
		MapperName: MapperName,
	}
}

// config builds the sdk/go/luks VolumeConfig that drives the shared
// Executor for this Volume's paths.
func (v *Volume) config() *sdkluks.VolumeConfig {
	cfg := &sdkluks.VolumeConfig{
		LUKSPath:   v.LUKSPath,
		MountPoint: v.MountPoint,
		MapperName: v.MapperName,
	}
	cfg.SetDefaults()
	return cfg
}

// GetMountPoint returns the path where the volume is mounted.
func (v *Volume) GetMountPoint() string {
	return v.MountPoint
}

// Exists checks if the LUKS file exists.
func (v *Volume) Exists() bool {
	_, err := os.Stat(v.LUKSPath)
	return err == nil
}

// Lookup reports whether the LUKS file exists, telling a confirmed absence
// apart from a failed lookup: it returns (false, nil) only when neither the
// path nor a symlink at the path exists. Any other error, an I/O error, a
// permission error on the path or its symlink target, or a symlink whose
// target is missing, is returned, wrapped in ErrVolumeLookupFailed, so a
// caller that must establish the volume's lock state does not mistake an
// unknown state for "no volume".
func (v *Volume) Lookup() (bool, error) {
	_, err := os.Stat(v.LUKSPath)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(v.LUKSPath); errors.Is(lerr, fs.ErrNotExist) {
			return false, nil
		}
	}
	return false, errors.Join(ErrVolumeLookupFailed, err)
}

// IsLUKS checks if the file is a valid LUKS volume.
func (v *Volume) IsLUKS() bool {
	return IsLUKSVolume(v.LUKSPath)
}

// IsMounted checks if the volume is mounted. It returns an error when the
// mount state could not be determined; callers must not treat that as
// "not mounted".
func (v *Volume) IsMounted() (bool, error) {
	return IsMounted(v.MountPoint)
}

// IsOpen checks if the LUKS volume is unlocked.
func (v *Volume) IsOpen() bool {
	return IsLUKSOpen(v.MapperName)
}

// Create creates a new LUKS volume through the shared production Executor.
func (v *Volume) Create(sizeBytes int64, passphrase string) error {
	if v.Exists() {
		return ErrVolumeAlreadyExists
	}

	if err := volumeExecutor.Create(context.Background(), v.config(), sizeBytes, passphrase); err != nil {
		if errors.Is(err, sdkluks.ErrVolumeAlreadyExists) {
			return ErrVolumeAlreadyExists
		}
		return err
	}
	return nil
}

// Unlock opens and mounts the LUKS volume. A failed Mount after a
// successful Unlock is unwound by locking the volume back, so Unlock is
// all-or-nothing from the caller's perspective.
func (v *Volume) Unlock(passphrase string) error {
	if !v.Exists() {
		return ErrVolumeNotFound
	}

	mounted, err := v.IsMounted()
	if err != nil {
		return err
	}
	if mounted {
		return ErrVolumeAlreadyMounted
	}

	ctx := context.Background()
	cfg := v.config()

	if err := volumeExecutor.Unlock(ctx, cfg, passphrase); err != nil {
		if errors.Is(err, sdkluks.ErrVolumeNotFound) {
			return ErrVolumeNotFound
		}
		return err
	}

	if err := volumeExecutor.Mount(ctx, cfg); err != nil {
		if lockErr := volumeExecutor.Lock(ctx, cfg); lockErr != nil {
			return errors.Join(err, lockErr)
		}
		return err
	}

	// Chown the entire mount tree to the real (non-elevated) user when
	// running under sudo or pkexec so that the unprivileged GUI process
	// can read and write all files (e.g. ~/.xkey/data/, lost+found).
	chownTreeToCallingUser(v.MountPoint)

	return nil
}

// Lock unmounts and closes the LUKS volume.
func (v *Volume) Lock() error {
	mounted, err := v.IsMounted()
	if err != nil {
		return err
	}
	if !v.IsOpen() && !mounted {
		return ErrVolumeNotMounted
	}

	ctx := context.Background()
	cfg := v.config()

	if mounted {
		if err := volumeExecutor.Unmount(ctx, cfg); err != nil {
			return err
		}
	}

	if v.IsOpen() {
		if err := volumeExecutor.Lock(ctx, cfg); err != nil {
			return err
		}
	}

	return nil
}

// CopyDataToVolume copies data from source directory to the mounted volume.
// The container of the volume is left out when it lies in that directory.
// After copying, all files and directories are chowned to the real
// (non-elevated) calling user so that the unprivileged GUI process can
// access them.
func (v *Volume) CopyDataToVolume(sourceDir string) error {
	mounted, err := v.IsMounted()
	if err != nil {
		return err
	}
	if !mounted {
		return ErrVolumeNotMounted
	}

	if err := CopyDirExcept(sourceDir, v.MountPoint, v.LUKSPath); err != nil {
		return err
	}

	// Fix ownership of everything we just copied. The copy runs as root
	// (via pkexec / sudo), so all new inodes are owned by root:root.
	// The unprivileged GUI process needs to read and write these files.
	chownTreeToCallingUser(v.MountPoint)

	return nil
}

// ChownToCallingUser changes ownership of the given path to the real
// (non-elevated) user when the process is running as root via sudo or
// pkexec. This ensures that the unprivileged user can access files
// inside the LUKS mount point after it is mounted by the elevated
// process.
//
// The function is intentionally best-effort: if the chown fails or the
// calling user cannot be determined, it logs a warning and returns
// without error so that the unlock operation is not disrupted.
func ChownToCallingUser(path string) {
	if geteuid() != 0 {
		return
	}

	uid, gid, ok := resolveCallingUser()
	if !ok {
		return
	}

	if err := os.Chown(path, uid, gid); err != nil {
		slog.Warn("failed to chown path to calling user",
			"path", path,
			"uid", uid,
			"gid", gid,
			"error", err,
		)
	}
}

// chownTreeToCallingUser recursively changes ownership of a directory
// tree to the real (non-elevated) calling user. This is used after
// mounting a freshly-created ext4 filesystem (whose root inode is
// root:root) and after copying data into it. lost+found is included
// so that the entire volume is accessible to the unprivileged user.
//
// Best-effort: individual file chown errors are logged but do not
// abort the walk.
func chownTreeToCallingUser(root string) {
	if geteuid() != 0 {
		return
	}

	uid, gid, ok := resolveCallingUser()
	if !ok {
		return
	}

	// Walk and chown through an os.Root so a path swapped for a symlink
	// between the walk visiting it and the chown cannot redirect the chown
	// outside the volume (gosec G122).
	r, err := os.OpenRoot(root)
	if err != nil {
		slog.Warn("chown walk: open root failed", "root", root, "error", err)
		return
	}
	defer func() {
		if closeErr := r.Close(); closeErr != nil {
			slog.Warn("chown walk: close root failed", "root", root, "error", closeErr)
		}
	}()

	err = fs.WalkDir(r.FS(), ".", func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			slog.Warn("chown walk: access error", "path", filepath.Join(root, path), "error", walkErr)
			return nil // best-effort: skip inaccessible entries
		}
		if chownErr := r.Lchown(path, uid, gid); chownErr != nil {
			slog.Warn("chown walk: failed to chown",
				"path", filepath.Join(root, path),
				"uid", uid,
				"gid", gid,
				"error", chownErr,
			)
		}
		return nil
	})
	if err != nil {
		slog.Warn("chown walk: walk failed", "root", root, "error", err)
	}
}

// resolveCallingUser determines the UID and GID of the real (non-root)
// user who invoked the current process via sudo or pkexec.
//
// Resolution order:
//  1. SUDO_UID / SUDO_GID environment variables (set by sudo).
//  2. PKEXEC_UID environment variable (set by pkexec); the GID is
//     looked up from /etc/passwd via os/user.LookupId.
//
// Returns (uid, gid, true) on success or (0, 0, false) when the
// calling user cannot be determined.
func resolveCallingUser() (int, int, bool) {
	// Try sudo first: both UID and GID are available.
	if sudoUID := os.Getenv("SUDO_UID"); sudoUID != "" {
		uid, err := strconv.Atoi(sudoUID)
		if err != nil {
			slog.Warn("invalid SUDO_UID value", "SUDO_UID", sudoUID, "error", err)
			return 0, 0, false
		}

		sudoGID := os.Getenv("SUDO_GID")
		gid, err := strconv.Atoi(sudoGID)
		if err != nil {
			slog.Warn("invalid SUDO_GID value, looking up from passwd", "SUDO_GID", sudoGID, "error", err)
			gid, err = lookupGIDForUID(sudoUID)
			if err != nil {
				slog.Warn("failed to look up GID for SUDO_UID", "uid", sudoUID, "error", err)
				return 0, 0, false
			}
		}

		return uid, gid, true
	}

	// Try pkexec: only UID is available; look up GID from passwd.
	if pkexecUID := os.Getenv("PKEXEC_UID"); pkexecUID != "" {
		uid, err := strconv.Atoi(pkexecUID)
		if err != nil {
			slog.Warn("invalid PKEXEC_UID value", "PKEXEC_UID", pkexecUID, "error", err)
			return 0, 0, false
		}

		gid, err := lookupGIDForUID(pkexecUID)
		if err != nil {
			slog.Warn("failed to look up GID for PKEXEC_UID", "uid", pkexecUID, "error", err)
			return 0, 0, false
		}

		return uid, gid, true
	}

	return 0, 0, false
}

// lookupGIDForUID resolves the primary GID for the given numeric UID
// string by consulting the system user database.
func lookupGIDForUID(uidStr string) (int, error) {
	u, err := user.LookupId(uidStr)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Gid)
}

// CopyDirExcept copies the directory src into dst and leaves out the LUKS
// container at the path container, which by default lies in the directory that
// is moved into it. A container that is not there is not in src either: a
// volume mounted over its directory hides it.
func CopyDirExcept(src, dst, container string) error {
	keep, err := os.Stat(container)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return copyDir(src, dst, keep)
}

// IsFile reports whether path is the file info describes, under any name and
// also through a symlink. It is false when info is nil.
func IsFile(path string, info os.FileInfo) bool {
	if info == nil {
		return false
	}
	found, err := os.Stat(path)
	return err == nil && os.SameFile(found, info)
}

// RemoveDirExcept removes the directory dir. When the LUKS container at the path
// container lies in it, that file, each symlink to it and the directories above
// them stay as they are. So does each symlink and each directory that path goes
// through, without the other contents of such a directory. It removes nothing
// when it cannot find the container, and returns a *DataLeftError when something
// else is left.
func RemoveDirExcept(dir, container string) error {
	keep, err := findContainer(container)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var left DataLeftError
	kept := removeTree(root, ".", keep, &left)
	if err := errors.Join(left.orNil(), root.Close()); err != nil || kept || keep.needs(dir) {
		return err
	}
	return os.Remove(dir)
}

// containerPath is what the configured path of a LUKS container needs to stay
// valid: the container and each symlink and directory the path goes through.
type containerPath struct {
	file    os.FileInfo
	through []os.FileInfo
}

// maxContainerLinks is the number of symlinks a path can go through. Linux
// follows 40, so only a path that changes meanwhile has more.
const maxContainerLinks = 40

// findContainer follows path to the container, one name at a time.
func findContainer(path string) (*containerPath, error) {
	file, err := os.Stat(path) // refuses a loop of symlinks
	if err != nil {
		return nil, err
	}
	found := &containerPath{file: file}
	const separator = string(filepath.Separator)
	at, rest, links := ".", path, 0
	if !filepath.IsAbs(path) {
		// The path starts in the working directory without naming it.
		info, err := os.Stat(at)
		if err != nil {
			return nil, err
		}
		found.through = append(found.through, info)
	}
	for rest != "" {
		if filepath.IsAbs(rest) {
			at = separator
		}
		var name string
		name, rest, _ = strings.Cut(strings.TrimLeft(rest, separator), separator)
		rest = strings.TrimLeft(rest, separator)
		if name == "" {
			continue
		}
		// Not Join: it would drop the name before a "..".
		next := at + separator + name
		info, err := os.Lstat(next)
		if err != nil {
			return nil, err
		}
		found.through = append(found.through, info)
		if info.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			return nil, err
		}
		if links++; links > maxContainerLinks {
			return nil, &fs.PathError{Op: "readlink", Path: path, Err: syscall.ELOOP}
		}
		rest = target + separator + rest
	}
	return found, nil
}

// needs reports whether path is the container, a symlink to it, or a symlink
// or directory the configured path goes through.
func (c *containerPath) needs(path string) bool {
	if IsFile(path, c.file) {
		return true
	}
	info, err := os.Lstat(path)
	return err == nil && slices.ContainsFunc(c.through, func(part os.FileInfo) bool {
		return os.SameFile(part, info)
	})
}

// removeTree removes what is below the directory dir of root except what keep
// needs, and reports whether some of that is there. It adds what it cannot
// remove to left.
func removeTree(root *os.Root, dir string, keep *containerPath, left *DataLeftError) (kept bool) {
	entries, err := readDir(root, dir)
	if err != nil {
		left.add(pathIn(root, dir), err)
		return false
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		full := pathIn(root, path)
		if entry.IsDir() {
			before := len(left.Paths)
			if removeTree(root, path, keep, left) || keep.needs(full) {
				kept = true
				continue
			}
			if len(left.Paths) > before {
				continue
			}
		} else if keep.needs(full) {
			kept = true
			continue
		}
		if err := root.Remove(path); err != nil {
			left.add(full, err)
		}
	}
	return kept
}

// BackupDirExcept moves the directory dir to backup, a path beside it, and
// replaces an older backup. When the LUKS container at the path container lies
// in dir, that file, each symlink to it and the directories above them stay as
// they are, as does each symlink and each directory that path goes through, and
// the rest moves. It returns ErrContainerInBackup, and changes nothing, when the
// container, such a symlink or such a directory is or lies in the older backup, and a
// *DataLeftError when something is left in dir that should have moved.
func BackupDirExcept(dir, backup, container string) error {
	keep, err := findContainer(container)
	if err != nil {
		return err
	}
	if keep.needs(backup) {
		// Not below it: the path of the container goes through backup itself,
		// a symlink or a directory.
		return &WrappedError{Msg: backup, Err: ErrContainerInBackup}
	}
	inBackup, err := holdsContainer(backup, keep)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if inBackup {
		return &WrappedError{Msg: backup, Err: ErrContainerInBackup}
	}
	inDir, err := holdsContainer(dir, keep)
	if err != nil {
		return err
	}
	if !inDir && !keep.needs(dir) {
		if err := os.RemoveAll(backup); err != nil {
			return err
		}
		return os.Rename(dir, backup)
	}

	// Not Dir: see pathIn.
	above, _ := filepath.Split(dir)
	parent, err := os.OpenRoot(cmp.Or(above, "."))
	if err != nil {
		return err
	}
	var left DataLeftError
	// A dir that is a symlink to another place fails here, with the older
	// backup still there: its files cannot be moved beside the link.
	if _, err := parent.Stat(filepath.Base(dir)); err != nil {
		left.add(dir, err)
	} else if err := os.RemoveAll(backup); err != nil {
		left.add(dir, err)
	} else {
		moveTree(parent, filepath.Base(dir), filepath.Base(backup), keep, &left)
	}
	return errors.Join(left.orNil(), parent.Close())
}

// moveTree makes the directory to and moves what is in the directory from there,
// except what keep needs. Both are paths in root. It adds what it cannot move to
// left.
func moveTree(root *os.Root, from, to string, keep *containerPath, left *DataLeftError) {
	entries, err := readDir(root, from)
	if err == nil {
		err = root.Mkdir(to, 0700)
	}
	if err != nil {
		left.add(pathIn(root, from), err)
		return
	}
	ChownToCallingUser(pathIn(root, to))

	for _, entry := range entries {
		path, target := filepath.Join(from, entry.Name()), filepath.Join(to, entry.Name())
		full := pathIn(root, path)
		if entry.IsDir() {
			inside, err := holdsContainer(full, keep)
			if err != nil {
				left.add(full, err)
				continue
			}
			if inside || keep.needs(full) {
				moveTree(root, path, target, keep, left)
				continue
			}
		} else if keep.needs(full) {
			continue
		}
		if err := root.Rename(path, target); err != nil {
			left.add(full, err)
		}
	}
}

// holdsContainer reports whether something keep needs is anywhere below dir.
func holdsContainer(dir string, keep *containerPath) (bool, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	found, err := treeHolds(root, ".", keep)
	return found, errors.Join(err, root.Close())
}

// treeHolds reports whether something keep needs is below the directory dir of
// root.
func treeHolds(root *os.Root, dir string, keep *containerPath) (bool, error) {
	entries, err := readDir(root, dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if keep.needs(pathIn(root, path)) {
			return true, nil
		}
		if !entry.IsDir() {
			continue
		}
		if found, err := treeHolds(root, path, keep); found || err != nil {
			return found, err
		}
	}
	return false, nil
}

// pathIn returns the path of the entry path of root. Not Join: it would remove a
// ".." in the name of root by text, which after a symlink is another directory.
func pathIn(root *os.Root, path string) string {
	if path == "." {
		return root.Name()
	}
	return strings.TrimSuffix(root.Name(), string(filepath.Separator)) + string(filepath.Separator) + path
}

// readDir returns the entries of the directory dir of root in the order of their
// names. A name can be any bytes: root.FS() refuses one that is not UTF-8.
func readDir(root *os.Root, dir string) ([]os.DirEntry, error) {
	file, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	entries, err := file.ReadDir(-1)
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, errors.Join(err, file.Close())
}

// copyDir recursively copies a directory, except the file keep, which can be nil.
func copyDir(src, dst string, keep os.FileInfo) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())

		if entry.IsDir() {
			if err := os.MkdirAll(dstPath, 0700); err != nil {
				return err
			}
			if err := copyDir(srcPath, dstPath, keep); err != nil {
				return err
			}
		} else if !IsFile(srcPath, keep) {
			if err := copyFile(srcPath, dstPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyFile copies a single file.
func copyFile(src, dst string) (err error) {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := srcFile.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return err
	}

	dstFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, srcInfo.Mode())
	if err != nil {
		return err
	}

	if _, copyErr := io.Copy(dstFile, srcFile); copyErr != nil {
		return errors.Join(copyErr, dstFile.Close())
	}

	// Surface any flush error from closing the destination file.
	return dstFile.Close()
}
