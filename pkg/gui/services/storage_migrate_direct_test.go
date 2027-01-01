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

package services

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// directHost stands in for the system in a migration as root. The files of the
// volume are in a directory of their own while it is locked. While it is
// unlocked they are at the mount point and hide what is there.
type directHost struct {
	storage *StorageService
	home    string // the data directory, which holds the container
	files   string
	mounted string // the mount point, empty while locked
	mounts  []string

	lockErr, copyErr, mountedErr error
}

// directVolume is the volume of a directHost at one mount point.
type directVolume struct {
	*luks.Volume
	host *directHost
}

var errDirectHost = errors.New("injected host failure")

// directFiles are the plaintext files of a directHost.
var directFiles = map[string]string{"oath.json": "accounts", "data/keys.db": "keys"}

func newDirectHost(t *testing.T) *directHost {
	t.Helper()
	asUnprivileged(t) // restores geteuid
	geteuid = func() int { return 0 }
	h := &directHost{
		storage: NewStorageService(),
		home:    filepath.Join(isolateHome(t), "xkey-home"),
		files:   t.TempDir(),
	}
	t.Setenv(xhome.EnvHome, h.home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("SUDO_UID", "") // no file goes to the user who called sudo
	t.Setenv("PKEXEC_UID", "")
	for name, content := range directFiles {
		path := filepath.Join(h.home, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	h.storage.openVolume = func(luksPath, mountPoint string) migrationVolume {
		return &directVolume{luks.NewVolumeWithPaths(luksPath, mountPoint), h}
	}
	return h
}

func (v *directVolume) Create(int64, string) error {
	return os.WriteFile(v.LUKSPath, []byte("new container"), 0o600)
}

func (v *directVolume) IsMounted() (bool, error) {
	return v.host.mounted == v.MountPoint, v.host.mountedErr
}

func (v *directVolume) Unlock(string) error {
	v.host.mounted = v.MountPoint
	v.host.mounts = append(v.host.mounts, v.MountPoint)
	return errors.Join(os.Rename(v.MountPoint, v.MountPoint+".hidden"), moveFiles(v.host.files, v.MountPoint))
}

func (v *directVolume) Lock() error {
	if v.host.lockErr != nil {
		return v.host.lockErr
	}
	v.host.mounted = ""
	return errors.Join(moveFiles(v.MountPoint, v.host.files), os.Rename(v.MountPoint+".hidden", v.MountPoint))
}

// moveFiles moves the directory from to the new directory to, which can be on
// another file system.
func moveFiles(from, to string) error {
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		return err
	}
	return os.RemoveAll(from)
}

func (v *directVolume) CopyDataToVolume(source string) error {
	return errors.Join(luks.CopyDirExcept(source, v.MountPoint, v.LUKSPath), v.host.copyErr)
}

// directFilesBelow returns the content of each file below dir.
func directFilesBelow(t *testing.T, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, relErr := filepath.Rel(dir, path)
		content, readErr := os.ReadFile(path)
		found[rel] = string(content)
		return errors.Join(relErr, readErr)
	}))
	return found
}

func TestStorageService_MigrateAsRoot_ContainerStays(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, backup := range []bool{false, true} {
			name, content := "new container", "new container"
			if existing {
				name, content = "existing container", "existing container"
			}
			if backup {
				name += " with backup"
			}
			t.Run(name, func(t *testing.T) {
				h := newDirectHost(t)
				if existing {
					require.NoError(t, os.WriteFile(filepath.Join(h.home, "xkey.luks"), []byte(content), 0o600))
				}

				require.NoError(t, h.storage.MigrateToEncrypted(1, importPassphrase, backup))

				assert.Equal(t, h.home, h.mounted, "the volume is unlocked in the end")
				assert.Equal(t, directFiles, directFilesBelow(t, h.home), "the volume has each file but the container")
				assert.Equal(t, map[string]string{"xkey.luks": content}, directFilesBelow(t, h.home+".hidden"))
				if backup {
					assert.Equal(t, directFiles, directFilesBelow(t, h.home+"-backup"))
				}
				assert.NoDirExists(t, h.mounts[0], "the temporary mount point is removed")
			})
		}
	}
}

// obeyFileModes makes the kernel apply file modes to the rest of the test, as
// root too: it gives up the capability that overrides them. That holds for one
// thread, which the test keeps, and which ends with it.
// TestStorageService_MigrateAsRoot_HomeWithATrailingSlash has the backup beside
// the data directory, also when the configured path ends in a slash.
func TestStorageService_MigrateAsRoot_HomeWithATrailingSlash(t *testing.T) {
	for name, backup := range map[string]bool{"remove": false, "backup": true} {
		t.Run(name, func(t *testing.T) {
			h := newDirectHost(t)
			t.Setenv(xhome.EnvHome, h.home+"/")

			require.NoError(t, h.storage.MigrateToEncrypted(1, importPassphrase, backup))

			assert.Equal(t, map[string]string{"xkey.luks": "new container"}, directFilesBelow(t, h.home+".hidden"))
			if backup {
				assert.Equal(t, directFiles, directFilesBelow(t, h.home+"-backup"))
			} else {
				assert.NoDirExists(t, h.home+"-backup")
			}
		})
	}
}

func obeyFileModes(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData // the header version has two parts
	require.NoError(t, unix.Capget(&header, &sets[0]))
	sets[0].Effective &^= 1 << unix.CAP_DAC_OVERRIDE
	require.NoError(t, unix.Capset(&header, &sets[0]))
}

func TestStorageService_MigrateAsRoot_NamesThePlaintextItCannotRemove(t *testing.T) {
	obeyFileModes(t)
	h := newDirectHost(t)
	stuck := filepath.Join(h.home, "data")
	require.NoError(t, os.Chmod(stuck, 0o500))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(stuck, 0o700)) })

	err := h.storage.MigrateToEncrypted(1, importPassphrase, false)
	require.ErrorIs(t, err, fs.ErrPermission)
	require.ErrorContains(t, err, filepath.Join(stuck, "keys.db"))
	assert.Empty(t, h.mounted)
	assert.Equal(t, map[string]string{"xkey.luks": "new container", "data/keys.db": "keys"}, directFilesBelow(t, h.home))
	assert.Equal(t, directFiles, directFilesBelow(t, h.files))
}

// TestStorageService_MigrateAsRoot_MountedVolumeLosesNoFile ends a migration
// while the volume is, or can be, still mounted at the temporary directory.
func TestStorageService_MigrateAsRoot_MountedVolumeLosesNoFile(t *testing.T) {
	for name, fail := range map[string]func(h *directHost){
		"lock fails":           func(h *directHost) { h.lockErr = errDirectHost },
		"copy and lock fail":   func(h *directHost) { h.copyErr, h.lockErr = errDirectHost, errors.New("busy") },
		"mount state unknown":  func(h *directHost) { h.lockErr, h.mountedErr = errDirectHost, errors.New("unknown") },
		"mount check is wrong": func(h *directHost) { h.lockErr = errDirectHost; h.storage.openVolume = unseenMount(h) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newDirectHost(t)
			fail(h)

			require.ErrorIs(t, h.storage.MigrateToEncrypted(1, importPassphrase, false), errDirectHost)

			require.Len(t, h.mounts, 1)
			volume := directFilesBelow(t, h.mounts[0])
			for file, content := range directFiles {
				assert.Equal(t, content, volume[file], file)
			}
			source := directFilesBelow(t, h.home)
			for file, content := range directFiles {
				assert.Equal(t, content, source[file], file)
			}
		})
	}
}

// unseenVolume is a directVolume that is never seen as mounted.
type unseenVolume struct{ migrationVolume }

func (unseenVolume) IsMounted() (bool, error) { return false, nil }

func unseenMount(h *directHost) func(luksPath, mountPoint string) migrationVolume {
	open := h.storage.openVolume
	return func(luksPath, mountPoint string) migrationVolume {
		return unseenVolume{open(luksPath, mountPoint)}
	}
}

// TestStorageService_MigrateAsRoot_ResolvesTheMountPoint has a temporary
// directory behind a symlink. The system lists a mount by its real path.
func TestStorageService_MigrateAsRoot_ResolvesTheMountPoint(t *testing.T) {
	h := newDirectHost(t)
	link := filepath.Join(t.TempDir(), "tmp")
	require.NoError(t, os.Symlink(t.TempDir(), link))
	t.Setenv("TMPDIR", link)

	require.NoError(t, h.storage.MigrateToEncrypted(1, importPassphrase, false))
	resolved, err := filepath.EvalSymlinks(filepath.Dir(h.mounts[0]))
	require.NoError(t, err)
	assert.Equal(t, resolved, filepath.Dir(h.mounts[0]))
}
