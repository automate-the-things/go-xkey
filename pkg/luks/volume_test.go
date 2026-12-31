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
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	sdkluks "github.com/jeremyhahn/go-xkms/sdk/go/luks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// fakeExecutor is a sdkluks.Executor double driven entirely by the function
// fields a test sets. Every method panics if called without its function
// set, so a test that expects Volume to short-circuit before reaching the
// Executor fails loudly if that assumption is wrong.
type fakeExecutor struct {
	createFn  func(ctx context.Context, cfg *sdkluks.VolumeConfig, size int64, pass string) error
	unlockFn  func(ctx context.Context, cfg *sdkluks.VolumeConfig, pass string) error
	lockFn    func(ctx context.Context, cfg *sdkluks.VolumeConfig) error
	mountFn   func(ctx context.Context, cfg *sdkluks.VolumeConfig) error
	unmountFn func(ctx context.Context, cfg *sdkluks.VolumeConfig) error
}

func (f *fakeExecutor) Create(ctx context.Context, cfg *sdkluks.VolumeConfig, size int64, pass string) error {
	return f.createFn(ctx, cfg, size, pass)
}
func (f *fakeExecutor) Unlock(ctx context.Context, cfg *sdkluks.VolumeConfig, pass string) error {
	return f.unlockFn(ctx, cfg, pass)
}
func (f *fakeExecutor) Lock(ctx context.Context, cfg *sdkluks.VolumeConfig) error {
	return f.lockFn(ctx, cfg)
}
func (f *fakeExecutor) Mount(ctx context.Context, cfg *sdkluks.VolumeConfig) error {
	return f.mountFn(ctx, cfg)
}
func (f *fakeExecutor) Unmount(ctx context.Context, cfg *sdkluks.VolumeConfig) error {
	return f.unmountFn(ctx, cfg)
}
func (f *fakeExecutor) IsMounted(cfg *sdkluks.VolumeConfig) bool {
	panic("fakeExecutor: IsMounted not expected to be called by Volume")
}
func (f *fakeExecutor) IsUnlocked(cfg *sdkluks.VolumeConfig) bool {
	panic("fakeExecutor: IsUnlocked not expected to be called by Volume")
}

// withFakeExecutor substitutes the package-level volumeExecutor for the
// duration of the test.
func withFakeExecutor(t *testing.T, fake *fakeExecutor) {
	t.Helper()
	previous := volumeExecutor
	volumeExecutor = fake
	t.Cleanup(func() { volumeExecutor = previous })
}

// withMountChecks substitutes the package-level checkMounted / checkUnlocked
// seams Volume.IsMounted and Volume.IsOpen read through, for the duration of
// the test.
func withMountChecks(t *testing.T, mounted func(string) (bool, error), unlocked func(string) bool) {
	t.Helper()
	origMounted, origUnlocked := checkMounted, checkUnlocked
	checkMounted = mounted
	checkUnlocked = unlocked
	t.Cleanup(func() {
		checkMounted = origMounted
		checkUnlocked = origUnlocked
	})
}

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"expand tilde", "~/test/path", filepath.Join(home, "test/path")},
		{"tilde with a parent directory", "~/link/../path", home + "/link/../path"},
		{"absolute path unchanged", "/absolute/path", "/absolute/path"},
		{"relative path unchanged", "relative/path", "relative/path"},
		{"tilde only", "~", "~"},
		{"tilde in middle unchanged", "/path/~/file", "/path/~/file"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, ExpandPath(tt.input))
		})
	}
}

// TestNewVolumeWithPaths_MountPointWithDotDot has the mount point as the system
// lists it: a mount under another spelling looks as not mounted.
func TestNewVolumeWithPaths_MountPointWithDotDot(t *testing.T) {
	home, archive := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	require.NoError(t, os.MkdirAll(filepath.Join(archive, "sub"), 0700))
	require.NoError(t, os.Mkdir(filepath.Join(archive, "data"), 0700))
	require.NoError(t, os.Symlink(filepath.Join(archive, "sub"), filepath.Join(home, "link")))
	want, err := filepath.EvalSymlinks(filepath.Join(archive, "data"))
	require.NoError(t, err)

	assert.Equal(t, want, NewVolumeWithPaths("", "~/link/../data").MountPoint)
	assert.Equal(t, want, NewVolumeWithPaths("", home+"/link/../data").MountPoint)
	assert.Equal(t, home+"/gone/../data", NewVolumeWithPaths("", "~/gone/../data").MountPoint)
	assert.Equal(t, home+"/link", NewVolumeWithPaths("", "~/link").MountPoint, "no \"..\", no change")
}

// TestNewVolumeWithPaths_RelativeMountPoint has the path that reaches the mount
// check, and the executor when the volume is locked, for a relative mount point.
func TestNewVolumeWithPaths_RelativeMountPoint(t *testing.T) {
	work, archive := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(archive, "sub"), 0700))
	require.NoError(t, os.Mkdir(filepath.Join(archive, "data"), 0700))
	require.NoError(t, os.Mkdir(filepath.Join(work, "data"), 0700))
	require.NoError(t, os.Symlink(filepath.Join(archive, "sub"), filepath.Join(work, "link")))
	archiveData, err := filepath.EvalSymlinks(filepath.Join(archive, "data"))
	require.NoError(t, err)
	workData, err := filepath.EvalSymlinks(filepath.Join(work, "data"))
	require.NoError(t, err)
	t.Chdir(work)

	for mountPoint, want := range map[string]string{
		"link/../data":      archiveData,
		"data/../data":      workData,
		"data":              "data",
		"link":              "link",
		"gone/../data":      "gone/../data",
		"link/../data/gone": "link/../data/gone",
	} {
		t.Run(mountPoint, func(t *testing.T) {
			var checked, unmounted string
			withMountChecks(t, func(path string) (bool, error) {
				checked = path
				return true, nil
			}, func(string) bool { return false })
			withFakeExecutor(t, &fakeExecutor{
				unmountFn: func(_ context.Context, cfg *sdkluks.VolumeConfig) error {
					unmounted = cfg.MountPoint
					return nil
				},
				lockFn: func(context.Context, *sdkluks.VolumeConfig) error { return nil },
			})

			require.NoError(t, NewVolumeWithPaths("", mountPoint).Lock())
			assert.Equal(t, want, checked)
			assert.Equal(t, want, unmounted)
		})
	}
}

func TestConstants(t *testing.T) {
	assert.Equal(t, "xkey", MapperName)
}

// TestNewVolume resolves its paths through xhome.Resolve, not a legacy
// home-relative default.
func TestNewVolume(t *testing.T) {
	dir := t.TempDir()
	xhome.SetRoot(dir)
	defer xhome.ResetRoot()

	vol, err := NewVolume()
	require.NoError(t, err)
	require.NotNil(t, vol)

	h, err := xhome.Resolve()
	require.NoError(t, err)

	assert.Equal(t, h.LUKSPath(), vol.LUKSPath)
	assert.Equal(t, h.MountPoint(), vol.MountPoint)
	assert.Equal(t, MapperName, vol.MapperName)
}

func TestNewVolumeWithPaths(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	tests := []struct {
		name          string
		luksPath      string
		mountPoint    string
		expectedLuks  string
		expectedMount string
	}{
		{"absolute paths", "/tmp/test.luks", "/tmp/testmount", "/tmp/test.luks", "/tmp/testmount"},
		{"paths with tilde", "~/custom.luks", "~/customdir", filepath.Join(home, "custom.luks"), filepath.Join(home, "customdir")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vol := NewVolumeWithPaths(tt.luksPath, tt.mountPoint)
			require.NotNil(t, vol)
			assert.Equal(t, tt.expectedLuks, vol.LUKSPath)
			assert.Equal(t, tt.expectedMount, vol.MountPoint)
			assert.Equal(t, MapperName, vol.MapperName)
		})
	}
}

func TestVolume_Exists(t *testing.T) {
	t.Run("file does not exist", func(t *testing.T) {
		vol := NewVolumeWithPaths("/nonexistent/path.luks", "/tmp/mount")
		assert.False(t, vol.Exists())
	})

	t.Run("file exists", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "test*.luks")
		require.NoError(t, err)
		defer os.Remove(tmpFile.Name())
		tmpFile.Close()

		vol := NewVolumeWithPaths(tmpFile.Name(), "/tmp/mount")
		assert.True(t, vol.Exists())
	})
}

// Lookup returns (false, nil) only for a confirmed missing container; a
// lookup that fails for any other reason is an error, never "no volume".
func TestVolume_Lookup(t *testing.T) {
	symlink := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	t.Run("missing", func(t *testing.T) {
		vol := NewVolumeWithPaths(filepath.Join(t.TempDir(), "xkey.luks"), "/tmp/mount")
		exists, err := vol.Lookup()
		require.NoError(t, err)
		assert.False(t, exists)
	})

	t.Run("present", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xkey.luks")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		exists, err := NewVolumeWithPaths(path, "/tmp/mount").Lookup()
		require.NoError(t, err)
		assert.True(t, exists)
	})

	t.Run("symlink loop", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xkey.luks")
		symlink(t, path, path)
		vol := NewVolumeWithPaths(path, "/tmp/mount")
		exists, err := vol.Lookup()
		require.ErrorIs(t, err, ErrVolumeLookupFailed)
		assert.False(t, exists)
		assert.False(t, vol.Exists(), "Exists reports the failed lookup as absent")
	})

	t.Run("dangling symlink", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "xkey.luks")
		symlink(t, filepath.Join(dir, "gone"), path)
		_, err := NewVolumeWithPaths(path, "/tmp/mount").Lookup()
		require.ErrorIs(t, err, ErrVolumeLookupFailed)
	})

	t.Run("parent not a directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		_, err := NewVolumeWithPaths(filepath.Join(file, "xkey.luks"), "/tmp/mount").Lookup()
		require.ErrorIs(t, err, ErrVolumeLookupFailed)
	})
}

func TestVolume_StateChecks(t *testing.T) {
	vol := &Volume{
		LUKSPath:   "/nonexistent.luks",
		MountPoint: "/nonexistent/mount",
		MapperName: "xkey_test_nonexistent_12345",
	}

	assert.False(t, vol.Exists())
	assert.False(t, vol.IsLUKS())
	mounted, err := vol.IsMounted()
	require.NoError(t, err)
	assert.False(t, mounted)
	assert.False(t, vol.IsOpen())
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestVolume_Create_AlreadyExists(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "test*.luks")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	vol := NewVolumeWithPaths(tmpFile.Name(), "/tmp/mount")
	err = vol.Create(1024*1024, "testpass")
	assert.ErrorIs(t, err, ErrVolumeAlreadyExists)
	assert.ErrorIs(t, err, sdkluks.ErrVolumeAlreadyExists)
}

// TestVolume_Create_TranslatesExecutorAlreadyExists proves the rare TOCTOU
// race -- the pre-check passes but the Executor itself reports the
// container already exists -- is still translated to xkey's own sentinel.
func TestVolume_Create_TranslatesExecutorAlreadyExists(t *testing.T) {
	dir := t.TempDir()
	vol := NewVolumeWithPaths(filepath.Join(dir, "vault.luks"), filepath.Join(dir, "mnt"))

	withFakeExecutor(t, &fakeExecutor{
		createFn: func(context.Context, *sdkluks.VolumeConfig, int64, string) error {
			return sdkluks.ErrVolumeAlreadyExists
		},
	})

	err := vol.Create(1024, "passphrase")
	assert.ErrorIs(t, err, ErrVolumeAlreadyExists)
}

func TestVolume_Create_DelegatesToExecutor(t *testing.T) {
	dir := t.TempDir()
	vol := NewVolumeWithPaths(filepath.Join(dir, "vault.luks"), filepath.Join(dir, "mnt"))

	var gotSize int64
	var gotPass string
	withFakeExecutor(t, &fakeExecutor{
		createFn: func(_ context.Context, cfg *sdkluks.VolumeConfig, size int64, pass string) error {
			assert.Equal(t, vol.LUKSPath, cfg.LUKSPath)
			assert.Equal(t, vol.MountPoint, cfg.MountPoint)
			assert.Equal(t, vol.MapperName, cfg.MapperName)
			gotSize = size
			gotPass = pass
			return nil
		},
	})

	require.NoError(t, vol.Create(2048, "s3cret"))
	assert.Equal(t, int64(2048), gotSize)
	assert.Equal(t, "s3cret", gotPass)
}

func TestVolume_Create_ExecutorErrorPropagates(t *testing.T) {
	dir := t.TempDir()
	vol := NewVolumeWithPaths(filepath.Join(dir, "vault.luks"), filepath.Join(dir, "mnt"))

	wantErr := errors.New("format rejected")
	withFakeExecutor(t, &fakeExecutor{
		createFn: func(context.Context, *sdkluks.VolumeConfig, int64, string) error { return wantErr },
	})

	assert.ErrorIs(t, vol.Create(2048, "s3cret"), wantErr)
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

func TestVolume_Unlock_NotFound(t *testing.T) {
	vol := NewVolumeWithPaths("/nonexistent.luks", "/tmp/mount")
	err := vol.Unlock("testpass")
	assert.ErrorIs(t, err, ErrVolumeNotFound)
}

func TestVolume_Unlock_TranslatesExecutorNotFound(t *testing.T) {
	luksPath := filepath.Join(t.TempDir(), "vault.luks")
	require.NoError(t, os.WriteFile(luksPath, []byte("container"), 0600))
	vol := NewVolumeWithPaths(luksPath, filepath.Join(t.TempDir(), "mnt"))

	withFakeExecutor(t, &fakeExecutor{
		unlockFn: func(context.Context, *sdkluks.VolumeConfig, string) error { return sdkluks.ErrVolumeNotFound },
	})

	assert.ErrorIs(t, vol.Unlock("passphrase"), ErrVolumeNotFound)
}

func TestVolume_Unlock_UnlockFails(t *testing.T) {
	luksPath := filepath.Join(t.TempDir(), "vault.luks")
	require.NoError(t, os.WriteFile(luksPath, []byte("container"), 0600))
	vol := NewVolumeWithPaths(luksPath, filepath.Join(t.TempDir(), "mnt"))

	wantErr := errors.New("wrong passphrase")
	withFakeExecutor(t, &fakeExecutor{
		unlockFn: func(context.Context, *sdkluks.VolumeConfig, string) error { return wantErr },
	})

	assert.ErrorIs(t, vol.Unlock("passphrase"), wantErr)
}

// TestVolume_Unlock_MountFailureLocksBack proves a failed Mount after a
// successful Unlock is unwound: Lock is called so Unlock stays
// all-or-nothing from the caller's perspective.
func TestVolume_Unlock_MountFailureLocksBack(t *testing.T) {
	luksPath := filepath.Join(t.TempDir(), "vault.luks")
	require.NoError(t, os.WriteFile(luksPath, []byte("container"), 0600))
	vol := NewVolumeWithPaths(luksPath, filepath.Join(t.TempDir(), "mnt"))

	mountErr := errors.New("mount failed")
	lockCalls := 0
	withFakeExecutor(t, &fakeExecutor{
		unlockFn: func(context.Context, *sdkluks.VolumeConfig, string) error { return nil },
		mountFn:  func(context.Context, *sdkluks.VolumeConfig) error { return mountErr },
		lockFn:   func(context.Context, *sdkluks.VolumeConfig) error { lockCalls++; return nil },
	})

	err := vol.Unlock("passphrase")
	assert.ErrorIs(t, err, mountErr)
	assert.Equal(t, 1, lockCalls, "a failed mount must lock the volume back")
}

// TestVolume_Unlock_MountFailureJoinsLockCleanupError proves a Lock failure
// during Unlock's own rollback is joined into the returned error, not
// swallowed.
func TestVolume_Unlock_MountFailureJoinsLockCleanupError(t *testing.T) {
	luksPath := filepath.Join(t.TempDir(), "vault.luks")
	require.NoError(t, os.WriteFile(luksPath, []byte("container"), 0600))
	vol := NewVolumeWithPaths(luksPath, filepath.Join(t.TempDir(), "mnt"))

	mountErr := errors.New("mount failed")
	lockErr := errors.New("lock cleanup failed")
	withFakeExecutor(t, &fakeExecutor{
		unlockFn: func(context.Context, *sdkluks.VolumeConfig, string) error { return nil },
		mountFn:  func(context.Context, *sdkluks.VolumeConfig) error { return mountErr },
		lockFn:   func(context.Context, *sdkluks.VolumeConfig) error { return lockErr },
	})

	err := vol.Unlock("passphrase")
	assert.ErrorIs(t, err, mountErr)
	assert.ErrorIs(t, err, lockErr)
}

func TestVolume_Unlock_Success(t *testing.T) {
	luksPath := filepath.Join(t.TempDir(), "vault.luks")
	require.NoError(t, os.WriteFile(luksPath, []byte("container"), 0600))
	vol := NewVolumeWithPaths(luksPath, filepath.Join(t.TempDir(), "mnt"))

	unlockCalls, mountCalls := 0, 0
	withFakeExecutor(t, &fakeExecutor{
		unlockFn: func(context.Context, *sdkluks.VolumeConfig, string) error { unlockCalls++; return nil },
		mountFn:  func(context.Context, *sdkluks.VolumeConfig) error { mountCalls++; return nil },
	})

	require.NoError(t, vol.Unlock("passphrase"))
	assert.Equal(t, 1, unlockCalls)
	assert.Equal(t, 1, mountCalls)
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

func TestVolume_Lock_NotMounted(t *testing.T) {
	vol := &Volume{
		LUKSPath:   "/test.luks",
		MountPoint: "/nonexistent/mount",
		MapperName: "xkey_test_nonexistent_12345",
	}
	assert.ErrorIs(t, vol.Lock(), ErrVolumeNotMounted)
}

func TestVolume_Lock_Success(t *testing.T) {
	vol := &Volume{
		LUKSPath:   filepath.Join(t.TempDir(), "vault.luks"),
		MountPoint: t.TempDir(),
		MapperName: MapperName,
	}

	withMountChecks(t,
		func(string) (bool, error) { return true, nil },
		func(string) bool { return true },
	)

	unmountCalls, lockCalls := 0, 0
	withFakeExecutor(t, &fakeExecutor{
		unmountFn: func(context.Context, *sdkluks.VolumeConfig) error { unmountCalls++; return nil },
		lockFn:    func(context.Context, *sdkluks.VolumeConfig) error { lockCalls++; return nil },
	})

	require.NoError(t, vol.Lock())
	assert.Equal(t, 1, unmountCalls)
	assert.Equal(t, 1, lockCalls)
}

func TestVolume_Lock_UnmountFails(t *testing.T) {
	vol := &Volume{
		LUKSPath:   filepath.Join(t.TempDir(), "vault.luks"),
		MountPoint: t.TempDir(),
		MapperName: MapperName,
	}

	withMountChecks(t,
		func(string) (bool, error) { return true, nil },
		func(string) bool { return true },
	)

	wantErr := errors.New("target is busy")
	lockCalls := 0
	withFakeExecutor(t, &fakeExecutor{
		unmountFn: func(context.Context, *sdkluks.VolumeConfig) error { return wantErr },
		lockFn:    func(context.Context, *sdkluks.VolumeConfig) error { lockCalls++; return nil },
	})

	assert.ErrorIs(t, vol.Lock(), wantErr)
	assert.Equal(t, 0, lockCalls, "a failed unmount must not proceed to lock")
}

// ---------------------------------------------------------------------------
// CopyDataToVolume
// ---------------------------------------------------------------------------

func TestVolume_CopyDataToVolume_NotMounted(t *testing.T) {
	vol := NewVolumeWithPaths("/test.luks", "/tmp/notmounted")
	err := vol.CopyDataToVolume("/tmp/source")
	assert.ErrorIs(t, err, ErrVolumeNotMounted)
}

func TestVolume_CopyDataToVolume_Success(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(src, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(src, "secret.txt"), []byte("payload"), 0600))

	mnt := filepath.Join(dir, "mnt")
	require.NoError(t, os.MkdirAll(mnt, 0700))

	vol := NewVolumeWithPaths(filepath.Join(dir, "vault.luks"), mnt)
	withMountChecks(t, func(string) (bool, error) { return true, nil }, func(string) bool { return false })

	require.NoError(t, vol.CopyDataToVolume(src))

	got, err := os.ReadFile(filepath.Join(mnt, "secret.txt"))
	require.NoError(t, err)
	assert.Equal(t, "payload", string(got))
}

// TestVolume_CopyDataToVolume_LeavesTheContainerOut copies a directory that
// holds the container of the volume, under each way to name it.
func TestVolume_CopyDataToVolume_LeavesTheContainerOut(t *testing.T) {
	for name, path := range map[string]string{
		"default name":            "src/xkey.luks",
		"in a subdirectory":       "src/sub/xkey.luks",
		"symlink from outside":    "outside",
		"symlink in the source":   "src/inside",
		"container is not there":  "hidden/xkey.luks",
		"container is a neighbor": "elsewhere.luks",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src, mnt := filepath.Join(dir, "src"), filepath.Join(dir, "mnt")
			require.NoError(t, os.MkdirAll(filepath.Join(src, "sub"), 0700))
			require.NoError(t, os.Mkdir(mnt, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(src, "sub", "secret.txt"), []byte("payload"), 0600))
			container := filepath.Join(dir, path)
			switch name {
			case "container is not there":
			case "symlink from outside":
				require.NoError(t, os.WriteFile(filepath.Join(src, "box"), []byte("container"), 0600))
				require.NoError(t, os.Symlink(filepath.Join(src, "box"), container))
			case "symlink in the source":
				require.NoError(t, os.WriteFile(filepath.Join(dir, "box"), []byte("container"), 0600))
				require.NoError(t, os.Symlink(filepath.Join(dir, "box"), container))
			default:
				require.NoError(t, os.WriteFile(container, []byte("container"), 0600))
			}
			withMountChecks(t, func(string) (bool, error) { return true, nil }, func(string) bool { return false })

			require.NoError(t, NewVolumeWithPaths(container, mnt).CopyDataToVolume(src))

			copied, err := filepath.Glob(filepath.Join(mnt, "*"))
			require.NoError(t, err)
			assert.Equal(t, []string{filepath.Join(mnt, "sub")}, copied)
			copied, err = filepath.Glob(filepath.Join(mnt, "sub", "*"))
			require.NoError(t, err)
			assert.Equal(t, []string{filepath.Join(mnt, "sub", "secret.txt")}, copied)
		})
	}
}

// exceptDir returns a directory with a plaintext file, and a container beside it.
func exceptDir(t *testing.T) (dir, container string) {
	t.Helper()
	parent := t.TempDir()
	dir, container = filepath.Join(parent, "home"), filepath.Join(parent, "box")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("payload"), 0600))
	require.NoError(t, os.WriteFile(container, []byte("container"), 0600))
	return dir, container
}

func TestExcept_ContainerOutsideMovesTheWholeDirectory(t *testing.T) {
	dir, container := exceptDir(t)
	require.NoError(t, BackupDirExcept(dir, dir+"-backup", container))
	assert.NoDirExists(t, dir)
	assert.FileExists(t, filepath.Join(dir+"-backup", "secret.txt"))

	require.NoError(t, RemoveDirExcept(dir+"-backup", container))
	assert.NoDirExists(t, dir+"-backup")
	assert.FileExists(t, container)
	require.NoError(t, RemoveDirExcept(dir, container), "a directory that is gone needs no removal")
}

func TestExcept_SymlinkToTheContainerStays(t *testing.T) {
	for name, clean := range cleanUps {
		t.Run(name, func(t *testing.T) {
			dir, container := exceptDir(t)
			link := filepath.Join(dir, "xkey.luks")
			require.NoError(t, os.Symlink(container, link))
			require.NoError(t, os.Symlink("missing", filepath.Join(dir, "dangling")))

			require.NoError(t, clean(dir, link))
			content, err := os.ReadFile(link)
			require.NoError(t, err)
			assert.Equal(t, "container", string(content))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

// cleanUps are the two ways to clean up a directory, with the container kept.
var cleanUps = map[string]func(dir, container string) error{
	"remove": RemoveDirExcept,
	"backup": func(dir, container string) error { return BackupDirExcept(dir, dir+"-backup", container) },
}

// TestExcept_DirectoryLinkInTheContainerPathStays has a container outside the
// directory. Its path goes through symlinks in the directory.
func TestExcept_DirectoryLinkInTheContainerPathStays(t *testing.T) {
	for name, tt := range map[string]struct {
		links     map[string]string // target by path, both below the parent of dir
		container string
		left      []string // in dir
	}{
		"one link":       {map[string]string{"home/cfg": "../out"}, "home/cfg/box", []string{"cfg"}},
		"in a subdir":    {map[string]string{"home/deep/cfg": "../../out"}, "home/deep/cfg/box", []string{"deep", "deep/cfg"}},
		"chain":          {map[string]string{"home/a": "b", "home/b": "../out"}, "home/a/box", []string{"a", "b"}},
		"file link":      {map[string]string{"home/x": "cfg/box", "home/cfg": "../out"}, "home/x", []string{"cfg", "x"}},
		"from outside":   {map[string]string{"link": "home/cfg", "home/cfg": "../out"}, "link/box", []string{"cfg"}},
		"parent of link": {map[string]string{"home/cfg": "../out/sub"}, "home/cfg/../box", []string{"cfg"}},
		"double slash":   {map[string]string{"home/cfg": "..//out/"}, "home//cfg//box", []string{"cfg"}},
	} {
		for how, clean := range cleanUps {
			t.Run(name+"/"+how, func(t *testing.T) {
				dir, outside := exceptDir(t)
				parent := filepath.Dir(dir)
				require.NoError(t, os.MkdirAll(filepath.Join(parent, "out", "sub"), 0700))
				require.NoError(t, os.Mkdir(filepath.Join(dir, "deep"), 0700))
				require.NoError(t, os.Rename(outside, filepath.Join(parent, "out", "box")))
				for path, target := range tt.links {
					require.NoError(t, os.Symlink(target, filepath.Join(parent, path)))
				}
				require.NoError(t, os.Symlink("../out", filepath.Join(dir, "unused")))
				container := parent + "/" + tt.container // Join would drop the ".."

				require.NoError(t, clean(dir, container))
				content, err := os.ReadFile(container)
				require.NoError(t, err, "the container is still at its path")
				assert.Equal(t, "container", string(content))
				assert.Equal(t, tt.left, pathsBelow(t, dir))
				if how == "backup" {
					assert.Subset(t, pathsBelow(t, dir+"-backup"), []string{"secret.txt", "unused"})
				}
			})
		}
	}
}

// pathsBelow returns the relative path of each entry below dir, in order.
func pathsBelow(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		paths = append(paths, rel)
		return err
	}))
	return paths
}

func TestBackupDirExcept_DirectoryLinkInTheOldBackup(t *testing.T) {
	dir, outside := exceptDir(t)
	backup := dir + "-backup"
	require.NoError(t, os.Mkdir(backup, 0700))
	require.NoError(t, os.Symlink("..", filepath.Join(backup, "cfg")))
	container := filepath.Join(backup, "cfg", filepath.Base(outside))

	require.ErrorIs(t, BackupDirExcept(dir, backup, container), ErrContainerInBackup)
	assert.FileExists(t, container)
	assert.FileExists(t, filepath.Join(dir, "secret.txt"))
}

// TestExcept_NamesThatAreNotUTF8 has directory and file names that are only
// bytes, as an older system can leave them.
func TestExcept_NamesThatAreNotUTF8(t *testing.T) {
	const odd = "caf\xe9"
	for name, tt := range map[string]struct {
		container string // below dir, empty for one outside
		left      []string
	}{
		"container outside":        {"", nil},
		"container in the source":  {"box", []string{"box"}},
		"container in the odd dir": {odd + "/box", []string{odd, odd + "/box"}},
	} {
		for how, clean := range cleanUps {
			t.Run(name+"/"+how, func(t *testing.T) {
				dir, container := exceptDir(t)
				require.NoError(t, os.MkdirAll(filepath.Join(dir, odd, "deep"+odd), 0700))
				key := filepath.Join(odd, "deep"+odd, "key"+odd)
				require.NoError(t, os.WriteFile(filepath.Join(dir, key), []byte("payload"), 0600))
				if tt.container != "" {
					inside := filepath.Join(dir, tt.container)
					require.NoError(t, os.Rename(container, inside))
					container = inside
				}

				require.NoError(t, clean(dir, container))
				assert.FileExists(t, container)
				if tt.left == nil {
					assert.NoDirExists(t, dir)
				} else {
					assert.Equal(t, tt.left, pathsBelow(t, dir))
				}
				if how == "backup" {
					assert.FileExists(t, filepath.Join(dir+"-backup", key))
				}
			})
		}
	}
}

// TestExcept_DirectoryBeforeDotDotStays has directories that the path of the
// container only goes through: it leaves them again with a "..".
func TestExcept_DirectoryBeforeDotDotStays(t *testing.T) {
	for name, tt := range map[string]struct {
		link, container string // the target of home/cfg, and the path
		left            []string
	}{
		"in a link":     {"scratch/../../out", "home/cfg/box", []string{"cfg", "scratch"}},
		"in the path":   {"unused", "home/scratch/../../out/box", []string{"scratch"}},
		"below another": {"unused", "home/deep/er/../../../out/box", []string{"deep", "deep/er"}},
		"the directory": {"unused", "home/../out/box", nil},
	} {
		for how, clean := range cleanUps {
			t.Run(name+"/"+how, func(t *testing.T) {
				dir, outside := exceptDir(t)
				parent := filepath.Dir(dir)
				for _, sub := range []string{"out", "home/scratch", "home/deep/er"} {
					require.NoError(t, os.MkdirAll(filepath.Join(parent, sub), 0700))
				}
				for _, sub := range []string{"scratch", "deep/er"} {
					require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "key"), []byte("payload"), 0600))
				}
				require.NoError(t, os.Rename(outside, filepath.Join(parent, "out", "box")))
				require.NoError(t, os.Symlink(tt.link, filepath.Join(dir, "cfg")))
				container := parent + "/" + tt.container // Join would drop the ".."

				require.NoError(t, clean(dir, container))
				content, err := os.ReadFile(container)
				require.NoError(t, err, "the container is still at its path")
				assert.Equal(t, "container", string(content))
				assert.Equal(t, tt.left, pathsBelow(t, dir), "the other contents are gone")
				if how == "backup" {
					assert.Subset(t, pathsBelow(t, dir+"-backup"), []string{"secret.txt", "scratch/key", "deep/er/key"})
				}
			})
		}
	}
}

// TestBackupDirExcept_PathGoesThroughTheOldBackup has an older backup that the
// path of the container goes through, but that does not hold the container.
func TestBackupDirExcept_PathGoesThroughTheOldBackup(t *testing.T) {
	for name, tt := range map[string]struct {
		link bool // the older backup is a link to out/sub
		path string
	}{
		"link":                  {true, "home-backup/../box"},
		"directory":             {false, "home-backup/../out/box"},
		"directory in a backup": {false, "home-backup/old/../../out/box"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, outside := exceptDir(t)
			parent := filepath.Dir(dir)
			backup := dir + "-backup"
			require.NoError(t, os.MkdirAll(filepath.Join(parent, "out", "sub"), 0700))
			require.NoError(t, os.Rename(outside, filepath.Join(parent, "out", "box")))
			if tt.link {
				require.NoError(t, os.Symlink("out/sub", backup))
			} else {
				require.NoError(t, os.MkdirAll(filepath.Join(backup, "old"), 0700))
			}
			before := pathsBelow(t, parent)
			container := parent + "/" + tt.path

			require.ErrorIs(t, BackupDirExcept(dir, backup, container), ErrContainerInBackup)
			assert.Equal(t, before, pathsBelow(t, parent))
			assert.FileExists(t, container)
		})
	}
}

// TestExcept_SourceBehindALinkAndDotDot names the directory by a path whose
// meaning changes when its ".." is removed by text.
func TestExcept_SourceBehindALinkAndDotDot(t *testing.T) {
	for how, clean := range cleanUps {
		t.Run(how, func(t *testing.T) {
			dir, outside := exceptDir(t)
			parent, work := filepath.Dir(dir), t.TempDir()
			container := filepath.Join(dir, "box")
			require.NoError(t, os.Rename(outside, container))
			require.NoError(t, os.Mkdir(filepath.Join(parent, "sub"), 0700))
			require.NoError(t, os.Symlink(filepath.Join(parent, "sub"), filepath.Join(work, "link")))
			other := filepath.Join(work, "home", "secret.txt")
			require.NoError(t, os.Mkdir(filepath.Dir(other), 0700))
			require.NoError(t, os.WriteFile(other, nil, 0600))

			require.NoError(t, clean(work+"/link/../home", container))
			assert.Equal(t, []string{"box"}, pathsBelow(t, dir))
			assert.FileExists(t, other)
			if how == "backup" {
				assert.Equal(t, []string{"secret.txt"}, pathsBelow(t, dir+"-backup"))
			}
		})
	}
}

func TestExcept_UnknownContainerChangesNothing(t *testing.T) {
	dir, container := exceptDir(t)
	require.NoError(t, os.Remove(container))
	require.NoError(t, os.Symlink(container, container)) // a loop

	require.Error(t, RemoveDirExcept(dir, container))
	require.Error(t, BackupDirExcept(dir, dir+"-backup", container))
	require.Error(t, CopyDirExcept(dir, t.TempDir(), container))
	assert.FileExists(t, filepath.Join(dir, "secret.txt"))
}

func TestBackupDirExcept_ContainerInTheOldBackup(t *testing.T) {
	dir, container := exceptDir(t)
	backup := dir + "-backup"
	require.NoError(t, os.Mkdir(backup, 0700))
	inside := filepath.Join(backup, "xkey.luks")
	require.NoError(t, os.Rename(container, inside))

	require.ErrorIs(t, BackupDirExcept(dir, backup, inside), ErrContainerInBackup)
	assert.FileExists(t, inside)
	assert.FileExists(t, filepath.Join(dir, "secret.txt"))
}

func TestBackupDirExcept_DirectoryLinkedElsewhereKeepsTheOldBackup(t *testing.T) {
	dir, container := exceptDir(t)
	inside := filepath.Join(dir, "xkey.luks")
	require.NoError(t, os.Rename(container, inside))
	link := filepath.Join(t.TempDir(), "home")
	require.NoError(t, os.Symlink(dir, link))
	old := filepath.Join(link+"-backup", "old.txt")
	require.NoError(t, os.Mkdir(link+"-backup", 0700))
	require.NoError(t, os.WriteFile(old, nil, 0600))

	err := BackupDirExcept(link, link+"-backup", inside)
	var left *DataLeftError
	require.ErrorAs(t, err, &left)
	assert.Equal(t, []string{link}, left.Paths)
	assert.FileExists(t, old)
	assert.FileExists(t, inside)
	assert.FileExists(t, filepath.Join(dir, "secret.txt"))
}

// obeyFileModes makes the kernel apply file modes to the rest of the test, as
// root too: it gives up the capability that overrides them. That holds for one
// thread, which the test keeps, and which ends with it.
func obeyFileModes(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData // the header version has two parts
	require.NoError(t, unix.Capget(&header, &sets[0]))
	sets[0].Effective &^= 1 << unix.CAP_DAC_OVERRIDE
	require.NoError(t, unix.Capset(&header, &sets[0]))
}

func TestRemoveDirExcept_NamesEachPathLeft(t *testing.T) {
	obeyFileModes(t)
	dir, container := exceptDir(t)
	var want []string
	for _, name := range []string{"a", "b"} {
		sub := filepath.Join(dir, name)
		require.NoError(t, os.Mkdir(sub, 0700))
		want = append(want, filepath.Join(sub, "key"))
		require.NoError(t, os.WriteFile(want[len(want)-1], nil, 0600))
		require.NoError(t, os.Chmod(sub, 0500))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(sub, 0700)) })
	}

	err := RemoveDirExcept(dir, container)
	var left *DataLeftError
	require.ErrorAs(t, err, &left)
	assert.Equal(t, want, left.Paths)
	require.ErrorIs(t, err, os.ErrPermission)
	for _, path := range want {
		require.ErrorContains(t, err, path)
	}
	assert.NoFileExists(t, filepath.Join(dir, "secret.txt"))
	assert.FileExists(t, container)
}

// ---------------------------------------------------------------------------
// copyFile / copyDir
// ---------------------------------------------------------------------------

func TestCopyFile(t *testing.T) {
	srcDir, err := os.MkdirTemp("", "copy_src")
	require.NoError(t, err)
	defer os.RemoveAll(srcDir)

	dstDir, err := os.MkdirTemp("", "copy_dst")
	require.NoError(t, err)
	defer os.RemoveAll(dstDir)

	srcFile := filepath.Join(srcDir, "testfile.txt")
	dstFile := filepath.Join(dstDir, "testfile.txt")
	content := "test content for copy"

	require.NoError(t, os.WriteFile(srcFile, []byte(content), 0644))
	require.NoError(t, copyFile(srcFile, dstFile))

	data, err := os.ReadFile(dstFile)
	require.NoError(t, err)
	assert.Equal(t, content, string(data))
}

func TestCopyFile_NonExistentSource(t *testing.T) {
	err := copyFile("/nonexistent/source.txt", "/tmp/dest.txt")
	assert.Error(t, err)
}

func TestCopyDir(t *testing.T) {
	srcDir, err := os.MkdirTemp("", "copydir_src")
	require.NoError(t, err)
	defer os.RemoveAll(srcDir)

	dstDir, err := os.MkdirTemp("", "copydir_dst")
	require.NoError(t, err)
	defer os.RemoveAll(dstDir)

	subDir := filepath.Join(srcDir, "subdir")
	require.NoError(t, os.MkdirAll(subDir, 0755))

	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "file1.txt"), []byte("content1"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(subDir, "file2.txt"), []byte("content2"), 0644))

	require.NoError(t, copyDir(srcDir, dstDir, nil))

	data1, err := os.ReadFile(filepath.Join(dstDir, "file1.txt"))
	require.NoError(t, err)
	assert.Equal(t, "content1", string(data1))

	data2, err := os.ReadFile(filepath.Join(dstDir, "subdir", "file2.txt"))
	require.NoError(t, err)
	assert.Equal(t, "content2", string(data2))
}

func TestCopyDir_NonExistentSource(t *testing.T) {
	err := copyDir("/nonexistent/source", "/tmp/dest", nil)
	assert.Error(t, err)
}

// ---------------------------------------------------------------------------
// Privilege / chown
// ---------------------------------------------------------------------------

func TestChownToCallingUser_NonRoot(t *testing.T) {
	origGeteuid := geteuid
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { geteuid = origGeteuid })

	tmpDir := t.TempDir()
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")

	ChownToCallingUser(tmpDir)

	info, err := os.Stat(tmpDir)
	require.NoError(t, err)
	assert.NotNil(t, info)

	testFile := filepath.Join(tmpDir, "probe")
	assert.NoError(t, os.WriteFile(testFile, []byte("ok"), 0600))
}

func TestChownToCallingUser_RootWithoutSudoEnv(t *testing.T) {
	origGeteuid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = origGeteuid })

	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	t.Setenv("PKEXEC_UID", "")

	tmpDir := t.TempDir()
	before, err := os.Stat(tmpDir)
	require.NoError(t, err)

	ChownToCallingUser(tmpDir)

	after, err := os.Stat(tmpDir)
	require.NoError(t, err)
	assert.Equal(t, before.Mode(), after.Mode(),
		"directory must be left untouched when the calling user is unresolvable")
}

func TestResolveCallingUser(t *testing.T) {
	clearEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("SUDO_UID", "")
		t.Setenv("SUDO_GID", "")
		t.Setenv("PKEXEC_UID", "")
	}

	t.Run("no elevation env vars set", func(t *testing.T) {
		clearEnv(t)
		uid, gid, ok := resolveCallingUser()
		assert.False(t, ok)
		assert.Equal(t, 0, uid)
		assert.Equal(t, 0, gid)
	})

	t.Run("invalid SUDO_UID", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("SUDO_UID", "not-a-number")
		t.Setenv("SUDO_GID", "1000")
		uid, gid, ok := resolveCallingUser()
		assert.False(t, ok)
		assert.Equal(t, 0, uid)
		assert.Equal(t, 0, gid)
	})

	t.Run("valid SUDO_UID with invalid SUDO_GID falls back to passwd lookup", func(t *testing.T) {
		clearEnv(t)
		currentUser, err := user.Current()
		require.NoError(t, err)
		t.Setenv("SUDO_UID", currentUser.Uid)
		t.Setenv("SUDO_GID", "not-a-number")

		uid, gid, ok := resolveCallingUser()
		expectedUID, err := strconv.Atoi(currentUser.Uid)
		require.NoError(t, err)
		expectedGID, err := strconv.Atoi(currentUser.Gid)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, expectedUID, uid)
		assert.Equal(t, expectedGID, gid)
	})

	t.Run("valid SUDO_UID and SUDO_GID", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("SUDO_UID", "1000")
		t.Setenv("SUDO_GID", "1000")
		uid, gid, ok := resolveCallingUser()
		assert.True(t, ok)
		assert.Equal(t, 1000, uid)
		assert.Equal(t, 1000, gid)
	})

	t.Run("invalid PKEXEC_UID", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("PKEXEC_UID", "garbage")
		uid, gid, ok := resolveCallingUser()
		assert.False(t, ok)
		assert.Equal(t, 0, uid)
		assert.Equal(t, 0, gid)
	})

	t.Run("valid PKEXEC_UID resolves GID from passwd", func(t *testing.T) {
		clearEnv(t)
		currentUser, err := user.Current()
		require.NoError(t, err)
		t.Setenv("PKEXEC_UID", currentUser.Uid)

		uid, gid, ok := resolveCallingUser()
		expectedUID, err := strconv.Atoi(currentUser.Uid)
		require.NoError(t, err)
		expectedGID, err := strconv.Atoi(currentUser.Gid)
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, expectedUID, uid)
		assert.Equal(t, expectedGID, gid)
	})

	t.Run("PKEXEC_UID with nonexistent user", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("PKEXEC_UID", "99999")
		_, _, _ = resolveCallingUser() // must not panic
	})

	t.Run("SUDO_UID takes precedence over PKEXEC_UID", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("SUDO_UID", "1001")
		t.Setenv("SUDO_GID", "1001")
		t.Setenv("PKEXEC_UID", "2002")
		uid, gid, ok := resolveCallingUser()
		assert.True(t, ok)
		assert.Equal(t, 1001, uid)
		assert.Equal(t, 1001, gid)
	})

	t.Run("empty string values treated as unset", func(t *testing.T) {
		clearEnv(t)
		uid, gid, ok := resolveCallingUser()
		assert.False(t, ok)
		assert.Equal(t, 0, uid)
		assert.Equal(t, 0, gid)
	})

	t.Run("zero UID is valid", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("SUDO_UID", "0")
		t.Setenv("SUDO_GID", "0")
		uid, gid, ok := resolveCallingUser()
		assert.True(t, ok)
		assert.Equal(t, 0, uid)
		assert.Equal(t, 0, gid)
	})
}

func TestLookupGIDForUID(t *testing.T) {
	t.Run("valid current user", func(t *testing.T) {
		currentUser, err := user.Current()
		require.NoError(t, err)
		gid, err := lookupGIDForUID(currentUser.Uid)
		require.NoError(t, err)
		expectedGID, err := strconv.Atoi(currentUser.Gid)
		require.NoError(t, err)
		assert.Equal(t, expectedGID, gid)
	})

	t.Run("root user", func(t *testing.T) {
		gid, err := lookupGIDForUID("0")
		require.NoError(t, err)
		assert.Equal(t, 0, gid)
	})

	t.Run("nonexistent UID", func(t *testing.T) {
		_, err := lookupGIDForUID("4294967294")
		assert.Error(t, err)
	})

	t.Run("invalid UID string", func(t *testing.T) {
		_, err := lookupGIDForUID("not-a-uid")
		assert.Error(t, err)
	})
}

// TestChownToCallingUser_InvalidPath verifies graceful handling when chown
// targets a nonexistent path while running as root.
func TestChownToCallingUser_InvalidPath(t *testing.T) {
	origGeteuid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = origGeteuid })

	t.Setenv("SUDO_UID", "0")
	t.Setenv("SUDO_GID", "0")

	// Must not panic despite the path not existing.
	ChownToCallingUser(filepath.Join("/nonexistent/path", "probe"))
}

// TestChownTreeToCallingUser_LchownFailureIsLogged verifies that a chown
// failure on an individual entry (target uid the unprivileged test process
// cannot assign) is logged and the walk continues rather than panicking.
func TestChownTreeToCallingUser_LchownFailureIsLogged(t *testing.T) {
	origGeteuid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = origGeteuid })

	// UID 1 (daemon) is never the uid of the unprivileged test process, so
	// os.Lchown to it fails with EPERM without any real elevation.
	t.Setenv("SUDO_UID", "1")
	t.Setenv("SUDO_GID", "1")

	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "file.txt"), []byte("x"), 0600))

	chownTreeToCallingUser(root)

	data, err := os.ReadFile(filepath.Join(root, "file.txt"))
	require.NoError(t, err)
	assert.Equal(t, "x", string(data))
}

func TestChownTreeToCallingUser_RootChownsTree(t *testing.T) {
	origGeteuid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = origGeteuid })

	t.Setenv("SUDO_UID", "0")
	t.Setenv("SUDO_GID", "0")

	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	require.NoError(t, os.MkdirAll(sub, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "file.txt"), []byte("x"), 0600))

	chownTreeToCallingUser(root)

	data, err := os.ReadFile(filepath.Join(sub, "file.txt"))
	require.NoError(t, err)
	assert.Equal(t, "x", string(data))
}
