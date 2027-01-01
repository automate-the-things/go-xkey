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
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/pwimport"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

func TestNewStorageService(t *testing.T) {
	svc := NewStorageService()
	assert.NotNil(t, svc)
	assert.NotNil(t, svc.log)
}

func TestStorageService_SetContext(t *testing.T) {
	svc := NewStorageService()
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

func TestStorageService_SetElevator(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)
	assert.NotNil(t, svc.elevator)
}

func TestStorageService_GetStatus(t *testing.T) {
	isolateHome(t)
	svc := NewStorageService()
	status, err := svc.GetStatus()
	require.NoError(t, err)
	require.NotNil(t, status)

	// Volume path should be populated from defaults.
	assert.NotEmpty(t, status.VolumePath)
	assert.NotEmpty(t, status.MountPoint)

	// No elevator set, so elevation should not be available.
	assert.False(t, status.ElevationAvailable)
}

func TestStorageService_GetStatus_FieldConsistency(t *testing.T) {
	svc := NewStorageService()
	status, err := svc.GetStatus()
	require.NoError(t, err)

	// When the volume does not exist, LUKS/mounted/open must be false.
	if !status.VolumeExists {
		assert.False(t, status.IsLUKS)
		assert.False(t, status.IsMounted)
		assert.False(t, status.IsOpen)
		assert.Zero(t, status.VolumeSizeBytes)
	}
}

func TestStorageService_GetStatus_ElevationAvailable(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)
	status, err := svc.GetStatus()
	require.NoError(t, err)
	assert.True(t, status.ElevationAvailable)
}

func TestStorageService_GetStatus_ElevationUnavailable(t *testing.T) {
	svc := NewStorageService()
	status, err := svc.GetStatus()
	require.NoError(t, err)
	assert.False(t, status.ElevationAvailable)
}

func TestStorageService_GetStatus_ElevatorSetButUnavailable(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: false}
	svc.SetElevator(mock)
	status, err := svc.GetStatus()
	require.NoError(t, err)
	assert.False(t, status.ElevationAvailable)
}

// --- RequireUnlocked gate tests ---

// TestStorageService_RequireUnlocked_NoVolume_ReturnsNil verifies that the
// gate is a no-op when no LUKS volume has been configured for this xkey
// home: the existing plain data directory must be unaffected.
func TestStorageService_RequireUnlocked_NoVolume_ReturnsNil(t *testing.T) {
	isolateHome(t)
	svc := NewStorageService()

	assert.NoError(t, svc.RequireUnlocked())
}

// TestStorageService_RequireUnlocked_LockedVolume_ReturnsErrLUKSVolumeLocked
// verifies that a configured-but-unmounted LUKS volume fails closed with the
// canonical xkms.ErrLUKSVolumeLocked sentinel rather than allowing the
// caller to proceed and write to the plain, unencrypted directory beneath
// the unmounted mount point.
func TestStorageService_RequireUnlocked_LockedVolume_ReturnsErrLUKSVolumeLocked(t *testing.T) {
	isolateHome(t)
	svc := NewStorageService()

	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vol.LUKSPath, []byte("fake luks container"), 0600))

	err = svc.RequireUnlocked()
	assert.ErrorIs(t, err, xkms.ErrLUKSVolumeLocked)
}

// TestStorageService_RequireUnlocked_Idempotent verifies repeated calls
// against a locked volume keep returning the same sentinel rather than
// caching a stale "unlocked" result from the first call.
func TestStorageService_RequireUnlocked_Idempotent(t *testing.T) {
	isolateHome(t)
	svc := NewStorageService()

	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vol.LUKSPath, []byte("fake luks container"), 0600))

	assert.ErrorIs(t, svc.RequireUnlocked(), xkms.ErrLUKSVolumeLocked)
	assert.ErrorIs(t, svc.RequireUnlocked(), xkms.ErrLUKSVolumeLocked)
}

// mountedVolume stands in for a volume that is mounted when a backend attaches
// to it.
type mountedVolume struct{ mountPoint string }

func (mountedVolume) Exists() bool               { return true }
func (mountedVolume) IsMounted() (bool, error)   { return true, nil }
func (mountedVolume) IsLUKS() bool               { return true }
func (mountedVolume) IsOpen() bool               { return true }
func (mountedVolume) Create(int64, string) error { return nil }
func (mountedVolume) Unlock(string) error        { return nil }
func (mountedVolume) Lock() error                { return nil }
func (v mountedVolume) GetMountPoint() string    { return v.mountPoint }

// A volume this process opened, and another one locked since, is locked, and
// can be unlocked again.
func TestStorageService_RequireUnlocked_LockedByAnotherProcess(t *testing.T) {
	isolateHome(t)
	svc := NewStorageService()
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vol.LUKSPath, []byte("fake luks container"), 0600))
	svc.luksBackend = xkms.NewLUKSStorageBackend(mountedVolume{mountPoint: t.TempDir()})
	require.NoError(t, svc.luksBackend.Attach())

	assert.ErrorIs(t, svc.RequireUnlocked(), xkms.ErrLUKSVolumeLocked)

	backend, err := svc.luksStorageBackend()
	require.NoError(t, err)
	assert.False(t, backend.IsUnlocked(), "the next unlock is not a second one")
}

// A volume that cannot be looked up is not a missing one.
func TestStorageService_RequireUnlocked_VolumeStateUnknown(t *testing.T) {
	isolateHome(t)
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(vol.LUKSPath+".missing", vol.LUKSPath))

	assert.ErrorIs(t, NewStorageService().RequireUnlocked(), luks.ErrVolumeLookupFailed)
	_, err = NewStorageService().GetStatus()
	assert.ErrorIs(t, err, luks.ErrVolumeLookupFailed, "the window is not told that there is no volume")
}

// No home means no volume, but only if every place of a home was looked at.
func TestStorageService_RequireUnlocked_HomeStates(t *testing.T) {
	setHome := func(t *testing.T) string {
		home := isolateHome(t)
		t.Setenv(xhome.EnvHome, "")
		old := systemHomeDir
		systemHomeDir = filepath.Join(home, "system")
		t.Cleanup(func() { systemHomeDir = old })
		return home
	}
	link := func(t *testing.T, target, path string) {
		require.NoError(t, os.Symlink(target, path))
	}
	requireLookupError := func(t *testing.T, path string) {
		var resolveErr *xhome.ResolveError
		require.ErrorAs(t, NewStorageService().RequireUnlocked(), &resolveErr)
		assert.Equal(t, path, resolveErr.Path)
	}

	t.Run("a file is where the home would be", func(t *testing.T) {
		home := setHome(t)
		require.NoError(t, os.WriteFile(filepath.Join(home, ".xkey"), nil, 0600))
		assert.NoError(t, NewStorageService().RequireUnlocked())
	})
	t.Run("the user's home is a file", func(t *testing.T) {
		setHome(t)
		t.Setenv("HOME", os.DevNull)
		assert.NoError(t, NewStorageService().RequireUnlocked())
	})
	t.Run("the user has no home", func(t *testing.T) {
		setHome(t)
		t.Setenv("HOME", "")
		assert.NoError(t, NewStorageService().RequireUnlocked())
	})
	t.Run("the link of the home goes in a circle", func(t *testing.T) {
		dir := filepath.Join(setHome(t), ".xkey")
		link(t, dir, dir)
		requireLookupError(t, dir)
	})
	t.Run("the link of the home has no target", func(t *testing.T) {
		home := setHome(t)
		dir := filepath.Join(home, ".xkey")
		link(t, filepath.Join(home, "missing"), dir)
		requireLookupError(t, dir)
	})
	t.Run("the user may not look into the home", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may look into every directory")
		}
		home := setHome(t)
		require.NoError(t, os.Chmod(home, 0))
		t.Cleanup(func() { _ = os.Chmod(home, 0700) }) // for the removal of the directory
		requireLookupError(t, filepath.Join(home, ".xkey"))
		assert.ErrorIs(t, NewStorageService().RequireUnlocked(), os.ErrPermission)
	})
	t.Run("the system home cannot be looked up", func(t *testing.T) {
		setHome(t)
		t.Setenv("HOME", "")
		link(t, systemHomeDir, systemHomeDir)
		requireLookupError(t, systemHomeDir)
	})
	t.Run("XKEY_HOME cannot be looked up", func(t *testing.T) {
		dir := filepath.Join(setHome(t), "loop")
		link(t, dir, dir)
		t.Setenv(xhome.EnvHome, dir)
		requireLookupError(t, dir)
	})
	t.Run("XKEY_HOME is relative to a missing directory", func(t *testing.T) {
		gone := filepath.Join(setHome(t), "gone")
		require.NoError(t, os.Mkdir(gone, 0700))
		t.Chdir(gone)
		require.NoError(t, os.Remove(gone))
		t.Setenv(xhome.EnvHome, "relative")
		requireLookupError(t, "relative")
	})
	t.Run("a home that is there but did not resolve", func(t *testing.T) {
		home := setHome(t)
		require.NoError(t, os.Mkdir(filepath.Join(home, ".xkey"), 0700))
		assert.ErrorIs(t, CheckHomeMissing(xhome.ErrHomeNotResolved), xhome.ErrHomeNotResolved)
	})
}

// --- CreateVolume validation tests ---

func TestStorageService_CreateVolume_InvalidSize_Zero(t *testing.T) {
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 0, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageInvalidSize))
}

func TestStorageService_CreateVolume_InvalidSize_Negative(t *testing.T) {
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: -5, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageInvalidSize))
}

func TestStorageService_CreateVolume_InvalidSize_TooLarge(t *testing.T) {
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 101, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageInvalidSize))
}

func TestStorageService_CreateVolume_WeakPassphrase(t *testing.T) {
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "short"})
	assert.True(t, errors.Is(err, ErrStorageWeakPassphrase))
}

func TestStorageService_CreateVolume_EmptyPassphrase(t *testing.T) {
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: ""})
	assert.True(t, errors.Is(err, ErrStorageWeakPassphrase))
}

func TestStorageService_CreateVolume_RequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_CreateVolume_BoundaryMin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	// SizeGB=1 is valid, so it should pass validation and hit the root check.
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_CreateVolume_BoundaryMax(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	// SizeGB=100 is valid, so it should pass validation and hit the root check.
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 100, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_CreateVolume_WithElevator(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	isolateHome(t)
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "strongpassphrase"})
	assert.NoError(t, err)

	// Check the subcommand args prefix.
	require.True(t, len(mock.lastArgs) >= 6, "expected at least 6 args, got %d", len(mock.lastArgs))
	assert.Equal(t, "luks2", mock.lastArgs[0])
	assert.Equal(t, "seal", mock.lastArgs[1])
	assert.Equal(t, "--size", mock.lastArgs[2])
	assert.Equal(t, "1G", mock.lastArgs[3])
	assert.Equal(t, "--skip-migrate", mock.lastArgs[4])
	assert.Equal(t, "--unseal", mock.lastArgs[5])
	// Verify explicit paths are passed to prevent sudo home dir issues.
	assert.Contains(t, mock.lastArgs, "--path")
	assert.Contains(t, mock.lastArgs, "--mount-point")

	assert.Equal(t, []byte("strongpassphrase\nstrongpassphrase\n"), mock.lastData)
}

func TestStorageService_CreateVolume_WithElevatorDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true, err: ErrElevationDenied}
	svc.SetElevator(mock)
	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "strongpassphrase"})
	assert.True(t, errors.Is(err, ErrElevationDenied))
}

// --- UnlockVolume validation tests ---

func TestStorageService_UnlockVolume_EmptyPassphrase(t *testing.T) {
	svc := NewStorageService()
	err := svc.UnlockVolume("")
	assert.True(t, errors.Is(err, ErrStorageWeakPassphrase))
}

func TestStorageService_UnlockVolume_ShortPassphrase(t *testing.T) {
	svc := NewStorageService()
	err := svc.UnlockVolume("1234567")
	assert.True(t, errors.Is(err, ErrStorageWeakPassphrase))
}

func TestStorageService_UnlockVolume_RequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	err := svc.UnlockVolume("validpassphrase")
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_UnlockVolume_WithElevator(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	isolateHome(t)
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.UnlockVolume("validpassphrase")
	assert.NoError(t, err)

	// Check the subcommand args prefix.
	require.True(t, len(mock.lastArgs) >= 2, "expected at least 2 args, got %d", len(mock.lastArgs))
	assert.Equal(t, "luks2", mock.lastArgs[0])
	assert.Equal(t, "unseal", mock.lastArgs[1])
	// Verify explicit paths are passed to prevent sudo home dir issues.
	assert.Contains(t, mock.lastArgs, "--path")
	assert.Contains(t, mock.lastArgs, "--mount-point")

	assert.Equal(t, []byte("validpassphrase\n"), mock.lastData)
}

// --- LockVolume validation tests ---

func TestStorageService_LockVolume_RequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	err := svc.LockVolume()
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_LockVolume_WithElevator(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	isolateHome(t)
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.LockVolume()
	assert.NoError(t, err)

	// Check the subcommand args prefix.
	require.True(t, len(mock.lastArgs) >= 2, "expected at least 2 args, got %d", len(mock.lastArgs))
	assert.Equal(t, "luks2", mock.lastArgs[0])
	assert.Equal(t, "lock", mock.lastArgs[1])
	// Verify explicit paths are passed to prevent sudo home dir issues.
	assert.Contains(t, mock.lastArgs, "--path")
	assert.Contains(t, mock.lastArgs, "--mount-point")
}

// --- Password imports and the lock of the volume ---

// importVolume is a storage service whose volume is a directory: a lock moves
// its files away and leaves the empty mount point, and an unlock moves them back.
// The account store of svc is a file in it; its password store is in memory, so
// that an import which goes on after a lock gets as far as its account.
type importVolume struct {
	storage   *StorageService
	svc       *StaticPasswordService
	passwords staticpw.Store
	dir       string
	mounted   atomic.Bool
	// other makes the directory look as one on another volume.
	other   atomic.Bool
	lockErr error
	// changed makes a failed migration fail after it removed the original.
	changed bool
	// afterCopy runs in a migration between the copy and the removal.
	afterCopy func()
	volumes   int // volumes made so far; each has a directory of its own
	mu        sync.Mutex
	runs      [][]string
}

func newImportVolume(t *testing.T) *importVolume {
	t.Helper()
	asUnprivileged(t)
	isolateHome(t)
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vol.LUKSPath, []byte("fake luks container"), 0600))

	v := &importVolume{dir: filepath.Join(t.TempDir(), "volume")}
	require.NoError(t, os.Mkdir(v.dir, 0700))
	v.svc, v.passwords = newTestStaticPWService(t)
	accounts, err := oath.OpenStores(nil, filepath.Join(v.dir, "oath.json"), []string{"software"}, "software")
	require.NoError(t, err)

	v.svc.SetAuditLogger(&spwRecordingAuditLogger{})
	SetImportAccountStore(v.svc, accounts)
	v.storage = NewStorageService()
	v.storage.SetElevator(v)
	EndImportsOnLock(v.storage, v.svc)
	v.storage.mounted = func() (bool, error) { return v.mounted.Load(), nil }
	v.storage.identity = func(*os.File) (string, error) {
		return fmt.Sprintf("other volume: %t", v.other.Load()), nil
	}
	v.mounted.Store(true)
	require.NoError(t, BindImportDir(v.storage, v.dir))
	return v
}

// newPlainImportDir is newImportVolume without a volume: the data directory is a
// plain one.
func newPlainImportDir(t *testing.T) *importVolume {
	t.Helper()
	v := newImportVolume(t)
	v.removeContainer(t)
	v.mounted.Store(false)
	require.NoError(t, BindImportDir(v.storage, v.dir))
	return v
}

func (v *importVolume) addContainer(t *testing.T) {
	t.Helper()
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vol.LUKSPath, []byte("fake luks container"), 0600))
}

func (v *importVolume) removeContainer(t *testing.T) {
	t.Helper()
	vol, err := luks.NewVolume()
	require.NoError(t, err)
	require.NoError(t, os.Remove(vol.LUKSPath))
}

func (v *importVolume) IsAvailable() bool { return true }

// commands returns how many commands ran.
func (v *importVolume) commands() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.runs)
}

func (v *importVolume) Run(args []string, _ []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.runs = append(v.runs, args)
	switch args[1] {
	case "seal":
		return nil, v.lockErr
	case "unseal":
		// The directory of a volume that comes back is not the same one.
		err := errors.Join(os.Remove(v.dir), os.CopyFS(v.dir, os.DirFS(v.volume())))
		v.mounted.Store(err == nil)
		return nil, err
	case "import-data":
		return nil, v.migrate(slices.Contains(args, "--backup"))
	}
	if v.lockErr != nil {
		return nil, v.lockErr
	}
	if v.busy() {
		return nil, errVolumeBusy
	}
	v.mounted.Store(false)
	v.volumes++
	return nil, errors.Join(os.Rename(v.dir, v.volume()), os.Mkdir(v.dir, 0700))
}

var errVolumeBusy = errors.New("umount: target is busy")

// volume returns where the files of the volume are while it is not mounted.
func (v *importVolume) volume() string { return fmt.Sprintf("%s.%d", v.dir, v.volumes) }

// busy reports whether this process has a file or a directory of the volume
// open, which is when the system refuses to unmount it.
func (v *importVolume) busy() bool {
	fds, _ := filepath.Glob("/proc/self/fd/*")
	return slices.ContainsFunc(fds, func(fd string) bool {
		target, err := os.Readlink(fd)
		return err == nil && (target == v.dir || strings.HasPrefix(target, v.dir+"/"))
	})
}

// migrate copies the plain directory into a new volume, moves or removes the
// original and mounts the volume in its place.
func (v *importVolume) migrate(backup bool) error {
	if v.lockErr != nil && !v.changed {
		return v.lockErr
	}
	v.volumes++
	if err := os.CopyFS(v.volume(), os.DirFS(v.dir)); err != nil {
		return err
	}
	if v.afterCopy != nil {
		v.afterCopy()
	}
	clean := func() error { return os.RemoveAll(v.dir) }
	if backup {
		clean = func() error { return os.Rename(v.dir, v.dir+"-backup") }
	}
	if err := errors.Join(clean(), os.Mkdir(v.dir, 0700), v.lockErr); err != nil {
		return err
	}
	v.mounted.Store(true)
	return errors.Join(os.Remove(v.dir), os.CopyFS(v.dir, os.DirFS(v.volume())))
}

// requireImport checks that a new import gives want.
func (v *importVolume) requireImport(t *testing.T, want error) {
	t.Helper()
	_, err := v.svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), SkipDuplicates: true})
	require.ErrorIs(t, err, want)
}

// TestStorageService_LockVolume_EndsARunningImport locks the volume while an
// import is between two entries. It goes on after the unmount, and nothing may
// appear at the mount point.
func TestStorageService_LockVolume_EndsARunningImport(t *testing.T) {
	v := newImportVolume(t)
	held := newHoldingLookupStore(v.passwords, 2)
	v.svc.SetStore(held)
	finish := startImport(t, v.svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
	<-held.held

	require.NoError(t, v.storage.LockVolume())
	close(held.release)
	result := finish()

	files, err := os.ReadDir(v.dir)
	require.NoError(t, err)
	assert.Empty(t, files, "the import wrote outside the volume")
	requireStoppedAfterFirst(t, result)
	v.requireImport(t, ErrStaticPWImportsLocked)

	require.NoError(t, v.storage.UnlockVolume("correct horse battery"))
	v.requireImport(t, nil)
}

// TestStorageService_LockVolume_StoppedImportStaysStopped unlocks the volume
// before the import that the lock ended goes on.
func TestStorageService_LockVolume_StoppedImportStaysStopped(t *testing.T) {
	v := newImportVolume(t)
	held := newHoldingLookupStore(v.passwords, 2)
	v.svc.SetStore(held)
	finish := startImport(t, v.svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
	<-held.held

	require.NoError(t, v.storage.LockVolume())
	require.NoError(t, v.storage.UnlockVolume("correct horse battery"))
	close(held.release)

	requireStoppedAfterFirst(t, finish())
}

func TestStorageService_LockVolume_WriteInProgressKeepsTheVolume(t *testing.T) {
	v := newImportVolume(t)
	v.storage.importWait = time.Millisecond
	_, finish := startHeldImport(t, v.svc)

	require.ErrorIs(t, v.storage.LockVolume(), ErrStorageImportWriting)

	assert.Empty(t, v.runs, "the volume was unmounted")
	// The gate is open again. A whole import waits for the held one, because
	// one change of the passwords runs at a time.
	run, err := v.svc.imports.begin(t.Context())
	require.NoError(t, err)
	run.end()
	requireStoppedAfterFirst(t, finish())
	v.requireImport(t, nil)
	require.NoError(t, v.storage.LockVolume())
}

func TestStorageService_LockVolume_AfterShutdownDoesNotWait(t *testing.T) {
	v := newImportVolume(t)
	v.storage.importWait = time.Hour
	_, finish := startHeldImport(t, v.svc)
	require.ErrorIs(t, ShutdownPasswordImports(v.svc, time.Millisecond), context.DeadlineExceeded)

	locked := make(chan error, 1)
	go func() { locked <- v.storage.LockVolume() }()
	select {
	case err := <-locked:
		require.ErrorIs(t, err, ErrStorageImportWriting)
	case <-time.After(10 * time.Second):
		t.Error("the lock waits for the import after the shutdown")
	}
	assert.Zero(t, v.commands(), "the volume was unmounted under a write")
	finish()
	require.NoError(t, v.storage.LockVolume())
	assert.Equal(t, 1, v.commands())

	require.NoError(t, v.storage.UnlockVolume("correct horse battery"))
	v.requireImport(t, ErrStaticPWImportsShutDown)
}

func TestStorageService_LockVolume_FailedLock(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*testing.T, *importVolume)
		want  error
	}{
		{"still mounted", func(*testing.T, *importVolume) {}, nil},
		{"not mounted", func(_ *testing.T, v *importVolume) { v.mounted.Store(false) }, ErrStaticPWImportsLocked},
		{"mount state unknown", func(_ *testing.T, v *importVolume) {
			v.storage.mounted = func() (bool, error) { return true, errors.New("no mount table") }
		}, ErrStaticPWImportsLocked},
		{"no volume", func(t *testing.T, v *importVolume) {
			vol, err := luks.NewVolume()
			require.NoError(t, err)
			require.NoError(t, os.Remove(vol.LUKSPath))
			v.storage.mounted = nil
			// Stores that were opened on a volume stay with it.
			require.NoError(t, BindImportDir(v.storage, v.dir))
		}, nil},
		{"no home", func(t *testing.T, v *importVolume) {
			t.Setenv("HOME", "")
			v.storage.mounted = nil
		}, ErrStaticPWImportsLocked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newImportVolume(t)
			v.lockErr = errors.New("target is busy")
			tt.setup(t, v)

			require.ErrorIs(t, v.storage.LockVolume(), v.lockErr)

			v.requireImport(t, tt.want)
		})
	}
}

func TestStorageService_UnlockVolume_FailedUnlockKeepsImportsOut(t *testing.T) {
	v := newImportVolume(t)
	require.NoError(t, v.storage.LockVolume())

	require.ErrorIs(t, v.storage.UnlockVolume("short"), ErrStorageWeakPassphrase)

	v.requireImport(t, ErrStaticPWImportsLocked)
}

func TestStorageService_UnlockVolume_NoHomeKeepsImportsOut(t *testing.T) {
	v := newImportVolume(t)
	require.NoError(t, v.storage.LockVolume())
	v.storage.mounted = nil
	t.Setenv("HOME", "")

	require.ErrorIs(t, v.storage.UnlockVolume("short"), ErrStorageWeakPassphrase)

	v.requireImport(t, ErrStaticPWImportsLocked)
}

func TestStorageService_WipeVolume_EndsImports(t *testing.T) {
	v := newImportVolume(t)

	require.NoError(t, v.storage.WipeVolume("nist"))

	v.requireImport(t, ErrStaticPWImportsLocked)
}

const importPassphrase = "correct horse battery"

// holdAccount starts an import whose first account is held after it was admitted
// and before its file is opened. The returned function lets it go on and gives
// its result.
func (v *importVolume) holdAccount(t *testing.T) func() *ImportResult {
	t.Helper()
	files, err := oath.OpenStores(nil, filepath.Join(v.dir, "oath.json"), []string{oath.DefaultBackendID}, oath.DefaultBackendID)
	require.NoError(t, err)
	accounts := &lateFileStore{CompositeStore: files, adding: make(chan struct{}), release: make(chan struct{})}
	SetImportAccountStore(v.svc, accounts)
	finish := startImport(t, v.svc, ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})
	<-accounts.adding
	return func() *ImportResult {
		close(accounts.release)
		return finish()
	}
}

// waitForLock returns when an operation closed the gate or ran its command.
func (v *importVolume) waitForLock(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		v.svc.imports.mu.Lock()
		locks := v.svc.imports.locks
		v.svc.imports.mu.Unlock()
		return locks > 0 || v.commands() > 0
	}, 10*time.Second, time.Millisecond)
}

// TestStorageService_MigrateToEncrypted_KeepsTheAccountOfARunningImport begins a
// migration while an import saves an account. The account must be in the volume.
func TestStorageService_MigrateToEncrypted_KeepsTheAccountOfARunningImport(t *testing.T) {
	for _, tt := range []struct {
		name   string
		backup bool
	}{{"with backup", true}, {"without backup", false}} {
		t.Run(tt.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			v.storage.importWait = time.Minute
			// A migration that does not wait copies first, and the account
			// is then saved to the original before that is removed.
			finish := sync.OnceValue(v.holdAccount(t))
			v.afterCopy = func() { finish() }

			migrated := make(chan error, 1)
			go func() { migrated <- v.storage.MigrateToEncrypted(1, importPassphrase, tt.backup) }()
			v.waitForLock(t)
			time.Sleep(20 * time.Millisecond)
			result := finish()
			require.NoError(t, <-migrated)

			require.Equal(t, 1, result.TOTPImported)
			accounts, err := oath.NewFileStore(filepath.Join(v.dir, "oath.json"))
			require.NoError(t, err)
			requireAccountCount(t, accounts, 1)

			// The stores of the app are still those of the original.
			v.requireImport(t, ErrStaticPWImportsLocked)
			v.lockErr = errors.New("target is not mounted")
			require.Error(t, v.storage.LockVolume())
			v.requireImport(t, ErrStaticPWImportsLocked)
			require.NoError(t, BindImportDir(v.storage, v.dir))
			v.requireImport(t, nil)
		})
	}
}

// TestStorageService_WriteInProgressStopsEachChange holds a write past the limit
// of each operation that changes the data directory, with and without root.
func TestStorageService_WriteInProgressStopsEachChange(t *testing.T) {
	for _, op := range []struct {
		name string
		run  func(*StorageService) error
	}{
		{"migrate", func(s *StorageService) error { return s.MigrateToEncrypted(1, importPassphrase, false) }},
		{"migrate with backup", func(s *StorageService) error { return s.MigrateToEncrypted(1, importPassphrase, true) }},
		{"create", func(s *StorageService) error {
			return s.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: importPassphrase})
		}},
		{"wipe", func(s *StorageService) error { return s.WipeVolume("nist") }},
	} {
		for _, uid := range []int{0, 1000} {
			t.Run(fmt.Sprintf("%s as %d", op.name, uid), func(t *testing.T) {
				v := newPlainImportDir(t)
				geteuid = func() int { return uid } // newImportVolume restores it
				v.storage.importWait = time.Millisecond
				finish := v.holdAccount(t)

				require.ErrorIs(t, op.run(v.storage), ErrStorageImportWriting)

				assert.Zero(t, v.commands())
				assert.Equal(t, 1, finish().TOTPImported)
				assert.FileExists(t, filepath.Join(v.dir, "oath.json"))
				v.requireImport(t, nil)
			})
		}
	}
}

func TestStorageService_MigrateToEncrypted_Failed(t *testing.T) {
	for _, tt := range []struct {
		name      string
		changed   bool
		container bool
		want      error
	}{
		{"original in place", false, false, nil},
		{"original in place beside a new volume", false, true, ErrStaticPWImportsLocked},
		{"original removed", true, true, ErrStaticPWImportsLocked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			if tt.container {
				v.addContainer(t)
			}
			v.lockErr, v.changed = errors.New("cannot unlock"), tt.changed
			// Without the volume only the directory tells that it is another one.
			v.afterCopy = func() { v.removeContainer(t) }

			require.ErrorIs(t, v.storage.MigrateToEncrypted(1, importPassphrase, false), v.lockErr)

			v.requireImport(t, tt.want)
			_ = v.storage.UnlockVolume("short")
			v.requireImport(t, tt.want)
		})
	}
}

func TestStorageService_CreateVolume_EndsTheStores(t *testing.T) {
	v := newPlainImportDir(t)

	require.NoError(t, v.storage.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: importPassphrase}))

	v.requireImport(t, ErrStaticPWImportsLocked)
}

// TestStorageService_WipeVolume_EndsTheStores locks, wipes and unlocks after a
// wipe. The app still holds the stores of the volume that is gone.
func TestStorageService_WipeVolume_EndsTheStores(t *testing.T) {
	v := newImportVolume(t)
	require.NoError(t, v.storage.WipeVolume("nist"))
	v.removeContainer(t)

	v.lockErr = errors.New("no such volume")
	require.ErrorIs(t, v.storage.LockVolume(), v.lockErr)
	v.requireImport(t, ErrStaticPWImportsLocked)
	require.ErrorIs(t, v.storage.WipeVolume("nist"), v.lockErr)
	v.requireImport(t, ErrStaticPWImportsLocked)

	// Another volume does not bring the stores back.
	require.NoError(t, v.storage.UnlockVolume(importPassphrase))
	v.requireImport(t, ErrStaticPWImportsLocked)

	require.NoError(t, BindImportDir(v.storage, v.dir))
	v.requireImport(t, nil)
}

// lateWritingStore holds a password after it was admitted and then writes it to
// a file.
type lateWritingStore struct {
	staticpw.Store
	path    string
	adding  chan struct{}
	release chan struct{}
}

func (s *lateWritingStore) Add(pw *staticpw.StaticPassword) error {
	close(s.adding)
	<-s.release
	return errors.Join(os.WriteFile(s.path, []byte(pw.Name), 0600), s.Store.Add(pw))
}

// TestStorageService_LateWriterEndsOnTheVolume holds a password after it was
// admitted and before its file is opened, until the shutdown has given up on it.
// Neither the app nor another process can unmount the volume before it has ended.
func TestStorageService_LateWriterEndsOnTheVolume(t *testing.T) {
	v := newImportVolume(t)
	late := &lateWritingStore{
		Store: v.passwords, path: filepath.Join(v.dir, "password"),
		adding: make(chan struct{}), release: make(chan struct{}),
	}
	v.svc.SetStore(late)
	finish := startImport(t, v.svc, ImportParams{FilePath: writeAccountImportFile(t)})
	<-late.adding
	require.ErrorIs(t, ShutdownPasswordImports(v.svc, time.Millisecond), context.DeadlineExceeded)

	lockErr := v.storage.LockVolume()
	_, otherErr := v.Run([]string{"luks2", "lock"}, nil)
	close(late.release)
	result := finish()

	require.ErrorIs(t, lockErr, ErrStorageImportWriting)
	require.ErrorIs(t, otherErr, errVolumeBusy)
	assert.Equal(t, 1, result.Imported)
	require.NoError(t, v.storage.LockVolume())
	assert.FileExists(t, filepath.Join(v.volume(), "password"))
	files, err := os.ReadDir(v.dir)
	require.NoError(t, err)
	assert.Empty(t, files, "the import wrote outside the volume")
}

// TestStorageService_LockVolume_WaitsUntilTheShutdownHasWaited locks the volume
// after the shutdown began and before it waited for the writes.
func TestStorageService_LockVolume_WaitsUntilTheShutdownHasWaited(t *testing.T) {
	v := newImportVolume(t)
	v.storage.importWait = time.Minute
	finish := v.holdAccount(t)
	StopPasswordImports(v.svc)

	locked := make(chan error, 1)
	go func() { locked <- v.storage.LockVolume() }()
	v.waitForLock(t)
	select {
	case err := <-locked:
		t.Errorf("the lock did not wait for the write: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	result := finish()

	assert.Equal(t, 1, result.TOTPImported)
	require.NoError(t, <-locked)
	assert.FileExists(t, filepath.Join(v.volume(), "oath.json"))
	assert.NoFileExists(t, filepath.Join(v.dir, "oath.json"))
}

// TestStorageService_LockByAnotherProcess unmounts the volume without the gate.
func TestStorageService_LockByAnotherProcess(t *testing.T) {
	lock := func(t *testing.T, v *importVolume) {
		t.Helper()
		_, err := v.Run([]string{"luks2", "lock"}, nil)
		require.NoError(t, err)
	}
	requireEmpty := func(t *testing.T, v *importVolume) {
		t.Helper()
		files, err := os.ReadDir(v.dir)
		require.NoError(t, err)
		assert.Empty(t, files, "the import wrote outside the volume")
	}
	t.Run("before a password", func(t *testing.T) {
		v := newImportVolume(t)
		held := newHoldingLookupStore(v.passwords, 2)
		v.svc.SetStore(held)
		finish := startImport(t, v.svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
		<-held.held

		lock(t, v)
		close(held.release)

		requireStoppedAfterFirst(t, finish())
		requireEmpty(t, v)
	})
	t.Run("between a password and its account", func(t *testing.T) {
		v := newImportVolume(t)
		run, err := v.svc.imports.begin(t.Context())
		require.NoError(t, err)
		defer run.end()
		passwords := &gatedPasswordStore{Store: v.passwords, run: run}
		accounts := &gatedAccountStore{run: run, accounts: &auditedAccountStore{
			accounts: *v.svc.importAccounts.Load(), auditLog: &v.svc.auditLog,
		}}
		require.NoError(t, passwords.Add(&staticpw.StaticPassword{ID: "Mail", Name: "Mail", Password: "pass-1"}))

		lock(t, v)
		cred, err := oath.ParseURI("otpauth://totp/Mail?secret=" + base32.StdEncoding.EncodeToString([]byte("12345678901234567890")))
		require.NoError(t, err)

		require.ErrorIs(t, accounts.Add(cred), oath.ErrStoreClosed)
		requireEmpty(t, v)
		require.ErrorIs(t, passwords.Update(&staticpw.StaticPassword{ID: "Mail", Name: "Mail"}), pwimport.ErrImportStopped)
	})
	t.Run("before an import", func(t *testing.T) {
		v := newImportVolume(t)
		lock(t, v)
		v.requireImport(t, ErrStaticPWImportsLocked)
		require.ErrorIs(t, v.storage.UnlockVolume("short"), ErrStorageWeakPassphrase)
		v.requireImport(t, ErrStaticPWImportsLocked)

		require.NoError(t, v.storage.UnlockVolume(importPassphrase))

		v.requireImport(t, nil)
	})
}

// TestStorageService_UnlockVolume_AnotherVolume mounts another volume at the path
// of the first. The stores of the app hold the accounts of the first one.
func TestStorageService_UnlockVolume_AnotherVolume(t *testing.T) {
	for _, tt := range []struct {
		name       string
		passphrase string
		want       error
	}{
		{"by the unlock", importPassphrase, nil},
		{"by another process, and the unlock fails", "short", ErrStorageWeakPassphrase},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newImportVolume(t)
			require.NoError(t, v.storage.LockVolume())
			v.other.Store(true)
			if tt.want != nil {
				_, err := v.Run([]string{"luks2", "unseal"}, nil)
				require.NoError(t, err)
			}

			require.ErrorIs(t, v.storage.UnlockVolume(tt.passphrase), tt.want)
			v.requireImport(t, ErrStaticPWImportsLocked)

			// Stores opened on it can be used, and so can the first ones when
			// their volume is back.
			require.NoError(t, v.storage.LockVolume())
			v.other.Store(false)
			require.NoError(t, v.storage.UnlockVolume(importPassphrase))
			v.requireImport(t, nil)
		})
	}
	t.Run("without a lock by the app", func(t *testing.T) {
		v := newImportVolume(t)
		v.other.Store(true)
		v.requireImport(t, ErrStaticPWImportsLocked)
		require.NoError(t, BindImportDir(v.storage, v.dir))
		v.requireImport(t, nil)
	})
}

// TestStorageService_NewVolumeEndsImportsInThePlainDirectory makes a locked
// volume as another process does while the app uses a plain directory.
func TestStorageService_NewVolumeEndsImportsInThePlainDirectory(t *testing.T) {
	t.Run("before an import", func(t *testing.T) {
		v := newPlainImportDir(t)
		v.addContainer(t)
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("before an account", func(t *testing.T) {
		v := newPlainImportDir(t)
		held := newHoldingLookupStore(v.passwords, 2)
		v.svc.SetStore(held)
		finish := startImport(t, v.svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
		<-held.held
		v.addContainer(t)
		close(held.release)

		requireStoppedAfterFirst(t, finish())
	})
}

// TestStorageService_ImportAndACopyByAnotherProcess runs what `xkey luks2
// import-data --cleanup` does with the directory beside an import.
func TestStorageService_ImportAndACopyByAnotherProcess(t *testing.T) {
	mountPoint := func(t *testing.T, _ *importVolume) string {
		t.Helper()
		vol, err := luks.NewVolume()
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(vol.MountPoint, 0700))
		return vol.MountPoint
	}
	for name, source := range map[string]func(*testing.T, *importVolume) string{
		"of the data directory": func(_ *testing.T, v *importVolume) string { return v.dir },
		"of the mount point":    mountPoint,
	} {
		t.Run(name+" before the account", func(t *testing.T) {
			v := newPlainImportDir(t)
			held := newHoldingLookupStore(v.passwords, 2)
			v.svc.SetStore(held)
			finish := startImport(t, v.svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
			<-held.held
			before, err := os.ReadFile(filepath.Join(v.dir, "oath.json"))
			require.NoError(t, err)
			copying, err := datadir.Exclusive(source(t, v))
			require.NoError(t, err)
			close(held.release)

			requireStoppedAfterFirst(t, finish())
			after, err := os.ReadFile(filepath.Join(v.dir, "oath.json"))
			require.NoError(t, err)
			assert.Equal(t, before, after, "an account was saved after the copy")

			require.NoError(t, copying.Close())
			v.requireImport(t, nil)
		})
		t.Run(name+" during the account", func(t *testing.T) {
			v := newPlainImportDir(t)
			dir := source(t, v)
			finish := v.holdAccount(t)
			copied := make(chan error, 1)
			go func() {
				copying, err := datadir.Exclusive(dir)
				if err == nil {
					_, err = os.Stat(filepath.Join(v.dir, "oath.json"))
					err = errors.Join(err, copying.Close())
				}
				copied <- err
			}()
			select {
			case err := <-copied:
				t.Error("the copy did not wait for the account")
				copied <- err
			case <-time.After(20 * time.Millisecond):
			}

			assert.Equal(t, 1, finish().TOTPImported)
			require.NoError(t, <-copied, "the copy has no account")
		})
	}
	t.Run("mount point cannot be locked", func(t *testing.T) {
		v := newImportVolume(t)
		path := mountPoint(t, v)
		require.NoError(t, errors.Join(os.Rename(path, path+".old"), os.Symlink(path, path)))
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
}

func TestBindImportDir_OneLookAtTheVolume(t *testing.T) {
	t.Run("unknown mount state", func(t *testing.T) {
		v := newImportVolume(t)
		cause := errors.New("no mount table")
		v.storage.mounted = func() (bool, error) { return true, cause }
		require.ErrorIs(t, BindImportDir(v.storage, v.dir), cause)
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("unknown volume", func(t *testing.T) {
		v := newImportVolume(t)
		cause := errors.New("no such filesystem")
		v.storage.identity = func(*os.File) (string, error) { return "", cause }
		require.ErrorIs(t, BindImportDir(v.storage, v.dir), cause)
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("asked once", func(t *testing.T) {
		v := newImportVolume(t)
		asked := 0
		v.storage.mounted = func() (bool, error) {
			asked++
			return asked == 1, nil
		}
		require.NoError(t, BindImportDir(v.storage, v.dir))
		assert.Equal(t, 1, asked)
		assert.False(t, v.busy(), "a mounted volume is kept busy")
	})
	t.Run("the system tells the volume", func(t *testing.T) {
		v := newImportVolume(t)
		v.storage.identity = nil
		require.NoError(t, BindImportDir(v.storage, v.dir))
		v.requireImport(t, nil)
		require.NoError(t, errors.Join(os.RemoveAll(v.dir+".old"), os.Rename(v.dir, v.dir+".old"), os.Mkdir(v.dir, 0700)))
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
}

// TestStorageService_WipeVolume_InvalidStandardKeepsImports refuses a wipe while
// an import runs, which must go on.
func TestStorageService_WipeVolume_InvalidStandardKeepsImports(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		t.Run(fmt.Sprint(uid), func(t *testing.T) {
			v := newImportVolume(t)
			geteuid = func() int { return uid } // newImportVolume restores it
			run, err := v.svc.imports.begin(t.Context())
			require.NoError(t, err)
			defer run.end()

			require.ErrorIs(t, v.storage.WipeVolume("bogus"), ErrStorageInvalidStandard)

			assert.NoError(t, run.ctx.Err(), "the import was stopped")
			v.requireImport(t, nil)
		})
	}
}

// TestStorageService_RefusedCheckKeepsImports refuses a new volume while an
// import runs, which must go on.
func TestStorageService_RefusedCheckKeepsImports(t *testing.T) {
	for name, operation := range map[string]func(*StorageService) error{
		"create": func(s *StorageService) error {
			return s.CreateVolume(CreateVolumeParams{SizeGB: 1, Passphrase: "correct horse battery"})
		},
		"migrate": func(s *StorageService) error {
			return s.MigrateToEncrypted(1, "correct horse battery", false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := newImportVolume(t)
			refused := errors.New("the directory cannot be moved")
			v.storage.checks = []func() error{func() error { return refused }}
			run, err := v.svc.imports.begin(t.Context())
			require.NoError(t, err)
			defer run.end()

			require.ErrorIs(t, operation(v.storage), refused)

			assert.NoError(t, run.ctx.Err(), "the import was stopped")
			assert.Zero(t, v.commands())
			v.requireImport(t, nil)
		})
	}
}

// TestStorageService_UnlockVolume_ImportsAndHook lets imports run again before
// the hook, and also after an unlock that failed on a mounted volume, which does
// not run the hook.
func TestStorageService_UnlockVolume_ImportsAndHook(t *testing.T) {
	v := newImportVolume(t)
	hooks := 0
	SetPostUnlockHook(v.storage, func() {
		hooks++
		v.requireImport(t, nil)
	})

	require.NoError(t, v.storage.LockVolume())
	v.mounted.Store(true) // by another process
	v.requireImport(t, ErrStaticPWImportsLocked)
	require.ErrorIs(t, v.storage.UnlockVolume("short"), ErrStorageWeakPassphrase)
	assert.Zero(t, hooks, "the hook ran after a failed unlock")
	v.requireImport(t, nil)

	require.NoError(t, v.storage.LockVolume())
	require.NoError(t, v.storage.UnlockVolume("correct horse battery"))
	assert.Equal(t, 1, hooks)
}

func TestEndImportDir(t *testing.T) {
	t.Run("no gate", func(t *testing.T) {
		assert.NotPanics(t, func() {
			EndImportDir(NewStorageService())
			EndImportDir(nil)
		})
	})
	t.Run("until the next directory", func(t *testing.T) {
		v := newPlainImportDir(t)
		EndImportDir(v.storage)
		v.requireImport(t, ErrStaticPWImportsLocked)
		require.NoError(t, BindImportDir(v.storage, v.dir))
		v.requireImport(t, nil)
	})
}

func TestBindImportDir(t *testing.T) {
	t.Run("no gate", func(t *testing.T) {
		require.NoError(t, BindImportDir(NewStorageService(), t.TempDir()))
		require.NoError(t, BindImportDir(nil, t.TempDir()))
	})
	t.Run("makes the directory", func(t *testing.T) {
		v := newPlainImportDir(t)
		require.NoError(t, BindImportDir(v.storage, filepath.Join(v.dir, "data")))
		v.requireImport(t, nil)
	})
	t.Run("no directory", func(t *testing.T) {
		v := newPlainImportDir(t)
		path := filepath.Join(v.dir, "file")
		require.NoError(t, os.WriteFile(path, nil, 0600))
		require.Error(t, BindImportDir(v.storage, path+"/data"))
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("volume not mounted", func(t *testing.T) {
		v := newImportVolume(t)
		v.mounted.Store(false)
		require.ErrorIs(t, BindImportDir(v.storage, v.dir), ErrStaticPWImportsLocked)
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("during a lock", func(t *testing.T) {
		v := newImportVolume(t)
		require.NoError(t, v.svc.imports.beginLock(0))
		require.NoError(t, BindImportDir(v.storage, v.dir))
		v.requireImport(t, ErrStaticPWImportsLocked)
		v.svc.imports.endLock(true)
		v.requireImport(t, nil)
	})
	t.Run("directory made anew", func(t *testing.T) {
		v := newPlainImportDir(t)
		require.NoError(t, errors.Join(os.RemoveAll(v.dir), os.Mkdir(v.dir, 0700)))
		v.requireImport(t, ErrStaticPWImportsLocked)
		require.NoError(t, os.Remove(v.dir))
		v.requireImport(t, ErrStaticPWImportsLocked)
	})
	t.Run("volume mounted meanwhile", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		require.NoError(t, os.Mkdir(dir, 0700))
		_, err := openImportHome(dir, func(*os.File) (homeState, error) {
			require.NoError(t, errors.Join(os.Rename(dir, dir+".below"), os.Mkdir(dir, 0700)))
			return homeState{usable: true, volume: "volume"}, nil
		})
		require.ErrorIs(t, err, ErrStaticPWImportsLocked)
	})
}

// TestImportGate_FailedLockWaitsForTheOther checks that a lock that failed does
// not open the gate while another lock is about to unmount the volume.
func TestImportGate_FailedLockWaitsForTheOther(t *testing.T) {
	var gate importGate
	require.NoError(t, gate.beginLock(0))
	require.NoError(t, gate.beginLock(0))

	gate.endLock(true)
	_, err := gate.begin(t.Context())
	require.ErrorIs(t, err, ErrStaticPWImportsLocked)
	gate.unlocked()
	_, err = gate.begin(t.Context())
	require.ErrorIs(t, err, ErrStaticPWImportsLocked)

	gate.endLock(true)
	run, err := gate.begin(t.Context())
	require.NoError(t, err)
	run.end()
}

// --- WipeVolume validation tests ---

func TestStorageService_WipeVolume_InvalidStandard_Empty(t *testing.T) {
	svc := NewStorageService()
	err := svc.WipeVolume("")
	assert.True(t, errors.Is(err, ErrStorageInvalidStandard))
}

func TestStorageService_WipeVolume_InvalidStandard_Unknown(t *testing.T) {
	svc := NewStorageService()
	err := svc.WipeVolume("gutmann")
	assert.True(t, errors.Is(err, ErrStorageInvalidStandard))
}

func TestStorageService_WipeVolume_RequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping root-requirement assertion")
		return
	}
	svc := NewStorageService()
	err := svc.WipeVolume("nist")
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_WipeVolume_ValidStandards_NotRejected(t *testing.T) {
	svc := NewStorageService()

	standards := []string{"nist", "dod3", "dod7"}
	for _, std := range standards {
		t.Run(std, func(t *testing.T) {
			err := svc.WipeVolume(std)
			// Valid standards should never return ErrStorageInvalidStandard.
			// They will fail with ErrStorageRequiresRoot or a LUKS error.
			assert.False(t, errors.Is(err, ErrStorageInvalidStandard),
				"standard %q should not be rejected as invalid", std)
		})
	}
}

func TestStorageService_WipeVolume_WithElevator(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	isolateHome(t)
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.WipeVolume("nist")
	assert.NoError(t, err)

	// Check the subcommand args prefix.
	require.True(t, len(mock.lastArgs) >= 5, "expected at least 5 args, got %d", len(mock.lastArgs))
	assert.Equal(t, "luks2", mock.lastArgs[0])
	assert.Equal(t, "wipe", mock.lastArgs[1])
	assert.Equal(t, "--standard", mock.lastArgs[2])
	assert.Equal(t, "nist", mock.lastArgs[3])
	assert.Equal(t, "--force", mock.lastArgs[4])
	// Verify explicit paths are passed to prevent sudo home dir issues.
	assert.Contains(t, mock.lastArgs, "--path")
	assert.Contains(t, mock.lastArgs, "--mount-point")
}

func TestStorageService_WipeVolume_WithElevator_InvalidStandard(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.WipeVolume("bogus")
	// Invalid standard should be caught before elevation.
	assert.True(t, errors.Is(err, ErrStorageInvalidStandard))
}

// --- Validation helper tests ---

func TestValidateVolumeSize(t *testing.T) {
	tests := []struct {
		name    string
		sizeGB  int
		wantErr error
	}{
		{name: "zero", sizeGB: 0, wantErr: ErrStorageInvalidSize},
		{name: "negative", sizeGB: -1, wantErr: ErrStorageInvalidSize},
		{name: "too_large", sizeGB: 101, wantErr: ErrStorageInvalidSize},
		{name: "min_valid", sizeGB: 1, wantErr: nil},
		{name: "max_valid", sizeGB: 100, wantErr: nil},
		{name: "mid_range", sizeGB: 50, wantErr: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateVolumeSize(tc.sizeGB)
			if tc.wantErr != nil {
				assert.True(t, errors.Is(err, tc.wantErr))
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidatePassphrase(t *testing.T) {
	tests := []struct {
		name       string
		passphrase string
		wantErr    error
	}{
		{name: "empty", passphrase: "", wantErr: ErrStorageWeakPassphrase},
		{name: "one_char", passphrase: "a", wantErr: ErrStorageWeakPassphrase},
		{name: "seven_chars", passphrase: "1234567", wantErr: ErrStorageWeakPassphrase},
		{name: "eight_chars", passphrase: "12345678", wantErr: nil},
		{name: "long_phrase", passphrase: "a very long secure passphrase", wantErr: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePassphrase(tc.passphrase)
			if tc.wantErr != nil {
				assert.True(t, errors.Is(err, tc.wantErr))
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// --- runElevatedCmd tests ---

func TestStorageService_RunElevatedCmd_NoElevator(t *testing.T) {
	svc := NewStorageService()
	err := svc.runElevatedCmd([]string{"luks2", "seal"}, nil)
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_RunElevatedCmd_ElevatorUnavailable(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: false}
	svc.SetElevator(mock)
	err := svc.runElevatedCmd([]string{"luks2", "seal"}, nil)
	assert.True(t, errors.Is(err, ErrStorageRequiresRoot))
}

func TestStorageService_RunElevatedCmd_Success(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true, output: []byte(`{"status":"ok"}`)}
	svc.SetElevator(mock)
	err := svc.runElevatedCmd([]string{"luks2", "seal", "--size", "1G"}, []byte("test1234\ntest1234\n"))
	assert.NoError(t, err)
	assert.Equal(t, []string{"luks2", "seal", "--size", "1G"}, mock.lastArgs)
}

func TestStorageService_RunElevatedCmd_ElevatorError(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true, err: ErrElevationFailed}
	svc.SetElevator(mock)
	err := svc.runElevatedCmd([]string{"luks2", "seal", "--size", "1G"}, []byte("test1234\ntest1234\n"))
	assert.True(t, errors.Is(err, ErrElevationFailed))
}

// --- luksPathArgs tests ---

func TestLuksPathArgs_ReturnsPathAndMountPoint(t *testing.T) {
	args := luksPathArgs()

	// luksPathArgs depends on the user's home directory being resolvable.
	// On CI or minimal environments it may return nil, which is valid.
	if args == nil {
		t.Log("luksPathArgs returned nil (home directory not resolvable); skipping assertion")
		return
	}

	require.Len(t, args, 4, "expected 4 args: --path <p> --mount-point <m>")
	assert.Equal(t, "--path", args[0])
	assert.NotEmpty(t, args[1], "LUKS path must not be empty")
	assert.Equal(t, "--mount-point", args[2])
	assert.NotEmpty(t, args[3], "mount point must not be empty")
}

// --- WipeVolume elevated path with all valid standards ---

func TestStorageService_WipeVolume_AllStandardsElevated(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}

	standards := []string{"nist", "dod3", "dod7"}
	for _, std := range standards {
		t.Run(std, func(t *testing.T) {
			svc := NewStorageService()
			mock := &mockElevator{available: true}
			svc.SetElevator(mock)

			err := svc.WipeVolume(std)
			assert.NoError(t, err)

			require.True(t, len(mock.lastArgs) >= 5)
			assert.Equal(t, "luks2", mock.lastArgs[0])
			assert.Equal(t, "wipe", mock.lastArgs[1])
			assert.Equal(t, "--standard", mock.lastArgs[2])
			assert.Equal(t, std, mock.lastArgs[3])
			assert.Equal(t, "--force", mock.lastArgs[4])
		})
	}
}

// --- UnlockVolume elevated error propagation ---

func TestStorageService_UnlockVolume_ElevatorError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true, err: ErrElevationFailed}
	svc.SetElevator(mock)

	err := svc.UnlockVolume("validpassphrase")
	assert.ErrorIs(t, err, ErrElevationFailed)
}

// The hook runs once, after an unlock that succeeded, and can set itself again.
func TestStorageService_UnlockVolume_Hook(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root unlocks without the elevated command")
	}
	isolateHome(t)
	svc := NewStorageService()
	mock := &mockElevator{available: true, err: ErrElevationFailed}
	svc.SetElevator(mock)
	runs := 0
	SetPostUnlockHook(svc, func() {
		runs++
		if runs == 1 {
			SetPostUnlockHook(svc, func() { runs++ })
		}
	})

	require.ErrorIs(t, svc.UnlockVolume("validpassphrase"), ErrElevationFailed)
	assert.Zero(t, runs)
	mock.err = nil
	for _, want := range []int{1, 2, 2} {
		require.NoError(t, svc.UnlockVolume("validpassphrase"))
		assert.Equal(t, want, runs)
	}
}

// --- LockVolume elevated error propagation ---

func TestStorageService_LockVolume_ElevatorError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true, err: ErrElevationDenied}
	svc.SetElevator(mock)

	err := svc.LockVolume()
	assert.ErrorIs(t, err, ErrElevationDenied)
}

// --- CreateVolume stdin format ---

func TestStorageService_CreateVolume_StdinFormat(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)

	err := svc.CreateVolume(CreateVolumeParams{SizeGB: 5, Passphrase: "mypassword"})
	assert.NoError(t, err)

	// CreateVolume sends the passphrase twice (for confirmation).
	assert.Equal(t, []byte("mypassword\nmypassword\n"), mock.lastData)
	assert.Equal(t, "5G", mock.lastArgs[3], "size arg must be formatted as <N>G")
}

// --- WipeVolume with nil stdin ---

func TestStorageService_WipeVolume_NoStdinData(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)

	err := svc.WipeVolume("dod7")
	assert.NoError(t, err)
	assert.Nil(t, mock.lastData, "wipe should not send stdin data")
}

// --- LockVolume with nil stdin ---

func TestStorageService_LockVolume_NoStdinData(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root; skipping elevation test")
		return
	}
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)

	err := svc.LockVolume()
	assert.NoError(t, err)
	assert.Nil(t, mock.lastData, "lock should not send stdin data")
}

// --- RunElevatedCmd passes nil stdin through ---

func TestStorageService_RunElevatedCmd_NilStdin(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)

	err := svc.runElevatedCmd([]string{"test"}, nil)
	assert.NoError(t, err)
	assert.Nil(t, mock.lastData)
}

// --- GetStatus is called multiple times consistently ---

func TestStorageService_GetStatus_Idempotent(t *testing.T) {
	svc := NewStorageService()
	mock := &mockElevator{available: true}
	svc.SetElevator(mock)

	status1, err1 := svc.GetStatus()
	require.NoError(t, err1)

	status2, err2 := svc.GetStatus()
	require.NoError(t, err2)

	assert.Equal(t, status1.VolumePath, status2.VolumePath)
	assert.Equal(t, status1.MountPoint, status2.MountPoint)
	assert.Equal(t, status1.ElevationAvailable, status2.ElevationAvailable)
}

// --- WipeStandards map coverage ---

func TestWipeStandards_AllMapped(t *testing.T) {
	expected := []string{"nist", "dod3", "dod7"}
	for _, name := range expected {
		_, ok := wipeStandards[name]
		assert.True(t, ok, "wipeStandards must contain %q", name)
	}
	assert.Len(t, wipeStandards, len(expected),
		"wipeStandards should not contain unexpected entries")
}

// --- Constants validation ---

func TestStorageConstants(t *testing.T) {
	assert.Equal(t, 8, minPassphraseLength)
	assert.Equal(t, 1, minVolumeSizeGB)
	assert.Equal(t, 100, maxVolumeSizeGB)
	assert.Equal(t, int64(1024*1024*1024), int64(bytesPerGB))
}
