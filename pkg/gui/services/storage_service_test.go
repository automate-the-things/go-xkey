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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/luks"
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
