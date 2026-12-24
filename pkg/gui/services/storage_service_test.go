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
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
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
	lockErr   error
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
	v.mounted.Store(true)
	return v
}

func (v *importVolume) IsAvailable() bool { return true }

func (v *importVolume) Run(args []string, _ []byte) ([]byte, error) {
	v.runs = append(v.runs, args)
	if args[1] == "unseal" {
		err := errors.Join(os.Remove(v.dir), os.Rename(v.dir+".volume", v.dir))
		v.mounted.Store(err == nil)
		return nil, err
	}
	if v.lockErr != nil {
		return nil, v.lockErr
	}
	v.mounted.Store(false)
	return nil, errors.Join(os.Rename(v.dir, v.dir+".volume"), os.Mkdir(v.dir, 0700))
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
	v.requireImport(t, nil)
	requireStoppedAfterFirst(t, finish())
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
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Error("the lock waits for the import after the shutdown")
	}
	assert.Len(t, v.runs, 1)
	finish()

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

// TestImportGate_FailedLockWaitsForTheOther checks that a lock that failed does
// not open the gate while another lock is about to unmount the volume.
func TestImportGate_FailedLockWaitsForTheOther(t *testing.T) {
	var gate importGate
	usable := func() bool { return true }
	require.NoError(t, gate.beginLock(0))
	require.NoError(t, gate.beginLock(0))

	gate.endLock(true, usable)
	_, err := gate.begin(t.Context())
	require.ErrorIs(t, err, ErrStaticPWImportsLocked)
	gate.unlocked(usable)
	_, err = gate.begin(t.Context())
	require.ErrorIs(t, err, ErrStaticPWImportsLocked)

	gate.endLock(true, usable)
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
