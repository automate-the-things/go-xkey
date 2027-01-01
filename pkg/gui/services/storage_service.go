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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

const (
	// minPassphraseLength is the minimum allowed passphrase length.
	minPassphraseLength = 8

	// minVolumeSizeGB is the minimum allowed volume size in gigabytes.
	minVolumeSizeGB = 1

	// maxVolumeSizeGB is the maximum allowed volume size in gigabytes.
	maxVolumeSizeGB = 100

	// bytesPerGB converts gigabytes to bytes.
	bytesPerGB = 1024 * 1024 * 1024
)

// systemHomeDir is the system-wide home of pkg/xhome. Tests replace it.
var systemHomeDir = "/etc/xkey"

// ErrStorageImportWriting indicates a password import was still writing to the
// data directory, which therefore stays as it is and, on a volume, unlocked.
var ErrStorageImportWriting = errors.New("storage_service: nothing was locked or changed, a password import is still writing; try again")

// wipeStandards maps user-facing standard names to LUKS wipe constants.
var wipeStandards = map[string]luks.WipeStandard{
	"nist": luks.StandardNIST,
	"dod3": luks.StandardDoD3Pass,
	"dod7": luks.StandardDoD7Pass,
}

// StorageStatus describes the current state of the encrypted storage volume.
type StorageStatus struct {
	VolumeExists       bool   `json:"volume_exists"`
	IsLUKS             bool   `json:"is_luks"`
	IsMounted          bool   `json:"is_mounted"`
	IsOpen             bool   `json:"is_open"`
	VolumePath         string `json:"volume_path"`
	MountPoint         string `json:"mount_point"`
	VolumeSizeBytes    int64  `json:"volume_size_bytes,omitempty"`
	ElevationAvailable bool   `json:"elevation_available"`
}

// CreateVolumeParams holds parameters for creating a new encrypted volume.
type CreateVolumeParams struct {
	SizeGB     int    `json:"size_gb"`
	Passphrase string `json:"passphrase"`
}

// StorageService exposes LUKS encrypted volume operations to the frontend.
// It is bound to the Wails runtime so every exported method is callable
// from the Svelte frontend.
type StorageService struct {
	ctx      context.Context
	log      *slog.Logger
	elevator Elevator
	checks   []func() error // see NewStorageService

	// unlockHook runs once after the next successful UnlockVolume.
	hookMu     sync.Mutex
	unlockHook func()

	// luksMu guards luksBackend construction and access.
	luksMu sync.Mutex
	// luksBackend is the process-lifetime LUKSStorageBackend used by
	// CreateVolume, UnlockVolume, LockVolume, and RequireUnlocked. Its lock
	// state reflects only what this process itself has done — see
	// RequireUnlocked and Backend.Attach for how a second process's
	// mount (for example an elevated `xkey luks2 unseal` child process) is
	// reconciled.
	luksBackend *xkms.LUKSStorageBackend

	// imports is the gate of the password imports that write to the volume,
	// nil when there are none (see EndImportsOnLock).
	imports *importGate
	// importWait is how long a lock waits for a write of an import.
	importWait time.Duration
	// mounted reports whether the volume is mounted. Nil asks the system.
	mounted func() (bool, error)
	// identity names the volume a directory is on. Nil asks the system.
	identity func(dir *os.File) (string, error)
	// openVolume returns the volume a migration as root works on. Nil opens
	// the real one.
	openVolume func(luksPath, mountPoint string) migrationVolume
}

// migrationVolume is the *luks.Volume behaviour a migration as root needs.
type migrationVolume interface {
	Exists() bool
	Create(sizeBytes int64, passphrase string) error
	Unlock(passphrase string) error
	Lock() error
	CopyDataToVolume(sourceDir string) error
	IsMounted() (bool, error)
}

// Compile-time check that *luks.Volume satisfies migrationVolume.
var _ migrationVolume = (*luks.Volume)(nil)

// importLockTimeout caps how long a lock by hand waits for a password import to
// end a write.
const importLockTimeout = 3 * time.Second

// EndImportsOnLock makes storage end the password imports of passwords before it
// unmounts, replaces or removes the data directory, and lets new ones run after
// an unlock (see importGate). It is a function, not a method, so that the window
// does not bind it.
func EndImportsOnLock(storage *StorageService, passwords *StaticPasswordService) {
	storage.imports = &passwords.imports
	storage.importWait = importLockTimeout
}

// BindImportDir tells the import gate of storage that new stores are about to be
// opened in the directory dir, which it makes when there is none. Password
// imports write there and nowhere else. When it cannot be told whether dir is on
// the volume, they stay off and it returns the reason. It is a function, not a
// method, so that the window does not bind it.
func BindImportDir(storage *StorageService, dir string) error {
	if storage == nil || storage.imports == nil {
		return nil
	}
	mkErr := os.MkdirAll(dir, 0o700)
	return errors.Join(mkErr, storage.imports.bind(dir, storage.lookAtDataDir))
}

// EndImportDir turns the password imports of storage off until the next
// BindImportDir, for a data directory that was refused. It makes no directory.
// It is a function, not a method, so that the window does not bind it.
func EndImportDir(storage *StorageService) {
	if storage != nil && storage.imports != nil {
		storage.imports.endStores()
	}
}

// endImportsFor closes the import gate and runs unmount. When an import does not
// end its write in time, it returns ErrStorageImportWriting and unmount does not
// run. The gate opens again only when unmount did not happen or failed, and the
// data directory is still in its place and usable.
func (s *StorageService) endImportsFor(unmount func() error) error {
	if s.imports == nil {
		return unmount()
	}
	err := s.imports.beginLock(s.importWait)
	if err == nil {
		err = unmount()
	}
	s.imports.endLock(err != nil)
	return err
}

// endStoresFor does what endImportsFor does for an operation after which the
// stores of the app are not those of the data directory any more. Once it has
// succeeded, imports run only on new stores (see BindImportDir).
func (s *StorageService) endStoresFor(replace func() error) error {
	return s.endImportsFor(func() error {
		err := replace()
		if err == nil && s.imports != nil {
			s.imports.endStores()
		}
		return err
	})
}

// lookAtDataDir tells whether the data directory open as dir can be used and
// which volume it is on. It asks once whether the volume is mounted, and only
// when it is not, whether there is one: a mounted volume can hide its container.
func (s *StorageService) lookAtDataDir(dir *os.File) (homeState, error) {
	vol, err := luks.NewVolume()
	if err != nil {
		return homeState{}, err
	}
	mounted, identity := s.mounted, s.identity
	if mounted == nil {
		mounted = vol.IsMounted
	}
	if identity == nil {
		identity = datadir.Identity
	}
	state := homeState{mountPoint: vol.MountPoint}
	onVolume, err := mounted()
	if err != nil {
		return state, err
	}
	if onVolume {
		state.volume, err = identity(dir)
		state.usable = err == nil
		return state, err
	}
	locked, err := vol.Lookup()
	state.usable = err == nil && !locked
	return state, err
}

// NewStorageService creates a new StorageService. CreateVolume and
// MigrateToEncrypted first run each of the checks and change nothing when one
// fails: the application refuses there what it could not use afterwards.
func NewStorageService(checks ...func() error) *StorageService {
	return &StorageService{
		log:    slog.Default().With("component", "storage_service"),
		checks: checks,
	}
}

// runChecks returns the error of the first check that fails.
func (s *StorageService) runChecks() error {
	for _, check := range s.checks {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *StorageService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetElevator configures the privilege elevator used for operations
// that require root when the process is not running as root.
func (s *StorageService) SetElevator(e Elevator) {
	s.elevator = e
}

// luksStorageBackend returns the process-lifetime LUKSStorageBackend,
// constructing it against the default xhome-resolved volume on first use.
// The same instance is reused for the life of the service so its lock
// state accumulates across CreateVolume/UnlockVolume/LockVolume/
// RequireUnlocked calls within this process.
func (s *StorageService) luksStorageBackend() (*xkms.LUKSStorageBackend, error) {
	s.luksMu.Lock()
	defer s.luksMu.Unlock()

	if s.luksBackend != nil {
		return s.luksBackend, nil
	}

	vol, err := luks.NewVolume()
	if err != nil {
		return nil, err
	}
	s.luksBackend = xkms.NewLUKSStorageBackend(vol)
	return s.luksBackend, nil
}

// RequireUnlocked fails closed against a locked LUKS volume: it returns
// xkms.ErrLUKSVolumeLocked when a LUKS volume is configured for this xkey
// home but not currently mounted, so that data-directory initialization can
// refuse to open any store rather than silently writing to the plain,
// unencrypted directory beneath an unmounted mount point.
//
// It returns nil when no LUKS volume is configured for this home (the no-LUKS
// data directory is unaffected) and when the volume is mounted now. A volume
// whose state cannot be found out, or a home that cannot be looked up, is an
// error. It attaches this process's
// LUKSStorageBackend to a volume mounted by someone else — for example an
// elevated `xkey luks2 unseal` child process this StorageService itself
// spawned when not running as root, or a separate CLI invocation that
// shares the same on-disk container — via Backend.Attach, since in that case
// this process never called Unlock itself.
func (s *StorageService) RequireUnlocked() error {
	vol, err := luks.NewVolume()
	if err != nil {
		return CheckHomeMissing(err) // no home, so no volume
	}
	exists, err := vol.Lookup()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}

	// The mount is asked for each time: another process can have locked the
	// volume since this one opened it.
	mounted, err := vol.IsMounted()
	if err != nil {
		return &WrappedError{Msg: "storage_service: could not determine volume mount state", Err: err}
	}
	if !mounted {
		s.dropStaleBackend()
		return xkms.ErrLUKSVolumeLocked
	}
	backend, err := s.luksStorageBackend()
	if err != nil {
		return err
	}
	if backend.IsUnlocked() {
		return nil
	}
	return backend.Attach()
}

// CheckHomeMissing takes the error of a home that did not resolve. It returns
// nil if there is no directory at any place a home can be, and an error if one
// of them could not be looked up: that one can hold an encrypted volume.
func CheckHomeMissing(resolveErr error) error {
	var candidates []string
	if env := os.Getenv(xhome.EnvHome); env != "" {
		abs, err := xhome.SystemPath(env)
		if err != nil {
			return &xhome.ResolveError{Strategy: "lookup", Path: env, Err: errors.Join(resolveErr, err)}
		}
		candidates = append(candidates, abs)
	} else {
		if home, err := os.UserHomeDir(); err == nil {
			candidates = append(candidates, filepath.Join(home, ".xkey"))
		}
		candidates = append(candidates, systemHomeDir)
	}
	for _, dir := range candidates {
		if missing, err := directoryMissing(dir); err != nil || !missing {
			return &xhome.ResolveError{Strategy: "lookup", Path: dir, Err: errors.Join(resolveErr, err)}
		}
	}
	return nil
}

// directoryMissing reports whether there is no directory at path. A symlink
// without a target is an error: its target can be on a disk that is not there.
func directoryMissing(path string) (bool, error) {
	info, err := os.Stat(path)
	if err == nil {
		return !info.IsDir(), nil
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return true, nil // below a file, as with HOME=/dev/null
	}
	if errors.Is(err, os.ErrNotExist) {
		if _, linkErr := os.Lstat(path); errors.Is(linkErr, os.ErrNotExist) {
			return true, nil
		}
	}
	return false, err
}

// dropStaleBackend forgets a backend that still counts the volume as unlocked
// after it was locked elsewhere, so that the next unlock is not refused as a
// second one.
func (s *StorageService) dropStaleBackend() {
	s.luksMu.Lock()
	defer s.luksMu.Unlock()
	if s.luksBackend != nil && s.luksBackend.IsUnlocked() {
		s.luksBackend = nil
	}
}

// GetStatus returns the current state of the encrypted storage volume.
// This method does not require root and is safe to call from any context.
func (s *StorageService) GetStatus() (*StorageStatus, error) {
	elevationAvailable := s.elevator != nil && s.elevator.IsAvailable()

	vol, err := luks.NewVolume()
	if err != nil {
		return &StorageStatus{ElevationAvailable: elevationAvailable}, nil
	}

	status := &StorageStatus{
		VolumePath:         vol.LUKSPath,
		MountPoint:         vol.MountPoint,
		ElevationAvailable: elevationAvailable,
	}

	if status.VolumeExists, err = vol.Lookup(); err != nil {
		return nil, err
	}
	if status.VolumeExists {
		status.IsLUKS = vol.IsLUKS()
		mounted, mountErr := vol.IsMounted()
		if mountErr != nil {
			return nil, &WrappedError{Msg: "storage_service: could not determine volume mount state", Err: mountErr}
		}
		status.IsMounted = mounted
		status.IsOpen = vol.IsOpen()
		if info, statErr := os.Stat(vol.LUKSPath); statErr == nil {
			status.VolumeSizeBytes = info.Size()
		}
	}

	return status, nil
}

// CreateVolume creates a new LUKS encrypted volume with the given parameters.
// The volume is created and locked; use UnlockVolume to open it, or
// MigrateToEncrypted to import existing data. Password imports end first, as in
// LockVolume, and run again only on stores opened after it.
func (s *StorageService) CreateVolume(params CreateVolumeParams) error {
	if err := validateVolumeSize(params.SizeGB); err != nil {
		return err
	}
	if err := validatePassphrase(params.Passphrase); err != nil {
		return err
	}
	if err := s.runChecks(); err != nil {
		return err
	}
	return s.endStoresFor(func() error { return s.createVolume(params) })
}

// createVolume creates the volume and mounts it over the data directory.
func (s *StorageService) createVolume(params CreateVolumeParams) error {
	if geteuid() == 0 {
		backend, err := s.luksStorageBackend()
		if err != nil {
			return err
		}
		sizeBytes := int64(params.SizeGB) * bytesPerGB
		// Initialize creates the volume and auto-unlocks it so it's
		// immediately usable.
		return backend.Initialize(sizeBytes, params.Passphrase)
	}

	// Build: xkey luks2 seal --size <N>G --skip-migrate --unseal --path <path> --mount-point <mount>
	// stdin: passphrase\npassphrase\n
	sizeStr := fmt.Sprintf("%dG", params.SizeGB)
	args := []string{"luks2", "seal", "--size", sizeStr, "--skip-migrate", "--unseal"}
	args = append(args, luksPathArgs()...)
	stdinData := []byte(params.Passphrase + "\n" + params.Passphrase + "\n")
	return s.runElevatedCmd(args, stdinData)
}

// SetPostUnlockHook makes hook run once, after the next successful
// UnlockVolume of s and before that call returns. The hook may set itself
// again. It is no method of the service, so the frontend cannot call it.
func SetPostUnlockHook(s *StorageService, hook func()) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	s.unlockHook = hook
}

// UnlockVolume unlocks and mounts the encrypted volume with the given passphrase.
// Password imports can run again when the volume their stores were opened on is
// mounted, whatever the unlock returns; another volume does not let them.
// After a successful unlock it then runs the hook of SetPostUnlockHook. The hook
// reports its own errors: the volume is unlocked whatever comes of it.
func (s *StorageService) UnlockVolume(passphrase string) error {
	err := s.unlockVolume(passphrase)
	if s.imports != nil {
		s.imports.unlocked()
	}
	if err != nil {
		return err
	}
	s.hookMu.Lock()
	hook := s.unlockHook
	s.unlockHook = nil
	s.hookMu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

// unlockVolume unlocks and mounts the volume.
func (s *StorageService) unlockVolume(passphrase string) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}

	if geteuid() == 0 {
		backend, err := s.luksStorageBackend()
		if err != nil {
			return err
		}
		return backend.Unlock(passphrase)
	}

	// Build: xkey luks2 unseal --path <path> --mount-point <mount>
	// stdin: passphrase\n
	args := []string{"luks2", "unseal"}
	args = append(args, luksPathArgs()...)
	stdinData := []byte(passphrase + "\n")
	return s.runElevatedCmd(args, stdinData)
}

// LockVolume unmounts and locks the encrypted volume. It ends the password
// imports first; when one is still writing after a time limit, it returns
// ErrStorageImportWriting and the volume stays unlocked.
func (s *StorageService) LockVolume() error {
	return s.endImportsFor(s.lockVolume)
}

// lockVolume unmounts and locks the volume.
func (s *StorageService) lockVolume() error {
	if geteuid() == 0 {
		backend, err := s.luksStorageBackend()
		if err != nil {
			return err
		}
		return backend.Lock()
	}

	// Build: xkey luks2 lock --path <path> --mount-point <mount>
	args := []string{"luks2", "lock"}
	args = append(args, luksPathArgs()...)
	return s.runElevatedCmd(args, nil)
}

// MigrateToEncrypted creates a LUKS volume (if needed) and imports
// existing data from the default data directory into it. The volume is
// temporarily unlocked at a safe mount point (not ~/.xkey) so the
// operation works while the application is running. After import, the
// original plaintext data is cleaned up and the volume is unlocked at
// the real mount point for immediate use.
//
// When backupOriginal is true the original data is moved to <dir>-backup;
// otherwise it is removed. The container stays at its path in both cases.
//
// Password imports end before the copy, as in LockVolume, and run again only on
// stores opened after the migration, so that none saves to the original.
func (s *StorageService) MigrateToEncrypted(sizeGB int, passphrase string, backupOriginal bool) error {
	if err := validateVolumeSize(sizeGB); err != nil {
		return err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	if err := s.runChecks(); err != nil {
		return err
	}
	return s.endStoresFor(func() error { return s.migrateToEncrypted(sizeGB, passphrase, backupOriginal) })
}

// migrateToEncrypted creates the volume and moves the data directory into it.
func (s *StorageService) migrateToEncrypted(sizeGB int, passphrase string, backupOriginal bool) error {
	if geteuid() == 0 {
		return s.migrateToEncryptedDirect(sizeGB, passphrase, backupOriginal)
	}

	h, err := xhome.Resolve()
	if err != nil {
		return err
	}
	luksPath, dataDir := h.LUKSPath(), h.MountPoint()

	// If the volume doesn't exist, create it first with --skip-migrate
	vol := luks.NewVolumeWithPaths(luksPath, "")
	if !vol.Exists() {
		sizeStr := fmt.Sprintf("%dG", sizeGB)
		createArgs := []string{"luks2", "seal", "--size", sizeStr, "--skip-migrate"}
		createArgs = append(createArgs, luksPathArgs()...)
		stdinData := []byte(passphrase + "\n" + passphrase + "\n")
		if err := s.runElevatedCmd(createArgs, stdinData); err != nil {
			return err
		}
	}

	// Import data, clean up original, and unlock at the real mount point,
	// all in a single elevated command. This prevents the running GUI from
	// recreating data in the brief window between cleanup and mount.
	// Build: xkey luks2 import-data --path <luksPath> --source <dataDir>
	//        --cleanup [--backup] --unseal --mount-point <dataDir>
	// stdin: passphrase\n
	args := []string{
		"luks2", "import-data",
		"--path", luksPath,
		"--source", dataDir,
		"--cleanup",
		"--unseal",
		"--mount-point", dataDir,
	}
	if backupOriginal {
		args = append(args, "--backup")
	}
	stdinData := []byte(passphrase + "\n")
	return s.runElevatedCmd(args, stdinData)
}

// migrateToEncryptedDirect creates and imports data directly when running as root.
func (s *StorageService) migrateToEncryptedDirect(sizeGB int, passphrase string, backupOriginal bool) error {
	h, err := xhome.Resolve()
	if err != nil {
		return err
	}
	luksPath, dataDir := h.LUKSPath(), h.MountPoint()

	openVolume := s.openVolume
	if openVolume == nil {
		openVolume = func(luksPath, mountPoint string) migrationVolume {
			return luks.NewVolumeWithPaths(luksPath, mountPoint)
		}
	}

	// Create volume if it doesn't exist
	vol := openVolume(luksPath, dataDir)
	if !vol.Exists() {
		if err := vol.Create(int64(sizeGB)*bytesPerGB, passphrase); err != nil {
			return err
		}
	}

	// Use a temporary mount point so we don't conflict with the
	// running application's use of ~/.xkey.
	// Its path has no symlinks: the kernel lists a mount by its real path, and
	// under another spelling it looks as not mounted.
	tmpDir, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return err
	}
	tmpMount, err := os.MkdirTemp(tmpDir, "xkey-import-")
	if err != nil {
		return err
	}
	importVol := openVolume(luksPath, tmpMount)
	defer s.removeImportMount(importVol, tmpMount)

	if err := importVol.Unlock(passphrase); err != nil {
		return err
	}

	if err := importVol.CopyDataToVolume(dataDir); err != nil {
		lockErr := importVol.Lock()
		if lockErr != nil {
			s.log.Error("failed to lock volume after copy error",
				"error", lockErr)
		}
		return err
	}

	// Lock the temp-mounted volume before cleaning up the source.
	if err := importVol.Lock(); err != nil {
		return err
	}

	// Clean up original plaintext data now that it is safely inside the
	// LUKS volume. This must happen before the final unlock, which hides it.
	// The container stays where it is, by default in this directory.
	if backupOriginal {
		if err := luks.BackupDirExcept(dataDir, dataDir+"-backup", luksPath); err != nil {
			s.log.Error("failed to backup original data", "error", err)
			return err
		}
	} else {
		if err := luks.RemoveDirExcept(dataDir, luksPath); err != nil {
			s.log.Error("failed to remove original data", "error", err)
			return err
		}
	}
	// Recreate the directory if it is gone so the LUKS volume can mount to it.
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	luks.ChownToCallingUser(dataDir)

	// Unlock at the real mount point so the volume is immediately usable.
	return vol.Unlock(passphrase)
}

// removeImportMount removes the temporary mount point of a migration once vol is
// confirmed as not mounted there. While it is mounted, the files below it are
// those of the volume, so it removes only the empty directory, never a tree.
func (s *StorageService) removeImportMount(vol migrationVolume, tmpMount string) {
	mounted, err := vol.IsMounted()
	if err == nil && !mounted {
		err = os.Remove(tmpMount)
	}
	if mounted || err != nil {
		s.log.Warn("temporary import mount point left in place",
			"dir", tmpMount, "mounted", mounted, "error", err)
	}
}

// WipeVolume securely wipes the encrypted volume using the named standard.
// Supported standards: "nist", "dod3", "dod7". A mounted volume is unmounted
// first, so the password imports end as in LockVolume, and run again only on
// stores opened after the wipe.
func (s *StorageService) WipeVolume(standard string) error {
	// Before the imports end and before the user is asked for elevation.
	if _, ok := wipeStandards[standard]; !ok {
		return ErrStorageInvalidStandard
	}
	return s.endStoresFor(func() error { return s.wipeVolume(standard) })
}

// wipeVolume wipes the volume with standard, which the caller has checked.
func (s *StorageService) wipeVolume(standard string) error {
	if geteuid() == 0 {
		vol, err := luks.NewVolume()
		if err != nil {
			return err
		}

		return luks.Wipe(luks.WipeOptions{
			Path:     vol.LUKSPath,
			Standard: wipeStandards[standard],
		})
	}

	// Build: xkey luks2 wipe --standard <std> --force --path <path> --mount-point <mount>
	args := []string{"luks2", "wipe", "--standard", standard, "--force"}
	args = append(args, luksPathArgs()...)
	return s.runElevatedCmd(args, nil)
}

// luksPathArgs returns CLI args for --path and --mount-point using the
// current user's home directory. This prevents path resolution issues
// when the command is re-invoked via sudo (where $HOME becomes /root).
func luksPathArgs() []string {
	h, err := xhome.Resolve()
	if err != nil {
		return nil
	}
	return []string{"--path", h.LUKSPath(), "--mount-point", h.MountPoint()}
}

// runElevatedCmd executes the xkey CLI with the given arguments and stdin
// via the configured Elevator. Returns ErrStorageRequiresRoot when no
// elevator is available.
func (s *StorageService) runElevatedCmd(args []string, stdinData []byte) error {
	if s.elevator == nil || !s.elevator.IsAvailable() {
		return ErrStorageRequiresRoot
	}

	s.log.Debug("running elevated command", "args", args)
	_, err := s.elevator.Run(args, stdinData)
	if err != nil {
		s.log.Error("elevated command failed", "args", args, "error", err)
	}
	return err
}

// validateVolumeSize checks that the volume size is within acceptable bounds.
func validateVolumeSize(sizeGB int) error {
	if sizeGB < minVolumeSizeGB || sizeGB > maxVolumeSizeGB {
		return ErrStorageInvalidSize
	}
	return nil
}

// validatePassphrase checks that the passphrase meets minimum length requirements.
func validatePassphrase(passphrase string) error {
	if len(passphrase) < minPassphraseLength {
		return ErrStorageWeakPassphrase
	}
	return nil
}
