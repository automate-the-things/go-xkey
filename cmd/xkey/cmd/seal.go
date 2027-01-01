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

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// Seal command errors.
var (
	ErrSealPassphraseRead = &SealError{Operation: "read_passphrase", Message: "failed to read passphrase"}
	ErrSealVolumeCreate   = &SealError{Operation: "create_volume", Message: "failed to create LUKS volume"}
	ErrSealDataMigration  = &SealError{Operation: "migrate_data", Message: "failed to migrate data"}

	// ErrSealSymlinkRefused identifies a SealError returned by copyFileSeal
	// when the plaintext source directory contains a symlink. Following it
	// would copy whatever it points at -- possibly outside the data
	// directory -- into the unencrypted staging copy or the encrypted
	// volume under a name the caller never intended to expose.
	ErrSealSymlinkRefused = errors.New("seal: refusing to copy a symlink")
)

var (
	sealSize        string // Size flag (e.g., "100M", "1G")
	sealPath        string // Custom LUKS file path
	sealMountPoint  string // Custom mount point
	sealUnseal      bool   // Keep volume unlocked after creation
	sealSkipMigrate bool   // Skip automatic data migration
)

// removeAllFn is os.RemoveAll, held behind a variable so tests can inject a
// failure when a staged migration copy must be cleaned up after a
// copy_to_temp failure.
var removeAllFn = os.RemoveAll

// emptyDirFn is luks.EmptyDirExcept, held behind a variable so tests can replace
// the data directory at the end of the removal.
var emptyDirFn = luks.EmptyDirExcept

// sealWaitLimit is how long the migration waits for a running write to the data
// directory. It is a variable so that tests can shorten it.
var sealWaitLimit = 30 * time.Second

// sealLockTries is how often the command tries to lock a data directory that
// another process removes or replaces each time.
const sealLockTries = 5

var sealCmd = &cobra.Command{
	Use:   "seal",
	Short: "Create encrypted LUKS storage",
	Long: `Create an encrypted LUKS2 volume for xKey data storage.

This command:
1. Creates a new LUKS2 encrypted container
2. If existing data exists in ~/.xkey, migrates it to the encrypted volume
3. Removes the unencrypted data; its directory stays, empty except for a container in it
4. Future xkey commands will auto-detect and prompt for passphrase

Requires root privileges for LUKS operations.

Example:
  sudo xkey luks2 seal                    # Create with default 100MB size
  sudo xkey luks2 seal --size 500M        # Create with 500MB size
  sudo xkey luks2 seal --path /secure/xkey.luks  # Custom location
  sudo xkey luks2 seal --unseal             # Create and unlock immediately`,
	RunE: runSeal,
}

func init() {
	sealCmd.Flags().StringVar(&sealSize, "size", "100M", "Volume size (e.g., 100M, 1G)")
	sealCmd.Flags().StringVar(&sealPath, "path", "", "Custom LUKS file path (default: ~/.xkey.luks)")
	sealCmd.Flags().StringVar(&sealMountPoint, "mount-point", "", "Custom mount point (default: ~/.xkey)")
	sealCmd.Flags().BoolVar(&sealUnseal, "unseal", false, "Keep volume unlocked and mounted after creation")
	sealCmd.Flags().BoolVar(&sealSkipMigrate, "skip-migrate", false, "Create volume without migrating existing data")

	luks2Cmd.AddCommand(sealCmd)
}

func runSeal(cmd *cobra.Command, args []string) error {
	// Check for root privileges
	if geteuid() != 0 {
		return luks.ErrPermissionDenied
	}

	// Determine paths and create volume instance
	vol, err := createSealVolume()
	if err != nil {
		return err
	}
	ops := openLUKSVolume(vol)

	// Check if LUKS file already exists
	if ops.Exists() {
		return luks.ErrVolumeAlreadyExists
	}

	// Only for the output: createAndMigrate decides about the data under the
	// lock, after the passphrase was read.
	hadData := hasExistingData(vol.MountPoint)

	// Parse size
	sizeBytes, err := parseSize(sealSize)
	if err != nil {
		return &SealError{Operation: "parse_size", Message: "invalid size", Err: err}
	}

	// Read and confirm passphrase
	passphrase, err := readAndConfirmPassphrase(cmd.OutOrStdout())
	if err != nil {
		return err
	}

	// Create the volume. Unless --skip-migrate is set, migrate the data that
	// the directory has now.
	create := func() error {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Creating encrypted volume at %s...\n", vol.LUKSPath)
		if err := ops.Create(sizeBytes, passphrase); err != nil {
			return &SealError{Operation: "create_volume", Err: err}
		}
		return nil
	}
	var source *os.File
	if !sealSkipMigrate {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		source, err = createAndMigrate(ctx, cmd.OutOrStdout(), ops, vol.LUKSPath, passphrase, hadData, create)
		if err != nil {
			return err
		}
		// With --unseal nothing may be saved to the directory before the volume
		// is mounted over it.
		defer func() { _ = source.Close() }()
	} else if err := create(); err != nil {
		return err
	}

	// If --unseal is set, unlock and mount the volume so it's ready for use.
	if sealUnseal {
		mounted, err := ops.IsMounted()
		if err != nil {
			return &SealError{Operation: "check_mounted", Err: err}
		}
		if !mounted {
			// The mount takes the path, so another process can still replace the
			// directory between this check and the mount.
			if source != nil {
				if err := datadir.CheckPath(vol.MountPoint, source); err != nil {
					return &SealError{Operation: "unseal_after_create", Err: fmt.Errorf(
						"the volume was created, but it is not mounted: %w", err)}
				}
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Unlocking volume...")
			if err := ops.Unlock(passphrase); err != nil {
				return &SealError{Operation: "unseal_after_create", Err: err}
			}
		}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nEncrypted storage created successfully!\n")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  LUKS file: %s\n", vol.LUKSPath)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Mount point: %s\n", vol.MountPoint)
	if sealUnseal {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nVolume is unlocked and mounted.")
	} else {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nUse 'xkey luks2 unseal' to unlock the encrypted storage.")
	}

	return nil
}

// createSealVolume creates a Volume instance based on command flags.
// When no custom paths are specified, the resolved xhome.Home provides
// the LUKS and mount point paths.
func createSealVolume() (*luks.Volume, error) {
	// Start from resolved home or legacy defaults.
	var luksPath, mountPoint string
	if h := GetHome(); h != nil {
		luksPath = h.LUKSPath()
		mountPoint = h.MountPoint()
	} else {
		h, err := xhome.Resolve()
		if err != nil {
			return nil, err
		}
		luksPath = h.LUKSPath()
		mountPoint = h.MountPoint()
	}

	// Custom flags override resolved defaults.
	if sealPath != "" {
		luksPath = luks.ExpandPath(sealPath)
	}
	if sealMountPoint != "" {
		mountPoint = luks.ExpandPath(sealMountPoint)
	}

	return luks.NewVolumeWithPaths(luksPath, mountPoint), nil
}

// hasExistingData checks if the data directory has existing content.
func hasExistingData(dataDir string) bool {
	info, err := os.Stat(dataDir)
	if err != nil || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return false
	}
	return len(entries) > 0
}

// readAndConfirmPassphrase reads and confirms passphrase from terminal or stdin.
func readAndConfirmPassphrase(out io.Writer) (string, error) {
	// Check if stdin is a terminal
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readPassphraseFromTerminal(out)
	}
	// Read from piped stdin (for automation/testing)
	return readPassphraseFromStdin(out)
}

// readPassphraseFromTerminal reads passphrase securely from terminal.
func readPassphraseFromTerminal(out io.Writer) (string, error) {
	_, _ = fmt.Fprint(out, "Enter passphrase for encrypted storage: ")
	passphrase1, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", &SealError{Operation: "read_passphrase", Err: err}
	}

	_, _ = fmt.Fprint(out, "Confirm passphrase: ")
	passphrase2, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", &SealError{Operation: "read_passphrase", Err: err}
	}

	if !bytes.Equal(passphrase1, passphrase2) {
		return "", luks.ErrPassphraseMismatch
	}

	return string(passphrase1), nil
}

// readPassphraseFromStdin reads passphrase from piped stdin (for automation).
func readPassphraseFromStdin(out io.Writer) (string, error) {
	reader := bufio.NewReader(os.Stdin)

	passphrase1, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &SealError{Operation: "read_passphrase", Err: err}
	}
	passphrase1 = strings.TrimSuffix(passphrase1, "\n")

	passphrase2, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &SealError{Operation: "read_passphrase", Err: err}
	}
	passphrase2 = strings.TrimSuffix(passphrase2, "\n")

	if passphrase1 != passphrase2 {
		return "", luks.ErrPassphraseMismatch
	}

	if passphrase1 == "" {
		return "", &SealError{Operation: "read_passphrase", Message: "passphrase cannot be empty"}
	}

	return passphrase1, nil
}

// migrateVolume is the subset of *luks.Volume behavior migrateExistingData
// needs to stage, unlock, copy into and lock the encrypted volume. The
// interface exists so tests can fault-inject unlock, copy and lock
// failures without a real LUKS container or loop device.
type migrateVolume interface {
	GetMountPoint() string
	Unlock(passphrase string) error
	Lock() error
	CopyDataToVolume(sourceDir string) error
}

// Compile-time check that *luks.Volume satisfies migrateVolume.
var _ migrateVolume = (*luks.Volume)(nil)

// createAndMigrate creates the volume with create and moves the data of the data
// directory, if it has any, into it. It holds the exclusive lock of the directory
// from before the creation until the migration has ended, so nothing is created
// while a write to the directory runs. The passphrase and the wait for that write
// can take long, so it looks for a container and for data under the lock. A
// directory that does not exist is created for the lock, and removed again when
// no volume is created. Every error before the creation ends the command: the
// mounted volume would hide data that was not moved. hadData says that there was
// data when the command started, so that the output reports when none is left.
//
// Without an error it returns the locked directory, and closing it ends the lock.
// The migration keeps it and removes only what is in it, see
// luks.EmptyDirExcept. After a migration it was still the one at the path.
func createAndMigrate(ctx context.Context, out io.Writer, vol luksVolume, container, passphrase string, hadData bool, create func() error) (locked *os.File, err error) {
	dataDir := vol.GetMountPoint()
	if info, err := os.Stat(dataDir); err == nil && !info.IsDir() {
		return nil, notADirectory(dataDir)
	}
	source, created, err := lockOrCreateSource(ctx, out, dataDir)
	defer func() {
		if err == nil {
			return
		}
		// Before the lock ends: nothing can be saved there until then.
		removeEmptyDirs(created)
		if source != nil {
			_ = source.Close()
		}
	}()
	if err != nil {
		return nil, err
	}
	if vol.Exists() {
		return nil, luks.ErrVolumeAlreadyExists
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return nil, &SealError{Operation: "read_source", Err: err}
	}
	hasData := len(entries) > 0
	if !hasData && hadData {
		_, _ = fmt.Fprintf(out, "No data is left in %s, so none is migrated.\n", dataDir)
	}
	if err := create(); err != nil {
		return nil, err
	}
	closeDirs(created)
	created = nil // the volume needs its mount point
	if hasData {
		if err := migrateLockedData(out, vol, source, container, passphrase); err != nil {
			return nil, err
		}
	}
	return source, nil
}

// lockOrCreateSource takes the exclusive lock of dataDir as lockMigrationSource
// does, and creates the directory when it does not exist. When the directory is
// gone or replaced at each of sealLockTries tries, it ends with an error. It
// returns what it created also with an error, see createDirs.
func lockOrCreateSource(ctx context.Context, out io.Writer, dataDir string) (source *os.File, created []createdDir, err error) {
	path := trimSeparators(dataDir)
	replaced := 0
	for try := 1; ; try++ {
		source, err = lockMigrationSource(ctx, out, dataDir)
		if err == nil {
			return source, created, nil
		}
		lockErr := err
		switch {
		case errors.Is(err, datadir.ErrReplaced):
			replaced++ // the next try locks what is at the path now
		case !errors.Is(err, fs.ErrNotExist):
			return nil, created, &SealError{Operation: "lock_source", Err: err}
		default:
			// A link without a target does not exist for the open either. With a
			// separator at the end, Lstat would follow it.
			info, err := os.Lstat(path)
			if err == nil && !info.IsDir() {
				return nil, created, notADirectory(dataDir)
			}
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, created, &SealError{Operation: "read_source", Err: err}
			}
		}
		if try == sealLockTries {
			state := "gone"
			switch replaced {
			case 0:
			case sealLockTries:
				state = "replaced by another directory"
			default:
				state = "gone or replaced by another directory"
			}
			return nil, created, &SealError{Operation: "lock_source", Err: fmt.Errorf(
				"%s was %s at each of %d tries to lock it, no volume was created and no data was moved: %w",
				dataDir, state, sealLockTries, lockErr)}
		}
		dirs, err := createDirs(path)
		created = append(dirs, created...)
		if err != nil {
			return nil, created, &SealError{Operation: "create_source", Err: err}
		}
	}
}

// createdDir is a directory that the command created.
type createdDir struct {
	path string
	// dir is the open directory. While it is open, the file system gives its
	// identity to no other directory, also when it is removed.
	dir *os.Root
}

// isAtPath reports whether the directory at the path is still the created one.
func (d createdDir) isAtPath() bool {
	want, err := d.dir.Stat(".")
	if err != nil {
		return false
	}
	now, err := os.Lstat(d.path)
	return err == nil && os.SameFile(want, now)
}

// createDirs creates the directory path and the missing ones above it, with the
// mode and the owner that the unlock gives a missing mount point. It returns the
// ones it created itself, the deepest first, also with an error. The caller
// closes them, see removeEmptyDirs and closeDirs.
func createDirs(path string) (created []createdDir, err error) {
	var missing []string
	for dir := path; dir != ""; {
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		missing = append(missing, dir)
		parent, _ := filepath.Split(dir)
		dir = trimSeparators(parent)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0700); errors.Is(err, fs.ErrExist) {
			continue
		} else if err != nil {
			return created, err
		}
		// Mkdir returns no open directory: another process can still replace the
		// new one between the two calls, and this then opens the replacement.
		dir, err := os.OpenRoot(missing[i])
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since, and the next try to lock finds that
		}
		if err != nil {
			return created, err
		}
		created = append([]createdDir{{path: missing[i], dir: dir}}, created...)
	}
	return created, nil
}

// removeEmptyDirs removes the directories in their order, up to the first one
// that is not empty, and closes them all. It leaves out one that is gone, and one
// that another process replaced. Rmdir removes nothing else, in contrast to
// os.Remove. It takes the path, so an empty directory that is put there between
// the comparison and the call is still removed.
func removeEmptyDirs(dirs []createdDir) {
	defer closeDirs(dirs)
	for _, dir := range dirs {
		if !dir.isAtPath() {
			continue
		}
		if err := syscall.Rmdir(dir.path); err != nil {
			return
		}
	}
}

// closeDirs closes the directories and leaves them where they are.
func closeDirs(dirs []createdDir) {
	for _, dir := range dirs {
		_ = dir.dir.Close()
	}
}

// notADirectory is the error for a path of the data directory that has
// something else, for example a file or a link without a target.
func notADirectory(path string) error {
	return &SealError{Operation: "read_source", Err: &fs.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}}
}

// trimSeparators returns path without the separators at its end. The root stays
// as it is.
func trimSeparators(path string) string {
	end, first := len(path), len(filepath.VolumeName(path))+1
	for end > first && os.IsPathSeparator(path[end-1]) {
		end--
	}
	return path[:end]
}

// migrateLockedData migrates data from the existing plaintext directory
// into the encrypted volume.
//
// dataDir and the volume's mount point are the same path: unlocking mounts
// the (empty) encrypted filesystem over dataDir, which hides the plaintext
// files underneath without touching them, and locking (unmounting) reveals
// them again untouched. That property is what makes the ordering below
// safe: the source is staged, copied into the unlocked volume, verified,
// and only deleted after the volume holding the verified copy has been
// locked. If any step fails, the staging copy is left on disk and its path
// is reported, and the plaintext source is never touched, so no copy of
// the data is ever lost.
//
// container is the path of the volume's LUKS container, by default in dataDir.
// It is not part of the data: it is neither copied nor removed.
//
// The caller holds the exclusive lock of dataDir, on the open file locked, until
// the function returns:
// from before the copy until the source is removed nothing may save to it. The
// directory itself stays, so that the lock is still on the one at the path. The
// password imports of the running app hold the shared lock for each write.
func migrateLockedData(out io.Writer, vol migrateVolume, locked *os.File, container, passphrase string) error {
	_, _ = fmt.Fprintln(out, "Migrating existing data to encrypted volume...")
	dataDir := vol.GetMountPoint()

	// Stage the existing data before touching the volume or the source.
	tmpDir, err := os.MkdirTemp("", "xkey-migrate-")
	if err != nil {
		return &SealError{Operation: "create_temp", Err: err}
	}
	containerInfo, err := os.Stat(container)
	if err == nil {
		err = copyDirContents(dataDir, tmpDir, containerInfo)
	}
	if err != nil {
		if rmErr := removeAllFn(tmpDir); rmErr != nil {
			return &SealError{
				Operation: "copy_to_temp",
				Message:   fmt.Sprintf("staged copy left behind at %s", tmpDir),
				Err:       errors.Join(err, rmErr),
			}
		}
		return &SealError{Operation: "copy_to_temp", Err: err}
	}

	// From here on, every failure preserves tmpDir: it may be the only
	// intact copy of the source data until the source is removed below.
	failMigration := func(op string, cause error) error {
		_, _ = fmt.Fprintf(out,
			"Migration failed: staged copy preserved at %s\n"+
				"This directory holds an UNENCRYPTED copy of your plaintext secrets -- copy what you need out of "+
				"it, then securely delete it (e.g. `shred -u -r %s`)\n",
			tmpDir, tmpDir)
		return &SealError{Operation: op, Err: cause}
	}

	// Unlock the volume. This mounts the encrypted filesystem over
	// dataDir; the plaintext files already there are hidden, not deleted.
	if err := vol.Unlock(passphrase); err != nil {
		return failMigration("unlock_for_migration", err)
	}

	// Copy the staged data into the now-mounted volume.
	if err := vol.CopyDataToVolume(tmpDir); err != nil {
		if lockErr := vol.Lock(); lockErr != nil {
			_, _ = fmt.Fprintf(out, "Warning: could not lock volume: %v\n", lockErr)
		}
		return failMigration("migrate_data", err)
	}

	// Verify the copy landed intact before doing anything irreversible.
	if err := verifyDirCopy(tmpDir, dataDir); err != nil {
		if lockErr := vol.Lock(); lockErr != nil {
			_, _ = fmt.Fprintf(out, "Warning: could not lock volume: %v\n", lockErr)
		}
		return failMigration("verify_migration", err)
	}

	// Lock the volume. This unmounts it, which uncovers the original
	// plaintext directory again, untouched since Unlock.
	if err := vol.Lock(); err != nil {
		return failMigration("lock_after_migration", err)
	}

	// Only now, with a verified copy safely sealed inside the locked
	// volume, remove the plaintext source. The directory stays, because the
	// lock of the caller is on it.
	if err := emptyDirFn(dataDir, container, locked); err != nil {
		return failMigration("remove_original", err)
	}
	// The locked directory can have been removed or replaced during the removal,
	// with a container in it. Another process can still do that after this check.
	if err := datadir.CheckPath(dataDir, locked); err != nil {
		return failMigration("remove_original", err)
	}

	// Migration is complete and verified; the staging copy is no longer
	// needed.
	if err := os.RemoveAll(tmpDir); err != nil {
		_, _ = fmt.Fprintf(out, "Warning: failed to remove staging copy at %s: %v\n", tmpDir, err)
	}

	_, _ = fmt.Fprintln(out, "Data migration complete.")
	return nil
}

// lockMigrationSource takes the exclusive lock of dataDir. It says on out that
// it waits, and gives up after sealWaitLimit, when ctx ends, or on SIGINT and
// SIGTERM. When it returns, the signals do again what they did before. It is
// called before the volume is created, and its errors say so. An error that wraps
// fs.ErrNotExist means that dataDir does not exist and that nothing ended the
// wait. One that wraps datadir.ErrReplaced means that the lock was taken, but
// that another directory is at the path.
func lockMigrationSource(ctx context.Context, out io.Writer, dataDir string) (*os.File, error) {
	signalCtx, interrupt := context.WithCancel(ctx)
	defer interrupt()
	waitCtx, cancel := context.WithTimeout(signalCtx, sealWaitLimit)
	defer cancel()

	signals := make(chan os.Signal, 1)
	received := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		defer close(received)
		if sig, ok := <-signals; ok {
			received <- sig
			interrupt()
		}
	}()

	source, err := datadir.ExclusiveContextOnce(waitCtx, dataDir, func() {
		_, _ = fmt.Fprintf(out, "Waiting up to %s for a running write to %s to end...\n", sealWaitLimit, dataDir)
	})

	// No signal is sent to the channel after Stop. One that came before it must
	// not be lost, even when the lock was taken at the same moment.
	signal.Stop(signals)
	close(signals)
	if sig, ok := <-received; ok {
		if source != nil {
			_ = source.Close()
		}
		return nil, fmt.Errorf("%s: the wait for a write to %s was stopped, "+
			"no volume was created and no data was moved: %w", sig, dataDir, context.Canceled)
	}
	// The end of the command or of its wait comes before what the file system
	// says: the caller takes a missing directory for one without data. Only the
	// limit of the wait does not count for a replaced directory: its lock was
	// taken, so no write runs.
	replaced := errors.Is(err, datadir.ErrReplaced) && ctx.Err() == nil
	if ended := waitCtx.Err(); err != nil && ended != nil && !replaced && !errors.Is(err, ended) {
		err = ended
	}
	switch {
	case err == nil:
		return source, nil
	case ctx.Err() != nil:
		return nil, fmt.Errorf("the wait for a write to %s was stopped, "+
			"no volume was created and no data was moved: %w", dataDir, err)
	case errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("a write to %s still runs after %s, "+
			"no volume was created and no data was moved: close the xkey app or let its import end, "+
			"then run the command again: %w", dataDir, sealWaitLimit, err)
	}
	return nil, err
}

// verifyDirCopy confirms that every entry present in src also exists in
// dst: directories exist as directories, and files exist with matching
// size. It is a shallow integrity check run after copying data into the
// encrypted volume and before the plaintext source is deleted.
func verifyDirCopy(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return &DataVerificationError{Path: path, Message: "failed to walk source", Err: walkErr}
		}
		rel, relErr := filepath.Rel(src, path)
		if relErr != nil {
			return &DataVerificationError{Path: path, Message: "failed to resolve relative path", Err: relErr}
		}
		if rel == "." {
			return nil
		}
		dstPath := filepath.Join(dst, rel)

		if d.IsDir() {
			info, statErr := os.Stat(dstPath)
			if statErr != nil {
				return &DataVerificationError{Path: rel, Message: "missing directory in destination", Err: statErr}
			}
			if !info.IsDir() {
				return &DataVerificationError{Path: rel, Message: "expected a directory in destination"}
			}
			return nil
		}

		srcInfo, infoErr := d.Info()
		if infoErr != nil {
			return &DataVerificationError{Path: rel, Message: "failed to stat source entry", Err: infoErr}
		}
		dstInfo, statErr := os.Stat(dstPath)
		if statErr != nil {
			return &DataVerificationError{Path: rel, Message: "missing file in destination", Err: statErr}
		}
		if dstInfo.Size() != srcInfo.Size() {
			return &DataVerificationError{
				Path: rel,
				Message: fmt.Sprintf("size mismatch: source %d bytes, destination %d bytes",
					srcInfo.Size(), dstInfo.Size()),
			}
		}
		return nil
	})
}

// DataVerificationError indicates that the post-copy integrity check in
// verifyDirCopy found a mismatch between the staged source and its copy
// inside the encrypted volume.
type DataVerificationError struct {
	Path    string
	Message string
	Err     error
}

// Error returns the error message.
func (e *DataVerificationError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("verify: %s: %s: %v", e.Path, e.Message, e.Err)
	}
	return fmt.Sprintf("verify: %s: %s", e.Path, e.Message)
}

// Unwrap returns the underlying error.
func (e *DataVerificationError) Unwrap() error {
	return e.Err
}

// parseSize converts size string (e.g., "100M", "1G") to bytes.
func parseSize(size string) (int64, error) {
	if len(size) < 2 {
		return 0, &SealError{Operation: "parse_size", Message: "invalid size format"}
	}

	unit := size[len(size)-1]
	valueStr := size[:len(size)-1]

	var value int64
	if _, err := fmt.Sscanf(valueStr, "%d", &value); err != nil {
		return 0, err
	}

	switch unit {
	case 'K', 'k':
		return value * 1024, nil
	case 'M', 'm':
		return value * 1024 * 1024, nil
	case 'G', 'g':
		return value * 1024 * 1024 * 1024, nil
	default:
		return 0, &SealError{Operation: "parse_size", Message: fmt.Sprintf("unknown size unit: %c", unit)}
	}
}

// copyDirContents copies the contents of a directory to another directory,
// except the file keep, which can be nil.
func copyDirContents(src, dst string, keep os.FileInfo) error {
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
			if err := copyDirContents(srcPath, dstPath, keep); err != nil {
				return err
			}
		} else if !luks.IsFile(srcPath, keep) {
			if err := copyFileSeal(srcPath, dstPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyFileSeal copies a single regular file preserving permissions. It
// refuses to copy symlinks: this function stages the plaintext data
// directory before it is moved into the encrypted volume, and following a
// symlink there would silently pull in whatever it points at -- possibly
// from outside the data directory -- under a name the caller never
// intended to expose in the (unencrypted) staging copy.
func copyFileSeal(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &SealError{
			Operation: "copy_file",
			Message:   fmt.Sprintf("%s is a symlink", src),
			Err:       ErrSealSymlinkRefused,
		}
	}

	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}

	return os.WriteFile(dst, data, info.Mode())
}

// SealError represents a seal operation error.
type SealError struct {
	Operation string
	Message   string
	Err       error
}

// Error returns the error message.
func (e *SealError) Error() string {
	if e.Err != nil {
		if e.Message != "" {
			return fmt.Sprintf("seal: %s: %s: %v", e.Operation, e.Message, e.Err)
		}
		return fmt.Sprintf("seal: %s: %v", e.Operation, e.Err)
	}
	if e.Message != "" {
		return fmt.Sprintf("seal: %s: %s", e.Operation, e.Message)
	}
	return fmt.Sprintf("seal: %s", e.Operation)
}

// Unwrap returns the underlying error.
func (e *SealError) Unwrap() error {
	return e.Err
}
