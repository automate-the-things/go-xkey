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
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// ImportData command errors.
var (
	ErrImportDataNoSource = &ImportDataError{Operation: "validate", Message: "source directory does not exist or is empty"}
	ErrImportDataNoVolume = &ImportDataError{Operation: "validate", Message: "LUKS volume does not exist"}

	errLinkToDirectory = errors.New("a link to a directory cannot be imported: replace it with the directory, or move it out of the source")
)

var (
	importDataPath       string // LUKS file path
	importDataSource     string // Source directory to import from
	importDataMountPoint string // Final mount point for --unseal
	importDataCleanup    bool   // Remove source data after successful import
	importDataBackup     bool   // Create backup of source before cleanup
	importDataUnseal     bool   // Unlock volume at mount point after import
)

var importDataCmd = &cobra.Command{
	Use:   "import-data",
	Short: "Import data into a LUKS volume",
	Long: `Import existing data into an already-created LUKS2 encrypted volume.

This command safely copies data from a source directory into the LUKS
volume using a temporary mount point, so it works even while the
application is actively using the source directory.

The LUKS volume is temporarily unlocked, data is copied, and then
the volume is locked again.

Use --cleanup to remove the original plaintext data after a successful
import. Use --backup with --cleanup to create a backup of the original
data before removal.

Use --unseal with --mount-point to unlock the volume at its final
location after import and cleanup. This ensures the cleanup and mount
happen atomically in a single elevated command.

Requires root privileges for LUKS operations.

Example:
  sudo xkey luks2 import-data --source ~/.xkey --path ~/.xkey.luks --cleanup
  sudo xkey luks2 import-data --source ~/.xkey --path ~/.xkey.luks --cleanup --backup
  sudo xkey luks2 import-data --source ~/.xkey --path ~/.xkey.luks --cleanup --unseal --mount-point ~/.xkey`,
	RunE: runImportData,
}

func init() {
	importDataCmd.Flags().StringVar(&importDataPath, "path", "", "LUKS file path (default: ~/.xkey.luks)")
	importDataCmd.Flags().StringVar(&importDataSource, "source", "", "Source directory to import from (default: ~/.xkey)")
	importDataCmd.Flags().StringVar(&importDataMountPoint, "mount-point", "", "Final mount point for --unseal (default: ~/.xkey)")
	importDataCmd.Flags().BoolVar(&importDataCleanup, "cleanup", false, "Remove original data after successful import")
	importDataCmd.Flags().BoolVar(&importDataBackup, "backup", false, "Create backup before cleanup (use with --cleanup)")
	importDataCmd.Flags().BoolVar(&importDataUnseal, "unseal", false, "Unlock volume at mount point after import")

	luks2Cmd.AddCommand(importDataCmd)
}

func runImportData(cmd *cobra.Command, args []string) (err error) {
	if geteuid() != 0 {
		return luks.ErrPermissionDenied
	}

	// Resolve LUKS path, source directory, and mount point from xhome.
	var defaultLUKS, defaultMount string
	if h := GetHome(); h != nil {
		defaultLUKS = h.LUKSPath()
		defaultMount = h.MountPoint()
	} else {
		h, err := xhome.Resolve()
		if err != nil {
			return err
		}
		defaultLUKS = h.LUKSPath()
		defaultMount = h.MountPoint()
	}

	luksPath := importDataPath
	if luksPath == "" {
		luksPath = defaultLUKS
	} else {
		luksPath = luks.ExpandPath(luksPath)
	}

	sourceDir := importDataSource
	if sourceDir == "" {
		sourceDir = defaultMount
	} else {
		sourceDir = luks.ExpandPath(sourceDir)
	}
	sourceDir, err = resolveSourceDir(sourceDir)
	if err != nil {
		return &ImportDataError{Operation: "resolve_source", Err: err}
	}

	mountPoint := importDataMountPoint
	if mountPoint == "" {
		mountPoint = defaultMount
	} else {
		mountPoint = luks.ExpandPath(mountPoint)
	}

	// Validate source directory
	if !hasExistingData(sourceDir) {
		return ErrImportDataNoSource
	}

	// Validate LUKS volume exists
	vol := luks.NewVolumeWithPaths(luksPath, "")
	ops := openLUKSVolume(vol)
	if !ops.Exists() {
		return ErrImportDataNoVolume
	}

	// Read passphrase
	passphrase, err := readImportPassphrase(cmd.OutOrStdout())
	if err != nil {
		return err
	}

	// From before the copy until after the clean-up nothing may save to the
	// source: it would be removed with it. The password imports of the running
	// app hold the shared lock for each write. After the clean-up they refuse
	// the directory: it is another one, or it holds a volume that is locked.
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	source, err := datadir.ExclusiveContext(ctx, sourceDir, func() {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Waiting for a running write to %s to end...\n", sourceDir)
	})
	if err != nil {
		return &ImportDataError{Operation: "lock_source", Err: err}
	}
	defer func() { _ = source.Close() }()

	if err := refuseLinkedDirs(sourceDir); err != nil {
		return &ImportDataError{Operation: "copy_data", Err: err}
	}

	// Create a temporary mount point so we don't conflict with the
	// source directory (which may be the same as the default mount point).
	tmpMount, err := makeTempMount("xkey-import-")
	if err != nil {
		return &ImportDataError{Operation: "create_temp_mount", Err: err}
	}
	// Only remove the temporary mount point once it's confirmed unmounted.
	// A directory that is still mounted (e.g. because Lock failed) holds
	// the volume's contents; removing it would destroy them.
	defer removeTempMount(cmd.OutOrStdout(), ops, tmpMount)

	// Unlock the volume at the temp mount point
	vol.MountPoint = tmpMount
	if err := importDataToVolume(cmd.OutOrStdout(), ops, sourceDir, tmpMount, passphrase); err != nil {
		return err
	}

	// Clean up original plaintext data if requested. This must happen
	// BEFORE the final unlock to prevent the running app from recreating
	// data in the brief window between cleanup and mount.
	if importDataCleanup {
		if err := cleanupSourceDir(cmd.OutOrStdout(), sourceDir, luksPath, importDataBackup); err != nil {
			return err
		}
	}

	// Optionally unlock at the final mount point so the volume is
	// immediately usable. Doing this in the same elevated command as
	// cleanup ensures no window exists for the app to recreate data.
	if importDataUnseal {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Unlocking volume at %s...\n", mountPoint)
		finalVol := openLUKSVolume(luks.NewVolumeWithPaths(luksPath, mountPoint))
		if err := finalVol.Unlock(passphrase); err != nil {
			return &ImportDataError{Operation: "final_unlock", Err: err}
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nData imported and volume unlocked at %s\n", mountPoint)
	} else {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nData imported successfully!")
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Restart xKey to use the encrypted volume.")
	}

	return nil
}

// importDataVolume is the subset of *luks.Volume behavior runImportData
// needs to unlock, copy into and lock the volume, and to check whether its
// mount point is still mounted. The interface exists so tests can
// fault-inject unlock, copy and lock failures without a real LUKS
// container or loop device.
type importDataVolume interface {
	Unlock(passphrase string) error
	Lock() error
	CopyDataToVolume(sourceDir string) error
	IsMounted() (bool, error)
}

// Compile-time check that *luks.Volume satisfies importDataVolume.
var _ importDataVolume = (*luks.Volume)(nil)

// importDataToVolume unlocks vol, copies sourceDir into it and locks it
// again. On a copy or lock failure it reports that the temporary mount
// point at tmpMount may still be mounted and holds the copied data, so the
// caller's deferred cleanup must not blindly remove it.
func importDataToVolume(out io.Writer, vol importDataVolume, sourceDir, tmpMount, passphrase string) error {
	_, _ = fmt.Fprintf(out, "Unlocking volume at temporary mount point...\n")
	if err := vol.Unlock(passphrase); err != nil {
		return &ImportDataError{Operation: "unlock", Err: err}
	}

	// Copy data from source to the mounted volume
	_, _ = fmt.Fprintf(out, "Importing data from %s...\n", sourceDir)
	if err := vol.CopyDataToVolume(sourceDir); err != nil {
		if lockErr := vol.Lock(); lockErr != nil {
			_, _ = fmt.Fprintf(out, "Warning: could not lock volume: %v\n", lockErr)
			_, _ = fmt.Fprintf(out, "Warning: %s is still mounted and holds the copied data; inspect it before removing.\n", tmpMount)
		}
		return &ImportDataError{Operation: "copy_data", Err: err}
	}

	// Lock the temporary mount
	_, _ = fmt.Fprintln(out, "Locking volume...")
	if err := vol.Lock(); err != nil {
		_, _ = fmt.Fprintf(out, "Warning: %s is still mounted and holds the copied data; inspect it before removing.\n", tmpMount)
		return &ImportDataError{Operation: "lock", Err: err}
	}

	return nil
}

// removeTempMount removes a temporary mount-point directory used during
// import or migration, but only after confirming the volume is no longer mounted there.
// A directory that is still mounted (because Unlock succeeded but Lock
// never ran or failed) holds the volume's contents; it is left in place
// and reported instead of being deleted.
// evalTempMount resolves the symbolic links in the path of a temporary
// mount point. Tests replace it to make the resolution fail.
var evalTempMount = filepath.EvalSymlinks

// makeTempMount creates a temporary mount-point directory and returns its
// absolute path without symbolic links. The kernel lists a mount under that
// path, so a check with any other spelling reports it as not mounted.
func makeTempMount(pattern string) (string, error) {
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.Abs(dir)
	if err == nil {
		resolved, err = evalTempMount(resolved)
	}
	if err != nil {
		// Nothing is mounted yet, so the directory is still empty.
		return "", errors.Join(err, os.Remove(dir))
	}
	return resolved, nil
}

func removeTempMount(out io.Writer, vol importDataVolume, tmpMount string) {
	mounted, err := vol.IsMounted()
	if err != nil {
		_, _ = fmt.Fprintf(out, "Warning: could not determine whether %s is still mounted (%v); leaving it in place. Run 'xkey luks2 lock' against it, then remove it manually once its contents are no longer at risk.\n", tmpMount, err)
		return
	}
	if mounted {
		_, _ = fmt.Fprintf(out, "Warning: %s is still mounted; leaving it in place. Run 'xkey luks2 lock' against it, then remove it manually once its contents are no longer at risk.\n", tmpMount)
		return
	}
	// Not RemoveAll: the directory is empty unless the check above is wrong.
	if err := os.Remove(tmpMount); err != nil {
		_, _ = fmt.Fprintf(out, "Warning: failed to remove temporary mount point %s: %v\n", tmpMount, err)
	}
}

// resolveSourceDir returns the absolute path of the source directory, which ends
// in the name of a directory: the backup path is that path with a suffix. In a
// path with a "..", it follows the symlinks first. Removed by text, a ".."
// after a symlink would lead to another directory.
func resolveSourceDir(path string) (string, error) {
	if !slices.Contains(strings.Split(path, string(filepath.Separator)), "..") {
		return filepath.Abs(path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.IsAbs(resolved) {
		return resolved, err
	}
	// The result can still begin with "..", and the working directory can be
	// known by a path with a symlink.
	workDir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	workDir, err = filepath.EvalSymlinks(workDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(workDir, resolved), nil
}

// refuseLinkedDirs returns an error that names the first link to a directory
// below dir. The copy takes the content of a linked file, but cannot take a
// linked directory. The link is not followed; dir itself can be a link. It reads
// the directories as the copy does: fs.WalkDir refuses a name that is not valid
// UTF-8.
func refuseLinkedDirs(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if err := refuseLinkedDirs(path); err != nil {
				return err
			}
			continue
		}
		if entry.Type()&fs.ModeSymlink == 0 {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return &fs.PathError{Op: "import", Path: path, Err: errLinkToDirectory}
		}
	}
	return nil
}

// cleanupSourceDir removes plaintext data from the source directory after
// a successful import. If backup is true, the data is moved to
// <source>-backup instead. The LUKS container at the path container stays where
// it is, also in the source directory. A source directory that is gone after
// that is recreated empty so the LUKS volume can be mounted to it.
func cleanupSourceDir(out io.Writer, sourceDir, container string, backup bool) error {
	if backup {
		backupDir := sourceDir + "-backup"
		_, _ = fmt.Fprintf(out, "Creating backup at %s...\n", backupDir)
		if err := luks.BackupDirExcept(sourceDir, backupDir, container); err != nil {
			return &ImportDataError{Operation: "backup_source", Err: err}
		}
	} else {
		_, _ = fmt.Fprintf(out, "Removing original plaintext data from %s...\n", sourceDir)
		if err := luks.RemoveDirExcept(sourceDir, container); err != nil {
			return &ImportDataError{Operation: "cleanup_source", Err: err}
		}
	}

	// Recreate the source directory if it is gone so the LUKS volume can mount to it.
	if err := os.MkdirAll(sourceDir, 0700); err != nil {
		return &ImportDataError{Operation: "recreate_source", Err: err}
	}

	// Chown the recreated directory to the calling user when running via sudo/pkexec.
	luks.ChownToCallingUser(sourceDir)

	return nil
}

// readImportPassphrase reads a passphrase from terminal or piped stdin.
func readImportPassphrase(out io.Writer) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		_, _ = fmt.Fprint(out, "Enter passphrase for LUKS volume: ")
		passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
		_, _ = fmt.Fprintln(out)
		if err != nil {
			return "", &ImportDataError{Operation: "read_passphrase", Err: err}
		}
		return string(passphrase), nil
	}

	reader := bufio.NewReader(os.Stdin)
	passphrase, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &ImportDataError{Operation: "read_passphrase", Err: err}
	}
	return strings.TrimSuffix(passphrase, "\n"), nil
}

// ImportDataError represents an import-data operation error.
type ImportDataError struct {
	Operation string
	Message   string
	Err       error
}

// Error returns the error message.
func (e *ImportDataError) Error() string {
	if e.Err != nil {
		if e.Message != "" {
			return fmt.Sprintf("import-data: %s: %s: %v", e.Operation, e.Message, e.Err)
		}
		return fmt.Sprintf("import-data: %s: %v", e.Operation, e.Err)
	}
	if e.Message != "" {
		return fmt.Sprintf("import-data: %s: %s", e.Operation, e.Message)
	}
	return fmt.Sprintf("import-data: %s", e.Operation)
}

// Unwrap returns the underlying error.
func (e *ImportDataError) Unwrap() error {
	return e.Err
}
