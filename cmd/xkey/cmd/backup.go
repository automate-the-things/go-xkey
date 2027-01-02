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
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/backup"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/sshstore"
	xkeysync "github.com/automate-the-things/go-xkey/pkg/sync"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-enclave"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Backup errors.
var (
	// ErrBackupCreateFailed indicates backup creation failed.
	ErrBackupCreateFailed = errors.New("backup: creation failed")

	// ErrBackupRestoreFailed indicates backup restore failed.
	ErrBackupRestoreFailed = errors.New("backup: restore failed")

	// ErrBackupDecryptFailed indicates backup decryption failed.
	ErrBackupDecryptFailed = errors.New("backup: decryption failed")

	// ErrBackupKeyRequired indicates a password or key is required.
	ErrBackupKeyRequired = errors.New(
		"backup: password (--password-stdin or XKEY_BACKUP_PASSWORD) or " +
			"key (--key-stdin or XKEY_BACKUP_KEY) required")

	// ErrBackupKeyStdinEmpty indicates --key-stdin was given but standard
	// input carried no key.
	ErrBackupKeyStdinEmpty = errors.New("backup: --key-stdin was given but standard input carried no key")

	// ErrBackupKeyStdinRead indicates standard input could not be read for
	// --key-stdin.
	ErrBackupKeyStdinRead = errors.New("backup: failed to read the key from standard input")

	// ErrBackupPasswordStdinEmpty indicates --password-stdin was given but
	// standard input carried no password.
	ErrBackupPasswordStdinEmpty = errors.New("backup: --password-stdin was given but standard input carried no password")

	// ErrBackupPasswordStdinRead indicates standard input could not be read
	// for --password-stdin.
	ErrBackupPasswordStdinRead = errors.New("backup: failed to read the password from standard input")

	// ErrBackupFileNotFound indicates the backup file was not found.
	ErrBackupFileNotFound = errors.New("backup: file not found")

	// ErrBackupListFailed indicates the backup directory could not be listed.
	ErrBackupListFailed = errors.New("backup: list failed")

	// ErrBackupNoData indicates every data store was empty or unreachable,
	// so there was nothing to write. An empty backup file is never created.
	ErrBackupNoData = errors.New("backup: no data available to back up")

	// ErrBackupStoreUnavailable indicates a data store could not be opened
	// for reading (backup) or writing (restore).
	ErrBackupStoreUnavailable = errors.New("backup: data store unavailable")

	// ErrBackupSourceMissing indicates a backup source path the operator
	// named explicitly (--trust-store, --oath-store, --password-store) does
	// not exist. Reading from a store is never allowed to auto-create it:
	// that would silently turn a typo into an empty backup instead of an
	// error (go-xkms#936).
	ErrBackupSourceMissing = errors.New("backup: source does not exist")

	// ErrBackupRestoreIncomplete indicates the restore was partial: the CLI
	// cannot write back a category of the backup, or a store refused an item.
	ErrBackupRestoreIncomplete = errors.New("backup: restore incomplete")

	// ErrBackupBarrierEncrypted indicates the trust store or password store
	// is barrier-encrypted at its default location. Unlike the OATH store
	// (resolveOATHBackupStore, barrier-aware since go-xkms#134/#148), these
	// two do not yet have a barrier-backed CLI path.
	ErrBackupBarrierEncrypted = errors.New(
		"backup: xkey data directory is barrier-encrypted; unseal it in the xkey GUI, " +
			"or pass explicit --trust-store/--password-store paths")

	// ErrBackupKeyListSealed means that a list of keys is in a barrier whose
	// password was not given. The backup is made and names the list.
	ErrBackupKeyListSealed = errors.New("the barrier is sealed and no barrier password was given")

	// ErrBackupKeyListNoPIN is the same for a list that is in a token.
	ErrBackupKeyListNoPIN = errors.New("the list is in a token and no PIN was given")

	// ErrBackupKeyListCertificatesOnly means that a list was made from
	// certificates. The stores have no record of a key without one.
	ErrBackupKeyListCertificatesOnly = errors.New("only certificates could be read, a key without a certificate is not named")

	// ErrBackupKeyListNoCertificates is the same for stores without any
	// certificate.
	ErrBackupKeyListNoCertificates = errors.New("no PIV certificate was found, and a key without a certificate leaves no record")

	// ErrBackupKeyStoreInUse means that another program holds a store of keys
	// open, which one program at a time can do.
	ErrBackupKeyStoreInUse = errors.New("the store is in use by another program, close it and make the backup again")

	// ErrBackupCredentialUnread means that a list names credentials whose
	// records did not load.
	ErrBackupCredentialUnread = errors.New("some credentials could not be read")
)

// The default store locations beneath the xkey data directory
// ($XKEY_HOME/data, e.g. ~/.xkey/data) resolve through the same
// feature-subdirectory constants their owning commands use:
// trustStoreDir (trust.go), which also applies trust.store_path,
// oathStoreFilename (oath.go), and
// passwordStoreFeature (password.go). A private copy of these names here
// previously drifted from the owning command's default -- this package once
// defined its own backupPasswordStoreDir as "passwords" while the static
// password store actually lives at "staticpw" (passwordStoreFeature) -- so a
// default backup silently captured no passwords (go-xkms#936). These are
// exactly the paths the xkey GUI uses when the barrier is not active, so a
// CLI backup captures what the GUI shows.

// backupCASkipReason explains why a CLI-created backup never carries CA
// material: the local CA lives inside the xkmsd daemon and is only reachable
// over the SDK transport, which the offline backup path does not open.
const backupCASkipReason = "no local CA store; xkey CA material is served by the xkmsd daemon"

// backupCmd is the parent command for backup and restore operations.
var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Backup and restore xkey data",
	Long: `Create, restore, and manage encrypted backups of xkey data including
trust store certificates, OATH credentials, and static passwords.

Backups use format version 3: sealed with AES-256-GCM under a fresh random
96-bit nonce per backup. The file is the JSON encoding of
the backup envelope -- magic, format version, KDF record, nonce, and
ciphertext -- so no backed-up value is readable without the password or key
used to create it.

A password is stretched with Argon2id (t=3, m=64 MiB, p=4; PBKDF2-SHA256 when
the Go FIPS 140 module is enabled) under a random salt. The salt and the KDF
parameters are recorded in the envelope header, which is authenticated with
the ciphertext. Version 1 backups, keyed with an unsalted SHA-256 of the
password, and version 2 backups, sealed with XChaCha20-Poly1305, are refused
and never migrated: re-create them with this release.

` + backupPasswordUsage,
}

// backupCreateCmd creates a new encrypted backup.
var backupCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a backup of xkey data",
	Long: `Create an encrypted backup of xkey data. The backup includes trust
store certificates, OATH credentials, and static passwords read from the xkey
data directory ($XKEY_HOME/data, by default ~/.xkey/data).

If no password is supplied (--password-stdin or XKEY_BACKUP_PASSWORD), a
random 256-bit encryption key is generated and printed to stdout in hex
encoding. Store this key securely: without it the backup cannot be read.

The command fails rather than writing an empty file when every data store is
empty or unreachable.

Examples:
  xkey backup create
  xkey backup create --password-stdin < password.txt
  xkey backup create --output /tmp/my-backup.xkb
  XKEY_BACKUP_PASSWORD=... xkey backup create --oath-store /srv/xkey/oath.json`,
	RunE: runBackupCreate,
}

// backupRestoreCmd restores data from an encrypted backup.
var backupRestoreCmd = &cobra.Command{
	Use:   "restore <file>",
	Short: "Restore xkey data from a backup",
	Long: `Restore xkey data from an encrypted backup file. Requires the same
password or key used during backup creation; any other credential fails with
a decryption error and nothing is written.

Restored data is merged into the stores under the xkey data directory
($XKEY_HOME/data). Entries that already exist are reported as skipped.

Examples:
  xkey backup restore ~/.xkey/backups/backup-20250207.xkb --password-stdin < password.txt
  xkey backup restore backup.xkb --key-stdin < key.hex
  XKEY_BACKUP_KEY=aabbccdd... xkey backup restore backup.xkb`,
	Args: cobra.ExactArgs(1),
	RunE: runBackupRestore,
}

// backupListCmd lists available backup files.
var backupListCmd = &cobra.Command{
	Use:   "list",
	Short: "List available backups",
	Long: `List all backup files in the default backup directory (~/.xkey/backups/).

Displays filename, modification date, and file size for each .xkb backup file.

Examples:
  xkey backup list`,
	RunE: runBackupList,
}

// backupContentsCmd shows the manifest of a backup without restoring.
var backupContentsCmd = &cobra.Command{
	Use:   "contents <file>",
	Short: "Show contents of a backup",
	Long: `Show the manifest of an encrypted backup file without restoring.

Decrypts the backup to display item counts, creation date, and device name
without modifying any data. Requires the password or key used to create the
backup.

Examples:
  xkey backup contents backup.xkb --password-stdin < password.txt
  xkey backup contents backup.xkb --key-stdin < key.hex
  XKEY_BACKUP_KEY=aabbccdd... xkey backup contents backup.xkb`,
	Args: cobra.ExactArgs(1),
	RunE: runBackupContents,
}

func init() {
	RootCmd.AddCommand(backupCmd)
	backupCmd.AddCommand(backupCreateCmd)
	backupCmd.AddCommand(backupRestoreCmd)
	backupCmd.AddCommand(backupListCmd)
	backupCmd.AddCommand(backupContentsCmd)

	// Create flags
	backupCreateCmd.Flags().StringP("output", "o", "",
		"Output file path (default: ~/.xkey/backups/backup-{timestamp}.xkb)")
	backupPasswordSource.addFlags(backupCreateCmd)
	addBackupStoreFlags(backupCreateCmd)
	addBarrierPasswordFlags(backupCreateCmd)

	// Restore flags
	backupPasswordSource.addFlags(backupRestoreCmd)
	backupKeySource.addFlags(backupRestoreCmd)
	addBackupStoreFlags(backupRestoreCmd)
	addBarrierPasswordFlags(backupRestoreCmd)

	// Contents flags
	backupPasswordSource.addFlags(backupContentsCmd)
	backupKeySource.addFlags(backupContentsCmd)
}

// addBackupStoreFlags registers the store-location overrides shared by the
// create and restore commands.
func addBackupStoreFlags(cmd *cobra.Command) {
	cmd.Flags().String("trust-store", "",
		"Trust store directory (default: trust.store_path of the configuration, otherwise {xkey-home}/data/trust)")
	cmd.Flags().String("oath-store", "",
		"OATH credential store file, bypassing the barrier "+
			"(default: the barrier-encrypted store when a barrier is initialized, "+
			"otherwise {xkey-home}/data/oath.json)")
	cmd.Flags().String("password-store", "",
		"Static password store directory (default: {xkey-home}/data/staticpw)")
}

// ---------------------------------------------------------------------------
// Manifest display projection
// ---------------------------------------------------------------------------

// backupManifest is the flat display projection of a backup.Manifest. The
// backup service records counts as a list of typed items; the create,
// contents, and restore commands render them from this struct so all three
// print identical labels.
type backupManifest struct {
	CreatedAt    time.Time
	DeviceName   string
	TrustCerts   int
	OATHAccounts int
	Passwords    int
	CACerts      int
	Version      int
}

// backupManifestSetters maps a manifest item type to the display field it
// populates, giving O(1) dispatch per manifest item.
var backupManifestSetters = map[string]func(*backupManifest, int){
	backup.ItemTrustStore: func(v *backupManifest, n int) { v.TrustCerts = n },
	backup.ItemCAData:     func(v *backupManifest, n int) { v.CACerts = n },
	backup.ItemOATH:       func(v *backupManifest, n int) { v.OATHAccounts = n },
	backup.ItemPasswords:  func(v *backupManifest, n int) { v.Passwords = n },
}

// newBackupManifest projects a decrypted service manifest onto the flat
// display struct. Unknown item types are ignored: an older CLI must still be
// able to summarize a backup written by a newer one.
func newBackupManifest(m *backup.Manifest) backupManifest {
	view := backupManifest{
		CreatedAt:  m.Created,
		DeviceName: m.DeviceName,
		Version:    m.Version,
	}
	for _, item := range m.Contents {
		if set, ok := backupManifestSetters[item.Type]; ok {
			set(&view, item.Count)
		}
	}
	return view
}

// writeManifestSummary prints the manifest counts using the labels shared by
// every backup subcommand.
func writeManifestSummary(w io.Writer, view backupManifest) {
	_, _ = fmt.Fprintf(w, "  Version:      %d\n", view.Version)
	_, _ = fmt.Fprintf(w, "  Device:       %s\n", view.DeviceName)
	_, _ = fmt.Fprintf(w, "  Created:      %s\n", view.CreatedAt.Format(time.RFC3339))
	_, _ = fmt.Fprintf(w, "  Trust certs:  %d\n", view.TrustCerts)
	_, _ = fmt.Fprintf(w, "  OATH:         %d\n", view.OATHAccounts)
	_, _ = fmt.Fprintf(w, "  Passwords:    %d\n", view.Passwords)
	if view.CACerts > 0 {
		_, _ = fmt.Fprintf(w, "  CA data:      %d\n", view.CACerts)
	}
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

// runBackupCreate creates an encrypted backup of xkey data.
func runBackupCreate(cmd *cobra.Command, args []string) error {
	output, _ := cmd.Flags().GetString("output")

	// Determine output path
	if output == "" {
		dir, err := getBackupDir()
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
		}
		timestamp := time.Now().Format("20060102-150405")
		output = filepath.Join(dir, fmt.Sprintf("backup-%s.xkb", timestamp))
	}

	// Ensure output directory exists
	outputDir := filepath.Dir(output)
	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return &DetailError{Err: ErrBackupCreateFailed, Detail: fmt.Sprintf(": cannot create backup directory: %v", err)}
	}

	key, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	if err != nil {
		return err
	}
	defer key.Wipe()

	sources, err := resolveBackupSources(cmd, backupStorePathsFromFlags(cmd), true)
	if err != nil {
		return err
	}
	defer sources.Close()

	svc, err := backup.NewService(&backup.Config{DeviceName: getHostname()}, append(sources.readerOptions(),
		backup.WithKeysNotIncluded(keysNotIncluded(cmd, sources, backupKeyLists)))...)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
	}

	encrypted, err := svc.CreateBackup(key)
	if err != nil {
		if errors.Is(err, backup.ErrEmptyBackup) {
			return &DetailError{Err: ErrBackupNoData, Detail: ": " + sources.summary()}
		}
		return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
	}

	// Decrypt the freshly sealed backup before writing it. This both yields
	// the authoritative item counts for the report and proves the file about
	// to be written can be opened with the key the operator was handed.
	manifest, err := svc.GetManifest(encrypted, key)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
	}

	if err := writeEncryptedBackup(output, encrypted); err != nil {
		return err
	}

	size := int64(len(encrypted.Ciphertext))
	if info, statErr := os.Stat(output); statErr == nil {
		size = info.Size()
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Backup created: %s\n", output)
	writeManifestSummary(out, newBackupManifest(manifest))
	_, _ = fmt.Fprintf(out, "  Format:       %s v%d (AES-256-GCM)\n", encrypted.Magic, encrypted.Version)
	_, _ = fmt.Fprintf(out, "  Size:         %s\n", formatSize(size))
	writeSkippedSources(out, sources.skipped)
	writeKeysNotIncluded(out, manifest.KeysNotIncluded)

	return nil
}

// runBackupRestore restores xkey data from an encrypted backup file.
func runBackupRestore(cmd *cobra.Command, args []string) error {
	filePath := args[0]

	if err := requireBackupFile(filePath); err != nil {
		return err
	}

	credential, err := resolveBackupCredential(cmd)
	if err != nil {
		return err
	}
	defer credential.wipe()

	encrypted, err := readEncryptedBackup(filePath)
	if err != nil {
		return err
	}

	key, err := credential.keyFor(encrypted)
	if err != nil {
		return err
	}

	svc, err := backup.NewService(&backup.Config{DeviceName: getHostname()})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
	}

	archive, err := svc.DecryptBackup(encrypted, key)
	if err != nil {
		return classifyBackupDecryptError(err)
	}
	defer archive.Destroy()

	sources, err := resolveBackupSources(cmd, backupStorePathsFromFlags(cmd), false)
	if err != nil {
		return err
	}
	defer sources.Close()

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Restoring from: %s\n", filePath)
	writeManifestSummary(out, newBackupManifest(&archive.Manifest))
	writeKeysNotIncluded(out, archive.Manifest.KeysNotIncluded)
	_, _ = fmt.Fprintln(out)

	results, err := restoreArchive(svc, archive, sources)
	if err != nil {
		return err
	}

	skipped := 0
	var incomplete []string
	for _, result := range results {
		_, _ = fmt.Fprintf(out, "  %-18s restored %d, skipped %d",
			result.ItemType+":", result.Restored, result.Skipped-len(result.Failed))
		if len(result.Failed) > 0 {
			_, _ = fmt.Fprintf(out, ", failed %d", len(result.Failed))
		}
		_, _ = fmt.Fprintln(out)
		for _, msg := range result.Errors {
			outcome := "skipped"
			if slices.Contains(result.Failed, msg) {
				outcome = "failed"
			}
			_, _ = fmt.Fprintf(out, "      %s: %s\n", outcome, msg)
		}
		skipped += result.Skipped
		incomplete = append(incomplete, result.Failed...)
	}

	// Categories present in the archive that the CLI has no writer for are
	// reported as an incomplete restore rather than silently dropped.
	if archive.CAData != nil {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintf(out, "  %s: not restored (%s)\n", backup.ItemCAData, backupCASkipReason)
		incomplete = append(incomplete,
			fmt.Sprintf("%s could not be restored: %s", backup.ItemCAData, backupCASkipReason))
	}
	if len(incomplete) > 0 {
		return &DetailError{Err: ErrBackupRestoreIncomplete, Detail: ": " + strings.Join(incomplete, "; ")}
	}

	_, _ = fmt.Fprintln(out)
	if skipped > 0 {
		_, _ = fmt.Fprintf(out, "Restore completed with %d skipped item(s).\n", skipped)
		return nil
	}
	_, _ = fmt.Fprintln(out, "Restore completed successfully.")

	return nil
}

// runBackupList lists backup files in the default backup directory.
func runBackupList(cmd *cobra.Command, args []string) error {
	dir, err := getBackupDir()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupListFailed, Cause: err}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No backups found.")
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrBackupListFailed, Cause: err}
	}

	var backups []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".xkb" {
			backups = append(backups, e)
		}
	}

	if len(backups) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No backups found.")
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Backups (%d):\n\n", len(backups))
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-40s  %-20s  %s\n", "FILE", "DATE", "SIZE")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-40s  %-20s  %s\n", "----", "----", "----")

	for _, e := range backups {
		info, err := e.Info()
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-40s  %-20s  %s\n",
			e.Name(),
			info.ModTime().Format("2006-01-02 15:04:05"),
			formatSize(info.Size()),
		)
	}
	return nil
}

// runBackupContents shows the manifest of a backup file without restoring.
func runBackupContents(cmd *cobra.Command, args []string) error {
	filePath := args[0]

	if err := requireBackupFile(filePath); err != nil {
		return err
	}

	credential, err := resolveBackupCredential(cmd)
	if err != nil {
		return err
	}
	defer credential.wipe()

	encrypted, err := readEncryptedBackup(filePath)
	if err != nil {
		return err
	}

	key, err := credential.keyFor(encrypted)
	if err != nil {
		return err
	}

	svc, err := backup.NewService(&backup.Config{DeviceName: getHostname()})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
	}

	manifest, err := svc.GetManifest(encrypted, key)
	if err != nil {
		return classifyBackupDecryptError(err)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Backup Contents: %s\n\n", filepath.Base(filePath))
	writeManifestSummary(out, newBackupManifest(manifest))
	_, _ = fmt.Fprintf(out, "  Format:       %s v%d (AES-256-GCM)\n", encrypted.Magic, encrypted.Version)
	_, _ = fmt.Fprintf(out, "  Checksum:     %s\n", manifest.Checksum)
	writeKeysNotIncluded(out, manifest.KeysNotIncluded)

	return nil
}

// ---------------------------------------------------------------------------
// Data sources
// ---------------------------------------------------------------------------

// backupStorePaths holds the on-disk locations of the data stores a backup
// reads from and a restore writes to. An empty field selects the default
// location beneath the xkey data directory.
type backupStorePaths struct {
	trust     string
	oath      string
	passwords string
}

// backupStorePathsFromFlags reads the store-location overrides shared by the
// create and restore commands.
func backupStorePathsFromFlags(cmd *cobra.Command) backupStorePaths {
	trust, _ := cmd.Flags().GetString("trust-store")
	oathPath, _ := cmd.Flags().GetString("oath-store")
	passwords, _ := cmd.Flags().GetString("password-store")
	return backupStorePaths{trust: trust, oath: oathPath, passwords: passwords}
}

// backupSkippedSource records a data category the CLI could not read or
// write, together with the operator-facing reason.
type backupSkippedSource struct {
	Item   string
	Reason string
}

// backupSources holds every data store backing a backup or restore run and
// the categories that had to be skipped.
type backupSources struct {
	trust     *trustStoreAdapter
	oath      *oathStoreAdapter
	passwords *passwordStoreAdapter
	skipped   []backupSkippedSource

	// barriers are the barriers that are open for the lists of keys, by data
	// directory. One is opened once only: its password can come from stdin.
	barriers map[string]*backupBarrier
}

// backupBarrier is the barrier of one data directory, or why it did not open.
type backupBarrier struct {
	backend xkms.StorageBackend
	err     error

	// shared is set when the OATH store owns backend and closes it.
	shared bool
}

// barrierOATHStore is an OATH store with the barrier that holds it.
type barrierOATHStore struct {
	oath.Store
	barrier xkms.StorageBackend
}

// resolveBackupSources opens every data store reachable from the CLI. A store
// that cannot be opened is a hard failure: omitting it would produce a backup
// that silently misses data, or a restore that silently drops it.
//
// strict distinguishes a read (backup create, backup to-device) from a write
// (backup restore, backup from-device, device sync) run:
//
//   - strict=true: a source whose default location has never been written to
//     is reported in sources.skipped and left unopened rather than opened
//     (which would auto-create an empty store and silently report zero
//     entries, go-xkms#936); a source named explicitly with a flag that does
//     not exist is a hard ErrBackupSourceMissing failure, since the operator
//     asked to read a specific path.
//   - strict=false: every source is opened as before, auto-creating its
//     default or explicit location, because a write run always has somewhere
//     new to put its first entry.
//
// The OATH store is barrier-aware (go-xkms#134/#148): resolveOATHBackupStore
// opens it through the same --barrier-password / --barrier-password-file /
// XKEY_BARRIER_PASSWORD reach as `xkey oath` and `xkey device oath-sync`
// (resolveSecretStoreBackend, barrier_store.go), so a backup taken while the
// barrier is active reads the same ciphertext the GUI wrote instead of a
// stale or absent plaintext file. The trust store and password store do not
// have a barrier-backed CLI path yet, so they keep the original refusal:
// back up stale plaintext copies of those two, never.
func resolveBackupSources(cmd *cobra.Command, paths backupStorePaths, strict bool) (*backupSources, error) {
	dataDir, err := backupDataDir()
	if err != nil {
		return nil, err
	}

	// Trust store and password store: unchanged refusal. Back up a stale
	// plaintext copy of neither when their default location is
	// barrier-encrypted; an explicit override opts out of the barrier
	// entirely for that one store.
	if (paths.trust == "" || paths.passwords == "") && barrierRootKeyExists(dataDir) {
		return nil, ErrBackupBarrierEncrypted
	}

	sources := &backupSources{
		skipped: []backupSkippedSource{{Item: backup.ItemCAData, Reason: backupCASkipReason}},
	}

	trustPath := paths.trust
	var trustMissing bool
	if trustPath == "" {
		// The store the trust commands use: trust.store_path when it is set.
		trustPath, err = trustStoreDir()
		if err == nil {
			trustMissing, err = defaultSourceMissing(strict, backup.ItemTrustStore, trustPath)
		}
	} else {
		err = requireExplicitSource(strict, backup.ItemTrustStore, trustPath)
	}
	if err != nil {
		sources.Close()
		return nil, err
	}
	if trustMissing {
		sources.skipped = append(sources.skipped, backupSkippedSource{
			Item: backup.ItemTrustStore, Reason: "no store found at " + trustPath,
		})
	} else {
		trustStore, err := xkeytrust.Open(trustPath)
		if err != nil {
			sources.Close()
			return nil, backupStoreError(backup.ItemTrustStore, trustPath, err)
		}
		sources.trust = &trustStoreAdapter{store: trustStore, path: trustPath}
	}

	oathStore, oathDisplayPath, oathMissing, err := resolveOATHBackupStore(cmd, dataDir, paths.oath, strict)
	if err != nil {
		sources.Close()
		return nil, err
	}
	if oathMissing {
		sources.skipped = append(sources.skipped, backupSkippedSource{
			Item: backup.ItemOATH, Reason: "no store found at " + oathDisplayPath,
		})
	} else {
		sources.oath = &oathStoreAdapter{store: oathStore, path: oathDisplayPath}
		if held, ok := oathStore.(*barrierOATHStore); ok {
			sources.barriers = map[string]*backupBarrier{dataDir: {backend: held.barrier, shared: true}}
		}
	}

	passwordPath := paths.passwords
	var passwordMissing bool
	if passwordPath == "" {
		passwordPath = filepath.Join(dataDir, passwordStoreFeature)
		passwordMissing, err = defaultSourceMissing(strict, backup.ItemPasswords, passwordPath)
	} else {
		err = requireExplicitSource(strict, backup.ItemPasswords, passwordPath)
	}
	if err != nil {
		sources.Close()
		return nil, err
	}
	if passwordMissing {
		sources.skipped = append(sources.skipped, backupSkippedSource{
			Item: backup.ItemPasswords, Reason: "no store found at " + passwordPath,
		})
	} else {
		passwordStore, err := openPasswordStore(passwordPath)
		if err != nil {
			sources.Close()
			return nil, backupStoreError(backup.ItemPasswords, passwordPath, err)
		}
		sources.passwords = &passwordStoreAdapter{store: passwordStore, path: passwordPath}
	}

	return sources, nil
}

// backupStoreError reports a store that could not be opened, naming both the
// data category and the path so the operator can correct it.
func backupStoreError(item, path string, cause error) error {
	return &SentinelCauseError{
		Sentinel: ErrBackupStoreUnavailable,
		Cause:    &WrappedError{Msg: item + " (" + path + ")", Err: cause},
	}
}

// pathExists reports whether path names an existing file or directory. An
// error from the underlying stat other than "not found" (e.g. a parent
// component that is a regular file, ENOTDIR) is returned unchanged so the
// caller can report the real cause instead of treating it as "missing".
func pathExists(path string) (bool, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// requireExplicitSource returns ErrBackupSourceMissing when strict (a read
// run) and the operator-supplied path for item does not exist: reading is
// never allowed to silently auto-create the store the operator explicitly
// named. In non-strict (write) mode, or when the path exists, it returns
// nil, and the caller proceeds to open (and, for a write run, possibly
// create) the store.
func requireExplicitSource(strict bool, item, path string) error {
	if !strict {
		return nil
	}
	exists, err := pathExists(path)
	if err != nil {
		return backupStoreError(item, path, err)
	}
	if !exists {
		return &DetailError{Err: ErrBackupSourceMissing, Detail: fmt.Sprintf(": %s (%s)", item, path)}
	}
	return nil
}

// defaultSourceMissing reports, in strict (read) mode, whether item's
// default location has never been written to, so the caller can skip
// opening it and report it as missing instead of auto-creating an empty
// store and silently backing up nothing from it (go-xkms#936). In
// non-strict (write) mode it always returns false: the destination is
// created on first write, which is the expected outcome for a restore into
// a fresh store.
func defaultSourceMissing(strict bool, item, path string) (bool, error) {
	if !strict {
		return false, nil
	}
	exists, err := pathExists(path)
	if err != nil {
		return false, backupStoreError(item, path, err)
	}
	return !exists, nil
}

// readerOptions returns the backup service options for every opened store.
func (s *backupSources) readerOptions() []backup.Option {
	opts := make([]backup.Option, 0, 3)
	if s.trust != nil {
		opts = append(opts, backup.WithTrustStore(s.trust))
	}
	if s.oath != nil {
		opts = append(opts, backup.WithOATH(s.oath))
	}
	if s.passwords != nil {
		opts = append(opts, backup.WithPasswords(s.passwords))
	}
	return opts
}

// syncOptions returns the sync service options for every opened store. The
// same adapters back both services, so a sync run reads and writes exactly the
// stores a backup would.
func (s *backupSources) syncOptions() []xkeysync.Option {
	opts := make([]xkeysync.Option, 0, 3)
	if s.trust != nil {
		opts = append(opts, xkeysync.WithTrustStore(s.trust))
	}
	if s.oath != nil {
		opts = append(opts, xkeysync.WithOATH(s.oath))
	}
	if s.passwords != nil {
		opts = append(opts, xkeysync.WithPasswords(s.passwords))
	}
	return opts
}

// summary renders every store location and skipped category on one line for
// inclusion in an error message.
func (s *backupSources) summary() string {
	parts := make([]string, 0, 4)
	if s.trust != nil {
		parts = append(parts, backup.ItemTrustStore+" ("+s.trust.path+")")
	}
	if s.oath != nil {
		parts = append(parts, backup.ItemOATH+" ("+s.oath.path+")")
	}
	if s.passwords != nil {
		parts = append(parts, backup.ItemPasswords+" ("+s.passwords.path+")")
	}
	summary := "no data stores opened"
	if len(parts) > 0 {
		summary = "no entries in " + strings.Join(parts, ", ")
	}
	for _, skip := range s.skipped {
		summary += "; " + skip.Item + " skipped: " + skip.Reason
	}
	return summary
}

// Close releases every opened store. Its signature is func() -- every call
// site is a defer or an unconditional teardown call with no error path of
// its own to report through -- so a failure to close a store is logged
// rather than dropped silently.
func (s *backupSources) Close() {
	if s == nil {
		return
	}
	for dir, barrier := range s.barriers {
		if barrier.shared || barrier.backend == nil {
			continue
		}
		if err := barrier.backend.Close(); err != nil {
			slog.Default().Warn("backup: failed to close barrier", "dir", dir, "error", err)
		}
	}
	if s.trust != nil {
		if err := s.trust.Close(); err != nil {
			slog.Default().Warn("backup: failed to close trust store", "error", err)
		}
	}
	if s.oath != nil {
		if err := s.oath.Close(); err != nil {
			slog.Default().Warn("backup: failed to close oath store", "error", err)
		}
	}
	if s.passwords != nil {
		if err := s.passwords.Close(); err != nil {
			slog.Default().Warn("backup: failed to close password store", "error", err)
		}
	}
}

// writeSkippedSources prints the categories that were left out of a backup.
func writeSkippedSources(w io.Writer, skipped []backupSkippedSource) {
	if len(skipped) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "Not included:")
	for _, skip := range skipped {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", skip.Item, skip.Reason)
	}
}

// listedKey is a key that a backup does not hold, with what tells it from
// another key of the same kind, name and place.
type listedKey struct {
	backup.KeyNotIncluded

	// id is what the key is: its credential ID, the fingerprint of its public
	// key, or the store that holds it when the record gives neither.
	id string

	// mark is id as the list shows it beside the name, when the name alone
	// stands for more than one key.
	mark string
}

// inStore identifies each of keys that has no identity of its own by the store
// that holds it.
func inStore(keys []listedKey, store string) []listedKey {
	for i := range keys {
		if keys[i].id == "" {
			keys[i].id = "in " + store
			keys[i].mark = keys[i].id
		}
	}
	return keys
}

// namedKeys returns each key of keys once, in their order. Different keys with
// the same kind, name and place have their mark in the name.
func namedKeys(keys []listedKey) []backup.KeyNotIncluded {
	type identity struct {
		label backup.KeyNotIncluded
		id    string
	}
	known := make(map[identity]bool)
	sharing := make(map[backup.KeyNotIncluded]int)
	var distinct []listedKey
	for _, key := range keys {
		this := identity{label: key.KeyNotIncluded, id: key.id}
		if known[this] {
			continue
		}
		known[this] = true
		sharing[key.KeyNotIncluded]++
		distinct = append(distinct, key)
	}
	named := make([]backup.KeyNotIncluded, 0, len(distinct))
	for _, key := range distinct {
		label := key.KeyNotIncluded
		if sharing[label] > 1 && key.mark != "" {
			label.Name += " " + key.mark
		}
		named = append(named, label)
	}
	return named
}

// backupKeyList reads the keys of one kind that exist on this device. A backup
// holds none of them. read can return keys and an error together: the keys it
// could read, and why the list is not complete.
type backupKeyList struct {
	kind string
	read func(cmd *cobra.Command, sources *backupSources) ([]listedKey, error)
}

// backupKeyLists are the lists of keys that a new backup names as not included.
var backupKeyLists = []backupKeyList{
	{kind: backup.KeyKindSSH, read: readSSHKeysForBackup},
	{kind: backup.KeyKindPIV, read: readPIVKeysForBackup},
	{kind: backup.KeyKindFIDO2, read: readFIDO2KeysForBackup},
}

// keyListTimeout bounds the time that a list from a server can take.
const keyListTimeout = 15 * time.Second

const (
	// pebbleStorageEngine is the engine of a store that is not of files.
	pebbleStorageEngine xkms.StorageEngineKind = "pebble"

	// pebbleManifestPrefix starts the name of a file that each store of that
	// engine has.
	pebbleManifestPrefix = "MANIFEST-"

	// pivNamespacePrefix is where the GUI keeps the certificates of each
	// backend other than software, below the name of the backend.
	pivNamespacePrefix = "backends/"
)

// openBarrier opens the barrier of dataDir for reading a list of keys. It is
// (nil, nil) without a barrier there. It asks for no password: a barrier that
// needs one which was not given stays sealed.
func (s *backupSources) openBarrier(cmd *cobra.Command, dataDir string) (xkms.StorageBackend, error) {
	if opened, ok := s.barriers[dataDir]; ok {
		return opened.backend, opened.err
	}
	opened := &backupBarrier{}
	// A directory of plain files, without the marker of the storage engine,
	// holds no barrier, and the engine refuses to open it.
	exists, err := pathExists(filepath.Join(dataDir, storageEngineMarker))
	if err == nil && exists {
		exists, err = probeBarrierRootKey(dataDir)
	}
	switch {
	case err != nil:
		opened.err = err
	case exists:
		opened.backend, opened.err = openBarrier(barrierPasswordOf(cmd, givenBarrierPassword), dataDir, "")
	}
	if s.barriers == nil {
		s.barriers = make(map[string]*backupBarrier)
	}
	s.barriers[dataDir] = opened
	return opened.backend, opened.err
}

// givenBarrierPassword is resolveBarrierPassword without its last step, the
// question on the terminal.
func givenBarrierPassword(cmd *cobra.Command) (string, error) {
	fromStdin, err := commandFlagBool(cmd, barrierPasswordSource.stdinFlag)
	if err != nil {
		return "", err
	}
	if !fromStdin && commandFlagString(cmd, "barrier-password-file") == "" && os.Getenv(barrierPasswordSource.envVar) == "" {
		return "", ErrBackupKeyListSealed
	}
	return resolveBarrierPassword(cmd)
}

// openKeyStoreDir opens the store of keys in dir with the engine that made it.
// The store is nil when dir holds none, and is then not created.
func openKeyStoreDir(dir string) (xkms.StorageBackend, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) || (err == nil && len(entries) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// The GUI makes its stores with the configured engine, "xkey" with files.
	// Only an engine that made dir may open it: another one would add a store.
	pebble := slices.ContainsFunc(entries, func(entry os.DirEntry) bool {
		return strings.HasPrefix(entry.Name(), pebbleManifestPrefix)
	})
	if !pebble {
		return xkms.NewFileStorageBackend(dir)
	}
	// The engine has no mode for reading beside the program that holds dir.
	backend, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: pebbleStorageEngine, Path: dir})
	if storeInUse(err) {
		slog.Default().Warn("backup: a store of keys is in use", "dir", dir, "error", err)
		return nil, fmt.Errorf("%w: %s", ErrBackupKeyStoreInUse, dir)
	}
	return backend, err
}

// storeInUse reports whether err says that a store is locked. The system says
// so for a lock of another process, and the engine, in words only, for one of
// this process.
func storeInUse(err error) bool {
	return err != nil && (errors.Is(err, syscall.EAGAIN) || strings.Contains(err.Error(), "lock held by current process"))
}

// distinctDirs returns the directories that exist, each of them once whatever
// path leads to it. One that cannot be examined stays, for its error.
func distinctDirs(dirs []string) []string {
	var kept []string
	var known []os.FileInfo
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if os.IsNotExist(err) || slices.Contains(kept, dir) {
			continue
		}
		if err == nil {
			if slices.ContainsFunc(known, func(other os.FileInfo) bool { return os.SameFile(other, info) }) {
				continue
			}
			known = append(known, info)
		}
		kept = append(kept, dir)
	}
	return kept
}

// keyStoreDirs are the places of one kind of keys on this device.
type keyStoreDirs struct {
	// barriers are data directories, whose barrier can hold keys.
	barriers []string

	// files are directories with a store of their own.
	files []string
}

// readKeyStores calls read for each store in dirs that exists, and returns the
// keys of all of them. It counts the stores that read could read at least in
// part. A store that fails adds its error and hides no key of another one.
func (s *backupSources) readKeyStores(cmd *cobra.Command, dirs keyStoreDirs,
	read func(backend xkms.StorageBackend, inBarrier bool) ([]listedKey, error),
) (found []listedKey, stores int, err error) {
	add := func(backend xkms.StorageBackend, dir string, inBarrier bool) {
		keys, readErr := read(backend, inBarrier)
		found = append(found, inStore(keys, dir)...)
		if readErr == nil || len(keys) > 0 {
			stores++
		}
		err = errors.Join(err, readErr)
	}
	for _, dir := range distinctDirs(dirs.barriers) {
		barrier, openErr := s.openBarrier(cmd, dir)
		if openErr != nil {
			err = errors.Join(err, openErr)
		} else if barrier != nil {
			add(barrier, dir, true)
		}
	}
	for _, dir := range distinctDirs(dirs.files) {
		backend, openErr := openKeyStoreDir(dir)
		if openErr != nil {
			err = errors.Join(err, openErr)
		} else if backend != nil {
			add(backend, dir, false)
			err = errors.Join(err, backend.Close())
		}
	}
	return found, stores, err
}

// readSSHKeysForBackup reads the SSH keys of this device, and those of the
// server as well when "xkey ssh" uses one.
func readSSHKeysForBackup(cmd *cobra.Command, sources *backupSources) ([]listedKey, error) {
	dirs, err := sshDirsForBackup()
	var found []listedKey
	for _, dir := range distinctDirs(dirs) {
		keys, readErr := readSSHKeysOf(cmd, func() (sshsdk.Client, func(), error) { return sshClientForBackup(cmd, sources, dir) })
		found = append(found, inStore(keys, dir)...)
		err = errors.Join(err, readErr)
	}
	remote, remoteErr := sshUseServer(cmd)
	if remoteErr != nil || !remote {
		return found, errors.Join(err, remoteErr)
	}
	served, servedErr := readSSHKeysOf(cmd, func() (sshsdk.Client, func(), error) { return sshClient(cmd) })
	return append(found, inStore(served, "the server")...), errors.Join(err, servedErr)
}

// sshDirsForBackup returns the data directories whose SSH keys this device
// uses: "xkey ssh" has that of the home directory, and the GUI that of
// XKEY_DATA_DIR when it is set.
func sshDirsForBackup() ([]string, error) {
	var dirs []string
	cliDir, cliErr := resolveXKeySSHDataDir()
	if cliErr == nil {
		dirs = append(dirs, cliDir)
	}
	guiDir, guiErr := backupDataDir()
	if guiErr == nil {
		dirs = append(dirs, guiDir)
	}
	return dirs, errors.Join(cliErr, guiErr)
}

// readSSHKeysOf lists the SSH keys of the client that open returns. A nil
// client means that there is no store.
func readSSHKeysOf(cmd *cobra.Command, open func() (sshsdk.Client, func(), error)) ([]listedKey, error) {
	client, closeClient, err := open()
	if err != nil || client == nil {
		return nil, err
	}
	defer closeClient()

	ctx, cancel := context.WithTimeout(commandContext(cmd), keyListTimeout)
	defer cancel()
	keys, err := client.Keys().List(ctx, sshsdk.ListKeysRequest{})
	if err != nil {
		return nil, err
	}
	found := make([]listedKey, 0, len(keys))
	for _, key := range keys {
		found = append(found, listedKey{
			KeyNotIncluded: backup.KeyNotIncluded{
				Kind:  backup.KeyKindSSH,
				Name:  key.Scope + "/" + key.Owner + "/" + key.Name,
				Place: key.Backend,
			},
			id:   key.Fingerprint,
			mark: key.Fingerprint,
		})
	}
	return found, nil
}

// sshClientForBackup opens the SSH keys below dataDir: those in its barrier, or
// those in a store of their own when it has none. The client is nil when there
// is no SSH store, which is then not created.
func sshClientForBackup(cmd *cobra.Command, sources *backupSources, dataDir string) (sshsdk.Client, func(), error) {
	barrier, err := sources.openBarrier(cmd, dataDir)
	if err != nil {
		return nil, nil, err
	}
	var storage xkms.StorageBackend
	closeStorage := func() {}
	if barrier != nil {
		storage, err = sshstore.ResolveBackend(dataDir, xkeySSHStorageEngineKind(), barrier)
	} else {
		storage, err = openKeyStoreDir(filepath.Join(dataDir, sshStoreFeature))
	}
	if err != nil || storage == nil {
		return nil, nil, err
	}
	if barrier == nil {
		closeStorage = closeSSHQuiet(storage)
	}

	client, err := embeddedSSHClient(storage)
	if err != nil {
		closeStorage()
		return nil, nil, err
	}
	return client, func() {
		closeSSHQuiet(client)()
		closeStorage()
	}, nil
}

// embeddedSSHClient returns a client that reads the SSH keys in storage. The
// caller keeps storage.
func embeddedSSHClient(storage xkms.StorageBackend) (sshsdk.Client, error) {
	kv, err := xkms.NewKVStoreAdapter(storage)
	if err != nil {
		return nil, err
	}
	stores, err := sshsdk.NewStores(xkms.NewStoreDAOFactory(kv))
	if err != nil {
		return nil, err
	}
	return sshsdk.NewEmbedded(sshsdk.EmbeddedOptions{Stores: stores})
}

// readPIVKeysForBackup reads the PIV certificates of the GUI and those of
// "xkey piv list". Certificates are all that these stores hold, so the list is
// never complete when there is a store: a key that still waits for its
// certificate has no record.
func readPIVKeysForBackup(cmd *cobra.Command, sources *backupSources) ([]listedKey, error) {
	var dirs keyStoreDirs
	dataDir, err := backupDataDir()
	if err == nil {
		dirs.barriers = append(dirs.barriers, dataDir)
		dirs.files = append(dirs.files, filepath.Join(dataDir, pivStorageFeature))
	}

	cfg, cfgErr := buildPIVConfig(cmd)
	err = errors.Join(err, cfgErr)
	inFiles := cfgErr == nil && cfg.StorageType == PIVStorageTypeFile
	if inFiles {
		path, pathErr := resolvePIVStoragePath(cfg)
		if pathErr == nil {
			dirs.files = append(dirs.files, path)
		}
		err = errors.Join(err, pathErr)
	}

	found, stores, storesErr := sources.readKeyStores(cmd, dirs, readPIVStoresForBackup)
	err = errors.Join(err, storesErr)
	if cfgErr == nil && !inFiles {
		keys, hardwareErr := readPIVHardwareForBackup(cfg)
		found = append(found, inStore(keys, string(cfg.StorageType))...)
		if hardwareErr == nil {
			stores++
		}
		err = errors.Join(err, hardwareErr)
	}
	switch {
	case len(found) > 0:
		err = errors.Join(err, ErrBackupKeyListCertificatesOnly)
	case stores > 0:
		err = errors.Join(err, ErrBackupKeyListNoCertificates)
	}
	return found, err
}

// readPIVHardwareForBackup lists the certificates that "xkey piv" keeps in the
// TPM or in a token.
func readPIVHardwareForBackup(cfg *PIVConfig) (found []listedKey, err error) {
	if cfg.StorageType == PIVStorageTypePKCS11 && cfg.PKCS11PIN == "" {
		return nil, ErrBackupKeyListNoPIN
	}
	storage, err := createPIVStorage(cfg, slog.Default())
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, storage.Close()) }()
	return pivKeysIn(storage, "")
}

// readPIVStoresForBackup lists the certificates in backend: those at its root,
// and those that the GUI keeps apart for each other backend.
func readPIVStoresForBackup(backend xkms.StorageBackend, _ bool) ([]listedKey, error) {
	found, err := readPIVStoreForBackup(backend, "")
	records, listErr := backend.List(context.Background(), pivNamespacePrefix)
	err = errors.Join(err, listErr)

	var names []string
	for _, record := range records {
		name, _, nested := strings.Cut(strings.TrimPrefix(record, pivNamespacePrefix), "/")
		if nested && name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		namespace, nsErr := xkms.NewStoragePrefixBackend(backend, pivNamespacePrefix+name+"/")
		if nsErr != nil {
			err = errors.Join(err, nsErr)
			continue
		}
		keys, readErr := readPIVStoreForBackup(namespace, name)
		found = append(found, keys...)
		err = errors.Join(err, readErr)
	}
	return found, err
}

// readPIVStoreForBackup lists the certificates of one store in backend, which
// stays open.
func readPIVStoreForBackup(backend xkms.StorageBackend, place string) ([]listedKey, error) {
	daos, err := xkms.NewBackendDAOFactory(backend)
	if err != nil {
		return nil, err
	}
	storage, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	if err != nil {
		return nil, err
	}
	return pivKeysIn(storage, place)
}

// pivKeysIn names the slots of storage. The record of a slot does not say where
// its key is, and the configured backend can be another one than the backend that
// made it, so place is empty unless the store is that of one backend.
func pivKeysIn(storage xkms.PIVCertificateStorage, place string) ([]listedKey, error) {
	slots, err := storage.List()
	if err != nil {
		return nil, err
	}
	found := make([]listedKey, 0, len(slots))
	for _, slot := range slots {
		key := listedKey{KeyNotIncluded: backup.KeyNotIncluded{
			Kind:  backup.KeyKindPIV,
			Name:  fmt.Sprintf("%s (%s)", slot.Slot, xkms.PIVSlotName(slot.Slot)),
			Place: place,
		}}
		// A slot whose certificate does not load is still named.
		if certificate, err := storage.Retrieve(slot.Slot); err != nil {
			slog.Default().Warn("backup: failed to read a PIV certificate", "slot", slot.Slot, "error", err)
		} else {
			digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
			key.id = "public key SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
			key.mark = key.id
		}
		found = append(found, key)
	}
	return found, nil
}

// readFIDO2KeysForBackup reads the credentials that "xkey fido2" and the GUI
// keep. A record that names no key backend gives no place.
func readFIDO2KeysForBackup(cmd *cobra.Command, sources *backupSources) ([]listedKey, error) {
	dirs, err := fido2DirsForBackup()
	found, _, storesErr := sources.readKeyStores(cmd, dirs, readFIDO2StoreForBackup)
	return found, errors.Join(err, storesErr)
}

// readFIDO2StoreForBackup lists the credentials in backend, which stays open.
func readFIDO2StoreForBackup(backend xkms.StorageBackend, inBarrier bool) (found []listedKey, err error) {
	prefix := fido2FileKeyPrefix
	if inBarrier {
		prefix = fido2BarrierKeyPrefix
	}
	storage, closeStorage, err := openFIDO2StorageForBackup(backend, prefix, func() error { return nil })
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, closeStorage()) }()

	ids, err := storage.ListAll()
	if err != nil {
		return nil, err
	}
	unread := 0
	for _, id := range ids {
		credential, err := storage.Load(id)
		if err != nil {
			slog.Default().Warn("backup: failed to read a FIDO2 credential", "error", err)
			unread++
			continue
		}
		found = append(found, listedKey{
			KeyNotIncluded: backup.KeyNotIncluded{
				Kind:  backup.KeyKindFIDO2,
				Name:  fido2CredentialName(credential),
				Place: string(credential.BackendID),
			},
			id:   hex.EncodeToString(credential.CredentialID),
			mark: fido2CredentialMark(credential),
		})
		clear(credential.HMACSecretKey)
		releaseStoredKey(credential)
	}
	if unread > 0 {
		return found, fmt.Errorf("%w: %d of %d", ErrBackupCredentialUnread, unread, len(ids))
	}
	return found, nil
}

// fido2CredentialName names a credential by its site and its user, or by the
// start of its ID when the record names no user.
func fido2CredentialName(credential *authenticator.StoredCredential) string {
	return fmt.Sprintf("%s (%s)", credential.RPID, firstNonEmpty(
		credential.UserName, credential.UserDisplayName, fido2CredentialMark(credential)))
}

// fido2CredentialMark shows the start of the ID of a credential.
func fido2CredentialMark(credential *authenticator.StoredCredential) string {
	id := credential.CredentialID
	return "credential " + hex.EncodeToString(id[:min(len(id), 8)])
}

// fido2CredentialList is the part of a FIDO2 storage that a list needs.
type fido2CredentialList interface {
	authenticator.StatefulCredentialStorage
	authenticator.ListableStorage
	WaitForIndex()
}

// fido2DirsForBackup returns where the GUI keeps its credentials, and where
// "xkey fido2" does by its settings. Memory storage keeps nothing.
func fido2DirsForBackup() (keyStoreDirs, error) {
	var dirs keyStoreDirs
	dataDir, err := backupDataDir()
	if err == nil {
		dirs.barriers = append(dirs.barriers, dataDir)
		dirs.files = append(dirs.files, filepath.Join(dataDir, "fido2"))
	}

	cfg, cfgErr := selectedConfig()
	if cfgErr != nil {
		return dirs, errors.Join(err, cfgErr)
	}
	stored := &FIDO2Config{
		StorageType: FIDO2StorageType(fido2Setting("fido2.storage", cfg.FIDO2.Storage)),
		StoragePath: fido2Setting("fido2.storage_path", cfg.FIDO2.StoragePath),
	}
	var dir string
	var dirErr error
	switch stored.StorageType {
	case FIDO2StorageTypeFile:
		if dir, dirErr = resolveFIDO2StoragePath(stored); dirErr == nil {
			dirs.files = append(dirs.files, dir)
		}
	case FIDO2StorageTypeBarrier:
		// "xkey fido2" opens the barrier of the home directory, and the GUI
		// that of XKEY_DATA_DIR when it is set.
		if dir, dirErr = resolveXKeySSHDataDir(); dirErr == nil {
			dirs.barriers = append(dirs.barriers, dir)
		}
	}
	return dirs, errors.Join(err, dirErr)
}

// openFIDO2StorageForBackup reads the credentials in backend, which
// closeBackend closes after the storage.
func openFIDO2StorageForBackup(backend xkms.StorageBackend, prefix string, closeBackend func() error) (fido2CredentialList, func() error, error) {
	storage, err := authenticator.NewBackendStorage(backend, prefix)
	if err != nil {
		return nil, nil, errors.Join(err, closeBackend())
	}
	return storage, func() error {
		// The storage reads backend in the background until its index is ready.
		storage.WaitForIndex()
		return errors.Join(storage.Close(), closeBackend())
	}, nil
}

// fido2Setting is the value of a setting of "xkey fido2" in the order that
// buildFIDO2Config reads it: flag or environment, configuration, default.
func fido2Setting(key, configured string) string {
	if configured != "" && !viper.IsSet(key) {
		return configured
	}
	return viper.GetString(key)
}

// keysNotIncluded reads lists for the manifest of a new backup. A list that
// cannot be read is recorded as incomplete and does not fail the backup.
func keysNotIncluded(cmd *cobra.Command, sources *backupSources, lists []backupKeyList) *backup.KeysNotIncluded {
	found := &backup.KeysNotIncluded{}
	var all []listedKey
	for _, list := range lists {
		keys, err := list.read(cmd, sources)
		all = append(all, keys...)
		if err != nil {
			// Joined errors are on a line each, and a reason is one line.
			reason := strings.ReplaceAll(err.Error(), "\n", "; ")
			found.Incomplete = append(found.Incomplete, backup.IncompleteKeyList{Kind: list.kind, Reason: reason})
		}
	}
	found.Keys = namedKeys(all)
	return found
}

// writeKeysNotIncluded prints the keys that the manifest of a backup names as
// not included. They are apart from the categories of writeSkippedSources: a
// skipped category can be in the next backup, these keys are in none. A nil
// list means that the backup does not record them.
func writeKeysNotIncluded(w io.Writer, list *backup.KeysNotIncluded) {
	if list == nil {
		_, _ = fmt.Fprintln(w, "Keys not in this backup: not recorded (the backup does not say which keys it leaves out)")
		return
	}
	if len(list.Keys) == 0 && len(list.Incomplete) == 0 {
		_, _ = fmt.Fprintln(w, "Keys not in this backup: none found when it was made")
		return
	}
	_, _ = fmt.Fprintln(w, "Keys not in this backup:")
	for _, key := range list.Keys {
		_, _ = fmt.Fprintf(w, "  %s: %s  place: %s\n",
			printableText(key.Kind), printableText(key.Name), printableText(firstNonEmpty(key.Place, unknownKeyPlace)))
	}
	for _, missing := range list.Incomplete {
		_, _ = fmt.Fprintf(w, "  %s: the list is incomplete: %s\n",
			printableText(missing.Kind), printableText(missing.Reason))
	}
}

// printableText returns text on one line and without control characters. Parts
// of a key's name come from outside xkey, such as the account name at a
// website.
func printableText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text)
}

// backupDataDir returns the xkey data directory holding the GUI-visible
// stores, resolved through the CLI's single data-dir chain (resolveDataDir)
// so XKEY_HOME, portable mode, XKEY_DATA_DIR and `data_dir` all apply —
// the same resolution the root command performs, without a private
// fallback that could drift from it.
func backupDataDir() (string, error) {
	dataDir, err := resolveDataDir("")
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrBackupStoreUnavailable, Cause: err}
	}
	return dataDir, nil
}

// resolveOATHBackupStore opens the OATH store a backup create/restore run
// reads or writes. An explicit --oath-store path always selects the plain
// file at that path: the operator asked for a specific file, so the barrier
// decision does not apply, matching how xkey oath's --store override
// behaves. The default location goes through resolveSecretStoreBackend
// (barrier_store.go), the same "is the barrier initialised? open it, or
// warn" decision xkey oath and xkey device oath-sync use, so a backup taken
// with a barrier active reads the same ciphertext the GUI wrote instead of a
// stale or absent plaintext file.
//
// strict carries the same read/write meaning as resolveBackupSources: in
// strict (read) mode an explicit --oath-store path that does not exist is a
// hard error, and a default oathStoreFilename that has never been written to
// is reported back as missing (missing=true, store=nil) instead of being
// auto-created and silently backed up as empty. The barrier-backed path never
// reports missing: whether the barrier itself is reachable is
// resolveSecretStoreBackend's decision, not an existence check on a file.
//
// Returns the opened store (nil when missing) and the path or barrier
// location to use in error, summary, and skipped-source messages.
func resolveOATHBackupStore(cmd *cobra.Command, dataDir, oathPath string, strict bool) (store oath.Store, path string, missing bool, err error) {
	if oathPath != "" {
		if err := requireExplicitSource(strict, backup.ItemOATH, oathPath); err != nil {
			return nil, oathPath, false, err
		}
		store, err := openOATHStores(nil, oathPath)
		if err != nil {
			return nil, oathPath, false, backupStoreError(backup.ItemOATH, oathPath, err)
		}
		return store, oathPath, false, nil
	}

	defaultPath := filepath.Join(dataDir, oathStoreFilename)

	backend, opened, err := resolveSecretStoreBackend(cmd, dataDir, "OATH", slog.Default())
	if err != nil {
		return nil, defaultPath, false, backupStoreError(backup.ItemOATH, defaultPath, err)
	}
	if opened {
		store, err := openOATHStores(backend, defaultPath)
		if err != nil {
			return nil, "barrier:oath/", false, backupStoreError(backup.ItemOATH, "barrier:oath/", err)
		}
		return &barrierOATHStore{Store: store, barrier: backend}, "barrier:oath/", false, nil
	}

	oathMissing, err := oathPartitionsMissing(strict, defaultPath)
	if err != nil {
		return nil, defaultPath, false, err
	}
	if oathMissing {
		return nil, defaultPath, true, nil
	}

	store, err = openOATHStores(nil, defaultPath)
	if err != nil {
		return nil, defaultPath, false, backupStoreError(backup.ItemOATH, defaultPath, err)
	}
	return store, defaultPath, false, nil
}

// oathPartitionsMissing is defaultSourceMissing for the OATH file store set:
// the source is missing only when no backend's partition file beside path
// exists, so credentials held only by a non-default backend are backed up.
func oathPartitionsMissing(strict bool, path string) (bool, error) {
	if !strict {
		return false, nil
	}
	ids, _ := backendregistry.ConfiguredFor(loadedConfig, backendregistry.CapOATH)
	for _, id := range ids {
		partition, err := oath.FilePartitionPath(path, id)
		if err != nil {
			return false, backupStoreError(backup.ItemOATH, path, err)
		}
		missing, err := defaultSourceMissing(strict, backup.ItemOATH, partition)
		if err != nil || !missing {
			return false, err
		}
	}
	return true, nil
}

// ---------------------------------------------------------------------------
// Store adapters
// ---------------------------------------------------------------------------

// Compile-time proof that each adapter satisfies every service contract it is
// wired into. The sync accessors extend the backup reader/writer pairs with
// the lookups the merge step needs, so one adapter serves both services.
var (
	_ backup.TrustStoreReader = (*trustStoreAdapter)(nil)
	_ backup.TrustStoreWriter = (*trustStoreAdapter)(nil)
	_ backup.OATHReader       = (*oathStoreAdapter)(nil)
	_ backup.OATHWriter       = (*oathStoreAdapter)(nil)
	_ backup.PasswordReader   = (*passwordStoreAdapter)(nil)
	_ backup.PasswordWriter   = (*passwordStoreAdapter)(nil)

	_ xkeysync.TrustStoreAccessor = (*trustStoreAdapter)(nil)
	_ xkeysync.OATHAccessor       = (*oathStoreAdapter)(nil)
	_ xkeysync.PasswordAccessor   = (*passwordStoreAdapter)(nil)
)

// trustStoreAdapter bridges the xkey trust store to the backup service,
// translating trust-store metadata into the service's storage-neutral form.
type trustStoreAdapter struct {
	store *xkeytrust.Store
	path  string
}

// Certificates returns every certificate held by the trust store.
func (a *trustStoreAdapter) Certificates() ([]*x509.Certificate, error) {
	return a.store.Certificates()
}

// Metadata returns the backup-facing metadata for one certificate.
func (a *trustStoreAdapter) Metadata(fingerprint string) (*backup.CertMetadataInfo, error) {
	meta, err := a.store.Metadata(fingerprint)
	if err != nil {
		return nil, err
	}
	return &backup.CertMetadataInfo{
		Fingerprint: meta.Fingerprint,
		Purpose:     string(meta.Purpose),
		Source:      meta.Source,
		Tags:        meta.Tags,
	}, nil
}

// ImportPEM imports PEM-encoded certificates with caller-chosen metadata.
// Restore and sync both write through it, so every certificate is filed under
// the purpose its caller chose -- the purpose the archive recorded, or
// PurposeSynced -- instead of being auto-classified into an anchor purpose
// (#1304, #1312).
func (a *trustStoreAdapter) ImportPEM(pemData []byte, opts *truststore.AddCertificateOptions) (truststore.ImportResult, error) {
	return a.store.ImportPEM(pemData, opts)
}

// Contains reports whether a certificate with the given fingerprint is
// already held, so a sync merge can skip it instead of re-importing.
func (a *trustStoreAdapter) Contains(fingerprint string) (bool, error) {
	return a.store.Contains(fingerprint)
}

// Close releases the underlying trust store.
func (a *trustStoreAdapter) Close() error { return a.store.Close() }

// oathStoreAdapter bridges the xkey OATH credential store to the backup
// service's reader and writer contracts. store is the oath.Store interface
// rather than a concrete type because it may be barrier-backed
// (oath.BackendStore) or a plain file (oath.FileStore) depending on how
// resolveOATHBackupStore opened it.
type oathStoreAdapter struct {
	store oath.Store
	path  string
}

// List returns every stored OATH credential in backup form.
func (a *oathStoreAdapter) List() ([]*backup.OATHCredentialInfo, error) {
	creds, err := a.store.List()
	if err != nil {
		return nil, err
	}
	defer destroyOATHCredentials(creds)
	out := make([]*backup.OATHCredentialInfo, 0, len(creds))
	for _, cred := range creds {
		info, convErr := oathCredentialToInfo(cred)
		if convErr != nil {
			for _, built := range out {
				built.Destroy()
			}
			return nil, convErr
		}
		out = append(out, info)
	}
	return out, nil
}

// Get returns one stored OATH credential in backup form. It reports the
// store's not-found error unchanged so a sync merge can tell "absent" from
// "unreadable".
func (a *oathStoreAdapter) Get(id string) (*backup.OATHCredentialInfo, error) {
	cred, err := a.store.Get(id)
	if err != nil {
		return nil, err
	}
	defer cred.Destroy()
	return oathCredentialToInfo(cred)
}

// Add writes one restored OATH credential back to the store.
func (a *oathStoreAdapter) Add(info *backup.OATHCredentialInfo) error {
	cred, err := oathInfoToCredential(info, time.Now().UTC())
	if err != nil {
		return err
	}
	defer cred.Destroy()
	return a.store.Add(cred)
}

// Update replaces an existing OATH credential, preserving its creation time.
func (a *oathStoreAdapter) Update(info *backup.OATHCredentialInfo) error {
	existing, err := a.store.Get(info.ID)
	if err != nil {
		return err
	}
	defer existing.Destroy()
	cred, err := oathInfoToCredential(info, existing.CreatedAt)
	if err != nil {
		return err
	}
	defer cred.Destroy()
	// An update never moves a credential: it stays in the backend that
	// holds it, whatever backend (or none) the incoming record names.
	cred.BackendID = existing.BackendID
	return a.store.Update(cred)
}

// Close releases the underlying OATH store.
func (a *oathStoreAdapter) Close() error { return a.store.Close() }

// oathCredentialToInfo converts a stored credential to the service-facing
// form shared by the backup and sync services. The secret is adopted into
// protected memory; the returned error is backup.ErrProtectedMemory
// (wrapped) when that allocation fails.
func oathCredentialToInfo(cred *oath.Credential) (*backup.OATHCredentialInfo, error) {
	info := &backup.OATHCredentialInfo{
		ID:          cred.ID,
		Name:        cred.Name,
		Issuer:      cred.Issuer,
		AccountName: cred.AccountName,
		BackendID:   cred.BackendID,
		Type:        cred.Type,
		Algorithm:   cred.Algorithm,
		Digits:      cred.Digits,
		Period:      cred.Period,
		Counter:     oathCounterToInt64(cred.Counter),
	}
	secret, err := cred.Secret()
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(secret)
	if err := info.SetSecret(secret); err != nil {
		info.Destroy()
		return nil, err
	}
	return info, nil
}

// oathInfoToCredential converts the service-facing form back to a stored
// credential, stamping the given creation time. The secret is adopted into
// protected memory; the error is oath.ErrProtectedMemory (wrapped) when that
// allocation fails.
func oathInfoToCredential(info *backup.OATHCredentialInfo, createdAt time.Time) (*oath.Credential, error) {
	cred := &oath.Credential{
		ID:          info.ID,
		Name:        info.Name,
		Issuer:      info.Issuer,
		AccountName: info.AccountName,
		BackendID:   info.BackendID,
		Type:        info.Type,
		Algorithm:   info.Algorithm,
		Digits:      info.Digits,
		Period:      info.Period,
		Counter:     oathCounterFromInt64(info.Counter),
		CreatedAt:   createdAt,
	}
	secret, err := info.Secret()
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(secret)
	if err := cred.SetSecret(secret); err != nil {
		return nil, err
	}
	return cred, nil
}

// oathCounterToInt64 converts an HOTP counter to the backup service's signed
// representation, clamping the values above math.MaxInt64 that cannot occur
// in practice so the conversion can never wrap negative.
func oathCounterToInt64(counter uint64) int64 {
	if counter > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(counter)
}

// oathCounterFromInt64 converts a backup HOTP counter back to the store's
// unsigned representation, clamping negatives to zero.
func oathCounterFromInt64(counter int64) uint64 {
	if counter < 0 {
		return 0
	}
	return uint64(counter)
}

// passwordStoreAdapter bridges the static password store to the backup
// service's reader and writer contracts.
type passwordStoreAdapter struct {
	store *localPasswordStore
	path  string
}

// List returns every stored static password in backup form.
func (a *passwordStoreAdapter) List() ([]*backup.PasswordInfo, error) {
	passwords, err := a.store.List()
	if err != nil {
		return nil, err
	}
	out := make([]*backup.PasswordInfo, 0, len(passwords))
	for _, pw := range passwords {
		info, convErr := passwordToInfo(pw)
		if convErr != nil {
			for _, built := range out {
				built.Destroy()
			}
			return nil, convErr
		}
		out = append(out, info)
	}
	return out, nil
}

// Get returns one stored password in backup form. It reports the store's
// not-found error unchanged so a sync merge can tell "absent" from
// "unreadable".
func (a *passwordStoreAdapter) Get(id string) (*backup.PasswordInfo, error) {
	pw, err := a.store.Get(id)
	if err != nil {
		return nil, err
	}
	return passwordToInfo(pw)
}

// Add writes one restored static password back to the store. The store
// derives the entry ID from the name and folder, so restoring preserves
// identity without carrying the stored ID across.
func (a *passwordStoreAdapter) Add(info *backup.PasswordInfo) error {
	pw, err := staticPasswordFromInfo(info)
	if err != nil {
		return err
	}
	return a.store.Add(pw)
}

// staticPasswordFromInfo builds the store's entry from the service-facing
// form. xkms.StaticPassword.Password is a string-typed field (the entry is
// bound to the GUI and written to the store as JSON), so the password becomes
// a string here and only here; the byte copy it is made from is wiped.
func staticPasswordFromInfo(info *backup.PasswordInfo) (*xkms.StaticPassword, error) {
	password, err := info.Password()
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(password)
	return &xkms.StaticPassword{
		Name:       info.Name,
		Title:      info.Title,
		Username:   info.Username,
		Password:   string(password),
		URL:        info.URL,
		Notes:      info.Notes,
		FolderPath: info.FolderPath,
	}, nil
}

// Update replaces an existing password entry. The store keys entries by an ID
// derived from name and folder, so the stored ID is resolved first rather than
// trusting the ID the remote peer supplied.
func (a *passwordStoreAdapter) Update(info *backup.PasswordInfo) error {
	existing, err := a.store.Get(info.ID)
	if err != nil {
		return err
	}
	pw, err := staticPasswordFromInfo(info)
	if err != nil {
		return err
	}
	pw.ID = existing.ID
	return a.store.Update(pw)
}

// passwordToInfo converts a stored password to the service-facing form
// shared by the backup and sync services. The password is adopted into
// protected memory; the returned error is backup.ErrProtectedMemory
// (wrapped) when that allocation fails.
func passwordToInfo(pw *xkms.StaticPassword) (*backup.PasswordInfo, error) {
	info := &backup.PasswordInfo{
		ID:         pw.ID,
		Name:       pw.Name,
		Title:      pw.Title,
		Username:   pw.Username,
		URL:        pw.URL,
		Notes:      pw.Notes,
		FolderPath: pw.FolderPath,
	}
	// []byte(pw.Password) copies the stored string into a slice that can be
	// wiped; the string itself is the store's and outlives this call.
	password := []byte(pw.Password)
	defer secure.Wipe(password)
	if err := info.SetPassword(password); err != nil {
		info.Destroy()
		return nil, err
	}
	return info, nil
}

// Close releases the underlying password store.
func (a *passwordStoreAdapter) Close() error { return a.store.Close() }

// ---------------------------------------------------------------------------
// Restore helpers
// ---------------------------------------------------------------------------

// restoreArchive writes every category the archive carries back to its store
// and returns one result per category that held data.
func restoreArchive(svc *backup.Service, archive *backup.Archive, sources *backupSources) ([]*backup.RestoreResult, error) {
	results := make([]*backup.RestoreResult, 0, 3)

	if archive.TrustStore != nil && len(archive.TrustStore.Certificates) > 0 {
		result, err := svc.RestoreTrustStore(archive, sources.trust)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
		}
		results = append(results, result)
	}

	if len(archive.OATHCreds) > 0 {
		result, err := svc.RestoreOATH(archive, sources.oath)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
		}
		results = append(results, result)
	}

	if len(archive.Passwords) > 0 {
		result, err := svc.RestorePasswords(archive, sources.passwords)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
		}
		results = append(results, result)
	}

	return results, nil
}

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

// writeEncryptedBackup serializes a sealed backup to disk. The on-disk format
// is the JSON encoding of backup.EncryptedBackup: a plaintext envelope
// carrying the magic value, format version, nonce, and the sealed archive as
// base64 ciphertext. Every backed-up value lives inside the ciphertext.
func writeEncryptedBackup(path string, encrypted *backup.EncryptedBackup) error {
	data, err := json.Marshal(encrypted)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
	}
	if err := fsutil.WriteFileAtomic(path, data, 0600); err != nil {
		return &SentinelCauseError{Sentinel: ErrBackupCreateFailed, Cause: err}
	}
	return nil
}

// readEncryptedBackup loads the envelope written by writeEncryptedBackup. The
// envelope's magic value and version are validated by the backup service when
// the archive is decrypted.
func readEncryptedBackup(path string) (*backup.EncryptedBackup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
	}
	var encrypted backup.EncryptedBackup
	if err := json.Unmarshal(data, &encrypted); err != nil {
		return nil, &DetailError{
			Err:    ErrBackupDecryptFailed,
			Detail: ": file is not an xkey backup envelope",
		}
	}
	return &encrypted, nil
}

// requireBackupFile reports whether the given backup file is readable.
func requireBackupFile(path string) error {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return &DetailError{Err: ErrBackupFileNotFound, Detail: fmt.Sprintf(": %s", path)}
		}
		return &SentinelCauseError{Sentinel: ErrBackupRestoreFailed, Cause: err}
	}
	return nil
}

// backupDecryptReasons maps a backup service failure to the operator-facing
// explanation the CLI prints, checked in order.
var backupDecryptReasons = []struct {
	sentinel error
	reason   string
}{
	{backup.ErrDecryptionFailed, "incorrect password or key"},
	{backup.ErrCorruptedBackup, "checksum mismatch: the backup file is corrupt"},
	{backup.ErrLegacyBackupFormat, "unsalted version 1 backup format is no longer supported; re-create the backup"},
	{backup.ErrVersionMismatch, "unsupported backup format version"},
	{backup.ErrInvalidBackup, "file is not an xkey backup envelope"},
	{backup.ErrNotPasswordSealed, "backup was sealed with a raw key; supply it with --key-stdin or XKEY_BACKUP_KEY"},
	{backup.ErrKeyDerivationFailed, "the backup's key-derivation record is invalid or has been altered"},
}

// BackupDecryptError is an ErrBackupDecryptFailed carrying the
// operator-facing reason and the backup service error it was classified
// from. errors.Is matches both ErrBackupDecryptFailed and the cause, so a
// caller can still tell, say, a refused legacy file from a wrong password.
type BackupDecryptError struct {
	Reason string
	Cause  error
}

// Error implements the error interface.
func (e *BackupDecryptError) Error() string {
	return ErrBackupDecryptFailed.Error() + ": " + e.Reason
}

// Unwrap returns ErrBackupDecryptFailed and the cause.
func (e *BackupDecryptError) Unwrap() []error {
	return []error{ErrBackupDecryptFailed, e.Cause}
}

// classifyBackupDecryptError converts a backup service decryption failure
// into an ErrBackupDecryptFailed-rooted error naming the specific reason.
func classifyBackupDecryptError(err error) error {
	for _, candidate := range backupDecryptReasons {
		if errors.Is(err, candidate.sentinel) {
			return &BackupDecryptError{Reason: candidate.reason, Cause: err}
		}
	}
	return &SentinelCauseError{Sentinel: ErrBackupDecryptFailed, Cause: err}
}

// ---------------------------------------------------------------------------
// Key material
// ---------------------------------------------------------------------------

// backupsDirName is the backup directory under the xKey home.
const backupsDirName = "backups"

// sshStoreFeature is the directory of the SSH keys in the data directory.
const sshStoreFeature = "ssh"

// getBackupDir returns the default backup directory, backups/ under the
// resolved xKey home, so a backup lands inside the home that XKEY_HOME or
// portable mode selected and not under $HOME regardless (#442). A home
// that cannot be resolved is an error, never a silent fallback.
func getBackupDir() (string, error) {
	home, err := xhome.Resolve()
	if err != nil {
		return "", err
	}
	return filepath.Join(home.Root, backupsDirName), nil
}

// backupPasswordSource is the one way a backup password enters the CLI. It
// follows the PIN convention (pin_input.go): standard input or the
// environment, never a value flag -- a "--password" value is visible to
// every other process on the host via 'ps' (go-xkms#1202).
var backupPasswordSource = pinSource{
	label:      "backup password",
	stdinFlag:  "password-stdin",
	envVar:     "XKEY_BACKUP_PASSWORD",
	stdinEmpty: ErrBackupPasswordStdinEmpty,
	stdinRead:  ErrBackupPasswordStdinRead,
}

// backupPasswordUsage is the operator-facing description of the two backup
// password sources, embedded in the backup command help.
const backupPasswordUsage = `The backup password may be supplied two ways, in precedence order:

  --password-stdin       read the password from standard input (preferred:
                         it keeps the password out of the process list and
                         the shell history)
  XKEY_BACKUP_PASSWORD   environment variable

There is no "--password" value flag: a value on the command line is visible
to every other process on the host via 'ps'.

"backup restore" and "backup contents" accept a raw key the same two ways
instead of a password:

  --key-stdin             read the hex-encoded key from standard input
  XKEY_BACKUP_KEY         environment variable

There is no "--key" value flag either, for the same reason.`

// backupKeySource is the one way a raw hex-encoded backup key enters the
// CLI, for "backup restore", "backup contents" and "backup from-device". It
// follows the PIN convention (pin_input.go): standard input or the
// environment, never a value flag -- a "--key" value is visible to every
// other process on the host via 'ps' (go-xkms#1209).
var backupKeySource = pinSource{
	label:      "backup key",
	stdinFlag:  "key-stdin",
	envVar:     "XKEY_BACKUP_KEY",
	stdinEmpty: ErrBackupKeyStdinEmpty,
	stdinRead:  ErrBackupKeyStdinRead,
}

// resolveSealingKey returns the key a new backup is sealed with: derived
// from the backup password when one is supplied, otherwise generated at
// random and printed so the operator can keep it. The password is wiped
// once the key is derived. sentinel names the operation a failure belongs
// to. The caller wipes the returned key.
func resolveSealingKey(cmd *cobra.Command, sentinel error) (*backup.Key, error) {
	out := cmd.OutOrStdout()
	password, err := backupPasswordSource.resolveBytes(cmd)
	if err != nil {
		return nil, err
	}
	defer enclave.Wipe(password)

	if len(password) > 0 {
		key, err := backup.NewPasswordKey(password)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: sentinel, Cause: err}
		}
		_, _ = fmt.Fprintln(out, "Using password-derived encryption key (Argon2id, salted).")
		return key, nil
	}

	key, err := backup.GenerateKey()
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: sentinel, Cause: err}
	}
	_, _ = fmt.Fprintf(out, "Generated encryption key (save this):\n  %s\n\n", hex.EncodeToString(key.Bytes()))
	return key, nil
}

// backupCredential is what the operator supplied to open a backup: a
// password, whose key can only be derived once the envelope's KDF record has
// been read, or a raw key. Exactly one is set.
type backupCredential struct {
	password *secure.Buffer
	key      *backup.Key
}

// resolveBackupCredential resolves the credential for opening a backup,
// before the envelope is read, so a missing credential fails fast. The
// backup password takes precedence over --key. The caller calls wipe.
func resolveBackupCredential(cmd *cobra.Command) (*backupCredential, error) {
	password, err := backupPasswordSource.resolveBytes(cmd)
	if err != nil {
		return nil, err
	}
	if len(password) > 0 {
		// NewBufferFromBytes adopts password into protected memory and
		// wipes the source slice.
		protected, err := secure.NewBufferFromBytes(password)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrBackupDecryptFailed, Cause: err}
		}
		return &backupCredential{password: protected}, nil
	}

	keyHex, err := backupKeySource.resolveBytes(cmd)
	if err != nil {
		return nil, err
	}
	if len(keyHex) == 0 {
		return nil, ErrBackupKeyRequired
	}
	defer enclave.Wipe(keyHex)
	material, err := hex.DecodeString(string(keyHex))
	if err != nil {
		return nil, &DetailError{Err: ErrBackupDecryptFailed, Detail: fmt.Sprintf(": invalid hex key: %v", err)}
	}
	defer enclave.Wipe(material)
	key, err := backup.NewRawKey(material)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrBackupDecryptFailed, Cause: err}
	}
	return &backupCredential{key: key}, nil
}

// keyFor returns the key that opens encrypted. A password is stretched with
// the KDF record in the envelope header; the derived key is owned by the
// credential and wiped with it.
func (c *backupCredential) keyFor(encrypted *backup.EncryptedBackup) (*backup.Key, error) {
	if c.key != nil {
		return c.key, nil
	}
	var key *backup.Key
	if err := c.password.WithBytes(func(password []byte) error {
		var deriveErr error
		key, deriveErr = encrypted.PasswordKey(password)
		return deriveErr
	}); err != nil {
		return nil, classifyBackupDecryptError(err)
	}
	c.key = key
	return key, nil
}

// wipe zeroes the password and key the credential holds.
func (c *backupCredential) wipe() {
	c.password.Destroy()
	c.key.Wipe()
}

// getHostname returns the system hostname or "unknown" on error.
func getHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return name
}
