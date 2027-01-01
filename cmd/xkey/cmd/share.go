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
	"log/slog"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/sharecustody"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// shareAuditBackend is the backend that the audit entries of a holding name.
const shareAuditBackend = "share"

// Share command errors.
var (
	// ErrShareStoreOpen indicates failure to open the local share store.
	ErrShareStoreOpen = errors.New("share: failed to open share store")

	// ErrShareStoreList indicates failure to list local shares.
	ErrShareStoreList = errors.New("share: failed to list shares")

	// ErrShareDeleteFailed indicates failure to delete a share.
	ErrShareDeleteFailed = errors.New("share: failed to delete share")

	// ErrShareStdinConflict refuses a barrier password on standard input for a
	// command that reads the answer to its question there.
	ErrShareStdinConflict = errors.New("share: --barrier-password-stdin takes the standard input that the confirmation is read from; use --force or --barrier-password-file")
)

// shareAuditLogger writes the audit events of the share commands. An error means
// that the event is not confirmed.
type shareAuditLogger interface {
	LogKeyOperation(op audit.OperationType, backend, keyID string, success bool, err error, durationMs int64) error
}

// newShareAuditLogger makes the audit logger of the share commands for the open
// barrier of a data directory. It is a variable so that tests can make the
// audit log fail.
var newShareAuditLogger = func(storage xkms.StorageBackend, dataDir string) shareAuditLogger {
	return storedShareAudit{storage: storage, dataDir: dataDir}
}

// openShareStorage opens the barrier of a data directory. It is a variable so
// that tests can make the storage fail.
var openShareStorage = openBarrier

// storedShareAudit writes each event to the audit records of the data directory
// and to the log of the program. The log reports no failure, so only the records
// confirm an event.
type storedShareAudit struct {
	storage xkms.StorageBackend
	dataDir string
}

// LogKeyOperation returns an error when the event is not in the audit records.
func (a storedShareAudit) LogKeyOperation(op audit.OperationType, backend, keyID string, success bool, opErr error, durationMs int64) error {
	// A record is stored as JSON, which has no place for other bytes.
	keyID = strings.ToValidUTF8(keyID, "\uFFFD")
	if opErr != nil {
		opErr = errors.New(strings.ToValidUTF8(opErr.Error(), "\uFFFD"))
	}
	storeErr := a.store(func(records audit.Logger) error {
		return records.LogKeyOperation(op, backend, keyID, success, opErr, durationMs)
	})
	logErr := audit.NewSlogLogger(slog.Default()).LogKeyOperation(op, backend, keyID, success, opErr, durationMs)
	return errors.Join(storeErr, logErr)
}

// store opens the audit records for one event, so that no other program has to
// wait for them longer than that.
func (a storedShareAudit) store(write func(audit.Logger) error) error {
	// The event is recorded also when the command was interrupted.
	sink, err := audit.OpenDataDirSink(context.Background(), a.storage, a.dataDir, 1)
	if err != nil {
		return err
	}
	records, err := audit.NewQRDBStore(sink)
	if err == nil {
		err = write(records)
	}
	closeErr := sink.Close()
	if err != nil {
		return errors.Join(err, closeErr)
	}
	if closeErr != nil {
		// The event is stored; only the release of the records failed.
		slog.Default().Warn("share: close the audit records", "error", closeErr)
	}
	return nil
}

// shareCmd is the parent command for Shamir share management.
var shareCmd = &cobra.Command{
	Use:   "share",
	Short: "Manage the Shamir shares you hold",
	Long: `Manage the shares of a split unseal or recovery key that you hold for a server.

xkey keeps each share as the sealed envelope that the server gave out, under the
barrier. An xkey without a barrier keeps no share: run "xkey barrier init" first.

Commands:
  request   Make the keys and the files that register you as a holder
  list      List the shares you hold
  delete    Delete a share you hold

Examples:
  # Make the keys and the files for the share that will be named ops
  xkey share request ops --csr-file ops.csr --encryption-key-file ops.pub

  # List the shares you hold
  xkey share list

  # Delete the share that is named ops
  xkey share delete ops`,
}

// shareListCmd lists the holdings of this xkey.
var shareListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List the shares you hold",
	Long: `List the shares you hold: the name of each, its server, scope, domain, holder and
index, and the suite its envelope is sealed with. The share and its envelope are
never shown. A share that cannot be read is named in the error, after the others:
"xkey share delete" removes it.

Examples:
  # List the shares you hold
  xkey share list`,
	Args: cobra.NoArgs,
	RunE: runShareList,
}

// shareDeleteCmd deletes one holding.
var shareDeleteCmd = &cobra.Command{
	Use:     "delete <name>",
	Aliases: []string{"rm"},
	Short:   "Delete a share you hold",
	Long: `Delete the share of the given name from this xkey, and the keys that
"xkey share request" made for it. It deletes the keys of a name that has no share
yet too. The name can be used again after that.

The command names the server and the holder and asks before it deletes. A server
gives a share out once: the same share cannot be claimed again.

A key in a PIV slot or on a token that was not made for this name is never deleted.
If the keys cannot be removed, for example because their token is not there, the
command says so and fails; run it again when they can be reached.

Examples:
  # Delete the share that is named ops
  xkey share delete ops

  # Delete it without the question
  xkey share delete ops --force`,
	Args: cobra.ExactArgs(1),
	RunE: runShareDelete,
}

func init() {
	// Register share command with root.
	RootCmd.AddCommand(shareCmd)

	// Add subcommands.
	shareCmd.AddCommand(shareListCmd)
	shareCmd.AddCommand(shareDeleteCmd)

	addBarrierPasswordFlags(shareListCmd)
	addBarrierPasswordFlags(shareDeleteCmd)
	shareDeleteCmd.Flags().BoolP("force", "f", false, "Delete without asking")
}

// openShareBarrier opens the barrier of the resolved data directory, which it
// returns too. Without a barrier it is refused with
// sharecustody.ErrShareBarrierRequired.
func openShareBarrier(cmd *cobra.Command) (backend xkms.StorageBackend, dataDir string, err error) {
	dataDir, err = resolveShareDataDir()
	if err != nil {
		return nil, "", err
	}

	exists, err := probeBarrierRootKey(dataDir)
	if err != nil {
		return nil, "", &SentinelCauseError{Sentinel: ErrShareStoreOpen, Cause: err}
	}
	if !exists {
		return nil, "", sharecustody.ErrShareBarrierRequired
	}

	backend, err = openShareStorage(barrierPasswordOf(cmd, resolveBarrierPassword), dataDir, "")
	if err != nil {
		return nil, "", &SentinelCauseError{
			Sentinel: ErrShareStoreOpen,
			Cause:    &SentinelCauseError{Sentinel: ErrBarrierStoreOpenFailed, Cause: err},
		}
	}
	return backend, dataDir, nil
}

// openLocalShareStore opens the share store in the barrier. Closing the store
// closes the barrier.
func openLocalShareStore(cmd *cobra.Command) (sharecustody.ShareStore, error) {
	backend, _, err := openShareBarrier(cmd)
	if err != nil {
		return nil, err
	}
	return sharecustody.NewBackendShareStore(backend, sharecustody.BarrierPrefix)
}

// resolveShareDataDir resolves the base data directory for share storage.
// Uses the same resolution logic as barrier commands.
func resolveShareDataDir() (string, error) {
	return resolveBarrierDataDir()
}

// runShareList lists all locally stored shares.
func runShareList(cmd *cobra.Command, _ []string) (err error) {
	store, err := openLocalShareStore(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	holdings, listErr := store.List(commandContext(cmd))
	if listErr != nil {
		listErr = &SentinelCauseError{Sentinel: ErrShareStoreList, Cause: listErr}
	}

	out := cmd.OutOrStdout()

	if len(holdings) == 0 {
		if listErr != nil {
			return listErr
		}
		_, _ = fmt.Fprintln(out, "No shares stored locally.")
		return nil
	}

	_, _ = fmt.Fprintf(out, "Locally Stored Shares (%d):\n\n", len(holdings))

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tSERVER\tSCOPE\tDOMAIN\tHOLDER\tINDEX\tSUITE\tSTORED AT")
	_, _ = fmt.Fprintln(w, "----\t------\t-----\t------\t------\t-----\t-----\t---------")

	for _, h := range holdings {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			h.Name,
			h.Server,
			h.Scope,
			h.Domain,
			h.Username,
			h.ShareIndex,
			h.Suite,
			h.StoredAt.Format(time.RFC3339),
		)
	}

	// The error names the holdings that cannot be read.
	return errors.Join(w.Flush(), listErr)
}

// runShareDelete deletes a share and its keys, after it has named the server and
// the holder and the user has agreed.
func runShareDelete(cmd *cobra.Command, args []string) (err error) {
	name := args[0]
	force, err := commandFlagBool(cmd, "force")
	if err != nil {
		return err
	}
	if !force {
		fromStdin, err := commandFlagBool(cmd, barrierPasswordSource.stdinFlag)
		if err != nil {
			return err
		}
		if fromStdin {
			return ErrShareStdinConflict
		}
	}

	storage, dataDir, err := openShareBarrier(cmd)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, storage.Close()) }()
	store, err := sharecustody.NewBackendShareStore(storage, sharecustody.BarrierPrefix)
	if err != nil {
		return err
	}

	ctx := commandContext(cmd)
	share, err := findShareToDelete(ctx, store, storage, name)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: err}
	}

	out := cmd.OutOrStdout()
	if !force {
		share.ask(out)
		confirmed, err := readRemoveAnswer(bufio.NewReader(cmd.InOrStdin()))
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: err}
		}
		if !confirmed {
			_, _ = fmt.Fprintf(out, "Kept share %q\n", name)
			return nil
		}
	}

	// The share goes first: a key that cannot be removed does not keep it, and
	// the command can be repeated for the keys alone.
	var auditErr error
	if share.stored {
		deleteErr := store.Delete(ctx, name)
		auditErr = newShareAuditLogger(storage, dataDir).LogKeyOperation(audit.OpKeyDeleted, shareAuditBackend, name, deleteErr == nil, deleteErr, 0)
		if deleteErr != nil {
			return errors.Join(&SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: deleteErr}, auditErr)
		}
		share.reportDeleted(out)
	}
	return errors.Join(auditErr, share.deleteKeys(cmd, storage, dataDir))
}

// shareToDelete is what xkey keeps under one name.
type shareToDelete struct {
	name string
	// stored says that there is a holding, which is nil if it cannot be read.
	stored  bool
	holding *sharecustody.Holding
	// keys is nil when the name has none, or when keysErr says why they cannot
	// be read.
	keys    *sharecustody.HolderKeys
	keysErr error
}

// findShareToDelete looks up the holding and the keys of name. Without both the
// error is sharecustody.ErrHoldingNotFound.
func findShareToDelete(ctx context.Context, store sharecustody.ShareStore, storage xkms.StorageBackend, name string) (*shareToDelete, error) {
	holding, holdingErr := store.Load(ctx, name)
	missing := errors.Is(holdingErr, sharecustody.ErrHoldingNotFound)
	if holdingErr != nil && !missing && !errors.Is(holdingErr, sharecustody.ErrHoldingUnreadable) {
		return nil, holdingErr
	}
	share := &shareToDelete{name: name, stored: !missing, holding: holding}

	keyStore, err := sharecustody.NewKeyStore(sharecustody.KeyStoreConfig{Storage: storage})
	if err != nil {
		return nil, err
	}
	share.keys, err = keyStore.Keys(ctx, name)
	switch {
	case errors.Is(err, sharecustody.ErrKeysNotFound):
		if missing {
			return nil, holdingErr
		}
	case errors.Is(err, sharecustody.ErrKeysUnreadable):
		if missing {
			return nil, &SentinelCauseError{Sentinel: ErrShareKeysRemain, Cause: err}
		}
		share.keysErr = err
	case err != nil:
		if missing {
			return nil, err
		}
		// The holding does not wait for a storage that cannot read the keys.
		share.keysErr = err
	}
	return share, nil
}

// ask writes what would be deleted, and the question.
func (s *shareToDelete) ask(out io.Writer) {
	switch {
	case s.holding != nil:
		_, _ = fmt.Fprintf(out, "Share %q: index %d of holder %q, server %s, scope %s, domain %s.\n",
			s.holding.Name, s.holding.ShareIndex, s.holding.Username, s.holding.Server, s.holding.Scope, s.holding.Domain)
	case s.stored:
		_, _ = fmt.Fprintf(out, "Share %q cannot be read: its server and its holder are not known.\n", s.name)
	default:
		_, _ = fmt.Fprintf(out, "There is no share %q yet, only the keys that were made for it.\n", s.name)
	}
	switch {
	case s.keysErr != nil:
		_, _ = fmt.Fprintln(out, "Its keys cannot be read and are not deleted.")
	case s.keys != nil:
		_, _ = fmt.Fprintf(out, "Its keys are deleted too (certificate key: %s): no share that is sealed to them can be opened again.\n",
			shareKeyPlace(s.keys))
	}
	if s.stored {
		_, _ = fmt.Fprint(out, "The same share cannot be claimed again. Delete it? [y/N]: ")
		return
	}
	_, _ = fmt.Fprint(out, "Delete the keys? [y/N]: ")
}

// reportDeleted says that the holding is deleted.
func (s *shareToDelete) reportDeleted(out io.Writer) {
	if s.holding == nil {
		_, _ = fmt.Fprintf(out, "Deleted share %q\n", s.name)
		return
	}
	_, _ = fmt.Fprintf(out, "Deleted share %q: server=%s holder=%s index=%d\n",
		s.holding.Name, s.holding.Server, s.holding.Username, s.holding.ShareIndex)
}

// deleteKeys deletes the keys of the name, if it has any. Keys that stay are an
// error.
func (s *shareToDelete) deleteKeys(cmd *cobra.Command, storage xkms.StorageBackend, dataDir string) error {
	if s.keys == nil && s.keysErr == nil {
		return nil
	}
	err := s.keysErr
	if err == nil {
		err = removeShareKeys(cmd, storage, dataDir, s.keys)
	}
	auditErr := newShareAuditLogger(storage, dataDir).LogKeyOperation(audit.OpKeyDeleted, shareAuditBackend, sharecustody.KeysPrefix+s.name, err == nil, err, 0)
	if err != nil {
		return errors.Join(&SentinelCauseError{Sentinel: ErrShareKeysRemain, Cause: err}, auditErr)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleted the keys of share %q\n", s.name)
	return auditErr
}
