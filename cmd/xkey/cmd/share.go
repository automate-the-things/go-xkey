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
	"errors"
	"fmt"
	"log/slog"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/sharecustody"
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

// newShareAuditLogger makes the audit logger of the share commands. It is a
// variable so that tests can make the audit log fail.
var newShareAuditLogger = func() audit.Logger {
	return audit.NewSlogLogger(slog.Default())
}

// shareCmd is the parent command for Shamir share management.
var shareCmd = &cobra.Command{
	Use:   "share",
	Short: "Manage the Shamir shares you hold",
	Long: `Manage the shares of a split unseal or recovery key that you hold for a server.

xkey keeps each share as the sealed envelope that the server gave out, under the
barrier. An xkey without a barrier keeps no share: run "xkey barrier init" first.

Commands:
  list      List the shares you hold
  delete    Delete a share you hold

Examples:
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
	Long: `Delete the share of the given name from this xkey.

The command names the server and the holder and asks before it deletes. A server
gives a share out once: the same share cannot be claimed again.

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

// openLocalShareStore opens the share store in the barrier of the resolved
// data directory. Without a barrier it is refused with
// sharecustody.ErrShareBarrierRequired. Closing the store closes the barrier.
func openLocalShareStore(cmd *cobra.Command) (sharecustody.ShareStore, error) {
	dataDir, err := resolveShareDataDir()
	if err != nil {
		return nil, err
	}

	exists, err := probeBarrierRootKey(dataDir)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrShareStoreOpen, Cause: err}
	}
	if !exists {
		return nil, sharecustody.ErrShareBarrierRequired
	}

	backend, err := openBarrier(barrierPasswordOf(cmd, resolveBarrierPassword), dataDir, "")
	if err != nil {
		return nil, &SentinelCauseError{
			Sentinel: ErrShareStoreOpen,
			Cause:    &SentinelCauseError{Sentinel: ErrBarrierStoreOpenFailed, Cause: err},
		}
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

// runShareDelete deletes a share from the local store, after it has named the
// server and the holder and the user has agreed.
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

	// Open local store.
	store, err := openLocalShareStore(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	ctx := commandContext(cmd)
	holding, err := store.Load(ctx, name)
	unreadable := errors.Is(err, sharecustody.ErrHoldingUnreadable)
	if err != nil && !unreadable {
		return &SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: err}
	}

	out := cmd.OutOrStdout()
	if !force {
		if unreadable {
			_, _ = fmt.Fprintf(out, "Share %q cannot be read: its server and its holder are not known.\n", name)
		} else {
			_, _ = fmt.Fprintf(out, "Share %q: index %d of holder %q, server %s, scope %s, domain %s.\n",
				holding.Name, holding.ShareIndex, holding.Username, holding.Server, holding.Scope, holding.Domain)
		}
		_, _ = fmt.Fprint(out, "The same share cannot be claimed again. Delete it? [y/N]: ")
		confirmed, err := readRemoveAnswer(bufio.NewReader(cmd.InOrStdin()))
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: err}
		}
		if !confirmed {
			_, _ = fmt.Fprintf(out, "Kept share %q\n", name)
			return nil
		}
	}

	// Delete the share.
	deleteErr := store.Delete(ctx, name)
	auditErr := newShareAuditLogger().LogKeyOperation(audit.OpKeyDeleted, shareAuditBackend, name, deleteErr == nil, deleteErr, 0)
	if deleteErr != nil {
		return errors.Join(&SentinelCauseError{Sentinel: ErrShareDeleteFailed, Cause: deleteErr}, auditErr)
	}

	if unreadable {
		_, _ = fmt.Fprintf(out, "Deleted share %q\n", name)
		return auditErr
	}
	_, _ = fmt.Fprintf(out, "Deleted share %q: server=%s holder=%s index=%d\n",
		holding.Name, holding.Server, holding.Username, holding.ShareIndex)
	return auditErr
}
