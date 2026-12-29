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
	"fmt"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

// pinResetLockoutCmd resets the PIN lockout counter.
var pinResetLockoutCmd = &cobra.Command{
	Use:   "reset-lockout",
	Short: "Reset lockout counter (requires SO PIN)",
	Long: `Reset the PIN lockout counter using SO PIN authorization.

After too many failed PIN verification attempts, the account becomes
locked for a configurable duration with exponential backoff. This
command allows the Security Officer to immediately reset the lockout
counter by providing the SO PIN.

Examples:
  # Reset lockout
  xkey pin reset-lockout`,
	RunE: runPINResetLockout,
}

func init() {
	pinCmd.AddCommand(pinResetLockoutCmd)
}

func runPINResetLockout(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()

	// Resolve the data directory without creating anything: these commands
	// only consult existing PIN state.
	dataDir, err := resolvePINDataDirExisting()
	if err != nil {
		return err
	}

	// Open the existing PIN store.
	svc, err := openPINService(dataDir)
	if err != nil {
		return err
	}
	defer svc.Close()

	// Prompt for SO PIN.
	soPIN, err := readPIN(out, "Enter SO PIN: ")
	if err != nil {
		return err
	}

	// Reset lockout.
	if err := svc.ResetLockout(soPIN); err != nil {
		return &PINCommandError{
			Operation: "reset_lockout",
			Err:       err,
		}
	}

	// The PIN backend's own lockout is reset; the app lock's own,
	// independent unlock-attempt budget for the "unlock" IPC verb (#272)
	// is reset alongside it. It is persisted outside this process (a
	// running daemon's AppLockService owns the live copy), so this CLI
	// command can only reach it through the same file.
	if err := services.ResetAppLockAttempts(dataDir); err != nil {
		return &PINCommandError{
			Operation: "reset_lockout",
			Err:       err,
		}
	}

	_, _ = fmt.Fprintln(out, "Lockout reset successfully.")
	return nil
}
