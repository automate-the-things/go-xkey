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
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

// TPM clear error types
var (
	ErrTPMClearNotRoot      = errors.New("tpm: force clear requires root privileges")
	ErrTPMClearPPINotFound  = errors.New("tpm: PPI interface not found - UEFI TPM clear not supported")
	ErrTPMClearPPIFailed    = errors.New("tpm: failed to write PPI request")
	ErrTPMClearCancelled    = errors.New("tpm: clear operation cancelled")
	ErrTPMClearAuthRequired = errors.New("tpm: lockout authorization required for clear")
	ErrTPMClearHierarchy    = errors.New("tpm: invalid hierarchy - a standard clear supports only lockout")
	ErrTPMClearRebootFailed = errors.New("tpm: failed to initiate reboot")
)

// tpmClearHierarchyLockout is the only hierarchy whose authorization the
// standard clear uses.
const tpmClearHierarchyLockout = "lockout"

// tpmClearConfig holds configuration for the clear command
type tpmClearConfig struct {
	force       bool
	hierarchy   string
	yes         bool
	lockoutAuth string
}

var clearCfg = &tpmClearConfig{}

var tpmClearCmd = &cobra.Command{
	Use:   "clear",
	Short: "Clear TPM state",
	Long: `Clear the TPM, removing all context associated with the Owner hierarchy.

The clear operation will:
  - Flush resident objects (persistent and volatile) in Storage and Endorsement hierarchies
  - Delete NV indexes with TPMA_NV_PLATFORMCREATE == CLEAR
  - Change the storage primary seed (SPS) to a new random value
  - Change shProof and ehProof
  - SET shEnable and ehEnable
  - Set ownerAuth, endorsementAuth, and lockoutAuth to empty
  - Set ownerPolicy, endorsementPolicy, and lockoutPolicy to empty
  - Reset Clock, resetCount, restartCount to zero
  - Set Safe to YES
  - Increment pcrUpdateCounter

WARNING: This is a destructive operation that cannot be undone!
         All TPM-protected secrets, keys, and sealed data will be lost.

Modes:
  Standard clear (default):
    Requires lockout hierarchy authorization. Use --lockout-auth to provide
    the current lockout password. Lockout is the only value --hierarchy
    accepts.

  Force clear (--force):
    Uses UEFI Physical Presence Interface (PPI) to schedule a TPM clear
    at next reboot. Requires root privileges and will trigger a system reboot.
    Use this when hierarchy authorization is unknown or locked out.

Examples:
  # Standard clear with lockout authorization
  xkey tpm clear --lockout-auth "my-lockout-password"

  # Force clear via UEFI PPI (requires root, triggers reboot)
  sudo xkey tpm clear --force

  # Skip confirmation prompt
  xkey tpm clear --lockout-auth "password" --yes`,
	RunE: runTPMClear,
}

func init() {
	tpmClearCmd.Flags().BoolVar(&clearCfg.force, "force", false,
		"Force TPM clear via UEFI PPI (requires root, triggers reboot)")
	tpmClearCmd.Flags().StringVar(&clearCfg.hierarchy, "hierarchy", tpmClearHierarchyLockout,
		"Authorization hierarchy for standard clear (only lockout is supported)")
	tpmClearCmd.Flags().BoolVarP(&clearCfg.yes, "yes", "y", false,
		"Skip confirmation prompt")
	tpmClearCmd.Flags().StringVar(&clearCfg.lockoutAuth, "lockout-auth", "",
		"Lockout hierarchy authorization password")

	// Register with tpm command
	tpmCmd.AddCommand(tpmClearCmd)
}

// checkClearHierarchy refuses a hierarchy that the standard clear does not
// authorize with. Empty means the default, lockout.
func checkClearHierarchy(hierarchy string) error {
	switch hierarchy {
	case "", tpmClearHierarchyLockout:
		return nil
	default:
		return fmt.Errorf("%w, got %q", ErrTPMClearHierarchy, hierarchy)
	}
}

func runTPMClear(cmd *cobra.Command, args []string) error {
	// The force clear asks the firmware and uses no hierarchy.
	if !clearCfg.force {
		if err := checkClearHierarchy(clearCfg.hierarchy); err != nil {
			return err
		}
	}

	out := cmd.OutOrStdout()
	// Confirmation prompt
	if !clearCfg.yes {
		if !confirmClear(out, clearCfg.force) {
			return ErrTPMClearCancelled
		}
	}

	if clearCfg.force {
		return runForceTPMClear(cmd)
	}

	return runStandardTPMClear(cmd)
}

// tpmSysfsClassDir is where the kernel exposes each TPM's Physical Presence
// Interface, and rebootSystem restarts the machine once a clear is
// scheduled. Tests point them at a temporary tree and a recorder.
var (
	tpmSysfsClassDir = "/sys/class/tpm"
	rebootSystem     = func() error { return syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART) }
)

// runForceTPMClear performs a TPM clear via UEFI Physical Presence Interface
func runForceTPMClear(cmd *cobra.Command) error {
	// Check for root privileges
	if geteuid() != 0 {
		cmd.PrintErrln("Error: Force clear requires root privileges")
		cmd.PrintErrln("Hint: Run with sudo: sudo xkey tpm clear --force")
		return ErrTPMClearNotRoot
	}

	// The PPI belongs to the TPM itself: /dev/tpmrmN is the resource
	// manager in front of tpmN, and any other name falls back to tpm0.
	deviceName := filepath.Base(tpmCfg.device)
	if strings.HasPrefix(deviceName, "tpmrm") {
		deviceName = "tpm" + strings.TrimPrefix(deviceName, "tpmrm")
	} else if !strings.HasPrefix(deviceName, "tpm") {
		deviceName = "tpm0"
	}

	// PPI request file path
	// See: https://github.com/tpm2-software/tpm2-tools/issues/1956
	ppiRequestPath := filepath.Join(tpmSysfsClassDir, deviceName, "ppi", "request")

	// Check if PPI interface exists
	if _, err := os.Stat(ppiRequestPath); os.IsNotExist(err) {
		cmd.PrintErrf("Error: PPI interface not found at %s\n", ppiRequestPath)
		cmd.PrintErrln("Your system may not support UEFI TPM clear via PPI.")
		return ErrTPMClearPPINotFound
	}

	// Write PPI request "5" (TPM_CLEAR operation)
	// PPI operation codes: https://trustedcomputinggroup.org/wp-content/uploads/Physical-Presence-Interface_1-30_0-52.pdf
	// 5 = TPM2_Clear (Physical Presence)
	err := os.WriteFile(ppiRequestPath, []byte("5"), 0644)
	if err != nil {
		cmd.PrintErrf("Error: Failed to write PPI request: %v\n", err)
		return ErrTPMClearPPIFailed
	}

	cmd.Println("TPM clear scheduled via UEFI Physical Presence Interface.")
	cmd.Println("The system will now reboot to complete the TPM clear operation.")
	cmd.Println("")
	cmd.Println("After reboot, you may need to:")
	cmd.Println("  1. Confirm the TPM clear operation in UEFI/BIOS firmware")
	cmd.Println("  2. Re-run 'xkey tpm provision' to set up your TPM")
	cmd.Println("")

	if !clearCfg.yes {
		cmd.Print("Press Enter to reboot...")
		_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
	}

	// Initiate system reboot
	err = rebootSystem()
	if err != nil {
		cmd.PrintErrf("Error: Failed to initiate reboot: %v\n", err)
		cmd.PrintErrln("Please reboot manually to complete the TPM clear operation.")
		return ErrTPMClearRebootFailed
	}

	return nil
}

// runStandardTPMClear performs a standard TPM clear using lockout authorization
func runStandardTPMClear(cmd *cobra.Command) (err error) {
	// Open TPM for provisioning (allows unprovisioned state)
	tpm, err := openTPMForProvisioning()
	if err != nil {
		cmd.PrintErrf("Error: Failed to open TPM: %v\n", err)
		return err
	}
	defer func() {
		if closeErr := tpm.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// Get lockout auth
	var lockoutAuth []byte
	if clearCfg.lockoutAuth != "" {
		lockoutAuth = []byte(clearCfg.lockoutAuth)
	} else if tpmCfg.hierarchyAuth != "" {
		lockoutAuth = []byte(tpmCfg.hierarchyAuth)
	}
	// Note: empty lockoutAuth is valid if the TPM hasn't been locked

	// Perform the clear
	cmd.Println("Clearing TPM...")

	err = tpm.Clear(lockoutAuth)
	if err != nil {
		cmd.PrintErrf("Error: TPM clear failed: %v\n", err)
		cmd.PrintErrln("")
		cmd.PrintErrln("If the lockout hierarchy is protected, try:")
		cmd.PrintErrln("  1. Provide the correct --lockout-auth password")
		cmd.PrintErrln("  2. Use --force to clear via UEFI PPI (requires root)")
		return err
	}

	cmd.Println("TPM successfully cleared.")
	cmd.Println("")
	cmd.Println("The TPM is now in a clean state. You may want to:")
	cmd.Println("  - Run 'xkey tpm provision' to set up your TPM")
	cmd.Println("  - Re-run the xKey setup wizard")

	return nil
}

// confirmClear prompts the user for confirmation before clearing the TPM
func confirmClear(out io.Writer, force bool) bool {
	reader := bufio.NewReader(os.Stdin)

	_, _ = fmt.Fprintln(out, "")
	_, _ = fmt.Fprintln(out, "========================================")
	_, _ = fmt.Fprintln(out, "  WARNING: TPM CLEAR OPERATION")
	_, _ = fmt.Fprintln(out, "========================================")
	_, _ = fmt.Fprintln(out, "")
	_, _ = fmt.Fprintln(out, "This operation will:")
	_, _ = fmt.Fprintln(out, "  - Erase ALL TPM-protected keys and secrets")
	_, _ = fmt.Fprintln(out, "  - Reset ALL hierarchy authorizations to empty")
	_, _ = fmt.Fprintln(out, "  - Delete sealed data and NV indexes")
	_, _ = fmt.Fprintln(out, "")

	if force {
		_, _ = fmt.Fprintln(out, "Mode: FORCE (UEFI Physical Presence Interface)")
		_, _ = fmt.Fprintln(out, "  - System will REBOOT to complete the operation")
		_, _ = fmt.Fprintln(out, "  - You may need to confirm in UEFI/BIOS firmware")
		_, _ = fmt.Fprintln(out, "")
	}

	_, _ = fmt.Fprintln(out, "This action CANNOT be undone!")
	_, _ = fmt.Fprintln(out, "")
	_, _ = fmt.Fprint(out, "Type 'yes' to proceed: ")

	input, err := reader.ReadString('\n')
	if err != nil {
		return false
	}

	input = strings.TrimSpace(strings.ToLower(input))
	return input == "yes"
}
