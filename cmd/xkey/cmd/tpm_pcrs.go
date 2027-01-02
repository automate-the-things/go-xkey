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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// PCRValue represents a single PCR value
type PCRValue struct {
	Index    int    `json:"index"`
	ValueHex string `json:"value_hex"`
}

// PCRBankOutput represents PCR values for a single bank
type PCRBankOutput struct {
	Algorithm string     `json:"algorithm"`
	PCRs      []PCRValue `json:"pcrs"`
}

// PCRsOutput holds all PCR values
type PCRsOutput struct {
	Banks []PCRBankOutput `json:"banks"`
}

var (
	pcrsBank    string
	pcrsIndices string
)

// pcrProfileSource names the document pcrProfileUses is taken from.
const pcrProfileSource = "TCG PC Client Platform Firmware Profile, Version 1.06 Revision 52,\n" +
	"section 3.3.4, table 1"

// pcrUse says what the registers first to last hold.
type pcrUse struct {
	first, last int
	holds       string
}

// pcrProfileUses is the use of each register as pcrProfileSource defines it.
// docs/seal/tpm.md and frontend/src/lib/utils/pcrUses.ts give the same list.
var pcrProfileUses = []pcrUse{
	{0, 0, "the firmware's root of trust, BIOS, host platform extensions, embedded option ROMs and PI drivers"},
	{1, 1, "the host platform's configuration"},
	{2, 2, "UEFI drivers and applications: their code"},
	{3, 3, "UEFI drivers and applications: their configuration and data"},
	{4, 4, "the UEFI boot manager's code and the boot attempts"},
	{5, 5, "the boot manager's configuration and data, and the partition table"},
	{6, 6, "specific to the maker of the host platform"},
	{7, 7, "the Secure Boot policy"},
	{8, 15, "defined by the operating system"},
	{16, 16, "debug"},
	{17, 22, "the dynamic root of trust and what it starts"},
	{23, 23, "application support"},
}

// pcrLinuxUses is what Linux commonly does with the registers the profile
// leaves to the operating system. Most of them depend on the boot loader.
// docs/seal/tpm.md and frontend/src/lib/utils/pcrUses.ts give the same list.
var pcrLinuxUses = []pcrUse{
	{8, 8, "GRUB: its commands and the kernel's command line"},
	{9, 9, "GRUB: the files it loads; the kernel's own EFI stub: the initrd and the stub's load options"},
	{10, 10, "the kernel's integrity measurements"},
	{11, 11, "systemd-stub: the unified kernel image"},
	{12, 12, "systemd-stub: the command line and configuration given to a unified kernel image"},
	{13, 13, "systemd-stub: the system extensions"},
	{14, 14, "shim: the state of the machine owner keys"},
	{15, 15, "systemd: the identity of the machine and its volumes"},
}

// pcrUseLines renders uses as the lines of a help list.
func pcrUseLines(uses []pcrUse) string {
	var b strings.Builder
	for _, use := range uses {
		registers := strconv.Itoa(use.first)
		if use.last != use.first {
			registers += "-" + strconv.Itoa(use.last)
		}
		_, _ = fmt.Fprintf(&b, "  - PCR %-6s %s\n", registers+":", use.holds)
	}
	return b.String()
}

// tpmPCRsCmd represents the tpm pcrs command
var tpmPCRsCmd = &cobra.Command{
	Use:   "pcrs",
	Short: "Display PCR values",
	Long: `Display Platform Configuration Register (PCR) values.

PCRs contain measurements of the platform's boot and runtime state. What each
register is for, by the
` + pcrProfileSource + `:
` + pcrUseLines(pcrProfileUses) + `
PCR 8-15 are the operating system's choice, not the profile's.
Common uses on Linux, depending on the boot loader:
` + pcrUseLines(pcrLinuxUses) + `
Examples:
  # Show all PCRs for all banks
  xkey tpm pcrs

  # Show PCRs for SHA256 bank only
  xkey tpm pcrs --bank sha256

  # Show specific PCR indices
  xkey tpm pcrs --indices 0,1,7,14

  # Show PCRs in JSON format
  xkey tpm pcrs -o json`,
	RunE: runTPMPCRs,
}

func init() {
	tpmPCRsCmd.Flags().StringVar(&pcrsBank, "bank", "",
		"PCR bank to display (sha1, sha256, sha384, sha512)")
	tpmPCRsCmd.Flags().StringVar(&pcrsIndices, "indices", "",
		"Comma-separated list of PCR indices (default: 0-23)")
}

func runTPMPCRs(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	// Parse PCR indices
	var indices []uint

	if pcrsIndices != "" {
		indices, err = parsePCRIndicesForPCRs(pcrsIndices)
		if err != nil {
			return err
		}
	} else {
		// Default to all PCRs
		indices = make([]uint, 24)
		for i := range indices {
			indices[i] = uint(i)
		}
	}

	// Validate bank if specified
	if pcrsBank != "" {
		switch strings.ToLower(pcrsBank) {
		case "sha1", "sha256", "sha384", "sha512":
			// Valid
		default:
			return &DetailError{Err: ErrInvalidPCRBank, Detail: fmt.Sprintf(": invalid bank '%s' (valid: sha1, sha256, sha384, sha512)", pcrsBank)}
		}
	}

	// Open TPM
	tpm, err := openTPMForProvisioning()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := tpm.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// Read PCRs
	banks, err := tpm.ReadPCRs(indices)
	if err != nil {
		return &DetailError{Err: ErrTPMOperationFailed, Detail: fmt.Sprintf(": failed to read PCRs: %v", err)}
	}

	// Build output
	output := &PCRsOutput{
		Banks: make([]PCRBankOutput, 0),
	}

	for _, bank := range banks {
		// Filter by bank if specified
		if pcrsBank != "" && !strings.EqualFold(bank.Algorithm, pcrsBank) {
			continue
		}

		bankOutput := PCRBankOutput{
			Algorithm: bank.Algorithm,
			PCRs:      make([]PCRValue, 0, len(bank.PCRs)),
		}

		for _, pcr := range bank.PCRs {
			bankOutput.PCRs = append(bankOutput.PCRs, PCRValue{
				Index:    int(pcr.ID),
				ValueHex: hex.EncodeToString(pcr.Value),
			})
		}

		output.Banks = append(output.Banks, bankOutput)
	}

	// ReadPCRs skips a bank the TPM lacks or has not allocated, so a bank asked
	// for by name that is not in the result is an error, not empty output.
	if pcrsBank != "" && len(output.Banks) == 0 {
		return &DetailError{Err: ErrInvalidPCRBank, Detail: fmt.Sprintf(": the TPM has no %s bank", strings.ToLower(pcrsBank))}
	}

	// Output based on format
	switch tpmCfg.outputFormat {
	case "json":
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(output)
	default:
		return outputPCRsText(out, output)
	}
}

func parsePCRIndicesForPCRs(pcrString string) ([]uint, error) {
	parts := strings.Split(pcrString, ",")
	pcrs := make([]uint, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// Check for range (e.g., "0-7")
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": invalid range '%s'", part)}
			}

			start, err := strconv.ParseUint(strings.TrimSpace(rangeParts[0]), 10, 32)
			if err != nil {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": invalid range start '%s'", rangeParts[0])}
			}

			end, err := strconv.ParseUint(strings.TrimSpace(rangeParts[1]), 10, 32)
			if err != nil {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": invalid range end '%s'", rangeParts[1])}
			}

			if start > end || end > 23 {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": invalid range %d-%d", start, end)}
			}

			for i := start; i <= end; i++ {
				pcrs = append(pcrs, uint(i))
			}
		} else {
			idx, err := strconv.ParseUint(part, 10, 32)
			if err != nil {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": invalid PCR index '%s'", part)}
			}

			if idx > 23 {
				return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: fmt.Sprintf(": PCR index %d out of range (0-23)", idx)}
			}

			pcrs = append(pcrs, uint(idx))
		}
	}

	if len(pcrs) == 0 {
		return nil, &DetailError{Err: ErrInvalidPCRIndices, Detail: ": no valid PCR indices specified"}
	}

	return pcrs, nil
}

// pcrHolds returns what uses says of register index, or "" if it is not listed.
func pcrHolds(uses []pcrUse, index int) string {
	for _, use := range uses {
		if index >= use.first && index <= use.last {
			return use.holds
		}
	}
	return ""
}

// pcrLabel is the note the text output puts after the value of register index,
// in the words of the help. A use Linux chose stays marked as such.
func pcrLabel(index int) string {
	label := pcrHolds(pcrProfileUses, index)
	if label == "" {
		return ""
	}
	if linux := pcrHolds(pcrLinuxUses, index); linux != "" {
		label += "; on Linux: " + linux
	}
	return " (" + label + ")"
}

func outputPCRsText(out io.Writer, output *PCRsOutput) error {
	_, _ = fmt.Fprintln(out, "Platform Configuration Registers (PCRs)")
	_, _ = fmt.Fprintln(out, "=======================================")

	for _, bank := range output.Banks {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintf(out, "Bank: %s\n", bank.Algorithm)
		_, _ = fmt.Fprintln(out, strings.Repeat("-", 40+len(bank.Algorithm)))

		for _, pcr := range bank.PCRs {
			// Truncate long values for display
			valueHex := pcr.ValueHex
			if len(valueHex) > 64 {
				valueHex = valueHex[:64] + "..."
			}

			_, _ = fmt.Fprintf(out, "  PCR[%2d]: %s%s\n", pcr.Index, valueHex, pcrLabel(pcr.Index))
		}
	}

	return nil
}
