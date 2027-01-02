// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build tpm_simulator

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noSHA512TPM is the shared simulator without its SHA-512 bank: ReadPCRs
// leaves a bank the TPM lacks out of the result and returns no error.
type noSHA512TPM struct {
	sharedTPM
}

func (n *noSHA512TPM) ReadPCRs(pcrs []uint) ([]xkms.PCRBank, error) {
	banks, err := n.sharedTPM.ReadPCRs(pcrs)
	return slices.DeleteFunc(banks, func(bank xkms.PCRBank) bool {
		return strings.EqualFold(bank.Algorithm, "sha512")
	}), err
}

// TestTPMPCRs_UnsupportedBank: a bank the TPM does not have is an error
// in every output format, and the other banks are still read.
func TestTPMPCRs_UnsupportedBank(t *testing.T) {
	sim := withProvisionedSimulatorTPM(t)
	setVar(t, &openTPMForProvisioningWithPCROverrides, func(string, []uint, []uint) (xkms.TrustedPlatformModule, error) {
		return &noSHA512TPM{sharedTPM: newSharedTPM(t, sim.tpm)}, nil
	})
	setVar(t, &pcrsIndices, "0")

	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			setVar(t, &tpmCfg.outputFormat, format)
			setVar(t, &pcrsBank, "SHA512")
			stdout, _, err := runTPMSubcommand(runTPMPCRs)
			assert.ErrorIs(t, err, ErrInvalidPCRBank)
			assert.ErrorContains(t, err, "the TPM has no sha512 bank")
			assert.Empty(t, stdout)

			setVar(t, &pcrsBank, "sha256")
			stdout, _, err = runTPMSubcommand(runTPMPCRs)
			require.NoError(t, err)
			assert.NotEmpty(t, stdout)
		})
	}
}

// pcrProfileTable is table 1 of section 3.3.4 of the TCG PC Client Platform
// Firmware Profile, Version 1.06 Revision 52, register by register.
var pcrProfileTable = map[int]string{
	0:  "the firmware's root of trust, BIOS, host platform extensions, embedded option ROMs and PI drivers",
	1:  "the host platform's configuration",
	2:  "UEFI drivers and applications: their code",
	3:  "UEFI drivers and applications: their configuration and data",
	4:  "the UEFI boot manager's code and the boot attempts",
	5:  "the boot manager's configuration and data, and the partition table",
	6:  "specific to the maker of the host platform",
	7:  "the Secure Boot policy",
	8:  "defined by the operating system",
	9:  "defined by the operating system",
	10: "defined by the operating system",
	11: "defined by the operating system",
	12: "defined by the operating system",
	13: "defined by the operating system",
	14: "defined by the operating system",
	15: "defined by the operating system",
	16: "debug",
	17: "the dynamic root of trust and what it starts",
	18: "the dynamic root of trust and what it starts",
	19: "the dynamic root of trust and what it starts",
	20: "the dynamic root of trust and what it starts",
	21: "the dynamic root of trust and what it starts",
	22: "the dynamic root of trust and what it starts",
	23: "application support",
}

// pcrLinuxTable is what Linux does with the operating system's registers.
var pcrLinuxTable = map[int]string{
	8:  "GRUB: its commands and the kernel's command line",
	9:  "GRUB: the files it loads; the kernel's own EFI stub: the initrd and the stub's load options",
	10: "the kernel's integrity measurements",
	11: "systemd-stub: the unified kernel image",
	12: "systemd-stub: the command line and configuration given to a unified kernel image",
	13: "systemd-stub: the system extensions",
	14: "shim: the state of the machine owner keys",
	15: "systemd: the identity of the machine and its volumes",
}

// pcrLinuxHeading separates the profile's list from the uses Linux chose.
const pcrLinuxHeading = "PCR 8-15 are the operating system's choice, not the profile's.\n" +
	"Common uses on Linux, depending on the boot loader:"

var (
	pcrHelpLine = regexp.MustCompile(`(?m)^  - PCR (\d+)(?:-(\d+))?: +(.+)$`)
	pcrDocsLine = regexp.MustCompile(`(?m)^\| (\d+)(?: to (\d+))? \| (.+) \|$`)
)

// pcrList reads the lines of text that match line into a use per register.
func pcrList(t *testing.T, line *regexp.Regexp, text string) map[int]string {
	t.Helper()
	list := map[int]string{}
	for _, match := range line.FindAllStringSubmatch(text, -1) {
		first, err := strconv.Atoi(match[1])
		require.NoError(t, err)
		last := first
		if match[2] != "" {
			last, err = strconv.Atoi(match[2])
			require.NoError(t, err)
		}
		for register := first; register <= last; register++ {
			require.NotContains(t, list, register, "register listed twice")
			list[register] = match[3]
		}
	}
	return list
}

// TestTPMPCRs_HelpListsProfileRegisters: the help gives each register the use
// the firmware profile defines, and names the profile.
func TestTPMPCRs_HelpListsProfileRegisters(t *testing.T) {
	profile, _, _ := strings.Cut(tpmPCRsCmd.Long, pcrLinuxHeading)

	assert.Contains(t, strings.Join(strings.Fields(profile), " "), "What each register is for, by the")
	assert.Equal(t, pcrProfileTable, pcrList(t, pcrHelpLine, profile))
	assert.Contains(t, strings.Join(strings.Fields(profile), " "),
		"TCG PC Client Platform Firmware Profile, Version 1.06 Revision 52, section 3.3.4, table 1")
}

// TestTPMPCRs_HelpMarksLinuxRegisters: the help names what Linux does with
// registers 8 to 15 apart from the list, as the operating system's choice.
func TestTPMPCRs_HelpMarksLinuxRegisters(t *testing.T) {
	_, linux, found := strings.Cut(tpmPCRsCmd.Long, pcrLinuxHeading)

	require.True(t, found, "the help does not mark the Linux uses as the operating system's choice")
	assert.Equal(t, pcrLinuxTable, pcrList(t, pcrHelpLine, linux))
}

// TestTPMPCRs_DocsMatchHelp: docs/seal/tpm.md gives the same two lists and
// the same source as the help.
func TestTPMPCRs_DocsMatchHelp(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "seal", "tpm.md"))
	require.NoError(t, err)
	profile, linux, found := strings.Cut(string(page), "the operating system's choice")

	require.True(t, found, "the page does not mark the Linux uses as the operating system's choice")
	assert.Equal(t, pcrProfileTable, pcrList(t, pcrDocsLine, profile))
	assert.Equal(t, pcrLinuxTable, pcrList(t, pcrDocsLine, linux))
	assert.Contains(t, linux, "Common uses on Linux, depending on the boot loader:")
	assert.Contains(t, strings.Join(strings.Fields(profile), " "),
		"TCG PC Client Platform Firmware Profile, Version 1.06 Revision 52, section 3.3.4, table 1")
}

// TestTPMPCRs_TextLabelsMatchHelp: the text output labels each register with
// the words the lists of the help give it.
func TestTPMPCRs_TextLabelsMatchHelp(t *testing.T) {
	profileHelp, linuxHelp, found := strings.Cut(tpmPCRsCmd.Long, pcrLinuxHeading)
	require.True(t, found, "the help does not mark the Linux uses as the operating system's choice")
	profile := pcrList(t, pcrHelpLine, profileHelp)
	linux := pcrList(t, pcrHelpLine, linuxHelp)

	var bank PCRBankOutput
	var want []string
	for register := range 24 {
		bank.PCRs = append(bank.PCRs, PCRValue{Index: register, ValueHex: "aa"})
		label := profile[register]
		if register >= 8 && register <= 15 {
			label += "; on Linux: " + linux[register]
		}
		want = append(want, fmt.Sprintf("  PCR[%2d]: aa (%s)", register, label))
	}

	var out strings.Builder
	require.NoError(t, outputPCRsText(&out, &PCRsOutput{Banks: []PCRBankOutput{bank}}))

	var got []string
	for line := range strings.Lines(out.String()) {
		if strings.HasPrefix(line, "  PCR[") {
			got = append(got, strings.TrimSuffix(line, "\n"))
		}
	}
	assert.Equal(t, want, got)
}

// TestTPMPCRs_DesktopViewsMatchHelp: the desktop's file of registers gives
// both lists of the help, and both views take their words from it.
func TestTPMPCRs_DesktopViewsMatchHelp(t *testing.T) {
	src := filepath.Join("..", "..", "..", "frontend", "src")
	source, err := os.ReadFile(filepath.Join(src, "lib", "utils", "pcrUses.ts"))
	require.NoError(t, err)

	useLine := regexp.MustCompile(`(?m)^  (\d+)(-\d+)?: ["'](.+)["'],$`)
	for name, uses := range map[string][]pcrUse{
		"pcrProfileUses": pcrProfileUses,
		"pcrLinuxUses":   pcrLinuxUses,
	} {
		t.Run(name, func(t *testing.T) {
			_, rest, found := strings.Cut(string(source), "export const "+name+":")
			require.True(t, found, "the file has no such list")
			list, _, found := strings.Cut(rest, "\n};")
			require.True(t, found, "the list has no end")

			want := map[int]string{}
			for _, use := range uses {
				for register := use.first; register <= use.last; register++ {
					want[register] = use.holds
				}
			}
			assert.Equal(t, want, pcrList(t, useLine, list))
		})
	}

	for _, view := range []string{"TPM.svelte", "TPMInfo.svelte"} {
		t.Run(view, func(t *testing.T) {
			source, err := os.ReadFile(filepath.Join(src, "views", view))
			require.NoError(t, err)
			assert.Contains(t, string(source), "import { pcrDescription } from '$lib/utils/pcrUses';")
			assert.Contains(t, string(source), "description: pcrDescription(pcr.index),")
			assert.NotContains(t, string(source), "pcrDescriptions")
		})
	}
}
