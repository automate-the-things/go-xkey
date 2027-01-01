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

package cmd

import (
	"strings"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// The TPM types `xkey tpm info` and `xkey tpm status` report. Both commands
// classify through classifyTPMType, so they always agree.
const (
	tpmTypeSoftware = "Software"
	tpmTypeHardware = "Hardware"
	tpmTypeUnknown  = "Unknown"
)

// softwareTPMVendorStrings are the TPM_PT_VENDOR_STRING_1..4 values of known
// software TPMs, compared with spaces removed and in upper case:
//   - "SW   TPM": libtpms (swtpm) and the IBM TPM 2.0 simulator;
//   - "xCG fTPM": the Microsoft TPM 2.0 reference implementation, which the
//     in-process simulator runs.
var softwareTPMVendorStrings = map[string]bool{
	"SWTPM":   true,
	"XCGFTPM": true,
}

// hardwareTPMManufacturerCodes are TCG TPM vendor IDs (TCG TPM Vendor ID
// Registry) of vendors that ship only TPM chips or platform firmware TPMs.
// Vendors that also ship virtual or software TPMs under the same code (IBM,
// Microsoft, Google) are deliberately absent: their code alone does not
// settle the type.
var hardwareTPMManufacturerCodes = map[string]bool{
	"414D4400": true, // AMD
	"41544D4C": true, // Atmel
	"4252434D": true, // Broadcom
	"4353434F": true, // Cisco
	"464C5953": true, // Flyslice
	"48495349": true, // HiSilicon
	"48504500": true, // HPE
	"49465800": true, // Infineon
	"494E5443": true, // Intel
	"4C454E00": true, // Lenovo
	"4E534D20": true, // National Semiconductor
	"4E545A00": true, // Nationz
	"4E544300": true, // Nuvoton
	"51434F4D": true, // Qualcomm
	"524F4343": true, // Fuzhou Rockchip
	"53454345": true, // Samsung (SECE)
	"534D5343": true, // SMSC
	"534D534E": true, // Samsung (SMSN)
	"534E5300": true, // Sinosun
	"53544D20": true, // STMicroelectronics
	"54584E00": true, // Texas Instruments
	"57454300": true, // Winbond
}

// classifyTPMType classifies a TPM from the fixed properties it reports: its
// vendor string and its TCG manufacturer code. A known software vendor string
// reads as software, whatever manufacturer the TPM claims; a manufacturer
// code of a hardware-only vendor reads as hardware; anything else reads as
// unknown. The device path never enters into it.
//
// The properties are the TPM's own claim, not evidence: a software TPM can
// report any vendor. Only EK certificate verification establishes what a TPM
// is, so callers present the result through tpmTypeText.
func classifyTPMType(props *xkms.PropertiesFixed) string {
	if props == nil {
		return tpmTypeUnknown
	}
	vendor := strings.ToUpper(strings.ReplaceAll(props.VendorID, " ", ""))
	if softwareTPMVendorStrings[vendor] {
		return tpmTypeSoftware
	}
	code, ok := strings.CutPrefix(props.ManufacturerCode, "id:")
	if ok && hardwareTPMManufacturerCodes[strings.ToUpper(code)] {
		return tpmTypeHardware
	}
	return tpmTypeUnknown
}

// tpmTypeText renders a classifyTPMType result for text output, saying that
// it rests on the TPM's own report.
func tpmTypeText(tpmType string) string {
	switch tpmType {
	case tpmTypeSoftware, tpmTypeHardware:
		return tpmType + " (as the TPM reports itself, not verified)"
	default:
		return tpmTypeUnknown + " (the TPM's reported properties do not identify it)"
	}
}
