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
	"slices"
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
