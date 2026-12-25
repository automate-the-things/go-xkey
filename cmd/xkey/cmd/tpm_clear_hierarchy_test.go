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
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clearRecorderTPM records the lockout authorization of each clear. Every
// other TPM call panics on the nil embedded interface.
type clearRecorderTPM struct {
	xkms.TrustedPlatformModule
	clears []string
}

func (r *clearRecorderTPM) Clear(lockoutAuth []byte) error {
	r.clears = append(r.clears, string(lockoutAuth))
	return nil
}

func (r *clearRecorderTPM) Close() error { return nil }

// TestTPMClear_HierarchyFlag pins that a standard clear refuses a
// --hierarchy it does not clear with, before the prompt and before the TPM
// is opened, and that lockout and the default still clear.
func TestTPMClear_HierarchyFlag(t *testing.T) {
	flag := tpmClearCmd.Flags().Lookup("hierarchy")
	require.NotNil(t, flag)

	tests := []struct {
		name      string
		hierarchy string
		refused   bool
	}{
		{name: "flag default", hierarchy: flag.DefValue},
		{name: "lockout", hierarchy: "lockout"},
		{name: "empty means the default", hierarchy: ""},
		{name: "owner", hierarchy: "owner", refused: true},
		{name: "platform", hierarchy: "platform", refused: true},
		{name: "mistyped", hierarchy: "lokcout", refused: true},
		{name: "other case", hierarchy: "Lockout", refused: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opens := 0
			tpm := &clearRecorderTPM{}
			setVar(t, &openTPMForProvisioningWithPCROverrides,
				func(string, []uint, []uint) (xkms.TrustedPlatformModule, error) {
					opens++
					return tpm, nil
				})
			setVar(t, clearCfg, tpmClearConfig{hierarchy: tt.hierarchy, lockoutAuth: "secret"})
			pipeStdin(t, "yes\n")

			out, err := runClearCmd(t, func(cmd *cobra.Command) error {
				return runTPMClear(cmd, nil)
			})

			if tt.refused {
				require.ErrorIs(t, err, ErrTPMClearHierarchy)
				assert.NotContains(t, out, "Type 'yes' to proceed: ")
				assert.Zero(t, opens, "a refused hierarchy must not open the TPM")
				assert.Empty(t, tpm.clears)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, out, "Type 'yes' to proceed: ")
			assert.Equal(t, 1, opens)
			assert.Equal(t, []string{"secret"}, tpm.clears)
		})
	}
}

// TestTPMClear_HierarchyTextNamesOnlyLockout pins that the flag help and the
// error offer no hierarchy that the clear refuses.
func TestTPMClear_HierarchyTextNamesOnlyLockout(t *testing.T) {
	flag := tpmClearCmd.Flags().Lookup("hierarchy")
	require.NotNil(t, flag)

	for name, text := range map[string]string{
		"flag help": flag.Usage,
		"error":     ErrTPMClearHierarchy.Error(),
	} {
		assert.Contains(t, text, "lockout", name)
		assert.NotContains(t, text, "owner", name)
		assert.NotContains(t, text, "platform", name)
	}
}
