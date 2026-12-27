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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewTPMConfig_Device verifies that a tcp://host:port device is opened by
// its address and anything else by its path, never both, and never through
// the simulator.
func TestNewTPMConfig_Device(t *testing.T) {
	tests := []struct {
		name, device, wantDevice, wantAddress string
	}{
		{"address", "tcp://127.0.0.1:2321", "", "127.0.0.1:2321"},
		{"device path", "/dev/tpmrm0", "/dev/tpmrm0", ""},
		{"socket path", "/run/swtpm/swtpm.sock", "/run/swtpm/swtpm.sock", ""},
		{"address without tcp://", "127.0.0.1:2321", "127.0.0.1:2321", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := newTPMConfig(tt.device, ekCertHandleRSA)
			require.NoError(t, err)
			assert.Equal(t, tt.wantDevice, config.Device)
			assert.Equal(t, tt.wantAddress, config.CommandAddress)
			assert.False(t, config.UseSimulator)
		})
	}
}

// TestTPMDeviceHelp_NamesEveryForm verifies that the --tpm-device help names
// each form the command opens, and keeps the default it states.
func TestTPMDeviceHelp_NamesEveryForm(t *testing.T) {
	const envDefault = "(default: $TPM_DEVICE_PATH or /dev/tpmrm0)"
	tests := []struct {
		command               []string
		defValue, helpDefault string
	}{
		{[]string{"fido2"}, defaultFIDO2TPMDevice, ""},
		{[]string{"secret-service"}, "", envDefault},
		{[]string{"acme", "enroll"}, "", ""},
		{[]string{"extension", "serve"}, "", envDefault},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.command, " "), func(t *testing.T) {
			cmd, rest, err := RootCmd.Find(tt.command)
			require.NoError(t, err)
			require.Empty(t, rest)
			flag := cmd.Flags().Lookup("tpm-device")
			require.NotNil(t, flag)
			assert.Equal(t, tt.defValue, flag.DefValue)
			for _, form := range []string{"TPM device path", "swtpm socket path (*.sock)", "tcp://host:port", tt.helpDefault} {
				assert.Contains(t, flag.Usage, form)
			}
		})
	}
}
