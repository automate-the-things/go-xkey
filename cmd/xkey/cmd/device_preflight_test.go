// Copyright (c) 2026 Jeremy Hahn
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

//go:build ble

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// preflightCommand is one paired-device command and the arguments that get
// it past its own argument checks to the devices config.
type preflightCommand struct {
	name string
	run  func(cmd *cobra.Command, args []string) error
	args func(t *testing.T) []string
}

func preflightCommands() []preflightCommand {
	none := func(*testing.T) []string { return nil }
	return []preflightCommand{
		{"attest", runDeviceAttest, func(*testing.T) []string { return []string{"key-1"} }},
		{"oath sync", runOATHSync, none},
		{"oath push", runOATHPush, func(*testing.T) []string { return []string{"github"} }},
		{"oath pull", runOATHPull, none},
		{"piv list", runPIVDeviceList, none},
		{"piv push-cert", runPIVDevicePushCert, func(t *testing.T) []string {
			path := filepath.Join(t.TempDir(), "slot.pem")
			require.NoError(t, os.WriteFile(path, generateTestCertPEM(t), 0o600))
			return []string{"9a", path}
		}},
		{"piv pull-cert", runPIVDevicePullCert, func(*testing.T) []string { return []string{"9a"} }},
		{"piv generate", runPIVDeviceGenerateKey, func(*testing.T) []string { return []string{"9a"} }},
		{"share", runDeviceShare, func(*testing.T) []string { return []string{"software", "key-1"} }},
		{"import", runDeviceImport, func(*testing.T) []string { return []string{"key-1"} }},
	}
}

// preflightCmd carries every flag the commands above read.
func preflightCmd(device string) *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().String("device", device, "")
	cmd.Flags().Duration("timeout", 50*time.Millisecond, "")
	cmd.Flags().String("store", "", "")
	cmd.Flags().String("label", "", "")
	cmd.Flags().String("backend", "software", "")
	cmd.Flags().Bool("no-verify", false, "")
	cmd.Flags().String("output", "", "")
	cmd.Flags().String("algorithm", "ecdsa-p256", "")
	cmd.SetOut(&bytes.Buffer{})
	return cmd
}

// writePreflightDevices writes raw YAML as the devices config.
func writePreflightDevices(t *testing.T, yaml string) {
	t.Helper()
	path, err := getDevicesConfigPath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
}

func TestPairedDeviceCommands_Preflight(t *testing.T) {
	cases := []struct {
		name   string
		device string
		config func(t *testing.T)
		want   error
	}{
		{
			name:   "unreadable config",
			config: func(t *testing.T) { writePreflightDevices(t, "devices: [unterminated\n") },
			want:   ErrDeviceConfigLoadFailed,
		},
		{
			name:   "config with no devices",
			config: func(t *testing.T) { writePreflightDevices(t, "devices: []\n") },
			want:   ErrDeviceNotPaired,
		},
		{
			name: "default device no longer paired",
			config: func(t *testing.T) {
				require.NoError(t, saveDevicesConfig(&DevicesConfig{
					Devices:       []PairedDevice{{Name: "Old Phone", Address: "AA:BB:CC:DD:EE:01"}},
					DefaultDevice: "Gone Phone",
				}))
			},
			want: ErrDeviceNotPaired,
		},
		{
			name:   "named device not paired",
			device: "Nobody",
			config: func(t *testing.T) {
				require.NoError(t, saveDevicesConfig(&DevicesConfig{
					Devices: []PairedDevice{{Name: "Old Phone", Address: "AA:BB:CC:DD:EE:01"}},
				}))
			},
			want: ErrDeviceNotFound,
		},
		{
			name:   "two devices share the name",
			device: "Twin",
			config: func(t *testing.T) {
				require.NoError(t, saveDevicesConfig(&DevicesConfig{
					Devices: []PairedDevice{
						{Name: "Twin", Address: "AA:BB:CC:DD:EE:01"},
						{Name: "Twin", Address: "AA:BB:CC:DD:EE:02"},
					},
				}))
			},
			want: ErrDeviceNameAmbiguous,
		},
	}

	for _, command := range preflightCommands() {
		for _, tc := range cases {
			t.Run(command.name+"/"+tc.name, func(t *testing.T) {
				deviceInfoTestHome(t)
				isolatedBackupHome(t)
				tr := &fakeDeviceTransport{}
				useFakeTransport(t, tr)
				tc.config(t)

				err := command.run(preflightCmd(tc.device), command.args(t))
				require.ErrorIs(t, err, tc.want)
				assert.False(t, tr.connected, "no phone is contacted before a device is selected")
				assert.Empty(t, tr.requests)
			})
		}
	}
}
