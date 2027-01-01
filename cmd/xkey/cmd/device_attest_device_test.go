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

//go:build ble

package cmd

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
)

// saveRecentlyAttestedDevice saves one device attested the given time ago,
// with a stored grace period of 30 minutes.
func saveRecentlyAttestedDevice(t *testing.T, ago time.Duration) {
	t.Helper()
	device := brokenNoiseKeyDevice("A")
	device.Address = "11:22:33:44:55:66"
	device.LastDeviceAttestationTime = time.Now().Add(-ago)
	device.AttestationGracePeriod = Duration(30 * time.Minute)
	require.NoError(t, saveDevicesConfig(&DevicesConfig{Devices: []PairedDevice{device}}))
}

// storedGracePeriod reads the grace period of the only saved device.
func storedGracePeriod(t *testing.T) time.Duration {
	t.Helper()
	cfg, err := loadDevicesConfig()
	require.NoError(t, err)
	require.Len(t, cfg.Devices, 1)
	return time.Duration(cfg.Devices[0].AttestationGracePeriod)
}

func TestAttestDevice_GracePeriodAppliedOnEarlyReturn(t *testing.T) {
	isolateDeviceBarrierHome(t)
	saveRecentlyAttestedDevice(t, time.Minute)

	cmd := attestDeviceCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "set-grace-period", "45m"))

	out := captureDeviceInfoStdout(t, func() {
		require.NoError(t, runDeviceAttestDevice(cmd, nil))
	})
	require.Contains(t, out, "Grace period: 45m0s")
	require.Equal(t, 45*time.Minute, storedGracePeriod(t))
}

// TestAttestDevice_GracePeriodDoesNotSkipAttestation: neither a longer period
// on an expired device nor a shorter one that has already run out ends in the
// early return. Both reach the unseal of the stored key, which fails.
func TestAttestDevice_GracePeriodDoesNotSkipAttestation(t *testing.T) {
	tests := []struct {
		name  string
		ago   time.Duration
		grace string
	}{
		{name: "longer period on an expired device", ago: time.Hour, grace: "24h"},
		{name: "shorter period that has run out", ago: 10 * time.Minute, grace: "5m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateDeviceBarrierHome(t)
			saveRecentlyAttestedDevice(t, tt.ago)

			cmd := attestDeviceCommand(t)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "set-grace-period", tt.grace))

			require.ErrorIs(t, runDeviceAttestDevice(cmd, nil), ErrAttestDeviceVerifyFailed)
			require.Equal(t, 30*time.Minute, storedGracePeriod(t))
		})
	}
}

func TestAttestDevice_GracePeriodSaveFailure(t *testing.T) {
	isolateDeviceBarrierHome(t)
	saveRecentlyAttestedDevice(t, time.Minute)

	// A symlink is a target the atomic writer refuses, for any user.
	path, err := getDevicesConfigPath()
	require.NoError(t, err)
	elsewhere := path + ".real"
	require.NoError(t, os.Rename(path, elsewhere))
	require.NoError(t, os.Symlink(elsewhere, path))

	cmd := attestDeviceCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "set-grace-period", "45m"))
	require.ErrorIs(t, runDeviceAttestDevice(cmd, nil), ErrDeviceConfigSaveFailed)
}

func TestAttestDevice_PrintsPolicyDefaultGracePeriod(t *testing.T) {
	policy := &AttestationPolicy{DefaultGracePeriod: Duration(2 * time.Hour)}
	tests := []struct {
		name   string
		own    time.Duration
		policy *AttestationPolicy
		want   string
	}{
		{name: "policy default", policy: policy, want: "2h0m0s"},
		{name: "the device's own period wins", own: time.Minute, policy: policy, want: "1m0s"},
		{name: "built-in default", want: defaultAttestationGracePeriod.String()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			device := &PairedDevice{Name: "A", AttestationGracePeriod: Duration(tt.own)}
			out := captureDeviceInfoStdout(t, func() {
				printAttestedDevice(device, tt.policy, &attestation.Verified{
					Result: &attestation.Result{SecurityLevel: "strongbox", BootHashHex: "abcd"},
				})
			})
			require.Contains(t, out, "Grace Period:     "+tt.want+"\n")
			require.Contains(t, out, "Boot Hash:        abcd\n")
		})
	}
}
