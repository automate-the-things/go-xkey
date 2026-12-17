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
	"net"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// withTCPTransportKey loads a default config whose phone.tcp_transport_enabled
// is enabled, restoring the previous loadedConfig on cleanup.
func withTCPTransportKey(t *testing.T, enabled bool) {
	t.Helper()
	cfg := xkeyconfig.DefaultConfig()
	cfg.Phone.TCPTransportEnabled = enabled
	previous := loadedConfig
	loadedConfig = cfg
	t.Cleanup(func() { loadedConfig = previous })
}

func enableTCPCommand(t *testing.T, flag string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	addEnableTCPFlag(cmd)
	if flag != "" {
		require.NoError(t, cmd.Flags().Set(enableTCPFlag, flag))
	}
	return cmd
}

func TestPhoneTCPTransportEnabled(t *testing.T) {
	t.Run("off with no loaded config", func(t *testing.T) {
		withNoLoadedConfig(t)
		assert.False(t, phoneTCPTransportEnabled(enableTCPCommand(t, "")))
	})
	t.Run("off by default", func(t *testing.T) {
		withTCPTransportKey(t, false)
		assert.False(t, phoneTCPTransportEnabled(enableTCPCommand(t, "")))
		assert.False(t, phoneTCPTransportEnabled(enableTCPCommand(t, "false")))
	})
	t.Run("off on a command without the flag", func(t *testing.T) {
		withTCPTransportKey(t, false)
		assert.False(t, phoneTCPTransportEnabled(&cobra.Command{Use: "bare"}))
	})
	t.Run("enabled by the key", func(t *testing.T) {
		withTCPTransportKey(t, true)
		assert.True(t, phoneTCPTransportEnabled(enableTCPCommand(t, "")))
	})
	t.Run("enabled by the flag", func(t *testing.T) {
		withTCPTransportKey(t, false)
		assert.True(t, phoneTCPTransportEnabled(enableTCPCommand(t, "true")))
	})
}

func TestEnableTCPFlag_Registered(t *testing.T) {
	flag := deviceRelayCmd.Flags().Lookup(enableTCPFlag)
	require.NotNil(t, flag)
	assert.Equal(t, "false", flag.DefValue)
	assert.Contains(t, flag.Usage, pairing.TCPTransportConfigKey)
}

// SPEC row phone-tcp-opt-in: the relay binds nothing when refused. A paired
// device is present, so the relay would otherwise bind --listen; it refuses
// with the typed error before the barrier, the devices file or the listener.
func TestRunDeviceRelay_RefusedByDefault_BindsNothing(t *testing.T) {
	withTCPTransportKey(t, false)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))

	// A free port the relay would bind if it were not refused.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

	err = runDeviceRelay(cmd, nil)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var typed *pairing.TCPTransportDisabledError
	require.ErrorAs(t, err, &typed)
	assert.Contains(t, err.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, err.Error(), "--enable-tcp")
	assert.NotContains(t, out.String(), "listening", "a refused relay must not report a listener")

	// Nothing holds the port.
	again, err := net.Listen("tcp", addr)
	require.NoError(t, err, "a refused relay must not bind its listen address")
	require.NoError(t, again.Close())
}

// The opt-in is checked before the devices file: with no paired device the
// refusal is still the opt-in's, not ErrDeviceNotPaired.
func TestRunDeviceRelay_RefusedBeforeTheDevicesFile(t *testing.T) {
	withTCPTransportKey(t, false)
	isolateDeviceBarrierHome(t)
	cmd := relayCommand(t)
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))

	err := runDeviceRelay(cmd, nil)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.NotErrorIs(t, err, ErrDeviceNotPaired)
}

func TestRunDeviceRelay_EnabledByKey(t *testing.T) {
	withTCPTransportKey(t, true)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
}

func TestRunDeviceRelay_EnabledByFlag(t *testing.T) {
	withTCPTransportKey(t, false)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "true"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
}
