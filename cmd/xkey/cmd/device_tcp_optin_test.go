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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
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

func TestPhoneTCPTransportOptIn(t *testing.T) {
	requireOptIn := func(t *testing.T, cmd *cobra.Command, wantKey, wantFlag bool) {
		t.Helper()
		key, flag := phoneTCPTransportOptIn(cmd)
		assert.Equal(t, wantKey, key, "key")
		assert.Equal(t, wantFlag, flag, "flag")
	}
	t.Run("off with no loaded config", func(t *testing.T) {
		withNoLoadedConfig(t)
		requireOptIn(t, enableTCPCommand(t, ""), false, false)
	})
	t.Run("off by default", func(t *testing.T) {
		withTCPTransportKey(t, false)
		requireOptIn(t, enableTCPCommand(t, ""), false, false)
		requireOptIn(t, enableTCPCommand(t, "false"), false, false)
	})
	t.Run("off on a command without the flag", func(t *testing.T) {
		withTCPTransportKey(t, false)
		requireOptIn(t, &cobra.Command{Use: "bare"}, false, false)
	})
	t.Run("the key", func(t *testing.T) {
		withTCPTransportKey(t, true)
		requireOptIn(t, enableTCPCommand(t, ""), true, false)
	})
	t.Run("the flag", func(t *testing.T) {
		withTCPTransportKey(t, false)
		requireOptIn(t, enableTCPCommand(t, "true"), false, true)
	})
	t.Run("both", func(t *testing.T) {
		withTCPTransportKey(t, true)
		requireOptIn(t, enableTCPCommand(t, "true"), true, true)
	})
}

func TestEnableTCPFlag_Registered(t *testing.T) {
	flag := deviceRelayCmd.Flags().Lookup(enableTCPFlag)
	require.NotNil(t, flag)
	assert.Equal(t, "false", flag.DefValue)
	assert.Contains(t, flag.Usage, tcpoptin.ConfigKey)
}

// SPEC row phone-tcp-opt-in: the relay binds nothing when refused. A paired
// device is present, so the relay would otherwise bind --listen; it refuses
// with the typed error before the barrier, the devices file or the listener.
// countRelayStarts replaces the relay's server start, where it binds its
// listener, with one that counts its calls, restoring it on cleanup. Tests
// that use it do not run in parallel: startTCPPairingServer is package state.
func countRelayStarts(t *testing.T) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	previous := startTCPPairingServer
	startTCPPairingServer = func(server *phone.TCPPairingServer) error {
		calls.Add(1)
		return previous(server)
	}
	t.Cleanup(func() { startTCPPairingServer = previous })
	return &calls
}

func TestRunDeviceRelay_RefusedByDefault_BindsNothing(t *testing.T) {
	withTCPTransportKey(t, false)
	starts := countRelayStarts(t)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))

	err := runDeviceRelay(cmd, nil)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var typed *pairing.TCPTransportDisabledError
	require.ErrorAs(t, err, &typed)
	assert.Contains(t, err.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, err.Error(), "--enable-tcp")
	assert.NotContains(t, out.String(), "listening", "a refused relay must not report a listener")

	// Nothing bound, not even briefly: the relay never reached the point
	// where its server creates the listener.
	require.Zero(t, starts.Load(), "a refused relay must not start its server")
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
	starts := countRelayStarts(t)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
	// The observation the refusal test relies on does see the start.
	assert.Equal(t, int32(1), starts.Load())
}

func TestRunDeviceRelay_EnabledByFlag(t *testing.T) {
	withTCPTransportKey(t, false)
	starts := countRelayStarts(t)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "true"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
	// The observation the refusal test relies on does see the start.
	assert.Equal(t, int32(1), starts.Load())
}

// sudoRelayHomes stands in for `sudo xkey device relay`: root and the
// invoking user each have a home with their own opt-in and their own paired
// device, and the configuration is loaded from root's home, as the root
// command does before any subcommand runs.
func sudoRelayHomes(t *testing.T, rootConfig, userConfig string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	xhome.ResetRoot()
	t.Setenv(xhome.EnvHome, "")
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	rootHome, userHome := t.TempDir(), t.TempDir()
	t.Setenv("HOME", rootHome)

	previousLookup := lookupUserHome
	lookupUserHome = func(name string) (string, error) {
		require.Equal(t, "operator", name)
		return userHome, nil
	}
	previousHome, previousConfig, previousFile := resolvedHome, loadedConfig, cfgFile
	t.Cleanup(func() {
		lookupUserHome = previousLookup
		resolvedHome, loadedConfig, cfgFile = previousHome, previousConfig, previousFile
	})

	for _, account := range []struct{ sudoUser, device, config string }{
		{"", "Root phone", rootConfig},
		{"operator", "Operator phone", userConfig},
	} {
		t.Setenv("SUDO_USER", account.sudoUser)
		require.NoError(t, saveDevicesConfig(&DevicesConfig{Devices: []PairedDevice{{
			Name:                 account.device,
			Address:              "11:22:33:44:55:66",
			NoisePublicKey:       validNoisePublicKeyForTest(t),
			LocalNoisePrivateKey: validLocalNoisePrivateKeyForTest(t),
		}}}))
		home, err := resolveInvokingUserHome()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(home.ConfigPath(), []byte(account.config), 0o600))
	}

	var err error
	cfgFile = ""
	resolvedHome, err = xhome.Resolve()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(rootHome, ".xkey"), resolvedHome.Root)
	loadedConfig, err = xkeyconfig.LoadFromHome(resolvedHome)
	require.NoError(t, err)

	cmd := relayCommand(t)
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", "127.0.0.1:0"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "50ms"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	return cmd, out
}

const (
	relayTCPOn  = "phone:\n  tcp_transport_enabled: true\n"
	relayTCPOff = "phone:\n  tcp_transport_enabled: false\n"
)

// Under sudo the opt-in comes from the account the paired device comes
// from: the invoking user's.
func TestRunDeviceRelay_SudoUsesOneAccount(t *testing.T) {
	t.Run("the invoking user opted in", func(t *testing.T) {
		cmd, out := sudoRelayHomes(t, relayTCPOff, relayTCPOn)
		starts := countRelayStarts(t)

		err := runDeviceRelay(cmd, nil)
		if !relayOutsideFIPS(t, err) {
			return
		}
		require.NoError(t, err)
		assert.Contains(t, out.String(), "Operator phone")
		assert.NotContains(t, out.String(), "Root phone")
		assert.Equal(t, int32(1), starts.Load())
	})
	t.Run("only root opted in", func(t *testing.T) {
		cmd, _ := sudoRelayHomes(t, relayTCPOn, relayTCPOff)
		starts := countRelayStarts(t)

		require.ErrorIs(t, runDeviceRelay(cmd, nil), pairing.ErrTCPTransportDisabled)
		assert.Zero(t, starts.Load())
	})
	t.Run("the invoking user's config is not valid", func(t *testing.T) {
		cmd, _ := sudoRelayHomes(t, relayTCPOn, "phone: [\n")
		starts := countRelayStarts(t)

		require.ErrorIs(t, runDeviceRelay(cmd, nil), pairing.ErrTCPTransportDisabled)
		assert.Zero(t, starts.Load())
	})
	t.Run("the invoking user's home cannot be resolved", func(t *testing.T) {
		cmd, _ := sudoRelayHomes(t, relayTCPOn, relayTCPOn)
		blocker := filepath.Join(t.TempDir(), "not-a-directory")
		require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
		t.Setenv(xhome.EnvHome, filepath.Join(blocker, "home"))

		key, flag := phoneTCPTransportOptIn(cmd)
		assert.False(t, key)
		assert.False(t, flag)
	})
	t.Run("--config names the file for every account", func(t *testing.T) {
		cmd, _ := sudoRelayHomes(t, relayTCPOff, relayTCPOff)
		cfgFile = filepath.Join(t.TempDir(), "named.yaml")
		withTCPTransportKey(t, true)

		key, _ := phoneTCPTransportOptIn(cmd)
		assert.True(t, key)
	})
	t.Run("XKEY_HOME is one home for both", func(t *testing.T) {
		cmd, _ := sudoRelayHomes(t, relayTCPOff, relayTCPOff)
		shared := t.TempDir()
		t.Setenv(xhome.EnvHome, shared)
		resolvedHome = &xhome.Home{Root: shared}
		withTCPTransportKey(t, true)

		key, _ := phoneTCPTransportOptIn(cmd)
		assert.True(t, key, "the loaded configuration is that home's")
	})
}

// Every relay example in the help runs with the default configuration: it
// passes --enable-tcp. The one labelled loopback names a loopback address,
// since a bare ":port" binds every interface.
func TestDeviceRelayHelp_ExamplesOptIn(t *testing.T) {
	_, examples, found := strings.Cut(deviceRelayCmd.Long, "Examples")
	require.True(t, found)
	var seen int
	for _, line := range strings.Split(examples, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "xkey device relay") {
			continue
		}
		seen++
		assert.Contains(t, line, tcpoptin.Flag, line)
		assert.NotRegexp(t, `--listen :`, line)
		if strings.Contains(line, "loopback") {
			assert.Contains(t, line, "--listen 127.0.0.1:", line)
		}
	}
	assert.GreaterOrEqual(t, seen, 5)
}
