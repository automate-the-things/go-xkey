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

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
)

// probeHomes isolates the probe's configuration: activeYAML is the active
// xKey home's config.yaml (XKEY_HOME) and xdgYAML the XDG xkey/xkey.yaml
// that config.Load reads. Each file is written only when non-empty.
func probeHomes(t *testing.T, activeYAML, xdgYAML string) {
	t.Helper()
	root := t.TempDir()
	active := filepath.Join(root, "xkey-home")
	xdg := filepath.Join(root, "xdg")
	require.NoError(t, os.MkdirAll(active, 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(xdg, "xkey"), 0o700))
	if activeYAML != "" {
		require.NoError(t, os.WriteFile((&xhome.Home{Root: active}).ConfigPath(), []byte(activeYAML), 0o600))
	}
	if xdgYAML != "" {
		require.NoError(t, os.WriteFile(filepath.Join(xdg, "xkey", "xkey.yaml"), []byte(xdgYAML), 0o600))
	}
	t.Setenv(xhome.EnvHome, active)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", root)
	// An empty value is unset to the config loader.
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "")
	t.Setenv("XKEY_PROBE_STATIC_KEY", "")
}

const (
	tcpOn  = "phone:\n  tcp_transport_enabled: true\n"
	tcpOff = "phone:\n  tcp_transport_enabled: false\n"
)

// acceptingListener is a loopback listener that accepts and holds every
// connection until the test ends, standing in for the phone.
func acceptingListener(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	return l.Addr().String()
}

func setupForTest(t *testing.T, argv ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	tr, key, err := setupProbe(ctx, argv, &out)
	if err == nil {
		require.NoError(t, tr.Close())
		key.Destroy()
	}
	return out.String(), err
}

// outsideFIPSKeyRefusal returns false, so the caller returns, only when the
// setup failed at the static key because fips140=only refuses X25519: it
// asserts that refusal and reruns the test with fips140=off. Every other
// outcome, fips140=on included, returns true for the caller's own checks.
func outsideFIPSKeyRefusal(t *testing.T, err error) bool {
	t.Helper()
	var setup *SetupError
	if !errors.As(err, &setup) || setup.Step != "load static key" {
		return true
	}
	return fipstest.OutsideFIPSAfterRefusal(t, err, nil)
}

// requireConnected requires a connected setup. Under fips140=only, where no
// Noise static key can be made, the key step's refusal is asserted instead
// and the test reruns outside FIPS: either way the opt-in let the transport
// be constructed.
func requireConnected(t *testing.T, out string, err error) {
	t.Helper()
	if !outsideFIPSKeyRefusal(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out, "OK   tcp connected:")
}

// failingWriter fails every write after the first ok writes.
type failingWriter struct{ ok int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.ok == 0 {
		return 0, &MessageError{Msg: "write refused"}
	}
	w.ok--
	return len(p), nil
}

// A progress line that cannot be written fails the setup, at either line,
// and the transport and key it held are released rather than returned.
func TestSetupProbe_ReportWriteFailureFailsTheSetup(t *testing.T) {
	for _, ok := range []int{0, 1} {
		probeHomes(t, tcpOn, "")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		tr, key, err := setupProbe(ctx, []string{acceptingListener(t)}, &failingWriter{ok: ok})
		cancel()
		require.Nil(t, tr)
		require.Nil(t, key)
		if !outsideFIPSKeyRefusal(t, err) {
			return
		}
		var setup *SetupError
		require.ErrorAs(t, err, &setup)
		require.Equal(t, "report", setup.Step, "write %d", ok+1)
		var msg *MessageError
		require.ErrorAs(t, err, &msg)
	}
}

// SPEC row phone-tcp-opt-in: the probe reads the key from the active xKey
// home, as the relay does, not from the XDG file config.Load reads.
func TestSetupProbe_ReadsTheActiveHome(t *testing.T) {
	t.Run("active home enables, XDG disables", func(t *testing.T) {
		probeHomes(t, tcpOn, tcpOff)
		out, err := setupForTest(t, acceptingListener(t))
		requireConnected(t, out, err)
	})
	t.Run("active home disables, XDG enables", func(t *testing.T) {
		probeHomes(t, tcpOff, tcpOn)
		_, err := setupForTest(t, acceptingListener(t))
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	})
	t.Run("flag enables over an active home that omits the key", func(t *testing.T) {
		probeHomes(t, "phone: {}\n", tcpOff)
		out, err := setupForTest(t, "--"+tcpoptin.FlagName, acceptingListener(t))
		requireConnected(t, out, err)
	})
}

// A configuration that cannot be read is an error, and --enable-tcp does not
// override it: the probe cannot tell whether TCP is permitted.
func TestSetupProbe_ConfigLoadFailureIsNotOverriddenByTheFlag(t *testing.T) {
	probeHomes(t, "phone: [this is not a mapping\n", "")
	out, err := setupForTest(t, tcpoptin.Flag, acceptingListener(t))
	require.ErrorIs(t, err, xkeyconfig.ErrConfigLoadFailed)
	require.NotErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var setup *SetupError
	require.ErrorAs(t, err, &setup)
	assert.Equal(t, "load xkey config", setup.Step)
	assert.Empty(t, out, "nothing past the config load may run")
}

// The transport is refused before the static key is loaded: a malformed key
// cannot hide the refusal and the two ways to opt in.
func TestSetupProbe_RefusalPrecedesTheStaticKey(t *testing.T) {
	probeHomes(t, tcpOff, "")
	t.Setenv("XKEY_PROBE_STATIC_KEY", "not base64 !!")
	out, err := setupForTest(t, acceptingListener(t))
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.Contains(t, err.Error(), tcpoptin.ConfigKey)
	assert.Contains(t, err.Error(), tcpoptin.Flag)
	assert.Empty(t, out, "the key must not be loaded before the refusal")

	// Opted in, the same malformed key is what fails, at its own step.
	_, err = setupForTest(t, tcpoptin.Flag, acceptingListener(t))
	var setup *SetupError
	require.ErrorAs(t, err, &setup)
	assert.Equal(t, "load static key", setup.Step)
	assert.False(t, errors.Is(err, pairing.ErrTCPTransportDisabled))
}

// stubVolumeMounted makes the home's LUKS volume report mounted, or err.
func stubVolumeMounted(t *testing.T, mounted bool, err error) {
	t.Helper()
	original := probeVolumeMounted
	t.Cleanup(func() { probeVolumeMounted = original })
	probeVolumeMounted = func(*luks.Volume) (bool, error) { return mounted, err }
}

// recordConfigLoads records the root of every home whose configuration the
// probe loads.
func recordConfigLoads(t *testing.T) *[]string {
	t.Helper()
	original := loadProbeConfig
	t.Cleanup(func() { loadProbeConfig = original })
	var roots []string
	loadProbeConfig = func(h *xhome.Home) (*xkeyconfig.Config, error) {
		roots = append(roots, h.Root)
		return original(h)
	}
	return &roots
}

// withLUKSVolume puts a LUKS container file in the active home.
func withLUKSVolume(t *testing.T) {
	t.Helper()
	home := &xhome.Home{Root: os.Getenv(xhome.EnvHome)}
	require.NoError(t, os.WriteFile(home.LUKSPath(), []byte("not mounted"), 0o600))
}

// A home whose LUKS volume is locked is refused before any configuration is
// loaded, with or without --enable-tcp: its config.yaml is hidden, and the
// loader would otherwise fall back to the system configuration's opt-in.
func TestSetupProbe_LockedHomeIsRefusedBeforeItsConfig(t *testing.T) {
	for _, argv := range [][]string{nil, {tcpoptin.Flag}} {
		probeHomes(t, "", "")
		withLUKSVolume(t)
		stubVolumeMounted(t, false, nil)
		loads := recordConfigLoads(t)

		out, err := setupForTest(t, append(argv, acceptingListener(t))...)
		require.ErrorIs(t, err, xkmssdk.ErrLUKSVolumeLocked, "argv %v", argv)
		require.NotErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		var setup *SetupError
		require.ErrorAs(t, err, &setup)
		assert.Equal(t, "check xkey home", setup.Step)
		assert.Empty(t, *loads, "a locked home's configuration must not be read")
		assert.Empty(t, out)
	}
}

// A mount state that cannot be determined is an error, not "unlocked".
func TestSetupProbe_UnknownMountStateIsAnError(t *testing.T) {
	probeHomes(t, tcpOn, "")
	withLUKSVolume(t)
	stubVolumeMounted(t, false, &MessageError{Msg: "mountinfo unreadable"})
	loads := recordConfigLoads(t)

	_, err := setupForTest(t, acceptingListener(t))
	var msg *MessageError
	require.ErrorAs(t, err, &msg)
	assert.Empty(t, *loads)
}

// A mounted volume is the active home: its configuration is read.
func TestSetupProbe_MountedHomeIsRead(t *testing.T) {
	probeHomes(t, tcpOn, "")
	withLUKSVolume(t)
	stubVolumeMounted(t, true, nil)
	loads := recordConfigLoads(t)

	out, err := setupForTest(t, acceptingListener(t))
	assert.Equal(t, []string{os.Getenv(xhome.EnvHome)}, *loads)
	requireConnected(t, out, err)
}

// Checking the opt-in creates no xKey home: a missing XKEY_HOME or ~/.xkey
// is read as the empty home it would be, and TCP is refused by default.
func TestSetupProbe_MissingHomeIsNotCreated(t *testing.T) {
	t.Run("XKEY_HOME", func(t *testing.T) {
		probeHomes(t, "", "")
		missing := filepath.Join(t.TempDir(), "not-yet")
		t.Setenv(xhome.EnvHome, missing)
		loads := recordConfigLoads(t)

		_, err := setupForTest(t, acceptingListener(t))
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		assert.Equal(t, []string{missing}, *loads)
		assert.NoDirExists(t, missing)
	})
	t.Run("~/.xkey", func(t *testing.T) {
		probeHomes(t, "", "")
		t.Setenv(xhome.EnvHome, "")
		userHome := os.Getenv("HOME")

		_, err := setupForTest(t, acceptingListener(t))
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		assert.NoDirExists(t, filepath.Join(userHome, userHomeDirName))
	})
}
