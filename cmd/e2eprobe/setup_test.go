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
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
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
	t.Setenv(soPINEnvVar, "")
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
	tr, _, key, err := setupProbe(ctx, argv, &out, slog.New(slog.DiscardHandler))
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
		tr, kind, key, err := setupProbe(ctx, []string{acceptingListener(t)}, &failingWriter{ok: ok}, slog.New(slog.DiscardHandler))
		cancel()
		require.Nil(t, tr)
		require.Empty(t, kind)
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
// probe loads, and replaces the system configuration the loader falls back
// to with systemYAML, so a test does not depend on /etc/xkey/xkey.yaml. The
// fallback runs the probe's guard first, as xkeyconfig.LoadFromHomeGuarded
// does.
func recordConfigLoads(t *testing.T, systemYAML string) *[]string {
	t.Helper()
	original := loadProbeConfig
	t.Cleanup(func() { loadProbeConfig = original })
	system := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(system, []byte(systemYAML), 0o600))
	var roots []string
	loadProbeConfig = func(h *xhome.Home, beforeSystemFallback func() error) (*xkeyconfig.Config, error) {
		roots = append(roots, h.Root)
		cfg, err := xkeyconfig.LoadFromPath(h.ConfigPath())
		if !errors.Is(err, xkeyconfig.ErrConfigNotFound) {
			return cfg, err
		}
		if err := beforeSystemFallback(); err != nil {
			return nil, err
		}
		return xkeyconfig.LoadFromPath(system)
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
		loads := recordConfigLoads(t, "")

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
	loads := recordConfigLoads(t, "")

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
	loads := recordConfigLoads(t, "")

	out, err := setupForTest(t, acceptingListener(t))
	assert.Equal(t, []string{os.Getenv(xhome.EnvHome)}, *loads)
	requireConnected(t, out, err)
}

// Checking the opt-in creates no xKey home: a missing XKEY_HOME or ~/.xkey
// is selected as the relay's xhome.Resolve would select it, read as the
// empty home it would be, and the system configuration (controlled here)
// decides the opt-in. Nothing on disk changes.
func TestSetupProbe_MissingHomeIsNotCreated(t *testing.T) {
	cases := []struct {
		name string
		// planned sets up the environment and returns the home the relay
		// would create.
		planned func(t *testing.T) string
	}{
		{"XKEY_HOME", func(t *testing.T) string {
			missing := filepath.Join(os.Getenv("HOME"), "not-yet")
			t.Setenv(xhome.EnvHome, missing)
			return missing
		}},
		{"~/.xkey", func(t *testing.T) string {
			t.Setenv(xhome.EnvHome, "")
			return filepath.Join(os.Getenv("HOME"), ".xkey")
		}},
	}
	for _, tc := range cases {
		for _, system := range []struct {
			yaml    string
			enabled bool
		}{{"", false}, {tcpOff, false}, {tcpOn, true}} {
			t.Run(tc.name, func(t *testing.T) {
				probeHomes(t, "", "")
				planned := tc.planned(t)
				before := treeOf(t, os.Getenv("HOME"))
				loads := recordConfigLoads(t, system.yaml)

				out, err := setupForTest(t, acceptingListener(t))
				if system.enabled {
					requireConnected(t, out, err)
				} else {
					require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
				}
				assert.Equal(t, []string{planned}, *loads)
				assert.NoDirExists(t, planned)
				assert.Equal(t, before, treeOf(t, os.Getenv("HOME")), "checking the opt-in changed the filesystem")
			})
		}
	}
}

// treeOf lists every path under root.
func treeOf(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	require.NoError(t, filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	}))
	return paths
}

// A LUKS container whose lookup fails for any reason other than its absence
// leaves the home's lock state unknown: the probe refuses before reading any
// configuration, even one that enables TCP.
func TestSetupProbe_FailedLUKSLookupIsAnError(t *testing.T) {
	probeHomes(t, tcpOn, "")
	luksPath := (&xhome.Home{Root: os.Getenv(xhome.EnvHome)}).LUKSPath()
	if err := os.Symlink(luksPath, luksPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	loads := recordConfigLoads(t, tcpOn)

	out, err := setupForTest(t, tcpoptin.Flag, acceptingListener(t))
	require.ErrorIs(t, err, luks.ErrVolumeLookupFailed)
	var setup *SetupError
	require.ErrorAs(t, err, &setup)
	assert.Equal(t, "check xkey home", setup.Step)
	assert.Empty(t, *loads)
	assert.Empty(t, out)
}

// stubVolumeMountedSequence makes the home's LUKS volume report each state
// of states in turn, running then (if non-nil) on the last.
func stubVolumeMountedSequence(t *testing.T, states []bool, then func()) {
	t.Helper()
	original := probeVolumeMounted
	t.Cleanup(func() { probeVolumeMounted = original })
	calls := 0
	probeVolumeMounted = func(*luks.Volume) (bool, error) {
		state := states[min(calls, len(states)-1)]
		calls++
		if calls == len(states) && then != nil {
			then()
		}
		return state, nil
	}
}

// A home locked between the mount check and the configuration load hides
// its config.yaml; the probe refuses instead of taking the system
// configuration's opt-in, even when that enables TCP.
func TestSetupProbe_HomeLockedDuringLoadIsRefused(t *testing.T) {
	for _, argv := range [][]string{nil, {tcpoptin.Flag}} {
		probeHomes(t, "", "")
		withLUKSVolume(t)
		stubVolumeMountedSequence(t, []bool{true, false}, nil)
		loads := recordConfigLoads(t, tcpOn)

		out, err := setupForTest(t, append(argv, acceptingListener(t))...)
		require.ErrorIs(t, err, xkmssdk.ErrLUKSVolumeLocked, "argv %v", argv)
		var setup *SetupError
		require.ErrorAs(t, err, &setup)
		assert.Equal(t, "load xkey config", setup.Step)
		assert.Equal(t, []string{os.Getenv(xhome.EnvHome)}, *loads)
		assert.Empty(t, out)
	}
}

// A home that goes away while its configuration is read is refused even
// though the read succeeded, whether the read returned the home's own
// config.yaml or the system configuration.
func TestSetupProbe_HomeUnmountedDuringRead(t *testing.T) {
	for name, tc := range map[string]struct {
		homeYAML string
		mounted  []bool
	}{
		"home configuration":   {homeYAML: tcpOn, mounted: []bool{true, false}},
		"system configuration": {mounted: []bool{true, true, false}},
	} {
		t.Run(name, func(t *testing.T) {
			probeHomes(t, tc.homeYAML, "")
			withLUKSVolume(t)
			stubVolumeMountedSequence(t, tc.mounted, nil)
			loads := recordConfigLoads(t, tcpOn)

			out, err := setupForTest(t, acceptingListener(t))
			require.ErrorIs(t, err, xkmssdk.ErrLUKSVolumeLocked)
			var setup *SetupError
			require.ErrorAs(t, err, &setup)
			assert.Equal(t, "check xkey home", setup.Step)
			assert.Equal(t, []string{os.Getenv(xhome.EnvHome)}, *loads)
			assert.Empty(t, out)
		})
	}
}

// A home whose config.yaml was missing when read but is present before the
// fallback changed during the load (unmounted and remounted): the probe
// refuses rather than take the system configuration's opt-in.
func TestSetupProbe_HomeConfigReappearingDuringLoadIsRefused(t *testing.T) {
	probeHomes(t, "", "")
	withLUKSVolume(t)
	home := &xhome.Home{Root: os.Getenv(xhome.EnvHome)}
	stubVolumeMountedSequence(t, []bool{true, true}, func() {
		require.NoError(t, os.WriteFile(home.ConfigPath(), []byte(tcpOff), 0o600))
	})
	loads := recordConfigLoads(t, tcpOn)

	out, err := setupForTest(t, acceptingListener(t))
	require.ErrorIs(t, err, errHomeChangedDuringLoad)
	assert.Equal(t, []string{home.Root}, *loads)
	assert.Empty(t, out)
}

// requireUSBRunStopped requires that a USB run got past the TCP opt-in and
// stopped before it could open a device: at the missing USB support or, in
// a build that has it, at the malformed static key the caller set.
func requireUSBRunStopped(t *testing.T, out string, err error) {
	t.Helper()
	require.NotErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var setup *SetupError
	require.ErrorAs(t, err, &setup)
	assert.Contains(t, []string{"usb transport", "load static key"}, setup.Step)
	assert.NotContains(t, out, "tcp connected")
}

// The TCP opt-in is not asked of a USB run.
func TestSetupProbe_USBNeedsNoTCPOptIn(t *testing.T) {
	probeHomes(t, tcpOff, tcpOff)
	t.Setenv("XKEY_PROBE_STATIC_KEY", "not base64 !!")
	out, err := setupForTest(t, "-transport", "usb")
	requireUSBRunStopped(t, out, err)
}

// A USB run resolves no xKey home, looks at none and loads no configuration, so a locked
// home does not stop it. A TCP run, and a run whose arguments do not parse,
// check the home first.
func TestSetupProbe_USBAndTheHomeChecks(t *testing.T) {
	probeHomes(t, "", "")
	t.Setenv("XKEY_PROBE_STATIC_KEY", "not base64 !!")
	withLUKSVolume(t)
	stubVolumeMounted(t, false, nil)
	loads := recordConfigLoads(t, "")
	resolutions := 0
	resolve := resolveProbeHome
	t.Cleanup(func() { resolveProbeHome = resolve })
	resolveProbeHome = func() (*xhome.Home, error) {
		resolutions++
		return resolve()
	}
	lookups := 0
	lookup := probeVolumeLookup
	t.Cleanup(func() { probeVolumeLookup = lookup })
	probeVolumeLookup = func(v *luks.Volume) (bool, error) {
		lookups++
		return lookup(v)
	}

	out, err := setupForTest(t, "-transport", "usb")
	requireUSBRunStopped(t, out, err)
	assert.Zero(t, resolutions, "a USB run must not resolve the home")
	assert.Zero(t, lookups, "a USB run must not look at the home")
	assert.Empty(t, *loads, "a USB run must not load configuration")

	for i, argv := range [][]string{
		{"-transport", "tcp", tcpoptin.Flag},
		{"-transport", "usb", tcpoptin.Flag},
		{"-transport", "usb", "-usb-open-timeout", "0"},
		{"-transport", "ble"},
	} {
		_, err := setupForTest(t, argv...)
		require.ErrorIs(t, err, xkmssdk.ErrLUKSVolumeLocked, "argv %v", argv)
		assert.Equal(t, i+1, resolutions, "argv %v", argv)
		assert.Equal(t, i+1, lookups, "argv %v", argv)
		assert.Empty(t, *loads)
	}
}

// bridgeTCP carries messages between conn, framed as the TCP transport
// frames them (a two-byte big-endian length), and end, until either closes.
func bridgeTCP(ctx context.Context, conn net.Conn, end *pipe) {
	go func() {
		defer func() { _ = conn.Close() }()
		for {
			message, err := end.Receive(ctx)
			if err != nil {
				return
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(message)))
			if _, err := conn.Write(append(frame, message...)); err != nil {
				return
			}
		}
	}()
	defer func() { _ = end.Close() }()
	for {
		header := make([]byte, 2)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		message := make([]byte, binary.BigEndian.Uint16(header))
		if _, err := io.ReadFull(conn, message); err != nil {
			return
		}
		if err := end.Send(ctx, message); err != nil {
			return
		}
	}
}

// argvSwapper replaces the contents of argv with other at the first write,
// which setup makes once it has chosen its transport.
// servePhone runs run, the probe's side, and plays the phone behind phoneEnd
// until run ends or ctx does. The phone's handlers run on the caller's
// goroutine, the test's: one that fails the test ends it at once. run has
// ended when servePhone returns or a handler has failed the test.
func servePhone(ctx context.Context, phoneEnd *pipe, answer answerFunc, run func(ctx context.Context)) error {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A run that stops before it uses its transport never hangs up.
		defer func() { _ = phoneEnd.Close() }()
		run(ctx)
	}()
	defer func() {
		cancel()
		_ = phoneEnd.Close()
		<-done
	}()
	if err := serve(ctx, phoneEnd, answer); err != nil {
		return err
	}
	// The probe hung up: let it finish its report before ctx is cancelled.
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type argvSwapper struct {
	bytes.Buffer
	argv, other []string
}

func (w *argvSwapper) Write(p []byte) (int, error) {
	copy(w.argv, w.other)
	return w.Buffer.Write(p)
}

// The checks follow the transport that setup opened: the store status checks
// run over USB and not over TCP. The command line names the other transport
// once setup has read it, so a second reading would pick the wrong checks.
func TestProbeMain_ChecksFollowTheOpenedTransport(t *testing.T) {
	usbArgv := func() []string { return []string{"-transport", "usb", "-usb-serial=phone"} }
	tcpArgv := func(addr string) []string { return []string{"-transport", "tcp", addr} }
	cases := []struct {
		name        string
		storeChecks bool
		// open puts probeEnd behind the run's transport and returns
		// the run's command line and the other transport's.
		open func(t *testing.T, ctx context.Context, probeEnd *pipe) (argv, other []string)
	}{
		{"usb", true, func(t *testing.T, _ context.Context, probeEnd *pipe) (argv, other []string) {
			support, open := probeUSBSupport, probeOpenUSB
			t.Cleanup(func() { probeUSBSupport, probeOpenUSB = support, open })
			probeUSBSupport = func() error { return nil }
			probeOpenUSB = func(_ context.Context, args probeArgs) (pairingproto.Transport, error) {
				assert.Equal(t, "phone", args.usbSerial)
				return probeEnd, nil
			}
			return usbArgv(), tcpArgv("127.0.0.1:1")
		}},
		{"tcp", false, func(t *testing.T, ctx context.Context, probeEnd *pipe) (argv, other []string) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				bridgeTCP(ctx, conn, probeEnd)
			}()
			return tcpArgv(l.Addr().String()), usbArgv()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The probe makes its own key; this one only settles whether the
			// FIPS mode allows any.
			key, ok := noiseStaticKey(t)
			if !ok {
				return
			}
			key.Destroy()
			probeHomes(t, tcpOn, "")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			probeEnd, phoneEnd := newPipePair()
			argv, other := tc.open(t, ctx, probeEnd)
			require.Len(t, other, len(argv))
			ph := withStoreStatus(conformantPhone(t))
			out := &argvSwapper{argv: argv, other: other}
			var code int

			err := servePhone(ctx, phoneEnd, answerAs(ph), func(ctx context.Context) {
				code = probeMain(ctx, argv, out, slog.New(slog.DiscardHandler))
			})

			// A setup that failed ends the phone's side with an error too.
			require.NotContains(t, out.String(), "FAIL setup")
			require.NoError(t, err)
			assert.Zero(t, code, out.String())
			assert.Equal(t, other, argv, "the command line was not replaced")
			for _, method := range []string{"PasswordStoreStatus", "SealStoreStatus"} {
				assert.Equal(t, tc.storeChecks, ph.called(method), method)
				assert.Equal(t, tc.storeChecks, strings.Contains(out.String(), "[PASS] "+method), method)
			}
		})
	}
}
