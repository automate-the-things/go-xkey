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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
)

func TestParseProbeArgs(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		addr      string
		enableTCP bool
	}{
		{"defaults", nil, "localhost:8444", false},
		{"an address", []string{"10.0.0.2:8444"}, "10.0.0.2:8444", false},
		{"the flag", []string{"--enable-tcp", "10.0.0.2:8444"}, "10.0.0.2:8444", true},
		{"the single-dash flag", []string{"-enable-tcp"}, "localhost:8444", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProbeArgs(tc.args)
			require.NoError(t, err)
			assert.Equal(t, tc.addr, got.addr)
			assert.Equal(t, tc.enableTCP, got.enableTCP)
		})
	}
}

func TestParseProbeArgs_RejectsBadArguments(t *testing.T) {
	_, err := parseProbeArgs([]string{"--no-such-flag"})
	require.Error(t, err)
	_, err = parseProbeArgs([]string{"a:1", "b:2"})
	require.Error(t, err)
}

// probeEnv isolates the probe's config resolution: an xkey home and an XDG
// config directory of the test's own, no environment override of the key,
// and the audit writer captured. It returns the home and the XDG directory.
type probeEnv struct {
	home  *xhome.Home
	xdg   string
	audit *bytes.Buffer
}

func newProbeEnv(t *testing.T) *probeEnv {
	t.Helper()
	root := t.TempDir()
	xhome.SetRoot(root)
	t.Cleanup(xhome.ResetRoot)
	xdg := t.TempDir()
	xkeyconfig.SetConfigDir(xdg)
	t.Cleanup(xkeyconfig.ResetConfigDir)
	t.Setenv("XKEY_HOME", "")
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "")
	t.Setenv("XKEY_PROBE_STATIC_KEY", "")
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	t.Setenv(soPINEnvVar, "")

	var buf bytes.Buffer
	previous := probeAuditWriter
	probeAuditWriter = &buf
	t.Cleanup(func() { probeAuditWriter = previous })

	home, err := xhome.Resolve()
	require.NoError(t, err)
	require.Equal(t, root, home.Root)
	return &probeEnv{home: home, xdg: xdg, audit: &buf}
}

func (e *probeEnv) writeHomeConfig(t *testing.T, body string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(e.home.ConfigPath()), 0o700))
	require.NoError(t, os.WriteFile(e.home.ConfigPath(), []byte(body), 0o600))
}

func (e *probeEnv) writeXDGConfig(t *testing.T, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(e.xdg, "xkey.yaml"), []byte(body), 0o600))
}

func (e *probeEnv) events(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(e.audit.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal(line, &rec))
		if rec["operation"] == string(audit.OpPhoneTCPTransportEnabled) {
			out = append(out, rec)
		}
	}
	return out
}

// warnOnlyLogger is the probe's own diagnostic logger.
func warnOnlyLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// requireRefused checks a refused prepareProbe: the TCP refusal, reported
// as the transport step, with nothing returned.
func requireRefused(t *testing.T, tr *pairing.TCPTransport, key any, what string, err error) *pairing.TCPTransportDisabledError {
	t.Helper()
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.Equal(t, "create transport", what)
	assert.Nil(t, tr)
	assert.Nil(t, key)
	var typed *pairing.TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	return typed
}

// enabledProbe checks an enabled prepareProbe. The opt-in and its one audit
// event come before the probe's X25519 static key, so they are asserted
// first, in every mode. Under fips140=only that key is then refused ("load
// static key"): the refusal is asserted, the test re-runs itself with
// fips140=off for the rest, and enabledProbe reports false.
func enabledProbe(t *testing.T, env *probeEnv, tr *pairing.TCPTransport, key *bootstrap.NoiseStaticKey, what string, err error) bool {
	t.Helper()
	require.NotErrorIs(t, err, pairing.ErrTCPTransportDisabled, what)
	require.Len(t, env.events(t), 1, "one enable, one audit event")
	if err != nil {
		assert.Equal(t, "load static key", what)
	}
	if !fipstest.OutsideFIPSAfterRefusal(t, err, nil) {
		return false
	}
	require.NoError(t, err, what)
	require.NotNil(t, tr)
	require.NotNil(t, key)
	t.Cleanup(func() { _ = tr.Close(); key.Destroy() })
	return true
}

// SPEC row phone-tcp-opt-in: refused by default; enabled by the flag or by
// the config key, each with exactly one audit event that a WARN-only
// logger does not drop.
func TestPrepareProbe_OptIn(t *testing.T) {
	cases := []struct {
		name    string
		flag    bool
		key     bool
		enabled bool
		source  string
	}{
		{"refused by default", false, false, false, ""},
		{"enabled by flag", true, false, true, pairing.TCPOptInSourceFlag},
		{"enabled by key", false, true, true, pairing.TCPOptInSourceConfigKey},
		{"flag wins the source", true, true, true, pairing.TCPOptInSourceFlag},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newProbeEnv(t)
			if tc.key {
				env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: true\n")
			}
			tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: tc.flag}, warnOnlyLogger())
			if !tc.enabled {
				typed := requireRefused(t, tr, key, what, err)
				assert.Equal(t, pairing.TCPNotEnabled, typed.Reason)
				assert.Nil(t, key)
				assert.Empty(t, env.events(t))
				return
			}
			enabledProbe(t, env, tr, key, what, err)
			events := env.events(t)
			details, ok := events[0]["details"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "e2eprobe", details["command"])
			assert.Equal(t, tc.source, details["source"])
		})
	}
}

// Review finding: a disabled probe reports the TCP refusal even when the
// static key would fail to load -- the key is not touched first.
func TestPrepareProbe_RefusalBeforeStaticKey(t *testing.T) {
	env := newProbeEnv(t)
	t.Setenv("XKEY_PROBE_STATIC_KEY", "not base64 !!")

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1"}, warnOnlyLogger())
	requireRefused(t, tr, key, what, err)
	assert.Nil(t, key)

	// The control: enabled, the same key does fail to load.
	tr, key, what, err = prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
	require.Error(t, err)
	assert.Equal(t, "load static key", what)
	assert.NotErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.Nil(t, tr)
	assert.Nil(t, key)
	assert.Len(t, env.events(t), 1, "the enable itself was audited")
}

// Review finding: the probe reads phone.tcp_transport_enabled from the same
// file the relay does -- the xkey home config -- not the XDG config. The
// two files disagree here, both ways.
func TestPrepareProbe_ReadsTheRelaysConfigFile(t *testing.T) {
	t.Run("xdg enables, home disables", func(t *testing.T) {
		env := newProbeEnv(t)
		env.writeXDGConfig(t, "phone:\n  tcp_transport_enabled: true\n")
		env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: false\n")

		tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1"}, warnOnlyLogger())
		requireRefused(t, tr, key, what, err)
	})
	t.Run("xdg disables, home enables", func(t *testing.T) {
		env := newProbeEnv(t)
		env.writeXDGConfig(t, "phone:\n  tcp_transport_enabled: false\n")
		env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: true\n")

		tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1"}, warnOnlyLogger())
		enabledProbe(t, env, tr, key, what, err)
	})
}

// Round 2 finding: checking the opt-in creates nothing on disk. XKEY_HOME
// names a directory that does not exist; a refused probe leaves it absent,
// and an enabled one reads the key from the XDG config without it.
func TestPrepareProbe_AbsentHomeIsNotCreated(t *testing.T) {
	env := newProbeEnv(t)
	xhome.ResetRoot()
	missing := filepath.Join(t.TempDir(), "no-such-home")
	t.Setenv("XKEY_HOME", missing)

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1"}, warnOnlyLogger())
	requireRefused(t, tr, key, what, err)
	assert.NoDirExists(t, missing, "a refused probe creates no xkey home")

	env.writeXDGConfig(t, "phone:\n  tcp_transport_enabled: true\n")
	tr, key, what, err = prepareProbe(probeArgs{addr: "127.0.0.1:1"}, warnOnlyLogger())
	assert.NoDirExists(t, missing, "nor does an enabled one")
	if !enabledProbe(t, env, tr, key, what, err) {
		return
	}
	details, ok := env.events(t)[0]["details"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, pairing.TCPOptInSourceConfigKey, details["source"])
}

// Round 2 finding: a seal lookup that fails for any reason but "does not
// exist" refuses the probe, even with the flag.
func TestPrepareProbe_SealLookupErrorRefuses(t *testing.T) {
	env := newProbeEnv(t)
	notADir := filepath.Join(t.TempDir(), "config-is-a-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))
	xkeyconfig.SetConfigDir(notADir)

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
	require.ErrorIs(t, err, xkeyconfig.ErrPolicySealLookupFailed)
	assert.Equal(t, "load the enterprise policy", what)
	assert.Nil(t, tr)
	assert.Nil(t, key)
	assert.Empty(t, env.events(t))
}

// Review finding: the probe applies the enterprise policy the relay does.
// Without XKEY_SO_PIN, a sealed config directory refuses even the flag.
func TestPrepareProbe_SealedPolicyRefused(t *testing.T) {
	env := newProbeEnv(t)
	hmacPath := xkeyconfig.PolicyHMACPath(env.xdg)
	require.NoError(t, os.MkdirAll(filepath.Dir(hmacPath), 0o700))
	require.NoError(t, os.WriteFile(hmacPath, []byte("sealed"), 0o600))
	env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: true\n")

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
	typed := requireRefused(t, tr, key, what, err)
	assert.Equal(t, pairing.TCPPolicyUnverified, typed.Reason)
	assert.Nil(t, key)
	assert.Empty(t, env.events(t))
}

// sealPolicy saves cfg to path and seals its policy section in dir under
// soPIN, as SO provisioning does.
func sealPolicy(t *testing.T, cfg *xkeyconfig.Config, path, dir, soPIN string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, xkeyconfig.SaveToPath(cfg, path))
	require.NoError(t, xkeyconfig.WritePolicyHMAC(&cfg.Policy, soPIN, xkeyconfig.PolicyHMACPath(dir)))
}

// Round 4 finding: the probe takes the SO PIN from XKEY_SO_PIN and verifies
// a sealed policy with it, as the relay does with --so-pin-stdin: an
// allowing seal enables, a locked denial refuses even the flag, and a
// wrong PIN refuses. A seal in the xkey home governs as one in the XDG
// directory does.
func TestPrepareProbe_SOPINVerifiesSealedPolicy(t *testing.T) {
	const soPIN = "135790"
	policy := func(allow, lock bool) *xkeyconfig.Config {
		cfg := xkeyconfig.DefaultConfig()
		cfg.Phone.TCPTransportEnabled = true
		cfg.Policy.PhoneAllowTCPTransport = allow
		cfg.Policy.LockPhoneTransportPolicy = lock
		return cfg
	}
	seal := func(t *testing.T, env *probeEnv, inHome bool, cfg *xkeyconfig.Config) {
		if inHome {
			sealPolicy(t, cfg, env.home.ConfigPath(), env.home.Root, soPIN)
			return
		}
		env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: true\n")
		sealPolicy(t, cfg, filepath.Join(env.xdg, "xkey.yaml"), env.xdg, soPIN)
	}
	for _, inHome := range []bool{false, true} {
		where := map[bool]string{false: "xdg seal", true: "home seal"}[inHome]
		t.Run(where+", allowing seal enables", func(t *testing.T) {
			env := newProbeEnv(t)
			seal(t, env, inHome, policy(true, true))
			t.Setenv(soPINEnvVar, soPIN)

			tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
			enabledProbe(t, env, tr, key, what, err)
			details, ok := env.events(t)[0]["details"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, pairing.TCPPolicyStateSealedVerified, details["policy_state"])
		})
		t.Run(where+", locked denial refuses the flag", func(t *testing.T) {
			env := newProbeEnv(t)
			seal(t, env, inHome, policy(false, true))
			t.Setenv(soPINEnvVar, soPIN)

			tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
			typed := requireRefused(t, tr, key, what, err)
			assert.Equal(t, pairing.TCPPolicyLocked, typed.Reason)
			assert.Empty(t, env.events(t))
		})
		t.Run(where+", no PIN is unverified", func(t *testing.T) {
			env := newProbeEnv(t)
			seal(t, env, inHome, policy(true, true))

			tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
			typed := requireRefused(t, tr, key, what, err)
			assert.Equal(t, pairing.TCPPolicyUnverified, typed.Reason)
		})
		t.Run(where+", wrong PIN refuses", func(t *testing.T) {
			env := newProbeEnv(t)
			seal(t, env, inHome, policy(true, true))
			t.Setenv(soPINEnvVar, "000000")

			tr, key, _, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
			require.ErrorIs(t, err, xkeyconfig.ErrPolicyUnverifiable)
			assert.Nil(t, tr)
			assert.Nil(t, key)
			assert.Empty(t, env.events(t))
		})
	}
}

// Review finding: a config that cannot be loaded refuses -- the flag does
// not enable TCP past an unreadable policy.
func TestPrepareProbe_ConfigLoadErrorRefuses(t *testing.T) {
	env := newProbeEnv(t)
	env.writeHomeConfig(t, "phone: [this is not a mapping\n")

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
	require.Error(t, err)
	assert.Contains(t, what, "load the xkey config")
	assert.Nil(t, tr)
	assert.Nil(t, key)
	assert.Empty(t, env.events(t))
}

// Round 3 findings 1-3: under sudo the probe refuses, even with the flag,
// naming the config key and the flag; it never applies one account's
// policy to another's.
func TestPrepareProbe_SudoRefuses(t *testing.T) {
	env := newProbeEnv(t)
	env.writeHomeConfig(t, "phone:\n  tcp_transport_enabled: true\n")
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_UID", strconv.Itoa(os.Geteuid()+1))

	tr, key, what, err := prepareProbe(probeArgs{addr: "127.0.0.1:1", enableTCP: true}, warnOnlyLogger())
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var typed *pairing.TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, pairing.TCPIdentityMismatch, typed.Reason)
	assert.Contains(t, err.Error(), pairing.TCPTransportConfigKey)
	assert.Contains(t, err.Error(), pairing.TCPTransportFlag)
	assert.Equal(t, "check the account", what)
	assert.Nil(t, tr)
	assert.Nil(t, key)
	assert.Empty(t, env.events(t))
}
