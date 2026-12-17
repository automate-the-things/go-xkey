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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// captureTCPOptInAudit points the production audit writer at a buffer and
// returns a function returning the TCP enable events written, decoded.
func captureTCPOptInAudit(t *testing.T) func() []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	setTCPOptInAuditWriter(t, &buf)
	return func() []map[string]any {
		var events []map[string]any
		for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var rec map[string]any
			require.NoError(t, json.Unmarshal(line, &rec))
			if rec["operation"] == string(audit.OpPhoneTCPTransportEnabled) {
				events = append(events, rec)
			}
		}
		return events
	}
}

func setTCPOptInAuditWriter(t *testing.T, w io.Writer) {
	t.Helper()
	previous := tcpOptInAuditWriter
	tcpOptInAuditWriter = w
	t.Cleanup(func() { tcpOptInAuditWriter = previous })
}

// failingTCPAuditWriter fails every write, as a full audit sink would.
type failingTCPAuditWriter struct{}

var errAuditSinkFull = errors.New("audit sink full")

func (failingTCPAuditWriter) Write([]byte) (int, error) { return 0, errAuditSinkFull }

// tcpOptInConfig loads a config whose phone.tcp_transport_enabled is
// enabled, for the duration of the test.
func tcpOptInConfig(t *testing.T, enabled bool) {
	t.Helper()
	cfg := xkeyconfig.DefaultConfig()
	cfg.Phone.TCPTransportEnabled = enabled
	withLoadedConfig(t, cfg)
}

// freeRelayAddr points the relay at a loopback address nothing listens on
// and returns it.
func freeRelayAddr(t *testing.T) string {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())
	return addr
}

// withWarnOnlyDefaultLogger makes slog.Default WARN-only for the test, as
// --log-level warn does.
func withWarnOnlyDefaultLogger(t *testing.T) {
	t.Helper()
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
}

// requireUnbound checks nothing is listening on addr.
func requireUnbound(t *testing.T, addr string) {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	require.NoError(t, err, "a refused relay must leave its address unbound")
	require.NoError(t, l.Close())
}

// SPEC row phone-tcp-opt-in: the relay binds nothing when refused, writes
// no audit event, and the error names the key and the flag.
func TestRunDeviceRelay_RefusedByDefault_BindsNothing(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, false)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	addr := freeRelayAddr(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

	err := runDeviceRelay(cmd, nil)

	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.Contains(t, err.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, err.Error(), "--enable-tcp")
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
	assert.Empty(t, events(), "a refusal writes no audit event")
	requireUnbound(t, addr)
}

// Review finding: a sealed config directory whose policy is not verified
// (no SO PIN) is not read as unlocked -- the relay refuses an enable, by
// the flag or by the key, before it binds.
func TestRunDeviceRelay_SealedPolicyWithoutSOPIN_Refused(t *testing.T) {
	sealed := t.TempDir()
	xkeyconfig.SetConfigDir(sealed)
	t.Cleanup(xkeyconfig.ResetConfigDir)
	hmacPath := xkeyconfig.PolicyHMACPath(sealed)
	require.NoError(t, os.MkdirAll(filepath.Dir(hmacPath), 0o700))
	require.NoError(t, os.WriteFile(hmacPath, []byte("sealed"), 0o600))
	require.True(t, xkeyconfig.IsEnterpriseMode(sealed))

	for name, keyEnabled := range map[string]bool{"by flag": false, "by key": true} {
		t.Run(name, func(t *testing.T) {
			events := captureTCPOptInAudit(t)
			tcpOptInConfig(t, keyEnabled)
			cmd, out := pairedRelayCommand(t, "50ms")
			if keyEnabled {
				require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
			}
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
			addr := freeRelayAddr(t)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

			err := runDeviceRelay(cmd, nil)

			require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			var typed *pairing.TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			assert.Equal(t, pairing.TCPPolicyUnverified, typed.Reason)
			assert.Contains(t, err.Error(), "SO PIN")
			assert.NotContains(t, out.String(), "TCP pairing relay listening")
			assert.Empty(t, events())
			requireUnbound(t, addr)
		})
	}
}

// SPEC row phone-tcp-opt-in: enabled by flag, with exactly one audit event
// on the production writer.
func TestRunDeviceRelay_EnabledByFlag(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, false)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
	got := events()
	require.Len(t, got, 1, "one enable, one audit event")
	details, ok := got[0]["details"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "device relay", details["command"])
	assert.Equal(t, pairing.TCPOptInSourceFlag, details["source"])
}

// SPEC row phone-tcp-opt-in: enabled by the config key, with exactly one
// audit event.
func TestRunDeviceRelay_EnabledByConfigKey(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, true)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Contains(t, out.String(), "TCP pairing relay listening on 127.0.0.1:")
	got := events()
	require.Len(t, got, 1, "one enable, one audit event")
	details, ok := got[0]["details"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, pairing.TCPOptInSourceConfigKey, details["source"])
}

// Review finding: the event is written whatever --log-level says. The
// relay's diagnostic logger is WARN-only here; the event still lands.
func TestRunDeviceRelay_AuditIndependentOfLogLevel(t *testing.T) {
	events := captureTCPOptInAudit(t)
	withWarnOnlyDefaultLogger(t)
	tcpOptInConfig(t, false)
	cmd, _ := pairedRelayCommand(t, "50ms")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.NoError(t, err)
	assert.Len(t, events(), 1)
}

// The enable is a security event: a failed audit write refuses the relay
// before it binds.
func TestRunDeviceRelay_AuditFailureRefusesTheEnable(t *testing.T) {
	setTCPOptInAuditWriter(t, failingTCPAuditWriter{})
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	addr := freeRelayAddr(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

	err := runDeviceRelay(cmd, nil)
	// Round 2 finding: the relay reconstructs its X25519 Noise key before
	// the constructor audits the enable, so under fips140=only it refuses
	// there; the audit failure is then checked in the fips140=off rerun.
	if !relayOutsideFIPS(t, err) {
		return
	}

	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	require.ErrorIs(t, err, errAuditSinkFull)
	var writeErr *audit.ErrAuditWriteFailed
	require.True(t, errors.As(err, &writeErr))
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
	requireUnbound(t, addr)
}


// Round 2 finding: under sudo the relay serves SUDO_USER's paired device,
// so it applies SUDO_USER's policy seal, not root's. Root's config
// directory is unsealed and enables the key; the invoking user's is sealed
// and not verified (no SO PIN), so the relay refuses before it binds.
func TestRunDeviceRelay_SudoUsesTheInvokingUsersPolicy(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, true)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	addr := freeRelayAddr(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

	rootHome, userHome := t.TempDir(), t.TempDir()
	t.Setenv("HOME", rootHome)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv(soPINEnvVar, "")
	xkeyconfig.ResetConfigDir()
	t.Setenv("SUDO_USER", "alice")
	previous := lookupUserHome
	lookupUserHome = func(name string) (string, error) {
		if name == "alice" {
			return userHome, nil
		}
		return "", errors.New("no such user")
	}
	t.Cleanup(func() { lookupUserHome = previous })

	rootConfigDir := filepath.Join(rootHome, ".config", "xkey")
	require.Equal(t, rootConfigDir, xkeyconfig.ConfigDir(), "the process's own config directory is root's")
	require.NoError(t, os.MkdirAll(rootConfigDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(rootConfigDir, "xkey.yaml"),
		[]byte("phone:\n  tcp_transport_enabled: true\n"), 0o600))
	userHMAC := xkeyconfig.PolicyHMACPath(filepath.Join(userHome, ".config", "xkey"))
	require.NoError(t, os.MkdirAll(filepath.Dir(userHMAC), 0o700))
	require.NoError(t, os.WriteFile(userHMAC, []byte("sealed"), 0o600))

	err := runDeviceRelay(cmd, nil)

	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	var typed *pairing.TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, pairing.TCPPolicyUnverified, typed.Reason, "the invoking user's seal applies")
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
	assert.Empty(t, events())
	requireUnbound(t, addr)
}

// Round 2 finding: a seal lookup that fails (the config directory is a
// file, so the lookup is ENOTDIR) is not personal mode: the relay refuses.
func TestRunDeviceRelay_SealLookupErrorRefuses(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, true)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	addr := freeRelayAddr(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))
	notADir := filepath.Join(t.TempDir(), "config-is-a-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))
	xkeyconfig.SetConfigDir(notADir)
	t.Cleanup(xkeyconfig.ResetConfigDir)

	err := runDeviceRelay(cmd, nil)

	require.ErrorIs(t, err, ErrPairingPolicyRefused)
	require.ErrorIs(t, err, xkeyconfig.ErrPolicySealLookupFailed)
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
	assert.Empty(t, events())
	requireUnbound(t, addr)
}
