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
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
)

// withSealedTransportPolicy loads a config with the given opt-in key and phone
// transport policy, sealed under testSOPIN. The caller decides whether the
// command gets the SO PIN.
func withSealedTransportPolicy(t *testing.T, key, locked, allowed bool) {
	t.Helper()
	withTCPTransportKey(t, key)
	loadedConfig.Policy.LockPhoneTransportPolicy = locked
	loadedConfig.Policy.PhoneAllowTCPTransport = allowed

	dir := t.TempDir()
	xkeyconfig.SetConfigDir(dir)
	t.Cleanup(xkeyconfig.ResetConfigDir)
	require.NoError(t, xkeyconfig.WritePolicyHMAC(&loadedConfig.Policy, testSOPIN, xkeyconfig.PolicyHMACPath(dir)))
	t.Setenv(soPINEnvVar, "")
}

// softwareRelayCommand is pairedRelayCommand in software attestation mode with
// --enable-tcp set to flag.
func softwareRelayCommand(t *testing.T, flag bool) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, strconv.FormatBool(flag)))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	return cmd, out
}

// captureAuditLog sends slog.Default, the logger runDeviceRelay audits
// through, to a locked log as JSON until the test ends. A goroutine of the
// relay can still log while the test reads it.
func captureAuditLog(t *testing.T) *eventLog {
	t.Helper()
	return captureDefaultLogAs(t, func(w io.Writer) slog.Handler {
		return slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})
	})
}

// tcpEnabledEvents returns the audit records of a start with TCP enabled.
func tcpEnabledEvents(t *testing.T, logs *eventLog) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		if record["msg"] == "audit" && record["operation"] == string(audit.OpServiceStarted) {
			events = append(events, record)
		}
	}
	return events
}

// SPEC row phone-tcp-opt-in: a sealed policy that locks TCP off refuses the
// relay whatever the operator set. It binds nothing and audits no start.
func TestRunDeviceRelay_LockedPolicyBindsNothing(t *testing.T) {
	for name, opt := range map[string]struct{ key, flag bool }{
		"key": {true, false}, "flag": {false, true}, "key and flag": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			withSealedTransportPolicy(t, opt.key, true, false)
			t.Setenv(soPINEnvVar, testSOPIN)
			starts := countRelayStarts(t)
			logs := captureAuditLog(t)
			cmd, out := softwareRelayCommand(t, opt.flag)

			err := runDeviceRelay(cmd, nil)
			var refused *xkeyconfig.TCPTransportPolicyError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), "lock_phone_transport_policy")
			assert.Zero(t, starts.Load(), "a refused relay must not start its server")
			assert.NotContains(t, out.String(), "listening")
			assert.Empty(t, tcpEnabledEvents(t, logs))
		})
	}
}

// A sealed policy and no SO PIN refuses every opt-in: the policy may lock TCP
// off. The relay binds nothing and audits no start, whatever the policy says.
func TestRunDeviceRelay_SealedUnverifiedPolicyRefuses(t *testing.T) {
	for name, opt := range map[string]struct{ key, flag bool }{
		"key": {true, false}, "flag": {false, true}, "key and flag": {true, true},
	} {
		for _, allowed := range []bool{false, true} {
			t.Run(name+"/allowed="+strconv.FormatBool(allowed), func(t *testing.T) {
				withSealedTransportPolicy(t, opt.key, true, allowed)
				starts := countRelayStarts(t)
				logs := captureAuditLog(t)
				cmd, out := softwareRelayCommand(t, opt.flag)

				err := runDeviceRelay(cmd, nil)
				var refused *xkeyconfig.TCPTransportPolicyUnverifiedError
				require.ErrorAs(t, err, &refused)
				require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
				assert.Contains(t, err.Error(), soPINEnvVar)
				assert.Contains(t, err.Error(), "--"+soPINFlagStdin)
				assert.Zero(t, starts.Load(), "a refused relay must not start its server")
				assert.NotContains(t, out.String(), "listening")
				assert.Empty(t, tcpEnabledEvents(t, logs))
			})
		}
	}
}

// A sealed section that was checked and failed refuses the relay, and one that
// was not checked enables nothing, also when it allows TCP.
func TestRunDeviceRelay_UnverifiedPolicyNeverEnablesTCP(t *testing.T) {
	t.Run("wrong SO PIN refuses", func(t *testing.T) {
		withSealedTransportPolicy(t, true, true, true)
		t.Setenv(soPINEnvVar, "not-the-so-pin")
		starts := countRelayStarts(t)
		logs := captureAuditLog(t)
		cmd, _ := softwareRelayCommand(t, true)

		err := runDeviceRelay(cmd, nil)
		require.ErrorIs(t, err, ErrPairingPolicyRefused)
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		assert.Zero(t, starts.Load())
		assert.Empty(t, tcpEnabledEvents(t, logs))
	})
	t.Run("no SO PIN never enables", func(t *testing.T) {
		withSealedTransportPolicy(t, false, true, true)
		starts := countRelayStarts(t)
		logs := captureAuditLog(t)
		cmd, _ := softwareRelayCommand(t, false)

		err := runDeviceRelay(cmd, nil)
		require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
		assert.Zero(t, starts.Load())
		assert.Empty(t, tcpEnabledEvents(t, logs))
	})
}

// Each start with TCP enabled leaves one audit event, with what enabled it and
// the address it is bound to.
func TestRunDeviceRelay_AuditsEachEnabledStart(t *testing.T) {
	for name, tc := range map[string]struct {
		key, flag bool
		source    string
	}{
		"key":          {true, false, "key"},
		"flag":         {false, true, "flag"},
		"key and flag": {true, true, "flag"},
	} {
		t.Run(name, func(t *testing.T) {
			withSealedTransportPolicy(t, tc.key, true, true)
			t.Setenv(soPINEnvVar, testSOPIN)
			logs := captureAuditLog(t)
			cmd, out := softwareRelayCommand(t, tc.flag)

			err := runDeviceRelay(cmd, nil)
			if !relayOutsideFIPS(t, err) {
				return
			}
			require.NoError(t, err)

			events := tcpEnabledEvents(t, logs)
			require.Len(t, events, 1)
			assert.Equal(t, "device_relay", events[0]["service"])
			assert.Equal(t, "tcp", events[0]["transport"])
			assert.Equal(t, tc.source, events[0]["enabled_by"])
			addr, ok := events[0]["listen_address"].(string)
			require.True(t, ok)
			assert.NotEqual(t, "127.0.0.1:0", addr, "the bound address, not the requested one")
			assert.Contains(t, out.String(), "TCP pairing relay listening on "+addr+"\n")
		})
	}
}

// A relay nobody opted in to leaves no event.
func TestRunDeviceRelay_RefusedByDefault_AuditsNothing(t *testing.T) {
	withTCPTransportKey(t, false)
	logs := captureAuditLog(t)
	cmd, _ := softwareRelayCommand(t, false)

	require.ErrorIs(t, runDeviceRelay(cmd, nil), pairing.ErrTCPTransportDisabled)
	assert.Empty(t, tcpEnabledEvents(t, logs))
}

// A start that cannot be audited is refused, and its listener is closed.
func TestRunDeviceRelay_AuditFailureStopsTheRelay(t *testing.T) {
	withTCPTransportKey(t, true)
	auditErr := errors.New("audit sink is down")
	previousLogger := newTCPTransportAuditLogger
	newTCPTransportAuditLogger = func(*slog.Logger) audit.Logger { return &failingAuditLogger{err: auditErr} }
	t.Cleanup(func() { newTCPTransportAuditLogger = previousLogger })

	var bound string
	previousStart := startTCPPairingServer
	startTCPPairingServer = func(server *phone.TCPPairingServer) error {
		err := previousStart(server)
		bound = server.Addr()
		return err
	}
	t.Cleanup(func() { startTCPPairingServer = previousStart })
	cmd, out := softwareRelayCommand(t, false)

	err := runDeviceRelay(cmd, nil)
	if !relayOutsideFIPS(t, err) {
		return
	}
	require.ErrorIs(t, err, ErrDeviceRelayStartFailed)
	require.ErrorIs(t, err, auditErr)
	assert.NotContains(t, out.String(), "listening")

	require.NotEmpty(t, bound)
	conn, dialErr := net.Dial("tcp", bound)
	if dialErr == nil {
		_ = conn.Close()
	}
	require.Error(t, dialErr, "the listener must be closed")
}
