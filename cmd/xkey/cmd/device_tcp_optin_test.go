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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// captureTCPOptInAudit routes the TCP enable audit event into a buffer and
// returns a function counting the events written.
func captureTCPOptInAudit(t *testing.T) func() int {
	t.Helper()
	var buf bytes.Buffer
	previous := newTCPOptInAuditLogger
	newTCPOptInAuditLogger = func(*slog.Logger) audit.Logger {
		return audit.NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))
	}
	t.Cleanup(func() { newTCPOptInAuditLogger = previous })
	return func() int { return strings.Count(buf.String(), string(audit.OpPhoneTCPTransportEnabled)) }
}

// refusingTCPAuditLogger refuses every write, as a full audit sink would.
type refusingTCPAuditLogger struct{ audit.Logger }

var errAuditSinkFull = errors.New("audit sink full")

func (refusingTCPAuditLogger) LogServiceEvent(audit.OperationType, map[string]any) error {
	return errAuditSinkFull
}

// tcpOptInConfig loads a config whose phone.tcp_transport_enabled is
// enabled, for the duration of the test.
func tcpOptInConfig(t *testing.T, enabled bool) {
	t.Helper()
	cfg := xkeyconfig.DefaultConfig()
	cfg.Phone.TCPTransportEnabled = enabled
	withLoadedConfig(t, cfg)
}

// SPEC row phone-tcp-opt-in: the relay binds nothing when refused, writes
// no audit event, and the error names the key and the flag.
func TestRunDeviceRelay_RefusedByDefault_BindsNothing(t *testing.T) {
	events := captureTCPOptInAudit(t)
	tcpOptInConfig(t, false)
	cmd, out := pairedRelayCommand(t, "50ms")
	require.NoError(t, cmd.Flags().Set(enableTCPFlag, "false"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", addr))

	err = runDeviceRelay(cmd, nil)

	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	assert.Contains(t, err.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, err.Error(), "--enable-tcp")
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
	assert.Zero(t, events(), "a refusal writes no audit event")

	l, listenErr := net.Listen("tcp", addr)
	require.NoError(t, listenErr, "a refused relay must leave its address unbound")
	require.NoError(t, l.Close())
}

// SPEC row phone-tcp-opt-in: enabled by flag, with exactly one audit event.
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
	assert.Equal(t, 1, events(), "one enable, one audit event")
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
	assert.Equal(t, 1, events(), "one enable, one audit event")
}

// The enable is a security event: a failed audit write refuses the relay
// before it binds.
func TestRunDeviceRelay_AuditFailureRefusesTheEnable(t *testing.T) {
	previous := newTCPOptInAuditLogger
	newTCPOptInAuditLogger = func(*slog.Logger) audit.Logger { return refusingTCPAuditLogger{} }
	t.Cleanup(func() { newTCPOptInAuditLogger = previous })
	cmd, out := pairedRelayCommand(t, "50ms")

	err := runDeviceRelay(cmd, nil)

	require.ErrorIs(t, err, errAuditSinkFull)
	assert.NotContains(t, out.String(), "TCP pairing relay listening")
}

// SPEC row phone-tcp-opt-in: the policy matrix.
func TestResolvePhoneTCPTransport_PolicyMatrix(t *testing.T) {
	policy := func(state xkeyconfig.PolicyState, allow, lock bool) *xkeyconfig.VerifiedPolicy {
		vp := &xkeyconfig.VerifiedPolicy{State: state}
		vp.Policy.PhoneAllowTCPTransport = allow
		vp.Policy.LockPhoneTransportPolicy = lock
		return vp
	}
	policies := map[string]struct {
		policy *xkeyconfig.VerifiedPolicy
		locked bool // locked and not allowed: refused whatever the key/flag say
		allows bool // no warning when enabled
	}{
		"absent (sealed, no SO PIN)":   {policy: nil},
		"unsealed, not allowed":        {policy: policy(xkeyconfig.PolicyUnsealed, false, false)},
		"unsealed, lock ignored":       {policy: policy(xkeyconfig.PolicyUnsealed, false, true)},
		"unsealed, allowed":            {policy: policy(xkeyconfig.PolicyUnsealed, true, false), allows: true},
		"sealed unlocked, not allowed": {policy: policy(xkeyconfig.PolicySealedVerified, false, false)},
		"sealed unlocked, allowed":     {policy: policy(xkeyconfig.PolicySealedVerified, true, false), allows: true},
		"sealed locked, not allowed":   {policy: policy(xkeyconfig.PolicySealedVerified, false, true), locked: true},
		"sealed locked, allowed":       {policy: policy(xkeyconfig.PolicySealedVerified, true, true), allows: true},
	}
	optIns := []struct {
		key, flag bool
		source    string
	}{
		{false, false, ""},
		{true, false, tcpOptInSourceConfigKey},
		{false, true, tcpOptInSourceFlag},
		{true, true, tcpOptInSourceFlag},
	}

	for name, p := range policies {
		for _, o := range optIns {
			t.Run(fmt.Sprintf("%s/key=%t,flag=%t", name, o.key, o.flag), func(t *testing.T) {
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&logs, nil))

				source, err := resolvePhoneTCPTransport(o.key, o.flag, p.policy, logger)

				switch {
				case p.locked:
					require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
					var typed *pairing.TCPTransportDisabledError
					require.True(t, errors.As(err, &typed))
					assert.True(t, typed.PolicyLocked)
					assert.Contains(t, err.Error(), "lock_phone_transport_policy")
					assert.Contains(t, err.Error(), "phone_allow_tcp_transport")
					assert.Empty(t, source)
				case !o.key && !o.flag:
					// Allowed never enables TCP by itself.
					require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
					var typed *pairing.TCPTransportDisabledError
					require.True(t, errors.As(err, &typed))
					assert.False(t, typed.PolicyLocked)
					assert.Empty(t, source)
				default:
					require.NoError(t, err)
					assert.Equal(t, o.source, source)
					if p.allows {
						assert.NotContains(t, logs.String(), "level=WARN")
					} else {
						assert.Contains(t, logs.String(), "level=WARN", "the key or flag decides, with a warning when the policy says no")
					}
				}
			})
		}
	}
}

func TestAuditTCPTransportEnabled_NamesSourceAndPolicyState(t *testing.T) {
	var buf bytes.Buffer
	logger := audit.NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))
	vp := &xkeyconfig.VerifiedPolicy{State: xkeyconfig.PolicySealedVerified}
	vp.Policy.PhoneAllowTCPTransport = true

	require.NoError(t, auditTCPTransportEnabled(logger, "device relay", tcpOptInSourceFlag, vp))

	got := buf.String()
	assert.Equal(t, 1, strings.Count(got, string(audit.OpPhoneTCPTransportEnabled)))
	assert.Contains(t, got, "--enable-tcp")
	assert.Contains(t, got, "sealed-verified")
}
