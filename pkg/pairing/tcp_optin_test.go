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

package pairing

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/internal/tcpoptin"
)

// tcpOptInForTest is an enabled opt-in whose audit event is discarded.
func tcpOptInForTest() *TCPOptIn {
	return tcpoptin.New("test", TCPOptInSourceFlag, TCPPolicyStateUnsealed, false, false,
		audit.NewWriterLogger(io.Discard))
}

// issuedOptIn stands in for the resolver: tcpoptin.New is the only way to
// produce an issued decision, and only pkg/... can import it.
func issuedOptIn(command, source, state string, locked, allows bool, auditLogger audit.Logger) *TCPOptIn {
	return tcpoptin.New(command, source, state, locked, allows, auditLogger)
}

// failingAuditWriter fails every write.
type failingAuditWriter struct{}

func (failingAuditWriter) Write([]byte) (int, error) { return 0, errors.New("audit sink unavailable") }

// SPEC row phone-tcp-opt-in: refused by default, with no dial.
func TestNewTCPTransport_RefusedByDefault_NoDial(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()

	transport, err := NewTCPTransport(&TCPTransportConfig{Address: listener.Addr().String()})
	require.ErrorIs(t, err, ErrTCPTransportDisabled)
	require.Nil(t, transport)

	// Give a (wrong) dial every chance to land before looking.
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, listener.Close())
	<-done
	assert.Zero(t, accepted.Load(), "a refused TCP transport must never dial")
}

// SPEC row phone-tcp-opt-in: every exported TCP constructor refuses without
// the opt-in (this package's half; phone.NewTCPPairingServer has its own).
func TestNewTCPTransport_EveryConfigRefusesWithoutOptIn(t *testing.T) {
	t.Parallel()

	cases := map[string]*TCPTransportConfig{
		"nil config":     nil,
		"zero config":    {},
		"default config": DefaultTCPTransportConfig(),
		"full config": {
			Address:          "127.0.0.1:1",
			ConnectTimeout:   time.Second,
			OperationTimeout: time.Second,
			Logger:           testLogger(),
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			transport, err := NewTCPTransport(cfg)
			require.ErrorIs(t, err, ErrTCPTransportDisabled)
			require.Nil(t, transport)

			var typed *TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			assert.Equal(t, TCPNotEnabled, typed.Reason)
		})
	}
}

func TestNewTCPTransport_EnabledByOptIn(t *testing.T) {
	t.Parallel()

	transport, err := NewTCPTransport(&TCPTransportConfig{TCPOptIn: tcpOptInForTest(), Logger: testLogger()})
	require.NoError(t, err)
	require.NotNil(t, transport)
	t.Cleanup(func() { _ = transport.Close() })
}

func TestTCPTransportDisabledError_Messages(t *testing.T) {
	t.Parallel()

	plain := EnableTCPTransport(nil)
	require.ErrorIs(t, plain, ErrTCPTransportDisabled)
	assert.Contains(t, plain.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, plain.Error(), "--enable-tcp")
	assert.NotContains(t, plain.Error(), "lock_phone_transport_policy")

	// Review finding: the message spells out the values that refuse --
	// the lock is true and the allow is false.
	locked := error(&TCPTransportDisabledError{Reason: TCPPolicyLocked})
	require.ErrorIs(t, locked, ErrTCPTransportDisabled)
	assert.Contains(t, locked.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, locked.Error(), "--enable-tcp")
	assert.Contains(t, locked.Error(), "policy.lock_phone_transport_policy: true")
	assert.Contains(t, locked.Error(), "policy.phone_allow_tcp_transport: false")
	assert.NotContains(t, locked.Error(), "lock_phone_transport_policy = false")

	unverified := error(&TCPTransportDisabledError{Reason: TCPPolicyUnverified})
	require.ErrorIs(t, unverified, ErrTCPTransportDisabled)
	assert.Contains(t, unverified.Error(), "SO PIN")
	// Round 4: the message names every SO PIN input, including the
	// probe's XKEY_SO_PIN.
	assert.Contains(t, unverified.Error(), "e2eprobe: XKEY_SO_PIN")
	assert.Contains(t, unverified.Error(), "--so-pin-stdin")

	cause := errors.New("disk full")
	auditFailed := error(&TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: cause})
	require.ErrorIs(t, auditFailed, ErrTCPTransportDisabled)
	require.ErrorIs(t, auditFailed, cause)
	assert.Contains(t, auditFailed.Error(), "audited")
	assert.Contains(t, auditFailed.Error(), "disk full")

	// Round 3: under sudo the refusal says to run as the owning account.
	identity := (&TCPTransportDisabledError{Reason: TCPIdentityMismatch, Cause: cause}).Error()
	assert.Contains(t, identity, "without sudo")
	assert.Contains(t, identity, "disk full")

	// Round 2 finding: every refusal reason names both opt-ins.
	for _, reason := range []TCPRefusalReason{TCPNotEnabled, TCPPolicyLocked, TCPPolicyUnverified, TCPAuditFailed, TCPOptInInvalid, TCPIdentityMismatch} {
		msg := (&TCPTransportDisabledError{Reason: reason, Cause: cause}).Error()
		assert.Contains(t, msg, TCPTransportConfigKey, "reason %d", reason)
		assert.Contains(t, msg, TCPTransportFlag, "reason %d", reason)
	}
}

// Round 2 finding: the shared gate, not only the resolver, refuses an
// opt-in a resolver could not have produced -- a locked denial, an
// unrecognized source or policy state, a lock outside a sealed policy --
// through both a direct EnableTCPTransport call and the constructor, and
// writes no audit event for it.
func TestEnableTCPTransport_RejectsUnresolvedOptIns(t *testing.T) {
	t.Parallel()

	type fields struct {
		source, state  string
		locked, allows bool
	}
	cases := map[string]struct {
		f      fields
		reason TCPRefusalReason
	}{
		"locked denial":                {fields{TCPOptInSourceFlag, TCPPolicyStateSealedVerified, true, false}, TCPPolicyLocked},
		"unrecognized source":          {fields{"env XKEY_TCP", TCPPolicyStateUnsealed, false, false}, TCPOptInInvalid},
		"no policy state":              {fields{TCPOptInSourceFlag, "", false, false}, TCPOptInInvalid},
		"unknown policy state":         {fields{TCPOptInSourceConfigKey, "unknown", false, false}, TCPOptInInvalid},
		"lock outside a sealed policy": {fields{TCPOptInSourceFlag, TCPPolicyStateUnsealed, true, true}, TCPOptInInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			optIn := issuedOptIn("test", c.f.source, c.f.state, c.f.locked, c.f.allows, audit.NewWriterLogger(&buf))

			transport, err := NewTCPTransport(&TCPTransportConfig{TCPOptIn: optIn, Logger: testLogger()})
			require.ErrorIs(t, err, ErrTCPTransportDisabled)
			require.Nil(t, transport)
			var typed *TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			assert.Equal(t, c.reason, typed.Reason)
			assert.Zero(t, buf.Len(), "a refused enable writes no audit event")
		})
	}

	// A locked policy that allows TCP is a valid enable.
	var buf bytes.Buffer
	require.NoError(t, EnableTCPTransport(issuedOptIn("test", TCPOptInSourceFlag, TCPPolicyStateSealedVerified,
		true, true, audit.NewWriterLogger(&buf))))
	assert.NotZero(t, buf.Len())
}

// Round 2 finding: an audit logger whose nil return does not confirm the
// write -- audit.SlogLogger behind a WARN-only handler drops the event and
// still returns nil -- is refused by the constructor, not taken as an
// audited enable.
func TestNewTCPTransport_FilteredAuditLoggerRefused(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	filtered := audit.NewSlogLogger(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	require.NoError(t, filtered.LogServiceEvent(audit.OpPhoneTCPTransportEnabled, nil),
		"the premise: a filtered SlogLogger reports success")
	require.Zero(t, logs.Len(), "the premise: and writes nothing")

	transport, err := NewTCPTransport(&TCPTransportConfig{
		TCPOptIn: issuedOptIn("direct caller", TCPOptInSourceFlag, TCPPolicyStateUnsealed, false, false, filtered),
		Logger:   testLogger(),
	})
	require.ErrorIs(t, err, ErrTCPTransportDisabled)
	require.Nil(t, transport)
	var typed *TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, TCPAuditFailed, typed.Reason)
	assert.Contains(t, err.Error(), "does not confirm")
}

// Round 4 finding: TCPOptIn is opaque. A value the resolver did not issue --
// the zero value, a declared variable, a copy of the zero value -- is
// refused, so a Go caller cannot hand-build an enable.
func TestEnableTCPTransport_UnissuedOptInRefused(t *testing.T) {
	t.Parallel()

	var declared TCPOptIn
	zeroCopy := *new(TCPOptIn)
	cases := map[string]*TCPOptIn{
		"zero value literal": {},
		"declared variable":  &declared,
		"copied zero value":  &zeroCopy,
	}
	for name, optIn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.False(t, optIn.Issued())
			for _, err := range []error{
				EnableTCPTransport(optIn),
				func() error {
					tr, err := NewTCPTransport(&TCPTransportConfig{TCPOptIn: optIn, Logger: testLogger()})
					require.Nil(t, tr)
					return err
				}(),
			} {
				var typed *TCPTransportDisabledError
				require.True(t, errors.As(err, &typed))
				assert.Equal(t, TCPOptInInvalid, typed.Reason)
				assert.Contains(t, err.Error(), "not issued")
			}
		})
	}
	require.True(t, tcpOptInForTest().Issued(), "the resolver's decision is issued")
}

// Review finding (direct Go callers): the constructor's own enable path
// writes exactly one audit event, and an unauditable enable is refused
// before any dial.
func TestNewTCPTransport_EnableIsAudited(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	transport, err := NewTCPTransport(&TCPTransportConfig{
		TCPOptIn: issuedOptIn("direct caller", TCPOptInSourceConfigKey, "unsealed", false, false,
			audit.NewWriterLogger(&buf)),
		Logger: testLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = transport.Close() })

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	require.Len(t, lines, 1, "one audit event per enable")
	var rec map[string]any
	require.NoError(t, json.Unmarshal(lines[0], &rec))
	assert.Equal(t, string(audit.OpPhoneTCPTransportEnabled), rec["operation"])
	details, ok := rec["details"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "direct caller", details["command"])
	assert.Equal(t, TCPOptInSourceConfigKey, details["source"])
	assert.Equal(t, "unsealed", details["policy_state"])
}

func TestNewTCPTransport_UnauditableEnableRefused(t *testing.T) {
	t.Parallel()

	var typedNil *audit.WriterLogger
	cases := map[string]audit.Logger{
		"no audit logger":    nil,
		"audit write failed": audit.NewWriterLogger(failingAuditWriter{}),
		// Round 3 finding: a nil *WriterLogger in the interface passes a
		// plain nil check and would panic on its mutex; it refuses.
		"typed-nil audit logger": typedNil,
	}
	for name, auditLogger := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			transport, err := NewTCPTransport(&TCPTransportConfig{
				TCPOptIn: issuedOptIn("direct caller", TCPOptInSourceFlag, TCPPolicyStateUnsealed, false, false,
					auditLogger),
				Logger: testLogger(),
			})
			require.ErrorIs(t, err, ErrTCPTransportDisabled)
			require.Nil(t, transport)
			var typed *TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			assert.Equal(t, TCPAuditFailed, typed.Reason)
		})
	}
	_, err := NewTCPTransport(&TCPTransportConfig{
		TCPOptIn: issuedOptIn("", TCPOptInSourceFlag, TCPPolicyStateUnsealed, false, false,
			audit.NewWriterLogger(failingAuditWriter{})),
	})
	var writeErr *audit.ErrAuditWriteFailed
	require.True(t, errors.As(err, &writeErr), "the audit write error is the cause")
}
