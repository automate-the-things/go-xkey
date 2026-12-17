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
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// tcpOptInForTest is an enabled opt-in whose audit event is discarded.
func tcpOptInForTest() *TCPOptIn {
	return &TCPOptIn{Command: "test", Source: TCPOptInSourceFlag, Audit: audit.NewWriterLogger(io.Discard)}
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

	cause := errors.New("disk full")
	auditFailed := error(&TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: cause})
	require.ErrorIs(t, auditFailed, ErrTCPTransportDisabled)
	require.ErrorIs(t, auditFailed, cause)
	assert.Contains(t, auditFailed.Error(), "audited")
}

func TestEnableTCPTransport_NoSourceRefused(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	err := EnableTCPTransport(&TCPOptIn{Audit: audit.NewWriterLogger(&buf)})
	var typed *TCPTransportDisabledError
	require.True(t, errors.As(err, &typed))
	assert.Equal(t, TCPNotEnabled, typed.Reason)
	assert.Zero(t, buf.Len(), "a refused enable writes no audit event")
}

// Review finding (direct Go callers): the constructor's own enable path
// writes exactly one audit event, and an unauditable enable is refused
// before any dial.
func TestNewTCPTransport_EnableIsAudited(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	transport, err := NewTCPTransport(&TCPTransportConfig{
		TCPOptIn: &TCPOptIn{Command: "direct caller", Source: TCPOptInSourceConfigKey, PolicyState: "unsealed",
			Audit: audit.NewWriterLogger(&buf)},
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

	cases := map[string]audit.Logger{
		"no audit logger":    nil,
		"audit write failed": audit.NewWriterLogger(failingAuditWriter{}),
	}
	for name, auditLogger := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			transport, err := NewTCPTransport(&TCPTransportConfig{
				TCPOptIn: &TCPOptIn{Command: "direct caller", Source: TCPOptInSourceFlag, Audit: auditLogger},
				Logger:   testLogger(),
			})
			require.ErrorIs(t, err, ErrTCPTransportDisabled)
			require.Nil(t, transport)
			var typed *TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			assert.Equal(t, TCPAuditFailed, typed.Reason)
		})
	}
	_, err := NewTCPTransport(&TCPTransportConfig{
		TCPOptIn: &TCPOptIn{Source: TCPOptInSourceFlag, Audit: audit.NewWriterLogger(failingAuditWriter{})},
	})
	var writeErr *audit.ErrAuditWriteFailed
	require.True(t, errors.As(err, &writeErr), "the audit write error is the cause")
}
