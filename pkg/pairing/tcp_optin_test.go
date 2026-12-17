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
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
			assert.False(t, typed.PolicyLocked)
		})
	}
}

func TestNewTCPTransport_EnabledByOptIn(t *testing.T) {
	t.Parallel()

	transport, err := NewTCPTransport(&TCPTransportConfig{TCPEnabled: true, Logger: testLogger()})
	require.NoError(t, err)
	require.NotNil(t, transport)
	t.Cleanup(func() { _ = transport.Close() })
}

func TestTCPTransportDisabledError_NamesKeyFlagAndPolicy(t *testing.T) {
	t.Parallel()

	plain := CheckTCPTransportEnabled(false)
	require.ErrorIs(t, plain, ErrTCPTransportDisabled)
	assert.Contains(t, plain.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, plain.Error(), "--enable-tcp")
	assert.NotContains(t, plain.Error(), "lock_phone_transport_policy")

	locked := error(&TCPTransportDisabledError{PolicyLocked: true})
	require.ErrorIs(t, locked, ErrTCPTransportDisabled)
	assert.Contains(t, locked.Error(), "phone.tcp_transport_enabled")
	assert.Contains(t, locked.Error(), "--enable-tcp")
	assert.Contains(t, locked.Error(), "phone_allow_tcp_transport")
	assert.Contains(t, locked.Error(), "lock_phone_transport_policy")

	assert.NoError(t, CheckTCPTransportEnabled(true))
}
