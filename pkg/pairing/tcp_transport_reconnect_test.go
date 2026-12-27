// Copyright (c) 2025 Automate The Things, LLC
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
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialTestTransport returns a transport connected to a listener of the test,
// the listener, and the phone's end of the first connection.
func dialTestTransport(t *testing.T, timeout time.Duration) (*TCPTransport, net.Listener, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	cfg := DefaultTCPTransportConfig()
	cfg.Address = listener.Addr().String()
	cfg.OperationTimeout = timeout
	cfg.Logger = testLogger()
	cfg.TCPEnabled = true
	transport, err := NewTCPTransport(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = transport.Close() })
	require.NoError(t, transport.Connect(context.Background()))
	return transport, listener, acceptTest(t, listener)
}

func acceptTest(t *testing.T, listener net.Listener) net.Conn {
	t.Helper()
	conn, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestTCPTransport_LateErrorOfAReplacedConnection proves a read that was
// blocked on the old connection does not mark the new one down.
func TestTCPTransport_LateErrorOfAReplacedConnection(t *testing.T) {
	t.Parallel()
	transport, listener, _ := dialTestTransport(t, 5*time.Second)
	transport.mu.Lock()
	old := transport.conn
	transport.mu.Unlock()
	require.NoError(t, transport.Disconnect())
	require.NoError(t, transport.Connect(context.Background()))
	acceptTest(t, listener)

	require.ErrorIs(t, transport.classifyReadError(old, net.ErrClosed, false), pairingproto.ErrConnectionFailed)
	transport.handleWriteError(old, net.ErrClosed)

	assert.True(t, transport.IsConnected())
}

// TestTCPTransport_ConcurrentConnectsShareOneConnection proves that callers
// that connect together dial once: a second dial would close the connection
// the first caller already uses.
func TestTCPTransport_ConcurrentConnectsShareOneConnection(t *testing.T) {
	t.Parallel()
	transport, listener, _ := dialTestTransport(t, 5*time.Second)
	const callers = 8
	for range 20 {
		require.NoError(t, transport.Disconnect())

		start := make(chan struct{})
		results := make(chan error, callers)
		for range callers {
			go func() {
				<-start
				results <- transport.Connect(context.Background())
			}()
		}
		close(start)
		for range callers {
			require.NoError(t, <-results)
		}

		peer := acceptTest(t, listener)
		// Every finished dial is already in the queue of the listener.
		tcpListener, ok := listener.(*net.TCPListener)
		require.True(t, ok)
		require.NoError(t, tcpListener.SetDeadline(time.Now().Add(5*time.Millisecond)))
		extra, err := listener.Accept()
		if err == nil {
			_ = extra.Close()
		}
		require.ErrorIs(t, err, os.ErrDeadlineExceeded, "a second connection was dialled")
		require.NoError(t, tcpListener.SetDeadline(time.Time{}))

		_, err = peer.Write([]byte{0, 1, 'a'})
		require.NoError(t, err)
		message, err := transport.Receive(context.Background())
		require.NoError(t, err)
		assert.Equal(t, []byte("a"), message)
	}
}

// TestTCPTransport_ConnectWaitEndsWithItsContext proves a caller that waits
// for the dial of another one can give up, and that Close ends the attempt.
func TestTCPTransport_ConnectWaitEndsWithItsContext(t *testing.T) {
	t.Parallel()
	transport, _, _ := dialTestTransport(t, 5*time.Second)
	require.NoError(t, transport.Disconnect())
	transport.dialSlot <- struct{}{}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err := transport.Connect(ctx)
	require.ErrorIs(t, err, pairingproto.ErrConnectionFailed)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	waiting := make(chan error, 1)
	go func() { waiting <- transport.Connect(context.Background()) }()
	require.NoError(t, transport.Close())
	<-transport.dialSlot
	require.ErrorIs(t, <-waiting, pairingproto.ErrBackendClosed)
}

// TestTCPTransport_DisconnectReleasesAFailedConnection proves a connection
// the peer closed is closed on this side as well, and can be redialled.
func TestTCPTransport_DisconnectReleasesAFailedConnection(t *testing.T) {
	t.Parallel()
	transport, listener, peer := dialTestTransport(t, 5*time.Second)
	require.NoError(t, peer.Close())
	_, err := transport.Receive(context.Background())
	require.ErrorIs(t, err, pairingproto.ErrNotConnected)
	transport.mu.Lock()
	failed := transport.conn
	transport.mu.Unlock()

	require.NoError(t, transport.Disconnect())
	_, err = failed.Write([]byte{0})
	require.ErrorIs(t, err, net.ErrClosed)
	require.NoError(t, transport.Connect(context.Background()))
	acceptTest(t, listener)
	assert.True(t, transport.IsConnected())
}

// TestTCPTransport_TimeoutBetweenOrInsideMessages proves a timeout between messages leaves
// the connection usable, and one in the middle of a message does not: what
// follows would be read as a new message.
func TestTCPTransport_TimeoutBetweenOrInsideMessages(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		sent []byte
		up   bool
	}{
		"between messages": {sent: nil, up: true},
		"in the header":    {sent: []byte{0}, up: false},
		"in the payload":   {sent: []byte{0, 4, 'a'}, up: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			transport, _, peer := dialTestTransport(t, 100*time.Millisecond)
			if len(tc.sent) > 0 {
				_, err := peer.Write(tc.sent)
				require.NoError(t, err)
			}
			_, err := transport.Receive(context.Background())
			require.ErrorIs(t, err, pairingproto.ErrTimeout)
			assert.Equal(t, tc.up, transport.IsConnected())
		})
	}
}
