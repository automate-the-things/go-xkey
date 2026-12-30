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

// scriptedConn is the desktop's end of a connection whose reads and deadlines
// follow a script instead of the clock. It hands out data one byte per read.
// Its first read deadline is over once firstEnds bytes were read, and every
// deadline is over when no data is left.
type scriptedConn struct {
	net.Conn
	data        []byte
	read        int
	firstEnds   int
	deadlines   []time.Time
	deadlineErr map[int]error // by the number of deadlines set before
}

func (c *scriptedConn) SetReadDeadline(deadline time.Time) error {
	if err := c.deadlineErr[len(c.deadlines)]; err != nil {
		return err
	}
	c.deadlines = append(c.deadlines, deadline)
	return nil
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	firstOver := len(c.deadlines) == 1 && c.read >= c.firstEnds
	if firstOver || c.read == len(c.data) {
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p[:1], c.data[c.read:])
	c.read += n
	return n, nil
}

func (c *scriptedConn) Close() error { return nil }

// newScriptedTransport returns a transport connected over conn.
func newScriptedTransport(t *testing.T, conn net.Conn) *TCPTransport {
	t.Helper()
	cfg := DefaultTCPTransportConfig()
	cfg.OperationTimeout = time.Hour
	cfg.Logger = testLogger()
	cfg.TCPEnabled = true
	transport, err := NewTCPTransport(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = transport.Close() })
	transport.conn = conn
	transport.connected.Store(true)
	return transport
}

// TestTCPTransport_Receive_StartedMessageHasItsOwnDeadline proves a message is
// received whole when the deadline of the wait for it passes after it started.
func TestTCPTransport_Receive_StartedMessageHasItsOwnDeadline(t *testing.T) {
	t.Parallel()
	cases := map[string]int{
		"over in the header":      1,
		"over before the payload": 2,
		"over in the payload":     3,
	}
	for name, firstEnds := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn := &scriptedConn{data: []byte{0, 3, 'a', 'b', 'c'}, firstEnds: firstEnds}
			transport := newScriptedTransport(t, conn)

			message, err := transport.Receive(context.Background())
			require.NoError(t, err)
			assert.Equal(t, []byte("abc"), message)
			assert.True(t, transport.IsConnected())
			assert.Len(t, conn.deadlines, 2, "one deadline for the wait and one for the message")
		})
	}
}

// TestTCPTransport_Receive_UnfinishedMessageEndsTheConnection proves a message
// that stops arriving times out, however many reads it took, and that the
// connection is not used after it.
func TestTCPTransport_Receive_UnfinishedMessageEndsTheConnection(t *testing.T) {
	t.Parallel()
	cases := map[string][]byte{
		"in the header":      {0},
		"before the payload": {0, 4},
		"in the payload":     {0, 4, 'a', 'b', 'c'},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn := &scriptedConn{data: data, firstEnds: len(data)}
			transport := newScriptedTransport(t, conn)

			_, err := transport.Receive(context.Background())
			require.ErrorIs(t, err, pairingproto.ErrTimeout)
			assert.False(t, transport.IsConnected())
			assert.Len(t, conn.deadlines, 2, "a slow message must not get more time with each read")
		})
	}
}

// TestTCPTransport_Receive_TimeoutBeforeAMessageKeepsTheConnection proves the
// next call receives a message that starts after a timeout.
func TestTCPTransport_Receive_TimeoutBeforeAMessageKeepsTheConnection(t *testing.T) {
	t.Parallel()
	conn := &scriptedConn{}
	transport := newScriptedTransport(t, conn)

	_, err := transport.Receive(context.Background())
	require.ErrorIs(t, err, pairingproto.ErrTimeout)
	require.True(t, transport.IsConnected())
	require.Len(t, conn.deadlines, 1)

	conn.data = []byte{0, 1, 'a'}
	message, err := transport.Receive(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []byte("a"), message)
}

// TestTCPTransport_Receive_ContextDeadlineLimitsAStartedMessage proves a
// message that started gets no time beyond the deadline of the context.
func TestTCPTransport_Receive_ContextDeadlineLimitsAStartedMessage(t *testing.T) {
	t.Parallel()
	deadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	t.Cleanup(cancel)
	conn := &scriptedConn{data: []byte{0, 4, 'a'}, firstEnds: 3}
	transport := newScriptedTransport(t, conn)

	_, err := transport.Receive(ctx)
	require.ErrorIs(t, err, pairingproto.ErrTimeout)
	assert.False(t, transport.IsConnected())
	assert.Equal(t, []time.Time{deadline, deadline}, conn.deadlines)
}

// TestTCPTransport_Receive_FailedDeadlineOfAStartedMessage proves the
// connection is not used after a message that could not be read further.
func TestTCPTransport_Receive_FailedDeadlineOfAStartedMessage(t *testing.T) {
	t.Parallel()
	conn := &scriptedConn{
		data:        []byte{0, 1, 'a'},
		firstEnds:   3,
		deadlineErr: map[int]error{1: net.ErrClosed},
	}
	transport := newScriptedTransport(t, conn)

	_, err := transport.Receive(context.Background())
	require.ErrorIs(t, err, pairingproto.ErrConnectionFailed)
	assert.False(t, transport.IsConnected())
}
