// Copyright (c) 2025 Jeremy Hahn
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
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// observedWrites is a connection that tells when a write begins. Its write
// deadline takes effect once stopped is closed.
type observedWrites struct {
	deadlineAfterRead
	began chan struct{}
}

func (c *observedWrites) Write(p []byte) (int, error) {
	c.began <- struct{}{}
	return c.deadlineAfterRead.Write(p)
}

// appliedDeadlines is a connection that tells when a write deadline is set, the
// last thing the goroutine of a deadlineAfterRead does.
type appliedDeadlines struct {
	net.Conn
	applied chan struct{}
}

func (c *appliedDeadlines) SetWriteDeadline(deadline time.Time) error {
	defer func() { c.applied <- struct{}{} }()
	return c.Conn.SetWriteDeadline(deadline)
}

// awaitedContext closes awaited once somebody waits for its end.
type awaitedContext struct {
	context.Context
	awaited chan struct{}
}

func (c *awaitedContext) Done() <-chan struct{} {
	select {
	case <-c.awaited:
	default:
		close(c.awaited)
	}
	return c.Context.Done()
}

// hangingWrite is a transport with one Send in the middle of its frame: the
// peer has read the first byte and reads no more by itself.
type hangingWrite struct {
	transport *TCPTransport
	conn      *observedWrites
	peer      net.Conn
	applied   <-chan struct{} // gets a value when a write deadline took effect
	sent      chan error      // the result of that Send
	expire    func()          // lets the write deadline take effect; the cleanup does too
}

func newHangingWrite(t *testing.T, operationTimeout time.Duration) *hangingWrite {
	t.Helper()

	transport, err := NewTCPTransport(&TCPTransportConfig{
		TCPEnabled:       true,
		Address:          "127.0.0.1:1",
		OperationTimeout: operationTimeout,
	})
	require.NoError(t, err)

	// A pipe has no buffer, so the peer decides how much is written.
	conn, peer := net.Pipe()
	stopped := make(chan struct{})
	deadlines := &appliedDeadlines{Conn: conn, applied: make(chan struct{}, 4)}
	h := &hangingWrite{
		transport: transport,
		conn: &observedWrites{
			deadlineAfterRead: deadlineAfterRead{Conn: deadlines, stopped: stopped},
			began:             make(chan struct{}, 4),
		},
		peer:    peer,
		applied: deadlines.applied,
		sent:    make(chan error, 1),
		expire:  sync.OnceFunc(func() { close(stopped) }),
	}
	t.Cleanup(func() {
		h.expire()
		_ = peer.Close()
		_ = conn.Close()
		_ = transport.Close()
	})
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(10*time.Second)))
	transport.conn = h.conn
	transport.connected.Store(true)

	go func() { h.sent <- transport.Send(context.Background(), []byte("first")) }()
	_, err = io.ReadFull(peer, make([]byte, 1))
	require.NoError(t, err)
	within(t, h.conn.began, "the first write")
	return h
}

// sendSecond starts another Send and returns once it waits for its turn, or
// once it writes.
func (h *hangingWrite) sendSecond(t *testing.T, ctx context.Context) <-chan error {
	t.Helper()
	observed := &awaitedContext{Context: ctx, awaited: make(chan struct{})}
	sent := make(chan error, 1)
	go func() { sent <- h.transport.Send(observed, []byte("second")) }()
	select {
	case <-observed.awaited:
	case <-h.conn.began:
	case <-time.After(10 * time.Second):
		t.Fatal("the second Send did not start")
	}
	return sent
}

// within returns the next value of ch, or fails the test when none comes.
func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not come", what)
		panic("unreachable")
	}
}

// TestHangingWrite_LeavesNothingBehind proves the cleanup of a hangingWrite
// ends the wait for the write deadline, whether or not the test called expire.
func TestHangingWrite_LeavesNothingBehind(t *testing.T) {
	t.Parallel()

	for name, calls := range map[string]int{"expire not called": 0, "expire called twice": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var h *hangingWrite
			t.Run("write", func(t *testing.T) {
				h = newHangingWrite(t, time.Minute)
				for range calls {
					h.expire()
				}
			})
			// The cleanup of the subtest has run.
			within(t, h.applied, "the write deadline")
		})
	}
}

// TestTCPTransport_CutFrame_ClosesTheConnection proves the peer of a frame that
// was cut off gets the end of the stream, and nothing of a Send that waited.
func TestTCPTransport_CutFrame_ClosesTheConnection(t *testing.T) {
	t.Parallel()
	h := newHangingWrite(t, 100*time.Millisecond)
	// The second Send must still wait when the first one ends.
	h.transport.cfg.OperationTimeout = time.Minute
	second := h.sendSecond(t, context.Background())
	h.expire()
	// The peer reads on only now: before, it would take the rest of the frame.
	require.ErrorIs(t, within(t, h.sent, "the first Send"), pairingproto.ErrTimeout)

	rest, err := io.ReadAll(h.peer)
	require.NoError(t, err, "the peer did not get the end of the stream")
	assert.Empty(t, rest, "the peer got something after the frame that was cut off")
	require.ErrorIs(t, within(t, second, "the second Send"), pairingproto.ErrNotConnected)
	assert.False(t, h.transport.IsConnected())
}

// TestTCPTransport_HangingWrite_EndsWithTheConnection proves Close and
// Disconnect end a write that hangs, and with it the wait of the next Send.
func TestTCPTransport_HangingWrite_EndsWithTheConnection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		end        func(*TCPTransport) error
		wantSecond error
	}{
		{name: "Close", end: (*TCPTransport).Close, wantSecond: pairingproto.ErrBackendClosed},
		{name: "Disconnect", end: (*TCPTransport).Disconnect, wantSecond: pairingproto.ErrNotConnected},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHangingWrite(t, time.Minute)
			second := h.sendSecond(t, context.Background())

			ended := make(chan error, 1)
			go func() { ended <- tc.end(h.transport) }()
			require.NoError(t, within(t, ended, tc.name))
			require.ErrorIs(t, within(t, h.sent, "the first Send"), pairingproto.ErrConnectionFailed)
			require.ErrorIs(t, within(t, second, "the second Send"), tc.wantSecond)
		})
	}
}

// TestTCPTransport_WaitingSend_GivesUp proves a Send that waits for another one
// ends with its context and with the operation timeout, and costs neither the
// connection nor the message that is being written.
func TestTCPTransport_WaitingSend_GivesUp(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		operationTimeout time.Duration
		cancel           bool
		want             error
	}{
		{name: "cancelled context", operationTimeout: time.Minute, cancel: true, want: context.Canceled},
		{name: "operation timeout", operationTimeout: 50 * time.Millisecond, want: pairingproto.ErrTimeout},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHangingWrite(t, tc.operationTimeout)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			second := h.sendSecond(t, ctx)
			if tc.cancel {
				cancel()
			}
			err := within(t, second, "the second Send")
			require.ErrorIs(t, err, tc.want)
			require.ErrorIs(t, err, pairingproto.ErrTimeout)

			// The write of the first Send has no deadline here.
			rest := make([]byte, tcpFrameHeaderSize+len("first")-1)
			_, err = io.ReadFull(h.peer, rest)
			require.NoError(t, err)
			assert.Equal(t, append([]byte{byte(len("first"))}, "first"...), rest)
			require.NoError(t, within(t, h.sent, "the first Send"))
			assert.True(t, h.transport.IsConnected())
		})
	}
}

// TestTCPTransport_WaitingSend_StaysOnItsConnection proves a message that
// waited is not written to a connection that replaced its own.
func TestTCPTransport_WaitingSend_StaysOnItsConnection(t *testing.T) {
	t.Parallel()
	h := newHangingWrite(t, time.Minute)
	second := h.sendSecond(t, context.Background())

	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	replacement := &observedWrites{deadlineAfterRead: deadlineAfterRead{Conn: conn}, began: make(chan struct{}, 1)}
	h.transport.mu.Lock()
	h.transport.conn = replacement
	h.transport.mu.Unlock()
	require.NoError(t, h.conn.Close())

	require.ErrorIs(t, within(t, h.sent, "the first Send"), pairingproto.ErrConnectionFailed)
	require.ErrorIs(t, within(t, second, "the second Send"), pairingproto.ErrNotConnected)
	assert.Empty(t, replacement.began, "the message went to the new connection")
	assert.True(t, h.transport.IsConnected(), "the late error took the new connection down")
}
