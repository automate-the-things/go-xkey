// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0)
// for non-commercial use. Commercial licenses are available.
// See LICENSE and LICENSE-COMMERCIAL for details.

package attesttest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// This file puts the phone on loopback TCP, where a desktop reaches it
// through pairing.TCPTransport: each frame is a 2-byte big-endian length and
// then the payload, at most 65535 bytes. The framing is written out here
// rather than borrowed from the desktop's transport, for the same reason the
// phone derives its channel binding by hand.

// maxFrame is the largest payload a 2-byte length prefix can carry.
const maxFrame = 0xFFFF

// Listener serves desktop connections to one phone, one after another, until
// it is stopped or its context ends. A desktop the phone paired with gets the
// reconnect answer; any other desktop the first-pairing answer.
type Listener struct {
	phone  *Phone
	ln     net.Listener
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	conn     net.Conn
	err      error
	sessions int
}

// Listen serves the phone on 127.0.0.1 at a port the kernel picks. The
// listener stops when ctx ends, when Stop is called, or when the test ends.
func (p *Phone) Listen(ctx context.Context, t *testing.T) *Listener {
	t.Helper()
	return p.ListenOn(ctx, t, "127.0.0.1:0")
}

// ListenOn is Listen at a given address, for a phone restarted on the port a
// desktop already has configured.
func (p *Phone) ListenOn(ctx context.Context, t *testing.T, addr string) *Listener {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(ctx)
	l := &Listener{phone: p, ln: ln, cancel: cancel, done: make(chan struct{})}
	go l.acceptLoop(ctx)
	// Registered after the phone's own cleanups, so it runs before them: the
	// responder is gone before t.Cleanup wipes the static key it reads.
	t.Cleanup(l.Stop)
	return l
}

// Addr is the host:port the phone listens on.
func (l *Listener) Addr() string { return l.ln.Addr().String() }

// Stop closes the listener and any connection in progress, and waits until
// the phone has stopped serving. It is safe to call more than once.
func (l *Listener) Stop() {
	l.cancel()
	<-l.done
}

// Err is the first failure of a session the phone served — an unexpected
// method, a broken handshake — or nil. A desktop hanging up between requests
// is not a failure, and neither is a session cut short by Stop.
func (l *Listener) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Sessions is how many connections the phone has finished serving.
func (l *Listener) Sessions() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions
}

func (l *Listener) acceptLoop(ctx context.Context) {
	defer close(l.done)
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = l.ln.Close()
		l.mu.Lock()
		if l.conn != nil {
			_ = l.conn.Close()
		}
		l.mu.Unlock()
	})
	// The socket is closed before done is. The callback runs in a goroutine of
	// its own, so once it has started the loop waits for it: a second Close
	// would return at once, while the first may still be closing the socket.
	defer func() {
		if stop() {
			_ = l.ln.Close()
			return
		}
		<-closed
	}()

	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return
		}
		l.mu.Lock()
		if ctx.Err() != nil {
			l.mu.Unlock()
			_ = conn.Close()
			return
		}
		l.conn = conn
		l.mu.Unlock()

		err = l.phone.serve(ctx, &frameConn{conn: conn}, l.phone.recogniseStored, -1)
		_ = conn.Close()

		l.mu.Lock()
		l.conn = nil
		l.sessions++
		if err != nil && ctx.Err() == nil && l.err == nil {
			l.err = fmt.Errorf("session %d: %w", l.sessions, err)
		}
		l.mu.Unlock()
	}
}

// frameConn is the phone's end of one TCP connection as a
// pairingproto.Transport.
type frameConn struct {
	conn net.Conn
}

// Send writes one frame.
func (c *frameConn) Send(ctx context.Context, m []byte) error {
	if len(m) > maxFrame {
		return fmt.Errorf("frame of %d bytes exceeds %d", len(m), maxFrame)
	}
	frame := make([]byte, 2+len(m))
	binary.BigEndian.PutUint16(frame, uint16(len(m)))
	copy(frame[2:], m)
	if err := c.conn.SetWriteDeadline(deadline(ctx)); err != nil {
		return err
	}
	_, err := c.conn.Write(frame)
	return err
}

// Receive reads one frame. A connection closed cleanly before a frame starts
// is io.EOF; one closed inside a frame is io.ErrUnexpectedEOF.
func (c *frameConn) Receive(ctx context.Context) ([]byte, error) {
	if err := c.conn.SetReadDeadline(deadline(ctx)); err != nil {
		return nil, err
	}
	var header [2]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[:]))
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		if errors.Is(err, io.EOF) {
			// The header promised a payload, so this is no clean close.
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return payload, nil
}

// SendAndReceive sends one frame and reads the reply.
func (c *frameConn) SendAndReceive(ctx context.Context, m []byte) ([]byte, error) {
	if err := c.Send(ctx, m); err != nil {
		return nil, err
	}
	return c.Receive(ctx)
}

// IsConnected reports true: the listener closes the connection when it ends.
func (c *frameConn) IsConnected() bool { return true }

// Close closes the connection.
func (c *frameConn) Close() error { return c.conn.Close() }

// deadline is the context's deadline, or none.
func deadline(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}
