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
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TCP transport constants.
const (
	// DefaultTCPAddress is the default TCP address for ADB-forwarded connections.
	DefaultTCPAddress = "localhost:8444"

	// DefaultTCPConnectTimeout is the default timeout for establishing a TCP connection.
	DefaultTCPConnectTimeout = 10 * time.Second

	// DefaultTCPOperationTimeout is the default timeout for individual send/receive
	// operations. Set to 60 seconds to account for biometric verification on the phone.
	DefaultTCPOperationTimeout = 60 * time.Second

	// MaxTCPMessageSize is the maximum message size supported by the 2-byte
	// big-endian length-prefixed framing protocol.
	MaxTCPMessageSize = 65535

	// tcpFrameHeaderSize is the size of the length-prefix header in bytes.
	tcpFrameHeaderSize = 2
)

// Compile-time interface check.
var _ pairingproto.Transport = (*TCPTransport)(nil)

// TCPTransportConfig configures the TCP transport for phone communication.
type TCPTransportConfig struct {
	// Address is the TCP address to connect to (e.g., "localhost:8444").
	Address string

	// ConnectTimeout is the timeout for establishing the TCP connection.
	ConnectTimeout time.Duration

	// OperationTimeout is the timeout for individual send/receive operations.
	OperationTimeout time.Duration

	// Logger is the structured logger.
	Logger *slog.Logger

	// TCPEnabled is the resolved TCP transport opt-in (config key
	// phone.tcp_transport_enabled or flag --enable-tcp). The zero value refuses: NewTCPTransport returns
	// *TCPTransportDisabledError before anything is dialled.
	TCPEnabled bool
}

// DefaultTCPTransportConfig returns default configuration values.
func DefaultTCPTransportConfig() *TCPTransportConfig {
	return &TCPTransportConfig{
		Address:          DefaultTCPAddress,
		ConnectTimeout:   DefaultTCPConnectTimeout,
		OperationTimeout: DefaultTCPOperationTimeout,
		Logger:           slog.Default(),
	}
}

// TCPTransport implements Transport over TCP for USB/ADB connectivity.
// It uses 2-byte big-endian length-prefixed framing for message boundaries.
type TCPTransport struct {
	cfg *TCPTransportConfig
	log *slog.Logger

	// mu protects the net.Conn field, and connected where it changes with it.
	mu   sync.Mutex
	conn net.Conn

	// dialSlot is held by the Connect call that dials, so that concurrent
	// calls share its connection instead of replacing it.
	dialSlot chan struct{}

	// writeSlot is held by the Send that writes, until it has handled a write
	// error: no frame may follow one that was cut off. Close and Disconnect do
	// not take it, so that they can end a write that hangs.
	writeSlot chan struct{}

	connected atomic.Bool
	closed    atomic.Bool
}

// NewTCPTransport creates a new TCP transport with the given configuration.
// The transport is created in a disconnected state; call Connect to establish
// a connection to the phone.
func NewTCPTransport(cfg *TCPTransportConfig) (*TCPTransport, error) {
	if cfg == nil {
		cfg = DefaultTCPTransportConfig()
	}
	// The opt-in is checked first: a refused transport never dials.
	if err := CheckTCPTransportEnabled(cfg.TCPEnabled); err != nil {
		return nil, err
	}
	if cfg.Address == "" {
		cfg.Address = DefaultTCPAddress
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = DefaultTCPConnectTimeout
	}
	if cfg.OperationTimeout == 0 {
		cfg.OperationTimeout = DefaultTCPOperationTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &TCPTransport{
		cfg:       cfg,
		log:       cfg.Logger.With("component", "tcp_transport"),
		dialSlot:  make(chan struct{}, 1),
		writeSlot: make(chan struct{}, 1),
	}, nil
}

// Connect establishes a TCP connection to the phone.
func (t *TCPTransport) Connect(ctx context.Context) error {
	if t.closed.Load() {
		return pairingproto.ErrBackendClosed
	}
	if t.connected.Load() {
		return nil
	}

	select {
	case t.dialSlot <- struct{}{}:
		defer func() { <-t.dialSlot }()
	case <-ctx.Done():
		return errors.Join(pairingproto.ErrConnectionFailed, ctx.Err())
	}
	// Another call may have connected, or Close may have run, during the wait.
	if t.closed.Load() {
		return pairingproto.ErrBackendClosed
	}
	if t.connected.Load() {
		return nil
	}

	t.log.Debug("connecting to phone via TCP", "address", t.cfg.Address)

	dialer := net.Dialer{Timeout: t.cfg.ConnectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", t.cfg.Address)
	if err != nil {
		t.log.Error("TCP connection failed", "address", t.cfg.Address, "error", err)
		return pairingproto.ErrConnectionFailed
	}

	t.mu.Lock()
	previous := t.conn
	closed := t.closed.Load()
	if !closed {
		t.conn = conn
		t.connected.Store(true)
	}
	t.mu.Unlock()

	if closed {
		// Close ran during the dial and will not run again.
		return errors.Join(pairingproto.ErrBackendClosed, conn.Close())
	}
	if previous != nil {
		// A read or write error left it behind without a Disconnect.
		if err := previous.Close(); err != nil {
			t.log.Debug("closing the previous TCP connection failed", "error", err)
		}
	}
	t.log.Info("connected to phone via TCP", "address", t.cfg.Address)
	return nil
}

// Disconnect closes the TCP connection without closing the transport.
// The transport can be reconnected by calling Connect again. A connection that
// already failed is closed as well.
func (t *TCPTransport) Disconnect() error {
	t.mu.Lock()
	conn := t.conn
	t.conn = nil
	t.connected.Store(false)
	t.mu.Unlock()

	if conn != nil {
		t.log.Debug("disconnecting TCP transport")
		return conn.Close()
	}
	return nil
}

// Send transmits a length-prefixed message to the connected phone. Messages are
// written one at a time: the operation timeout limits the wait for the ones
// before this, and then again the write. A message is only written to the
// connection that was up when Send was called. When a write ends after part of
// a message, the connection is closed.
func (t *TCPTransport) Send(ctx context.Context, message []byte) error {
	if t.closed.Load() {
		return pairingproto.ErrBackendClosed
	}
	if !t.connected.Load() {
		return pairingproto.ErrNotConnected
	}
	if len(message) > MaxTCPMessageSize {
		return &pairingproto.MessageTooLargeError{Size: len(message), Limit: MaxTCPMessageSize}
	}

	// Build the framed message: [2-byte big-endian length][payload]
	frame := make([]byte, tcpFrameHeaderSize+len(message))
	binary.BigEndian.PutUint16(frame[:tcpFrameHeaderSize], uint16(len(message)))
	copy(frame[tcpFrameHeaderSize:], message)

	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()

	if conn == nil {
		return pairingproto.ErrNotConnected
	}

	if err := t.claimWrite(ctx); err != nil {
		return err
	}
	defer func() { <-t.writeSlot }()
	// The connection may have ended while this call waited.
	if t.closed.Load() {
		return pairingproto.ErrBackendClosed
	}
	if !t.isUp(conn) {
		return pairingproto.ErrNotConnected
	}

	// Determine the deadline from either the context or the configured operation timeout.
	deadline := t.resolveDeadline(ctx)
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return pairingproto.ErrConnectionFailed
	}

	if n, err := conn.Write(frame); err != nil {
		if n > 0 {
			// The peer waits for the rest of this frame and would take the
			// next one for it. The end of the stream tells it that none comes.
			t.log.Warn("TCP message was cut off", "written", n, "size", len(frame))
			t.dropConnection(conn)
		}
		t.handleWriteError(conn, err)
		if isTimeoutError(err) {
			return pairingproto.ErrTimeout
		}
		return pairingproto.ErrConnectionFailed
	}

	t.log.Debug("sent TCP message", "size", len(message))
	return nil
}

// Receive reads a complete length-prefixed message from the phone. The
// operation timeout limits the wait for a message to start, and then again the
// time the rest of it takes. A deadline of ctx limits both together.
func (t *TCPTransport) Receive(ctx context.Context) ([]byte, error) {
	if t.closed.Load() {
		return nil, pairingproto.ErrBackendClosed
	}
	if !t.connected.Load() {
		return nil, pairingproto.ErrNotConnected
	}

	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()

	if conn == nil {
		return nil, pairingproto.ErrNotConnected
	}

	// Determine the deadline from either the context or the configured operation timeout.
	deadline := t.resolveDeadline(ctx)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, pairingproto.ErrConnectionFailed
	}

	// Wait for the first byte of the 2-byte length header.
	header := make([]byte, tcpFrameHeaderSize)
	if _, err := io.ReadFull(conn, header[:1]); err != nil {
		return nil, t.classifyReadError(conn, err, false)
	}

	// The message has started. The wait for it may have used up most of the
	// deadline, so the rest gets its own. It is set once for the message, not
	// for each read: a peer that sends slowly cannot extend it.
	if err := conn.SetReadDeadline(t.resolveDeadline(ctx)); err != nil {
		return nil, t.classifyReadError(conn, err, true)
	}
	if _, err := io.ReadFull(conn, header[1:]); err != nil {
		return nil, t.classifyReadError(conn, err, true)
	}

	length := binary.BigEndian.Uint16(header)
	if length == 0 {
		return []byte{}, nil
	}

	// Read the payload.
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, t.classifyReadError(conn, err, true)
	}

	t.log.Debug("received TCP message", "size", length)
	return payload, nil
}

// SendAndReceive sends a message and waits for the response.
func (t *TCPTransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := t.Send(ctx, message); err != nil {
		return nil, err
	}
	return t.Receive(ctx)
}

// IsConnected returns true if the transport is currently connected.
func (t *TCPTransport) IsConnected() bool {
	return t.connected.Load() && !t.closed.Load()
}

// Close closes the transport permanently and releases all resources.
// After Close, the transport cannot be reconnected.
func (t *TCPTransport) Close() error {
	if t.closed.Swap(true) {
		return nil
	}

	t.log.Debug("closing TCP transport")
	return t.Disconnect()
}

// resolveDeadline returns the earlier of the context deadline or the
// configured operation timeout from now.
func (t *TCPTransport) resolveDeadline(ctx context.Context) time.Time {
	opDeadline := time.Now().Add(t.cfg.OperationTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(opDeadline) {
		return ctxDeadline
	}
	return opDeadline
}

// classifyReadError maps an error of reading conn to the appropriate typed
// error. A timeout between messages leaves the connection usable. One after
// part of a message (midFrame) does not: the next read would take the rest of
// that message for a new one.
func (t *TCPTransport) classifyReadError(conn net.Conn, err error, midFrame bool) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.log.Warn("peer disconnected during read")
		t.markDown(conn)
		return pairingproto.ErrNotConnected
	}
	if isTimeoutError(err) {
		if midFrame {
			t.log.Warn("timeout in the middle of a TCP message")
			t.markDown(conn)
		}
		return pairingproto.ErrTimeout
	}
	t.log.Error("TCP read error", "error", err)
	t.markDown(conn)
	return pairingproto.ErrConnectionFailed
}

// handleWriteError updates connection state on write failures. A timeout
// before the first byte leaves the connection usable; Send itself closes it when
// part of the frame was written.
func (t *TCPTransport) handleWriteError(conn net.Conn, err error) {
	if !isTimeoutError(err) {
		t.log.Error("TCP write error", "error", err)
		t.markDown(conn)
	}
}

// markDown records that conn failed. A connection that Disconnect or Connect
// has already replaced does not count: its late error says nothing about the
// current one.
func (t *TCPTransport) markDown(conn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == conn {
		t.connected.Store(false)
	}
}

// claimWrite waits until no other Send writes and takes the write slot. The
// wait ends with ctx and with the operation timeout; nothing was sent then, and
// the connection stays as it is.
func (t *TCPTransport) claimWrite(ctx context.Context) error {
	select {
	case t.writeSlot <- struct{}{}:
		return nil
	default:
	}

	timer := time.NewTimer(t.cfg.OperationTimeout)
	defer timer.Stop()
	select {
	case t.writeSlot <- struct{}{}:
		// A select picks at random when ctx ended as well.
		if err := ctx.Err(); err != nil {
			<-t.writeSlot
			return errors.Join(pairingproto.ErrTimeout, err)
		}
		return nil
	case <-ctx.Done():
		return errors.Join(pairingproto.ErrTimeout, ctx.Err())
	case <-timer.C:
		return pairingproto.ErrTimeout
	}
}

// isUp reports whether conn is the current connection and has not failed.
func (t *TCPTransport) isUp(conn net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn == conn && t.connected.Load()
}

// dropConnection takes conn out of the transport and closes it. A connection
// that is not the current one any more was closed by the call that took it out.
func (t *TCPTransport) dropConnection(conn net.Conn) {
	t.mu.Lock()
	current := t.conn == conn
	if current {
		t.conn = nil
		t.connected.Store(false)
	}
	t.mu.Unlock()

	if !current {
		return
	}
	if err := conn.Close(); err != nil {
		t.log.Debug("closing the failed TCP connection failed", "error", err)
	}
}

// isTimeoutError returns true if the error is a network timeout.
func isTimeoutError(err error) bool {
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}
