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

package phone

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPhoneKeyBackend_Sign_ReconnectsAfterThePhoneLostTheSession drives a
// phone restart: the phone no longer holds the Noise session, so its answer
// to a sign request does not decrypt. That Sign fails, the request is not
// sent again, and the next Sign runs a fresh handshake on the existing
// pairing before it signs.
func TestPhoneKeyBackend_Sign_ReconnectsAfterThePhoneLostTheSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	// The phone keeps its static key across the restart; the backend is
	// paired to it.
	phoneKey, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(phoneKey.Destroy)

	desktopSide, phoneSide := newPipeTransports()
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		ExpectedRemoteStatic: phoneKey.PublicBytes(),
		OperationTimeout:     10 * time.Second,
		Logger:               slog.New(slog.DiscardHandler),
	}, desktopSide)
	require.NoError(t, err)
	defer backend.Close()

	first := make(chan *bootstrap.NoiseSession, 1)
	go func() { first <- runKeyedResponder(t, phoneSide, phoneKey) }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, backend.Connect(ctx))
	responder := newMockPhoneResponder(t, phoneSide, <-first)

	go responder.handleOne()
	handle, _, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("restart-cred"))
	require.NoError(t, err)

	// The restarted phone reads the request but answers outside any session.
	received := make(chan []byte, 1)
	go func() {
		msg, recvErr := phoneSide.Receive(context.Background())
		if recvErr != nil {
			t.Errorf("phone: receive: %v", recvErr)
			return
		}
		received <- msg
		_ = phoneSide.Send(context.Background(), []byte("not a noise message from this session"))
	}()

	_, err = backend.Sign(handle, pairingproto.COSEAlgES256, []byte("first-hash"))
	require.Error(t, err, "a sign answered outside the session must fail")
	<-received
	require.False(t, backend.IsConnected(), "a failed exchange must mark the session lost")
	select {
	case extra := <-phoneSide.recvCh:
		t.Fatalf("the failed sign request was sent again: %d bytes", len(extra))
	default:
	}

	// The next Sign reconnects with a fresh handshake, then signs.
	reconnected := make(chan *bootstrap.NoiseSession, 1)
	go func() {
		reconnected <- runKeyedResponder(t, phoneSide, phoneKey)
	}()
	signed := make(chan struct{})
	go func() {
		defer close(signed)
		session := <-reconnected
		newMockPhoneResponder(t, phoneSide, session).handleOne()
	}()

	sig, err := backend.Sign(handle, pairingproto.COSEAlgES256, []byte("second-hash"))
	require.NoError(t, err)
	assert.Equal(t, []byte{0x30, 0x44}, sig)
	assert.True(t, backend.IsConnected())

	select {
	case <-signed:
	case <-time.After(5 * time.Second):
		t.Fatal("the phone never answered the sign after reconnecting")
	}
}

// ctxPipeTransport is a mockPipeTransport whose Receive ends with its
// context, as the Bluetooth transport's does. A receive loop that outlived
// its session would take the next handshake's messages from it.
type ctxPipeTransport struct{ *mockPipeTransport }

func (c *ctxPipeTransport) Receive(ctx context.Context) ([]byte, error) {
	select {
	case msg := <-c.recvCh:
		return msg, nil
	case <-ctx.Done():
		return nil, ErrTimeout
	}
}

func (c *ctxPipeTransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := c.Send(ctx, message); err != nil {
		return nil, err
	}
	return c.Receive(ctx)
}

// newRoutedPair returns a connected backend with message routing enabled, the
// phone's end of the link, the phone's static key and its session responder.
func newRoutedPair(t *testing.T, timeout time.Duration) (*PhoneKeyBackend, *mockPipeTransport, *bootstrap.NoiseStaticKey, *mockPhoneResponder) {
	t.Helper()

	phoneKey, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(phoneKey.Destroy)

	desktopSide, phoneSide := newPipeTransports()
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		ExpectedRemoteStatic: phoneKey.PublicBytes(),
		OperationTimeout:     timeout,
		Logger:               slog.New(slog.DiscardHandler),
	}, &ctxPipeTransport{desktopSide})
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })

	session := make(chan *bootstrap.NoiseSession, 1)
	go func() { session <- runKeyedResponder(t, phoneSide, phoneKey) }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, backend.Connect(ctx))
	require.NoError(t, backend.EnableBidirectional(nopRequestHandler{}))
	return backend, phoneSide, phoneKey, newMockPhoneResponder(t, phoneSide, <-session)
}

// TestPhoneKeyBackend_RoutedSign_ReconnectsAfterThePhoneLostTheSession is the
// phone restart with the message router active, as it is with xkmsd enabled.
// The unanswered Sign fails and is not sent again; the next one reconnects
// and signs, and the phone's own requests reach the handler again.
func TestPhoneKeyBackend_RoutedSign_ReconnectsAfterThePhoneLostTheSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	backend, phoneSide, phoneKey, responder := newRoutedPair(t, 2*time.Second)
	go responder.handleOne()
	handle, _, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("routed-cred"))
	require.NoError(t, err)

	// The restarted phone answers outside any session, which the router
	// drops, so the request runs into its deadline.
	require.NoError(t, phoneSide.Send(context.Background(), []byte("not a noise message from this session")))
	_, err = backend.Sign(handle, pairingproto.COSEAlgES256, []byte("first-hash"))
	require.Error(t, err)
	require.False(t, backend.IsConnected(), "an unanswered routed request must mark the session lost")
	<-phoneSide.recvCh
	require.Empty(t, phoneSide.recvCh, "the failed sign request was sent again")

	sessions := make(chan *bootstrap.NoiseSession, 1)
	go func() {
		session := runKeyedResponder(t, phoneSide, phoneKey)
		if session != nil {
			newMockPhoneResponder(t, phoneSide, session).handleOne()
		}
		sessions <- session
	}()
	sig, err := backend.Sign(handle, pairingproto.COSEAlgES256, []byte("second-hash"))
	require.NoError(t, err)
	assert.Equal(t, []byte{0x30, 0x44}, sig)
	assert.True(t, backend.IsConnected())

	// The new session routes the phone's requests to the same handler.
	session := <-sessions
	inbound, err := pairingproto.EncodeRequest(pairingproto.NewRequest("remote.test", nil))
	require.NoError(t, err)
	ciphertext, err := session.Encrypt(inbound)
	require.NoError(t, err)
	require.NoError(t, phoneSide.Send(context.Background(), ciphertext))
	select {
	case answer := <-phoneSide.recvCh:
		_, err = session.Decrypt(answer)
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the phone's request was not answered after the reconnect")
	}
}

// TestPhoneKeyBackend_RoutedRequest_KeepsALiveSession covers the routed
// failures that say nothing about the link: an error the phone answered with
// and a request the caller cancelled.
func TestPhoneKeyBackend_RoutedRequest_KeepsALiveSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	backend, phoneSide, _, responder := newRoutedPair(t, 5*time.Second)
	responder.handlers[pairingproto.MethodPing] = func(json.RawMessage) (interface{}, error) {
		return nil, errMockRecv
	}
	go responder.handleOne()
	resp, err := backend.SendRequest(context.Background(), pairingproto.NewRequest(pairingproto.MethodPing, nil))
	require.NoError(t, err)
	require.NotNil(t, resp.Error)
	assert.True(t, backend.IsConnected(), "an error the phone answered with is not a lost session")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-phoneSide.recvCh
		cancel()
	}()
	_, err = backend.SendRequest(ctx, pairingproto.NewRequest(pairingproto.MethodPing, nil))
	require.ErrorIs(t, err, context.Canceled)
	assert.True(t, backend.IsConnected(), "a cancelled request is not a lost session")
}

// runKeyedResponder answers one identity exchange and Noise XX handshake as
// a phone holding key, and returns the phone's session. Failures are
// reported with t.Errorf so it can run on its own goroutine.
func runKeyedResponder(t *testing.T, transport *mockPipeTransport, key *bootstrap.NoiseStaticKey) *bootstrap.NoiseSession {
	t.Helper()

	identity := <-transport.recvCh
	if len(identity) != pairingproto.IdentityMsgSize || identity[0] != pairingproto.IdentityMsgVersion {
		t.Errorf("phone: malformed identity message: %d bytes", len(identity))
		return nil
	}
	transport.sendCh <- []byte{pairingproto.IdentityAckUnknown}

	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{LocalStaticKey: key})
	if err != nil {
		t.Errorf("phone: new session: %v", err)
		return nil
	}
	if err := session.InitHandshake(); err != nil {
		t.Errorf("phone: init handshake: %v", err)
		return nil
	}
	msg2, complete, err := session.HandshakeMessage(<-transport.recvCh)
	if err != nil || complete {
		t.Errorf("phone: msg1: err=%v complete=%v", err, complete)
		return nil
	}
	transport.sendCh <- msg2
	if _, complete, err = session.HandshakeMessage(<-transport.recvCh); err != nil || !complete {
		t.Errorf("phone: msg3: err=%v complete=%v", err, complete)
		return nil
	}
	return session
}
