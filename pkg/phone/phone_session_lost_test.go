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
