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

// currentSession returns the newest session generation, lost or not.
func (b *PhoneKeyBackend) currentSession() *liveSession {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.live
}

// answerHandshake is runKeyedResponder for a phone that already took the
// handshake's first message, which it puts back first.
func answerHandshake(t *testing.T, phoneSide *mockPipeTransport, phoneKey *bootstrap.NoiseStaticKey, first []byte) *bootstrap.NoiseSession {
	t.Helper()
	phoneSide.recvCh <- first
	return runKeyedResponder(t, phoneSide, phoneKey)
}

// connectAsync runs Connect in the background and yields its result.
func connectAsync(ctx context.Context, backend *PhoneKeyBackend) <-chan error {
	done := make(chan error, 1)
	go func() { done <- backend.Connect(ctx) }()
	return done
}

// TestPhoneKeyBackend_SendRequest_IsRefusedDuringAReconnect proves a request
// made while a replacement handshake is running is refused at once, and that
// the phone does not get it on the new session either.
func TestPhoneKeyBackend_SendRequest_IsRefusedDuringAReconnect(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, _, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
	loseSession(t, backend, phoneSide)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connected := connectAsync(ctx, backend)
	first := waitFor(t, phoneSide.recvCh, "the replacement handshake") // the phone holds it back

	refused := make(chan error, 1)
	go func() {
		_, err := backend.SendRequest(ctx, pairingproto.NewRequest(pairingproto.MethodSign, nil))
		refused <- err
	}()
	require.ErrorIs(t, waitFor(t, refused, "the request made during the handshake"), ErrNotConnected)

	served := make(chan *bootstrap.NoiseSession, 1)
	go func() { served <- answerHandshake(t, phoneSide, phoneKey, first) }()
	// Reading the state is safe while the handshake advances the session.
	_ = backend.LocalStaticPublicKey()
	_ = backend.RemoteStaticPublicKey()
	_ = backend.ConnectedAddress()
	require.NoError(t, waitFor(t, connected, "Connect"))
	require.NotNil(t, waitFor(t, served, "the phone"))
	assert.True(t, backend.IsConnected())
	assert.Never(t, func() bool { return len(phoneSide.recvCh) > 0 }, 50*time.Millisecond, 10*time.Millisecond,
		"the refused request reached the phone")
}

// newBlockedConnectBackend returns a backend whose Bluetooth connect stays in
// the adapter, which ignores its context, until the link is released. The
// link's entered channel yields once for each connect.
func newBlockedConnectBackend(t *testing.T) (*PhoneKeyBackend, *blockingConnectBLE) {
	t.Helper()
	inner, _ := newPipeTransports()
	fake := &fakeBLETransport{inner: inner, scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
	link := &blockingConnectBLE{fakeBLETransport: fake, entered: make(chan struct{}, 16), release: make(chan struct{})}
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		TrustNewDevices:  true,
		OperationTimeout: time.Minute,
		Logger:           slog.New(slog.DiscardHandler),
		VerifyUser:       func(context.Context, pairingproto.RPCExchange, []byte, string) error { return nil },
	}, link)
	require.NoError(t, err)
	return backend, link
}

// TestVerifyUser_CancelWhileAnotherCallerConnects proves the cancel of a user
// check does not wait for a connect that another caller has in the adapter,
// and does not disturb it.
func TestVerifyUser_CancelWhileAnotherCallerConnects(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, link := newBlockedConnectBackend(t)
	owner := connectAsync(context.Background(), backend)
	waitFor(t, link.entered, "the adapter's connect")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- backend.VerifyUser(ctx, "example.com") }()
	time.Sleep(50 * time.Millisecond) // VerifyUser now waits for the connect
	cancel()
	require.ErrorIs(t, waitFor(t, done, "the cancelled user check"), context.Canceled)
	assert.Empty(t, owner, "the other caller's connect was ended")

	close(link.release)
	require.ErrorIs(t, waitFor(t, owner, "the other caller's connect"), errFakeConnect)
	require.NoError(t, backend.Close())
}

// TestPhoneKeyBackend_Connect_WaitersShareTheFailure proves callers that wait
// for one connect all get its error without trying again, that a waiter whose
// context ends gets its own error, and that a later call does try again.
func TestPhoneKeyBackend_Connect_WaitersShareTheFailure(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, link, phoneSide, _ := newDroppableBackend(t, 5*time.Second, nil)
	loseSession(t, backend, phoneSide)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	results := []<-chan error{connectAsync(ctx, backend)}
	waitFor(t, phoneSide.recvCh, "the handshake") // the phone holds it back
	for range 3 {
		results = append(results, connectAsync(ctx, backend))
	}
	impatient, giveUp := context.WithCancel(ctx)
	quitter := connectAsync(impatient, backend)
	time.Sleep(50 * time.Millisecond) // every caller now waits for the handshake
	giveUp()
	require.Equal(t, context.Canceled, waitFor(t, quitter, "the caller that gave up"))

	disconnects := link.disconnects.Load()
	require.NoError(t, phoneSide.Send(ctx, []byte("not a handshake message")))
	want := waitFor(t, results[0], "the caller that connects")
	require.Error(t, want)
	for _, result := range results[1:] {
		require.Equal(t, want, waitFor(t, result, "a waiting caller"))
	}
	assert.Equal(t, disconnects+1, link.disconnects.Load(), "one attempt fails once")
	assert.Never(t, func() bool { return len(phoneSide.recvCh) > 0 }, 50*time.Millisecond, 10*time.Millisecond,
		"a waiting caller started another handshake")

	later := connectAsync(ctx, backend)
	waitFor(t, phoneSide.recvCh, "the handshake of the later call")
	require.NoError(t, phoneSide.Send(ctx, []byte("not a handshake message")))
	require.Error(t, waitFor(t, later, "the later call"))
}

// TestPhoneKeyBackend_Connect_CancelOfOneCallerIsNoResultForTheOthers proves
// a waiting caller connects itself when the one it waited for gave up.
func TestPhoneKeyBackend_Connect_CancelOfOneCallerIsNoResultForTheOthers(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, _, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
	loseSession(t, backend, phoneSide)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ownerCtx, cancelOwner := context.WithCancel(ctx)
	owner := connectAsync(ownerCtx, backend)
	waitFor(t, phoneSide.recvCh, "the handshake") // the phone holds it back
	waiter := connectAsync(ctx, backend)
	time.Sleep(50 * time.Millisecond) // the second caller now waits

	cancelOwner()
	require.ErrorIs(t, waitFor(t, owner, "the cancelled caller"), context.Canceled)
	require.NotNil(t, runKeyedResponder(t, phoneSide, phoneKey))
	require.NoError(t, waitFor(t, waiter, "the waiting caller"))
	assert.True(t, backend.IsConnected())
}

// TestPhoneKeyBackend_Close_EndsARunningConnect proves Close ends a handshake
// the phone does not answer, and that no session starts afterwards.
func TestPhoneKeyBackend_Close_EndsARunningConnect(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, _, phoneSide, _ := newDroppableBackend(t, 5*time.Second, nil)
	loseSession(t, backend, phoneSide)

	connecting := connectAsync(context.Background(), backend)
	waitFor(t, phoneSide.recvCh, "the handshake") // the phone stays silent
	closed := make(chan error, 1)
	go func() { closed <- backend.Close() }()

	require.NoError(t, waitFor(t, closed, "Close"))
	require.ErrorIs(t, waitFor(t, connecting, "Connect"), ErrBackendClosed)
	assert.False(t, backend.IsConnected())
	require.ErrorIs(t, backend.Connect(context.Background()), ErrBackendClosed)
}
