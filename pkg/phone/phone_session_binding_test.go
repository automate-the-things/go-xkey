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
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// waitFor returns the next value of ch and fails the test when none comes.
func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// loseSession ends the backend's session the way a phone restart does: the
// phone answers a request outside the session.
func loseSession(t *testing.T, backend *PhoneKeyBackend, phoneSide *mockPipeTransport) {
	t.Helper()
	require.NoError(t, phoneSide.Send(context.Background(), []byte("not a noise message from this session")))
	_, err := backend.SendRequest(context.Background(), pairingproto.NewRequest(pairingproto.MethodPing, nil))
	require.Error(t, err)
	require.False(t, backend.IsConnected())
	<-phoneSide.recvCh
}

// TestPhoneKeyBackend_Connect_ConcurrentCallersShareOneHandshake proves
// callers that all found the session lost run one handshake between them.
func TestPhoneKeyBackend_Connect_ConcurrentCallersShareOneHandshake(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, _, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
	loseSession(t, backend, phoneSide)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const callers = 4
	errs := make(chan error, callers)
	// Holding the lock lets every caller get past the unlocked check.
	backend.mu.Lock()
	for range callers {
		go func() { errs <- backend.Connect(ctx) }()
	}
	time.Sleep(50 * time.Millisecond)
	served := make(chan struct{})
	go func() {
		defer close(served)
		runKeyedResponder(t, phoneSide, phoneKey) // answers exactly one handshake
	}()
	backend.mu.Unlock()

	for range callers {
		require.NoError(t, <-errs)
	}
	<-served
	assert.True(t, backend.IsConnected())
	assert.Empty(t, phoneSide.recvCh, "a second handshake was started on the connected link")
}

// TestPhoneKeyBackend_QueuedRequest_IsNotSentAfterTheSessionIsLost proves a
// direct request that waited behind the one that lost the session is refused
// unsent, before and after a new session takes over the link.
func TestPhoneKeyBackend_QueuedRequest_IsNotSentAfterTheSessionIsLost(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	backend, _, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	send := func() <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := backend.SendRequest(ctx, pairingproto.NewRequest(pairingproto.MethodPing, nil))
			done <- err
		}()
		return done
	}
	first := send()
	waitFor(t, phoneSide.recvCh, "the first request")
	queued := send()
	time.Sleep(50 * time.Millisecond) // the second request now waits its turn
	require.NoError(t, phoneSide.Send(ctx, []byte("not a noise message from this session")))

	require.Error(t, waitFor(t, first, "the failed request"))
	require.ErrorIs(t, waitFor(t, queued, "the queued request"), ErrNotConnected)
	assert.Empty(t, phoneSide.recvCh, "the queued request was sent on a lost session")

	sessions := serveReconnect(t, phoneSide, phoneKey)
	_, err := backend.GetDeviceInfo(ctx)
	require.NoError(t, err)
	<-sessions
	assert.Empty(t, phoneSide.recvCh)
	assert.True(t, backend.IsConnected())
}

// TestVerifyUser_RequestStaysWithItsSession proves a user check bound to one
// session is not sent on the session that replaced it meanwhile: its channel
// binding would be the wrong one.
func TestVerifyUser_RequestStaysWithItsSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	var replaceSession func()
	var exchangeErr error
	backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second,
		func(ctx context.Context, exchange pairingproto.RPCExchange, _ []byte, _ string) error {
			replaceSession()
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			_, exchangeErr = exchange(ctx, pairingproto.NewRequest(pairingproto.MethodLocalVerifyUser, nil))
			return exchangeErr
		})
	replaceSession = func() {
		link.down.Store(true)
		sessions := serveReconnect(t, phoneSide, phoneKey)
		_, err := backend.GetDeviceInfo(context.Background())
		require.NoError(t, err)
		<-sessions
	}

	require.Error(t, backend.VerifyUser(context.Background(), "example.com"))
	require.ErrorIs(t, exchangeErr, ErrNotConnected)
	assert.Empty(t, phoneSide.recvCh, "the user check was sent on another session")
	assert.True(t, backend.IsConnected(), "the refused request must not end the new session")
}

// ctxBLETransport is a fakeBLETransport whose receive ends with its context,
// as the Bluetooth transport's does.
type ctxBLETransport struct{ *fakeBLETransport }

func (c *ctxBLETransport) Receive(ctx context.Context) ([]byte, error) {
	return (&ctxPipeTransport{c.inner}).Receive(ctx)
}

func (c *ctxBLETransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	return (&ctxPipeTransport{c.inner}).SendAndReceive(ctx, message)
}

// TestPhoneKeyBackend_ConnectBLE_EndedContextKeepsTheBond proves a deadline
// and a cancel during the handshake both end the connect with their own error
// and leave the phone's BlueZ entry, and so its bond, alone.
func TestPhoneKeyBackend_ConnectBLE_EndedContextKeepsTheBond(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	cases := map[string]struct {
		timeout time.Duration
		cancel  bool
		want    error
	}{
		"deadline": {timeout: 200 * time.Millisecond, want: context.DeadlineExceeded},
		"cancel":   {timeout: time.Minute, cancel: true, want: context.Canceled},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The fake clock moves only when every goroutine waits, so the
			// deadline cannot pass before the handshake is sent.
			synctest.Test(t, func(t *testing.T) {
				desktopSide, phoneSide := newPipeTransports()
				fake := &fakeBLETransport{inner: desktopSide, scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
				backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
					TrustNewDevices: true,
					Logger:          slog.New(slog.DiscardHandler),
				}, &ctxBLETransport{fake})
				require.NoError(t, err)
				t.Cleanup(func() { _ = backend.Close() })

				ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- backend.Connect(ctx) }()
				waitFor(t, phoneSide.recvCh, "the handshake") // the phone stays silent
				if tc.cancel {
					cancel()
				}

				require.ErrorIs(t, waitFor(t, done, "Connect"), tc.want)
				_, attempts, _, removes := fake.snapshot()
				assert.Len(t, attempts, 1, "an ended connect must not be retried")
				assert.Zero(t, removes, "an ended connect must not remove the BlueZ entry")
				assert.Empty(t, fake.ConnectedAddress(), "the abandoned link must be disconnected")
				assert.False(t, backend.IsConnected())
			})
		})
	}
}

// failingReceive is a droppableTransport whose reads fail on demand.
type failingReceive struct {
	*droppableTransport
	fail chan error
}

func (f *failingReceive) Receive(ctx context.Context) ([]byte, error) {
	select {
	case msg := <-f.recvCh:
		return msg, nil
	case err := <-f.fail:
		return nil, err
	case <-ctx.Done():
		return nil, ErrTimeout
	}
}

// TestPhoneKeyBackend_RouterReceiveFailure_EndsTheSession proves a link that
// can no longer be read ends the routed session at once, with a request
// pending or none, and that the next operation reconnects.
func TestPhoneKeyBackend_RouterReceiveFailure_EndsTheSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	for name, pending := range map[string]bool{"request pending": true, "idle": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
			failing := &failingReceive{droppableTransport: link, fail: make(chan error, 1)}
			backend.mu.Lock()
			backend.transport = failing
			backend.mu.Unlock()
			require.NoError(t, backend.EnableBidirectional(nopRequestHandler{}))

			done := make(chan error, 1)
			if pending {
				go func() {
					_, err := backend.SendRequest(context.Background(), pairingproto.NewRequest(pairingproto.MethodPing, nil))
					done <- err
				}()
				waitFor(t, phoneSide.recvCh, "the request")
			}
			failing.fail <- errMockRecv
			if pending {
				require.ErrorIs(t, waitFor(t, done, "the pending request"), errMockRecv)
			}
			require.Eventually(t, func() bool { return !backend.IsConnected() }, 5*time.Second, 5*time.Millisecond,
				"the session of a dead link must be lost")

			sessions := serveReconnect(t, phoneSide, phoneKey)
			_, err := backend.GetDeviceInfo(context.Background())
			require.NoError(t, err)
			<-sessions
			assert.Equal(t, int32(1), link.disconnects.Load(), "the dead link must be dropped once")
			assert.Empty(t, phoneSide.recvCh, "the failed request was sent again")
		})
	}
}

// TestRoutedTransport_ReportsAFailedReadOnce proves the read that ends the
// router of a live session is reported once with its cause.
func TestRoutedTransport_ReportsAFailedReadOnce(t *testing.T) {
	t.Parallel()
	routed, fail, reported := newFailingRoutedTransport(context.Background())
	router := pairing.NewMessageRouter(pairing.NewNoiseChannel(routed, nil), nil, slog.New(slog.DiscardHandler))
	router.Start()

	fail <- errMockRecv
	fail <- errMockRecv
	require.ErrorIs(t, waitFor(t, reported, "the failure report"), errMockRecv)

	require.True(t, router.StopAndJoin(5*time.Second))
	assert.Empty(t, reported, "the failure must be reported once")
}

// TestRoutedTransport_EndOfTheSessionIsNotAFailure proves the read that ends
// with its session is not reported.
func TestRoutedTransport_EndOfTheSessionIsNotAFailure(t *testing.T) {
	t.Parallel()
	ctx, end := context.WithCancel(context.Background())
	routed, _, reported := newFailingRoutedTransport(ctx)
	end()

	_, err := routed.Receive(context.Background())
	require.ErrorIs(t, err, ErrTimeout)
	assert.Empty(t, reported)
}

// newFailingRoutedTransport returns the router's view of a transport for a
// session that lives as long as ctx, the channel that fails its reads, and
// the failures it reports.
func newFailingRoutedTransport(ctx context.Context) (*routedTransport, chan<- error, <-chan error) {
	desktop, _ := newPipeTransports()
	failing := &failingReceive{
		droppableTransport: &droppableTransport{ctxPipeTransport: &ctxPipeTransport{desktop}},
		fail:               make(chan error, 2),
	}
	reported := make(chan error, 2)
	return &routedTransport{
		Transport: failing, ctx: ctx, failed: func(cause error) { reported <- cause },
	}, failing.fail, reported
}

// TestPhoneKeyBackend_SendRouted_ReturnsTheReadErrorOfALostSession proves a
// request learns why the session ended even when the backend stopped the
// router before the router noted the failed read itself.
func TestPhoneKeyBackend_SendRouted_ReturnsTheReadErrorOfALostSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	for name, tc := range map[string]struct {
		readFailure error
		want        error
	}{
		"read failed":          {readFailure: errMockRecv, want: errMockRecv},
		"another request lost": {want: ErrNotConnected},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend, _, _, _ := newDroppableBackend(t, 5*time.Second, nil)
			require.NoError(t, backend.EnableBidirectional(nopRequestHandler{}))
			backend.mu.RLock()
			live, router := backend.live, backend.router
			backend.mu.RUnlock()
			if tc.readFailure != nil {
				live.readFailure.Store(&tc.readFailure)
			}
			router.Stop()

			_, err := backend.sendRouted(context.Background(), live, router, pairingproto.NewRequest(pairingproto.MethodPing, nil))
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestPhoneKeyBackend_CancelledRoutedRequest_IsCheckedBeforeTheNextOne covers
// a login cancelled while it waited on the routed session. The next operation
// first asks the phone for a sign of life: a phone that answers keeps its
// session, a silent one is reconnected.
func TestPhoneKeyBackend_CancelledRoutedRequest_IsCheckedBeforeTheNextOne(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	for name, alive := range map[string]bool{"phone answers": true, "phone is gone": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend, phoneSide, phoneKey, responder := newRoutedPair(t, 2*time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := backend.SendRequest(ctx, pairingproto.NewRequest(pairingproto.MethodPing, nil))
				done <- err
			}()
			cancelled := waitFor(t, phoneSide.recvCh, "the request")
			cancel()
			require.ErrorIs(t, waitFor(t, done, "the cancelled request"), context.Canceled)

			served := make(chan struct{})
			go func() {
				defer close(served)
				if alive {
					// The phone reads every message in order.
					if _, err := responder.session.Decrypt(cancelled); err != nil {
						t.Errorf("phone: decrypt: %v", err)
					}
					responder.handleOne() // the ping
					responder.handleOne() // the operation
					return
				}
				<-phoneSide.recvCh // the ping, unanswered
				if session := runKeyedResponder(t, phoneSide, phoneKey); session != nil {
					newMockPhoneResponder(t, phoneSide, session).handleOne()
				}
			}()
			_, err := backend.GetDeviceInfo(context.Background())
			require.NoError(t, err)
			waitFor(t, served, "the phone")
			assert.Empty(t, phoneSide.recvCh)
			assert.True(t, backend.IsConnected())
		})
	}
}

// quietTCPTransport is a TCP transport whose next reads can be given a short
// limit. The handshake and the requests keep the transport's own limit, so
// they do not depend on the speed of the host.
type quietTCPTransport struct {
	*pairing.TCPTransport
	countdown atomic.Int32  // above 1: short reads are left; 1: the next read reports
	survived  chan struct{} // gets a value when a read follows the last short one
}

// limitReads gives the next n reads the short limit. Call it before the
// message router starts to read.
func (q *quietTCPTransport) limitReads(n int32) { q.countdown.Store(n + 1) }

// Receive reads with the short limit while limited reads are left. The limit
// is a context deadline, which the transport sets on the socket as it does its
// own, so the read ends with the same timeout.
func (q *quietTCPTransport) Receive(ctx context.Context) ([]byte, error) {
	if q.countdown.Load() <= 1 {
		if q.countdown.CompareAndSwap(1, 0) {
			q.survived <- struct{}{}
		}
		return q.TCPTransport.Receive(ctx)
	}
	limited, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	message, err := q.TCPTransport.Receive(limited)
	if errors.Is(err, pairingproto.ErrTimeout) {
		q.countdown.Add(-1)
	}
	return message, err
}

// newTCPBackend returns a backend connected to phone at addr over a real
// loopback socket, and its transport.
func newTCPBackend(t *testing.T, device *attesttest.Phone, addr string) (*PhoneKeyBackend, *quietTCPTransport) {
	t.Helper()
	tcp, err := pairing.NewTCPTransport(&pairing.TCPTransportConfig{
		Address:          addr,
		ConnectTimeout:   5 * time.Second,
		OperationTimeout: 5 * time.Second,
		Logger:           slog.New(slog.DiscardHandler),
		TCPEnabled:       true,
	})
	require.NoError(t, err)
	link := &quietTCPTransport{TCPTransport: tcp, survived: make(chan struct{}, 1)}
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		ExpectedRemoteStatic: device.StaticPublicKey(),
		OperationTimeout:     5 * time.Second,
		Logger:               slog.New(slog.DiscardHandler),
	}, link)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	require.NoError(t, link.Connect(context.Background()))
	require.NoError(t, backend.Connect(context.Background()))
	return backend, link
}

// TestPhoneKeyBackend_TCP_RedialsAfterALostConnection restarts a phone that
// is reached over plain TCP: the request that finds the socket dead fails and
// is not repeated, and the next one signs over a new connection.
func TestPhoneKeyBackend_TCP_RedialsAfterALostConnection(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	device := attesttest.NewPhone(t, nil)
	before := device.Listen(context.Background(), t)
	backend, _ := newTCPBackend(t, device, before.Addr())
	handle, _, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("tcp-cred"))
	require.NoError(t, err)

	before.Stop()
	after := device.ListenOn(context.Background(), t, before.Addr())
	digest := make([]byte, 32)
	_, err = backend.Sign(handle, pairingproto.COSEAlgES256, digest)
	require.Error(t, err, "the restarted phone does not know the old connection")
	require.False(t, backend.IsConnected())

	_, err = backend.Sign(handle, pairingproto.COSEAlgES256, digest)
	require.NoError(t, err)
	require.NoError(t, backend.Close())
	require.Eventually(t, func() bool { return after.Sessions() == 1 }, 5*time.Second, 5*time.Millisecond)
	require.NoError(t, after.Err())
}

// TestPhoneKeyBackend_TCP_IdleRoutedSessionStaysUp proves the read timeout of
// a quiet TCP connection does not end a routed session.
func TestPhoneKeyBackend_TCP_IdleRoutedSessionStaysUp(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	device := attesttest.NewPhone(t, nil)
	listener := device.Listen(context.Background(), t)
	backend, link := newTCPBackend(t, device, listener.Addr())
	link.limitReads(3)
	require.NoError(t, backend.EnableBidirectional(nopRequestHandler{}))

	waitFor(t, link.survived, "a read after three read timeouts")

	require.True(t, backend.IsConnected())
	_, _, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("idle-cred"))
	require.NoError(t, err)
	assert.Zero(t, listener.Sessions(), "the first connection must still be the one in use")
}

// TestPhoneKeyBackend_ConcurrentOperationsSurviveARestart runs many callers
// into one lost session. Whatever each call returns, none may leave the
// backend unable to connect.
func TestPhoneKeyBackend_ConcurrentOperationsSurviveARestart(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()
	device := attesttest.NewPhone(t, nil)
	before := device.Listen(context.Background(), t)
	backend, _ := newTCPBackend(t, device, before.Addr())
	handle, _, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("many-cred"))
	require.NoError(t, err)
	before.Stop()
	device.ListenOn(context.Background(), t, before.Addr())

	digest := make([]byte, 32)
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			for range 3 {
				_, _ = backend.Sign(handle, pairingproto.COSEAlgES256, digest)
			}
		})
	}
	callers.Wait()
	_, err = backend.Sign(handle, pairingproto.COSEAlgES256, digest)
	require.NoError(t, err)
}
