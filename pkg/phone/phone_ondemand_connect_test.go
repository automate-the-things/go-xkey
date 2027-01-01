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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// droppableTransport is a ctxPipeTransport whose link can go down, and which
// comes back up once it was disconnected, like a socket that is redialled.
// While it is down it refuses to send.
type droppableTransport struct {
	*ctxPipeTransport
	down        atomic.Bool
	disconnects atomic.Int32
}

func (d *droppableTransport) IsConnected() bool { return !d.down.Load() }

func (d *droppableTransport) Send(ctx context.Context, message []byte) error {
	if d.down.Load() {
		return ErrNotConnected
	}
	return d.ctxPipeTransport.Send(ctx, message)
}

func (d *droppableTransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := d.Send(ctx, message); err != nil {
		return nil, err
	}
	return d.Receive(ctx)
}

func (d *droppableTransport) Disconnect() error {
	d.disconnects.Add(1)
	d.down.Store(false)
	return nil
}

// newDroppableBackend returns a connected backend that verifies the user with
// a ping, its link, the phone's end and the phone's key. The binding and the
// error of each verification are left to verify.
func newDroppableBackend(t *testing.T, timeout time.Duration, verify pairingproto.VerifyUserFunc) (*PhoneKeyBackend, *droppableTransport, *mockPipeTransport, *bootstrap.NoiseStaticKey) {
	t.Helper()

	phoneKey, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(phoneKey.Destroy)

	desktopSide, phoneSide := newPipeTransports()
	link := &droppableTransport{ctxPipeTransport: &ctxPipeTransport{desktopSide}}
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		ExpectedRemoteStatic: phoneKey.PublicBytes(),
		OperationTimeout:     timeout,
		Logger:               slog.New(slog.DiscardHandler),
		VerifyUser:           verify,
	}, link)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })

	paired := make(chan struct{})
	go func() {
		defer close(paired)
		runKeyedResponder(t, phoneSide, phoneKey)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, backend.Connect(ctx))
	<-paired
	return backend, link, phoneSide, phoneKey
}

// serveReconnect answers one handshake and one request as the restarted
// phone, and yields the phone's new session.
func serveReconnect(t *testing.T, phoneSide *mockPipeTransport, phoneKey *bootstrap.NoiseStaticKey) <-chan *bootstrap.NoiseSession {
	t.Helper()
	sessions := make(chan *bootstrap.NoiseSession, 1)
	go func() {
		session := runKeyedResponder(t, phoneSide, phoneKey)
		if session != nil {
			newMockPhoneResponder(t, phoneSide, session).handleOne()
		}
		sessions <- session
	}()
	return sessions
}

// TestVerifyUser_ReconnectsAfterALostSession is the first step of a login
// after a phone restart: the user check connects with the existing pairing,
// whether a failed request already marked the session lost or only the link
// is down, and is bound to the new session.
func TestVerifyUser_ReconnectsAfterALostSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	cases := map[string]func(*PhoneKeyBackend, *droppableTransport){
		"session marked lost": func(b *PhoneKeyBackend, _ *droppableTransport) {
			b.sessionLost(b.currentSession(), ErrTimeout)
		},
		"link down": func(_ *PhoneKeyBackend, link *droppableTransport) {
			link.down.Store(true)
		},
	}
	for name, lose := range cases {
		t.Run(name, func(t *testing.T) {
			var gotBinding []byte
			backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second,
				func(ctx context.Context, exchange pairingproto.RPCExchange, binding []byte, _ string) error {
					gotBinding = binding
					_, err := exchange(ctx, pairingproto.NewRequest(pairingproto.MethodPing, nil))
					return err
				})
			lose(backend, link)
			sessions := serveReconnect(t, phoneSide, phoneKey)

			require.NoError(t, backend.VerifyUser(context.Background(), "example.com"))
			assert.True(t, backend.IsConnected())
			want, err := pairingproto.AttestChannelBinding(<-sessions)
			require.NoError(t, err)
			assert.Equal(t, want, gotBinding, "the user check must be bound to the new session")
			assert.Empty(t, phoneSide.recvCh, "the request was sent more than once")
		})
	}
}

// TestPhoneKeyBackend_LateLossNoticeLeavesTheNewSession proves the failure of
// a session that was already replaced does not end the one in use.
func TestPhoneKeyBackend_LateLossNoticeLeavesTheNewSession(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
	old := backend.currentSession()
	link.down.Store(true)
	sessions := serveReconnect(t, phoneSide, phoneKey)
	_, err := backend.GetDeviceInfo(context.Background())
	require.NoError(t, err)
	<-sessions

	backend.sessionLost(old, ErrTimeout)

	assert.True(t, backend.IsConnected())
	assert.False(t, backend.currentSession().lost())
	assert.Equal(t, int32(1), link.disconnects.Load(), "the new session's link must stay up")
}

// TestVerifyUser_FailedConnectIsUnavailable proves a phone that cannot be
// reached is not a failed verification, and that the verifier is not asked.
func TestVerifyUser_FailedConnectIsUnavailable(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	var called atomic.Bool
	backend, link, _, _ := newDroppableBackend(t, 5*time.Second,
		func(context.Context, pairingproto.RPCExchange, []byte, string) error {
			called.Store(true)
			return nil
		})
	link.sendErr = ErrConnectionFailed
	link.down.Store(true)

	err := backend.VerifyUser(context.Background(), "example.com")
	require.ErrorIs(t, err, keybackend.ErrUserVerificationUnavailable)
	assert.ErrorContains(t, err, ErrConnectionFailed.Error(), "the connect was attempted and its cause kept")
	assert.False(t, called.Load())
	assert.False(t, backend.IsConnected())
}

// TestVerifyUser_CancelEndsTheConnect proves a cancelled login does not wait
// for a phone that stays silent during the handshake.
func TestVerifyUser_CancelEndsTheConnect(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	backend, link, phoneSide, _ := newDroppableBackend(t, time.Minute,
		func(context.Context, pairingproto.RPCExchange, []byte, string) error { return nil })
	link.down.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- backend.VerifyUser(ctx, "example.com") }()

	select {
	case <-phoneSide.recvCh: // the handshake started; the phone stays silent
	case err := <-done:
		t.Fatalf("VerifyUser did not connect: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no handshake was started")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, keybackend.ErrUserVerificationUnavailable,
			"a host cancel is reported as a cancel")
	case <-time.After(5 * time.Second):
		t.Fatal("the cancel did not end the connect")
	}
}

// blockingConnectBLE is a fakeBLETransport whose Bluetooth connect ignores its
// context, as the real adapter's does, until release is closed.
type blockingConnectBLE struct {
	*fakeBLETransport
	entered chan struct{}
	release chan struct{}
}

func (c *blockingConnectBLE) ConnectWithBondedAddress(ctx context.Context, address, bonded string) error {
	c.entered <- struct{}{}
	<-c.release
	_ = c.fakeBLETransport.ConnectWithBondedAddress(ctx, address, bonded)
	return errFakeConnect
}

// TestVerifyUser_CancelDuringABluetoothConnect proves the cancel returns while
// the adapter is still busy, and that the abandoned connect neither tries
// again nor removes the phone's BlueZ entry, which would delete its bond.
func TestVerifyUser_CancelDuringABluetoothConnect(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	inner, _ := newPipeTransports()
	fake := &fakeBLETransport{inner: inner, scanResults: []ScanResult{{Address: "AA:BB:CC:DD:EE:FF"}}}
	link := &blockingConnectBLE{fakeBLETransport: fake, entered: make(chan struct{}, 3), release: make(chan struct{})}
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		TrustNewDevices:  true,
		OperationTimeout: time.Minute,
		Logger:           slog.New(slog.DiscardHandler),
		VerifyUser:       func(context.Context, pairingproto.RPCExchange, []byte, string) error { return nil },
	}, link)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- backend.VerifyUser(ctx, "example.com") }()
	select {
	case <-link.entered:
	case err := <-done:
		t.Fatalf("VerifyUser did not connect: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("the cancel waited for the Bluetooth connect")
	}

	close(link.release)
	require.NoError(t, backend.Close()) // waits for the abandoned connect
	_, attempts, _, removes := fake.snapshot()
	assert.Len(t, attempts, 1, "a cancelled connect must not be retried")
	assert.Zero(t, removes, "a cancelled connect must not remove the BlueZ entry")
}

// TestPhoneKeyBackend_OnDemandOperationsReplaceADownLink proves every
// operation that connects on demand notices a link that went down before it
// sends, so its first call after a phone restart works.
func TestPhoneKeyBackend_OnDemandOperationsReplaceADownLink(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	ctx := context.Background()
	credID := []byte("down-link-cred")
	handle := &phoneKeyHandle{credentialID: credID, algorithm: pairingproto.COSEAlgES256}
	operations := map[string]func(*PhoneKeyBackend) error{
		"GenerateCredentialKey": func(b *PhoneKeyBackend) error {
			_, _, err := b.GenerateCredentialKey(pairingproto.COSEAlgES256, credID)
			return err
		},
		"Sign": func(b *PhoneKeyBackend) error {
			_, err := b.Sign(handle, pairingproto.COSEAlgES256, []byte("hash"))
			return err
		},
		"LoadKey": func(b *PhoneKeyBackend) error {
			_, err := b.LoadKey(credID, pairingproto.COSEAlgES256)
			return err
		},
		"DeleteKey": func(b *PhoneKeyBackend) error { return b.DeleteKey(handle) },
		"GetDeviceInfo": func(b *PhoneKeyBackend) error {
			_, err := b.GetDeviceInfo(ctx)
			return err
		},
		"ListFido2Credentials": func(b *PhoneKeyBackend) error {
			_, err := b.ListFido2Credentials(ctx, "example.com")
			return err
		},
		"SignFido2Assertion": func(b *PhoneKeyBackend) error {
			_, err := b.SignFido2Assertion(ctx, &pairingproto.LocalSignFido2AssertionParams{
				CredentialID: credID, ClientDataHash: []byte("hash"), RpID: "example.com",
			})
			return err
		},
	}
	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			backend, link, phoneSide, phoneKey := newDroppableBackend(t, 5*time.Second, nil)
			link.down.Store(true)
			sessions := serveReconnect(t, phoneSide, phoneKey)
			require.NoError(t, operation(backend))
			<-sessions
			assert.Equal(t, int32(1), link.disconnects.Load(), "the dead link must be dropped once")
		})
	}
}
