// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build ble && softphone

package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// captureBanner redirects the software-phone banner for the test.
func captureBanner(t *testing.T) *syncBuffer {
	t.Helper()
	out := &syncBuffer{}
	previous := softphoneBannerOut
	softphoneBannerOut = out
	t.Cleanup(func() { softphoneBannerOut = previous })
	return out
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSoftphoneAddress_AcceptsOnlyALoopbackIP(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8444", "127.1.2.3:1", "[::1]:8444"} {
		t.Setenv(softphoneAddrEnv, addr)
		got, err := softphoneAddress()
		require.NoError(t, err, addr)
		assert.Equal(t, addr, got)
	}
	for _, addr := range []string{"", "127.0.0.1", "127.0.0.1:", "localhost:8444", "10.0.0.1:8444", "0.0.0.0:8444", "[::]:8444", "phone.example:8444"} {
		t.Setenv(softphoneAddrEnv, addr)
		_, err := softphoneAddress()
		require.ErrorIs(t, err, ErrSoftphoneAddress, "%q must be refused", addr)
	}
}

// TestSoftphoneLink_RefusesABadAddressBeforeOpening: no banner and no link
// for a refused address. The backend is built, as over Bluetooth, and its
// Connect is what fails; Close then releases the key it owns.
func TestSoftphoneLink_RefusesABadAddressBeforeOpening(t *testing.T) {
	banner := captureBanner(t)
	t.Setenv(softphoneAddrEnv, "192.0.2.1:8444")

	_, err := openPhoneTransport(&phone.BLETransportConfig{Logger: discardLogger()})
	require.ErrorIs(t, err, ErrSoftphoneAddress)

	backend := softphoneTestBackend(t)
	// The backend's handshake reports its cause as text, not as a chain.
	err = backend.Connect(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), ErrSoftphoneAddress.Error())
	require.NoError(t, backend.Close())
	assert.Empty(t, banner.String())
}

// TestSoftphoneLink_ConnectFailsWhenNothingListens: the dial fails at the
// backend's Connect, and the backend still closes cleanly.
func TestSoftphoneLink_ConnectFailsWhenNothingListens(t *testing.T) {
	banner := captureBanner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	t.Setenv(softphoneAddrEnv, addr)

	backend := softphoneTestBackend(t)
	require.Error(t, backend.Connect(context.Background()))
	require.NoError(t, backend.Close())
	assert.Contains(t, banner.String(), softphoneBanner)
}

// TestSoftphoneLink_RedialsAfterAFailedReplacementHandshake restarts the
// software phone twice. The first replacement hangs up in the middle of the
// handshake; the next Connect must reach the second one on a new socket.
func TestSoftphoneLink_RedialsAfterAFailedReplacementHandshake(t *testing.T) {
	captureBanner(t)
	device := attesttest.NewPhone(t, nil)
	first := device.Listen(context.Background(), t)
	addr := first.Addr()
	t.Setenv(softphoneAddrEnv, addr)
	backend, err := openPhoneKeyBackend(&phone.PhoneKeyBackendConfig{
		ExpectedRemoteStatic: device.StaticPublicKey(),
		ConnectTimeout:       2 * time.Second,
		OperationTimeout:     5 * time.Second,
		Logger:               discardLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	require.NoError(t, backend.Connect(context.Background()))
	first.Stop()
	_, err = backend.GetDeviceInfo(context.Background())
	require.Error(t, err, "the socket of the stopped phone is dead")

	broken, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	hungUp := make(chan struct{})
	go func() {
		defer close(hungUp)
		conn, err := broken.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		_, _ = io.ReadFull(conn, make([]byte, 2)) // the handshake has begun
		_ = conn.Close()
	}()
	require.Error(t, backend.Connect(context.Background()))
	<-hungUp
	require.NoError(t, broken.Close())

	device.ListenOn(context.Background(), t, addr)
	require.NoError(t, backend.Connect(context.Background()))
	assert.True(t, backend.IsConnected())
}

// TestSoftphoneBackendLink_SendNeverDials proves a message of a session whose
// socket is gone is refused rather than sent on a new connection.
func TestSoftphoneBackendLink_SendNeverDials(t *testing.T) {
	banner := captureBanner(t)
	device := attesttest.NewPhone(t, nil)
	t.Setenv(softphoneAddrEnv, device.Listen(context.Background(), t).Addr())
	link := &softphoneBackendLink{cfg: pairing.TCPTransportConfig{
		ConnectTimeout: time.Second, OperationTimeout: time.Second, Logger: discardLogger(),
	}}
	t.Cleanup(func() { _ = link.Close() })

	require.ErrorIs(t, link.Send(context.Background(), []byte("x")), pairingproto.ErrNotConnected)
	_, err := link.SendAndReceive(context.Background(), []byte("x"))
	require.ErrorIs(t, err, pairingproto.ErrNotConnected)
	assert.Empty(t, banner.String())
	assert.False(t, link.IsConnected())
}

// softphoneTestBackend builds a backend that owns its key, through the
// softphone build's opener.
func softphoneTestBackend(t *testing.T) *phone.PhoneKeyBackend {
	t.Helper()
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	backend, err := openPhoneKeyBackend(&phone.PhoneKeyBackendConfig{
		LocalStaticKey:       key,
		OwnsStaticKey:        true,
		ExpectedRemoteStatic: bytes.Repeat([]byte{7}, 32),
		ConnectTimeout:       time.Second,
		OperationTimeout:     2 * time.Second,
		Logger:               discardLogger(),
	})
	require.NoError(t, err)
	return backend
}

// softphoneServer accepts connections on a loopback port and, for each one,
// bridges the 2-byte-length TCP framing to device served over a memory
// transport for the given number of exchanges.
func softphoneServer(t *testing.T, device *attesttest.Phone, exchanges int) (string, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(func() { cancel(); _ = listener.Close() })

	done := make(chan error, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			initiator, responder := attesttest.NewMemTransportPair()
			device.Serve(ctx, t, responder, true, exchanges, done)
			go bridgeTCP(ctx, conn, initiator)
		}
	}()
	return listener.Addr().String(), done
}

func bridgeTCP(ctx context.Context, conn net.Conn, mem *attesttest.MemTransport) {
	defer func() { _ = conn.Close() }()
	go func() {
		header := make([]byte, 2)
		for {
			if _, err := io.ReadFull(conn, header); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(header))
			if _, err := io.ReadFull(conn, msg); err != nil {
				return
			}
			if err := mem.Send(ctx, msg); err != nil {
				return
			}
		}
	}()
	for {
		msg, err := mem.Receive(ctx)
		if err != nil {
			return
		}
		frame := make([]byte, 2+len(msg))
		binary.BigEndian.PutUint16(frame, uint16(len(msg)))
		copy(frame[2:], msg)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

// TestSoftphoneLink_DeviceSessionOverLoopbackKeepsEveryCheck: a device
// session in the softphone build reaches the phone over loopback TCP, prints
// the banner, and the re-attestation still refuses another signer.
func TestSoftphoneLink_DeviceSessionOverLoopbackKeepsEveryCheck(t *testing.T) {
	ca, device, record := pairedSignerPhone(t)
	banner := captureBanner(t)
	addr, done := softphoneServer(t, device, 1)
	t.Setenv(softphoneAddrEnv, addr)

	session, cleanup, err := openDeviceSession(context.Background(), &record, discardLogger())
	require.NoError(t, err, "the paired phone under its allowed signer must reconnect over the software link")
	require.NotNil(t, session)
	cleanup()
	require.NoError(t, <-done)
	assert.Contains(t, banner.String(), softphoneBanner)

	device.DAK = resignDAK(t, ca, device.DAK, otherSignerDigest())
	_, _, err = openDeviceSession(context.Background(), &record, discardLogger())
	require.ErrorIs(t, err, pairing.ErrApplicationDenied)
	require.NoError(t, <-done)
}

// TestSoftphoneLink_FIDO2BackendOverLoopbackRefusesAnotherSigner: the FIDO2
// phone backend in the softphone build dials loopback and its live attestor
// refuses a key that now attests another signer.
func TestSoftphoneLink_FIDO2BackendOverLoopbackRefusesAnotherSigner(t *testing.T) {
	ca, device, record := pairedSignerPhone(t)
	banner := captureBanner(t)
	device.DAK = resignDAK(t, ca, device.DAK, otherSignerDigest())
	addr, done := softphoneServer(t, device, 1)
	t.Setenv(softphoneAddrEnv, addr)

	backend, err := createFIDO2PhoneKeyBackend(&FIDO2Config{PhoneDevice: record.Name}, discardLogger())

	require.Nil(t, backend)
	require.ErrorIs(t, err, pairing.ErrApplicationDenied)
	require.NoError(t, <-done)
	assert.Contains(t, banner.String(), softphoneBanner)
}
