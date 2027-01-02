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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// testDesktop is the desktop end: the production TCP transport and the
// production handshake, with a persistent Noise identity of its own.
type testDesktop struct {
	key *bootstrap.NoiseStaticKey
}

func newTestDesktop(t *testing.T) *testDesktop {
	t.Helper()
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	return &testDesktop{key: key}
}

// desktopLink is one desktop connection to the phone.
type desktopLink struct {
	session *bootstrap.NoiseSession
	tr      *pairing.TCPTransport
}

// connect dials the phone and runs the handshake. pinnedPhone and fingerprint
// are what a desktop holds after pairing; both nil is a first pairing.
func (d *testDesktop) connect(t *testing.T, addr string, pinnedPhone, fingerprint []byte) (*desktopLink, error) {
	t.Helper()
	ctx := timed(t)

	tr, err := pairing.NewTCPTransport(&pairing.TCPTransportConfig{
		Address:          addr,
		ConnectTimeout:   5 * time.Second,
		OperationTimeout: 10 * time.Second,
		TCPEnabled:       true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })
	require.NoError(t, tr.Connect(ctx))

	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{
		LocalStaticKey:       d.key,
		IsInitiator:          true,
		ExpectedRemoteStatic: pinnedPhone,
	})
	require.NoError(t, err)
	err = pairingproto.PerformHandshake(ctx, &pairingproto.HandshakeConfig{
		Transport:                 tr,
		Session:                   session,
		LocalStaticPublicKey:      d.key.PublicBytes(),
		ExpectedDeviceFingerprint: fingerprint,
	})
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	return &desktopLink{session: session, tr: tr}, nil
}

// call sends one encrypted request and returns the decoded response.
func (l *desktopLink) call(t *testing.T, method string, params any) *pairingproto.Response {
	t.Helper()
	ctx := timed(t)

	plaintext, err := pairingproto.EncodeRequest(pairingproto.NewRequest(method, params))
	require.NoError(t, err)
	ciphertext, err := l.session.Encrypt(plaintext)
	require.NoError(t, err)
	reply, err := l.tr.SendAndReceive(ctx, ciphertext)
	require.NoError(t, err)
	plain, err := l.session.Decrypt(reply)
	require.NoError(t, err)
	resp, err := pairingproto.DecodeResponse(plain)
	require.NoError(t, err)
	return resp
}

// result decodes a successful response.
func result[T any](t *testing.T, resp *pairingproto.Response) *T {
	t.Helper()
	require.Nil(t, resp.Error, "phone refused: %+v", resp.Error)
	out, err := pairingproto.DecodeResult[T](resp)
	require.NoError(t, err)
	return out
}

// pair runs the desktop's first pairing: confirm, then attestation that must
// verify against the session the desktop itself holds.
func (l *desktopLink) pair(t *testing.T, dak *DAK) {
	t.Helper()
	confirmed := result[pairingproto.PairingConfirmResult](t, l.call(t, pairingproto.MethodPairingConfirm,
		&pairingproto.PairingConfirmParams{DeviceName: "desktop", PublicKeyHex: "00ff"}))
	require.True(t, confirmed.Confirmed)
	l.attest(t, dak, pairingproto.AttestPurposePair)
}

func (l *desktopLink) attest(t *testing.T, dak *DAK, purpose string) {
	t.Helper()
	nonce := FixedBytes(0x5a, pairingproto.AttestNonceSize)
	res := result[pairingproto.LocalAttestDeviceResult](t, l.call(t, pairingproto.MethodLocalAttestDevice,
		&pairingproto.LocalAttestDeviceParams{ProtocolVersion: pairingproto.AttestProtocolV2, Nonce: nonce, Purpose: purpose}))
	binding, err := pairingproto.AttestChannelBinding(l.session)
	require.NoError(t, err)
	transcript, err := pairingproto.BuildAttestTranscript(res.Purpose, res.Nonce, binding, dak.Fingerprint())
	require.NoError(t, err)
	require.NoError(t, pairingproto.VerifyAttestChallengeSignature(dak.Leaf, res.SignatureAlgorithm, res.Signature, transcript))
}

func (l *desktopLink) generate(t *testing.T, credID []byte) []byte {
	t.Helper()
	res := result[pairingproto.GenerateKeyResult](t, l.call(t, pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{CredentialID: credID, Algorithm: pairingproto.COSEAlgES256, UserVerificationRequired: true}))
	return res.PublicKeyCOSE
}

func (l *desktopLink) sign(t *testing.T, credID, data []byte) []byte {
	t.Helper()
	res := result[pairingproto.SignResult](t, l.call(t, pairingproto.MethodSign,
		&pairingproto.SignParams{CredentialID: credID, DataHash: data, UserVerificationRequired: true}))
	return res.Signature
}

// relyingPartyVerify checks an ES256 signature from the COSE_Key alone,
// decoding the key here rather than through the phone's own parser.
func relyingPartyVerify(t *testing.T, coseKey, data, sig []byte) bool {
	t.Helper()
	var m map[int]any
	require.NoError(t, cbor.Unmarshal(coseKey, &m))
	require.EqualValues(t, 2, m[1], "kty EC2")
	require.EqualValues(t, -7, m[3], "alg ES256")
	require.EqualValues(t, 1, m[-1], "crv P-256")
	x, _ := m[-2].([]byte)
	y, _ := m[-3].([]byte)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err)
	digest := sha256.Sum256(data)
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

func newTestDAK(t *testing.T) *DAK {
	t.Helper()
	return NewDAK(t, NewCA(t, "root"), GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
}

// waitSessions waits for the listener to finish serving n connections.
func waitSessions(t *testing.T, l *Listener, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return l.Sessions() >= n }, 10*time.Second, 5*time.Millisecond)
}

// TestListener_PairSignRestartSignAgain is the row's whole loop on one phone:
// pair, generate, sign; stop; start from the directory; reconnect as a known
// device with no new pairing; sign again with the same credential.
func TestListener_PairSignRestartSignAgain(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dir := filepath.Join(t.TempDir(), "phone")
	dak := newTestDAK(t)
	desktop := newTestDesktop(t)
	credID := []byte("row-70-credential")
	data := []byte("authenticator data || client data hash")

	// Pair, generate, sign.
	phone := NewStoredPhone(t, dir, dak)
	l := phone.Listen(timed(t), t)
	link, err := desktop.connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	link.pair(t, dak)
	coseKey := link.generate(t, credID)
	sig := link.sign(t, credID, data)
	require.True(t, relyingPartyVerify(t, coseKey, data, sig), "signature does not verify with the returned key")
	require.NoError(t, VerifyCredentialSignature(coseKey, data, sig))
	require.Error(t, VerifyCredentialSignature(coseKey, []byte("other data"), sig))
	require.NoError(t, link.tr.Close())
	waitSessions(t, l, 1)
	require.NoError(t, l.Err())
	require.Equal(t, desktop.key.PublicBytes(), phone.PairedDesktop())

	pinned := phone.StaticPublicKey()
	l.Stop()
	l.Stop() // idempotent

	// The saved state is private to its owner.
	info, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	info, err = os.Stat(filepath.Join(dir, phoneStateFile))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Start again from the directory: the same phone.
	restarted := LoadPhone(t, dir)
	require.Equal(t, pinned, restarted.StaticPublicKey())
	require.Equal(t, dak.Fingerprint(), restarted.DAK.Fingerprint())
	require.Equal(t, 1, restarted.CredentialCount())
	l2 := restarted.Listen(timed(t), t)

	link, err = desktop.connect(t, l2.Addr(), pinned, dak.Fingerprint())
	require.NoError(t, err, "the paired desktop must reconnect without pairing again")
	link.attest(t, dak, pairingproto.AttestPurposeReattest)

	loaded := result[pairingproto.LoadKeyResult](t, link.call(t, pairingproto.MethodLoadKey,
		&pairingproto.LoadKeyParams{CredentialID: credID, Algorithm: pairingproto.COSEAlgES256}))
	require.True(t, loaded.Exists)
	require.Equal(t, coseKey, loaded.PublicKeyCOSE)

	sig = link.sign(t, credID, data)
	require.True(t, relyingPartyVerify(t, coseKey, data, sig), "the restarted phone signed with a different key")

	require.NoError(t, link.tr.Close())
	waitSessions(t, l2, 1)
	require.NoError(t, l2.Err())
}

// TestListener_AFreshPhoneIsNotThePairedOne makes the restart test able to
// fail: a phone started from an EMPTY directory is a different device, and a
// desktop that pinned the old one must refuse it.
func TestListener_AFreshPhoneIsNotThePairedOne(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := newTestDAK(t)
	desktop := newTestDesktop(t)

	old := NewStoredPhone(t, t.TempDir(), dak)
	l := old.Listen(timed(t), t)
	link, err := desktop.connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	link.pair(t, dak)
	require.NoError(t, link.tr.Close())
	waitSessions(t, l, 1)
	l.Stop()

	fresh := NewStoredPhone(t, t.TempDir(), newTestDAK(t))
	require.NotEqual(t, old.StaticPublicKey(), fresh.StaticPublicKey())
	l2 := fresh.Listen(timed(t), t)
	_, err = desktop.connect(t, l2.Addr(), old.StaticPublicKey(), dak.Fingerprint())
	require.Error(t, err, "a desktop that pins the old phone accepted a phone with none of its state")

	// Even a fresh phone holding the old DAK is refused: the Noise identity
	// and the pairing record are lost with the directory.
	sameDAK := NewStoredPhone(t, t.TempDir(), dak)
	l3 := sameDAK.Listen(timed(t), t)
	_, err = desktop.connect(t, l3.Addr(), old.StaticPublicKey(), dak.Fingerprint())
	require.Error(t, err)
}

// TestListener_AnUnknownDesktopGetsTheFirstPairingAnswer: a paired phone
// treats any other desktop as new.
func TestListener_AnUnknownDesktopGetsTheFirstPairingAnswer(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := newTestDAK(t)
	phone := NewStoredPhone(t, t.TempDir(), dak)
	l := phone.Listen(timed(t), t)

	paired := newTestDesktop(t)
	link, err := paired.connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	link.pair(t, dak)
	require.NoError(t, link.tr.Close())

	stranger := newTestDesktop(t)
	_, err = stranger.connect(t, l.Addr(), phone.StaticPublicKey(), dak.Fingerprint())
	require.Error(t, err, "a stranger was answered as the paired desktop")
	link, err = stranger.connect(t, l.Addr(), phone.StaticPublicKey(), nil)
	require.NoError(t, err)
	require.NoError(t, link.tr.Close())

	waitSessions(t, l, 3)
	require.Equal(t, paired.key.PublicBytes(), phone.PairedDesktop())
}

// TestListener_RefusesAnUnknownCredential: an unknown credential is an error
// answer, never a signature, and the session survives it.
func TestListener_RefusesAnUnknownCredential(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := newTestDAK(t)
	phone := NewStoredPhone(t, t.TempDir(), dak)
	l := phone.Listen(timed(t), t)
	link, err := newTestDesktop(t).connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	link.pair(t, dak)

	known := []byte("known")
	coseKey := link.generate(t, known)
	unknown := []byte("never-generated")

	refusals := map[string]struct {
		method string
		params any
		code   int
	}{
		"sign unknown":      {pairingproto.MethodSign, &pairingproto.SignParams{CredentialID: unknown, DataHash: []byte("d")}, pairingproto.ErrorCodeKeyNotFound},
		"load unknown":      {pairingproto.MethodLoadKey, &pairingproto.LoadKeyParams{CredentialID: unknown, Algorithm: pairingproto.COSEAlgES256}, pairingproto.ErrorCodeKeyNotFound},
		"delete unknown":    {pairingproto.MethodDeleteKey, &pairingproto.DeleteKeyParams{CredentialID: unknown}, pairingproto.ErrorCodeKeyNotFound},
		"sign empty ID":     {pairingproto.MethodSign, &pairingproto.SignParams{DataHash: []byte("d")}, pairingproto.ErrorCodeInvalidParams},
		"generate existing": {pairingproto.MethodGenerateKey, &pairingproto.GenerateKeyParams{CredentialID: known, Algorithm: pairingproto.COSEAlgES256}, pairingproto.ErrorCodeKeyExists},
		"generate RS256":    {pairingproto.MethodGenerateKey, &pairingproto.GenerateKeyParams{CredentialID: []byte("rsa"), Algorithm: -257}, pairingproto.ErrorCodeUnsupportedAlg},
		"load wrong alg":    {pairingproto.MethodLoadKey, &pairingproto.LoadKeyParams{CredentialID: known, Algorithm: -8}, pairingproto.ErrorCodeUnsupportedAlg},
	}
	for name, tt := range refusals {
		resp := link.call(t, tt.method, tt.params)
		require.NotNil(t, resp.Error, name)
		require.Equal(t, tt.code, resp.Error.Code, name)
		require.Empty(t, resp.Result, name)
	}

	// The session still serves, and the known credential still signs.
	data := []byte("after the refusals")
	require.True(t, relyingPartyVerify(t, coseKey, data, link.sign(t, known, data)))

	// A deleted credential is unknown from then on, and stays deleted after a
	// restart.
	deleted := result[pairingproto.DeleteKeyResult](t, link.call(t, pairingproto.MethodDeleteKey,
		&pairingproto.DeleteKeyParams{CredentialID: known}))
	require.True(t, deleted.Deleted)
	resp := link.call(t, pairingproto.MethodSign, &pairingproto.SignParams{CredentialID: known, DataHash: data})
	require.NotNil(t, resp.Error)
	require.Equal(t, pairingproto.ErrorCodeKeyNotFound, resp.Error.Code)

	require.NoError(t, link.tr.Close())
	waitSessions(t, l, 1)
	require.NoError(t, l.Err())
	l.Stop()
	require.Zero(t, LoadPhone(t, phone.Dir()).CredentialCount())
}

// TestListener_ReportsABrokenSessionAndServesTheNext: a desktop that sends
// what the contract does not allow fails its session, and the phone takes the
// next connection.
func TestListener_ReportsABrokenSessionAndServesTheNext(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := newTestDAK(t)
	phone := NewStoredPhone(t, t.TempDir(), dak)
	l := phone.Listen(timed(t), t)
	desktop := newTestDesktop(t)

	link, err := desktop.connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	plaintext, err := pairingproto.EncodeRequest(pairingproto.NewRequest("local.somethingElse", map[string]string{}))
	require.NoError(t, err)
	ciphertext, err := link.session.Encrypt(plaintext)
	require.NoError(t, err)
	require.NoError(t, link.tr.Send(timed(t), ciphertext))
	waitSessions(t, l, 1)
	require.ErrorContains(t, l.Err(), "unexpected method")

	link, err = desktop.connect(t, l.Addr(), nil, nil)
	require.NoError(t, err)
	link.pair(t, dak)
}

// TestListener_StopsWithItsContext: ending the context closes the listener
// and the connection in progress.
func TestListener_StopsWithItsContext(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	phone := NewPhone(t, newTestDAK(t))
	l := phone.Listen(ctx, t)

	held, err := net.Dial("tcp", l.Addr())
	require.NoError(t, err)
	defer held.Close()

	cancel()
	select {
	case <-l.done:
	case <-time.After(10 * time.Second):
		t.Fatal("listener did not stop with its context")
	}
	require.NoError(t, l.Err())
	_, err = net.DialTimeout("tcp", l.Addr(), time.Second)
	require.Error(t, err)
}

// gatedListener is a listener whose Accept returns what the test gives it, and
// whose Close does not finish until the test lets it.
type gatedListener struct {
	net.Listener

	accept  func() (net.Conn, error)
	release chan struct{}
	closed  atomic.Bool
}

func (g *gatedListener) Accept() (net.Conn, error) { return g.accept() }

func (g *gatedListener) Close() error {
	<-g.release
	g.closed.Store(true)
	return nil
}

// The accept loop reports that it stopped only after its socket is closed,
// whichever way it leaves. Close is held back here, so a loop that does not
// wait for it reports first, every time.
func TestListener_ClosesItsSocketBeforeItReportsStopped(t *testing.T) {
	tests := []struct {
		name   string
		cancel bool
		accept func(ctx context.Context, conn net.Conn) (net.Conn, error)
	}{
		{
			name:   "a connection accepted after the cancel",
			cancel: true,
			accept: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
				<-ctx.Done()
				return conn, nil
			},
		},
		{
			name:   "an accept that fails while the socket is closing",
			cancel: true,
			accept: func(ctx context.Context, _ net.Conn) (net.Conn, error) {
				<-ctx.Done()
				return nil, net.ErrClosed
			},
		},
		{
			name: "an accept that fails with no cancel",
			accept: func(context.Context, net.Conn) (net.Conn, error) {
				return nil, io.ErrUnexpectedEOF
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				near, far := net.Pipe()
				defer near.Close()
				defer far.Close()

				ln := &gatedListener{
					accept:  func() (net.Conn, error) { return tt.accept(ctx, near) },
					release: make(chan struct{}),
				}
				l := &Listener{ln: ln, cancel: cancel, done: make(chan struct{})}
				go l.acceptLoop(ctx)
				if tt.cancel {
					cancel()
				}

				// Every goroutine has now gone as far as it can with Close held.
				synctest.Wait()
				select {
				case <-l.done:
					t.Error("the listener reported stopped with its socket open")
				default:
				}

				close(ln.release)
				<-l.done
				require.True(t, ln.closed.Load(), "the socket was never closed")
				l.Stop()
				require.NoError(t, l.Err())
				require.Zero(t, l.Sessions())
			})
		})
	}
}

// TestFrameConn_UsesTheDesktopFraming: what the listener writes is what
// pairing.TCPTransport reads, and an oversized frame is refused before it is
// written.
func TestFrameConn_UsesTheDesktopFraming(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &frameConn{conn: a}

	go func() { _ = c.Send(context.Background(), []byte{0xAA, 0xBB, 0xCC}) }()
	buf := make([]byte, 5)
	_, err := b.Read(buf)
	require.NoError(t, err)
	require.Equal(t, []byte{0x00, 0x03, 0xAA, 0xBB, 0xCC}, buf)

	require.ErrorContains(t, c.Send(context.Background(), make([]byte, pairing.MaxTCPMessageSize+1)), "exceeds")
}

func TestFrameConn_ReadsReplyAndReportsBrokenFrames(t *testing.T) {
	a, b := net.Pipe()
	c := &frameConn{conn: a}
	require.True(t, c.IsConnected())

	// The desktop answers one frame with one frame.
	go func() {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(b, buf)
		_, _ = b.Write([]byte{0x00, 0x02, 0x10, 0x20})
	}()
	reply, err := c.SendAndReceive(context.Background(), []byte{0x01})
	require.NoError(t, err)
	require.Equal(t, []byte{0x10, 0x20}, reply)

	// A frame cut short after its header is an error, not a short payload.
	go func() {
		_, _ = b.Write([]byte{0x00, 0x05, 0xAA})
		_ = b.Close()
	}()
	_, err = c.Receive(context.Background())
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	// Once closed, nothing goes out and nothing comes in.
	require.NoError(t, c.Close())
	require.Error(t, c.Send(context.Background(), []byte{0x01}))
	_, err = c.Receive(context.Background())
	require.Error(t, err)
	_, err = c.SendAndReceive(context.Background(), []byte{0x01})
	require.Error(t, err)
}

func TestFrameConn_TellsACutFrameFromACleanClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent []byte
		want error
	}{
		{"closed before a header", nil, io.EOF},
		{"closed inside the header", []byte{0x00}, io.ErrUnexpectedEOF},
		{"closed after the header", []byte{0x00, 0x05}, io.ErrUnexpectedEOF},
		{"closed inside the payload", []byte{0x00, 0x05, 0xAA}, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			near, far := tcpConnPair(t)
			c := &frameConn{conn: near}
			defer func() { require.NoError(t, c.Close()) }()
			// The peer is done before Receive starts, so nothing here
			// depends on the scheduler.
			_, err := far.Write(tc.sent)
			require.NoError(t, err)
			require.NoError(t, far.Close())

			payload, err := c.Receive(context.Background())
			require.Equal(t, tc.want, err)
			require.Nil(t, payload)
		})
	}
}

// tcpConnPair returns the two ends of a loopback TCP connection. Unlike an end
// of net.Pipe, an end of it still takes a read deadline after its peer closed,
// and reads what the peer sent before the end of the stream.
func tcpConnPair(t *testing.T) (near, far net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, ln.Close()) }()
	far, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	near, err = ln.Accept()
	require.NoError(t, err)
	return near, far
}
