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

package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

const tlsTestServer = "server.test"

// newTLSTestServerCert returns a self-signed server certificate for
// tlsTestServer, and its PEM form.
func newTLSTestServerCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: tlsTestServer},
		DNSNames:     []string{tlsTestServer},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// serveIPC serves the handler of f with a real IPC server and returns the
// path of its socket.
func (f *pivIPCFixture) serveIPC(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	socketPath := filepath.Join(dir, "xkey.sock")
	srv, err := ipc.NewServer(socketPath, ipcTestHandler{f.handler}, testLogger())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	go srv.Serve(ctx)
	return socketPath
}

// requestIPC sends payload to the IPC server at socketPath and returns the
// response as it comes over the socket.
func requestIPC(t *testing.T, socketPath string, payload *ipc.PKCS11Payload) *ipc.Response {
	t.Helper()
	conn, err := net.Dial("unix", socketPath)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
	require.NoError(t, json.NewEncoder(conn).Encode(&ipc.Message{Type: ipc.MessageTypePKCS11, PKCS11: payload}))
	var resp ipc.Response
	require.NoError(t, json.NewDecoder(conn).Decode(&resp))
	return &resp
}

// pivCertificatePayload requests the certificate in slot 9a without a backend.
func pivCertificatePayload() *ipc.PKCS11Payload {
	return &ipc.PKCS11Payload{
		Action:            ipc.ActionGetPIVCertificate,
		GetPIVCertificate: &transport.GetPIVCertificateRequest{Slot: "9a", Format: "pem"},
	}
}

// pivSignPayload requests a signature by the key in slot 9a without a backend.
func pivSignPayload() *ipc.PKCS11Payload {
	return &ipc.PKCS11Payload{
		Action: ipc.ActionSign,
		Sign:   &transport.SignRequest{KeyID: "piv-9a", Data: []byte("d"), Hash: "SHA-256"},
	}
}

// TestPKCS11IPC_PIVRefusals_ReachTheClient checks the message a client reads
// when a PIV request without a backend is refused: one fixed text for each
// reason, with no detail of the backend.
func TestPKCS11IPC_PIVRefusals_ReachTheClient(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*testing.T, *pivIPCFixture)
		// beforeSign runs between the two requests if it is not nil.
		beforeSign func(*pivIPCFixture)
		wantCert   error // nil if the certificate is given out
		wantSign   error
	}{
		"no backend chosen": {
			prepare:  func(_ *testing.T, f *pivIPCFixture) { f.piv.SetBackend("") },
			wantCert: ipc.ErrPIVNoBackend, wantSign: ipc.ErrPIVNoBackend,
		},
		"slot key not listed": {
			prepare: func(t *testing.T, f *pivIPCFixture) {
				f.listModuleTokensAs(t, "token", "token a")
				token := f.connectModuleTokenAs(t, "token", 0, "token a")
				token.fillSlot(t, "9a", "login", "")
				token.bySlot["9a"], token.hidden = "login", "login"
				f.piv.SetBackend("module-slot-0")
			},
			wantSign: ipc.ErrPIVKeyNotListed,
		},
		"another token connected": {
			prepare: func(t *testing.T, f *pivIPCFixture) {
				f.listModuleTokens(t, "token a", "token b")
				f.connectModuleToken(t, 1, "token b").fillSlot(t, "9a", "piv-9a", "9a")
				f.piv.SetBackend("module-slot-0")
			},
			wantCert: ipc.ErrPIVTokenNotChosen, wantSign: ipc.ErrPIVTokenNotChosen,
		},
		"another TPM in use": {
			prepare: func(t *testing.T, f *pivIPCFixture) {
				f.listTPMs(t, map[string]map[string]string{"tpm-b": {"device": "/fake/tpm-b"}})
				f.useTPM(t, "/fake/tpm-a").fillSlot(t, "9a", "piv-9a", "")
				f.piv.SetBackend("tpm-b")
			},
			wantCert: ipc.ErrPIVTPMNotChosen, wantSign: ipc.ErrPIVTPMNotChosen,
		},
		"app connected to a server": {
			prepare:  func(_ *testing.T, f *pivIPCFixture) { f.piv.SetClient(&mockPIVClient{}) },
			wantCert: ipc.ErrPIVSelectionOnServer, wantSign: ipc.ErrPIVSelectionOnServer,
		},
		"key changed after the certificate": {
			prepare:    func(t *testing.T, f *pivIPCFixture) { f.second.fillSlot(t, "9a", "piv-9a", "") },
			beforeSign: func(f *pivIPCFixture) { f.piv.SetBackend(secondPIVBackend) },
			wantSign:   ipc.ErrPIVKeyChanged,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.software.fillSlot(t, "9a", "piv-9a", "")
			tc.prepare(t, f)
			socketPath := f.serveIPC(t)

			for _, request := range []struct {
				payload *ipc.PKCS11Payload
				want    error
			}{
				{pivCertificatePayload(), tc.wantCert},
				{pivSignPayload(), tc.wantSign},
			} {
				if request.payload.Action == ipc.ActionSign && tc.beforeSign != nil {
					tc.beforeSign(f)
				}
				resp := requestIPC(t, socketPath, request.payload)
				if request.want == nil {
					assert.Empty(t, resp.Error, request.payload.Action)
					continue
				}
				assert.Equal(t, request.want.Error(), resp.Error, request.payload.Action)
				assert.Nil(t, resp.PKCS11, request.payload.Action)
			}
		})
	}
}

// pivSocketSigner is a crypto.Signer over the IPC socket for the ECDSA key in
// a PIV slot. It names the slot and no backend, as the xkey signer of go-xkms
// does. The JSON names are written out here and not taken from the types of
// the server, so a changed name on the server makes the handshake fail.
type pivSocketSigner struct {
	socketPath string
	slot       string
	cert       *x509.Certificate
}

// newPIVSocketSigner returns a signer for the certificate in slot.
func newPIVSocketSigner(socketPath, slot string) (*pivSocketSigner, error) {
	s := &pivSocketSigner{socketPath: socketPath, slot: slot}
	var result struct {
		PIVCert struct {
			Certificate []byte `json:"certificate"`
		} `json:"get_piv_certificate"`
	}
	err := s.request(map[string]any{
		"action":              "get_piv_certificate",
		"get_piv_certificate": map[string]any{"backend": "", "slot": slot, "format": "pem"},
	}, &result)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(result.PIVCert.Certificate)
	if block == nil {
		return nil, errors.New("the certificate is not PEM")
	}
	s.cert, err = x509.ParseCertificate(block.Bytes)
	return s, err
}

// Public returns the public key of the certificate in the slot.
func (s *pivSocketSigner) Public() crypto.PublicKey { return s.cert.PublicKey }

// Sign asks the server to sign digest with the key in the slot.
func (s *pivSocketSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var result struct {
		Sign struct {
			Signature []byte `json:"signature"`
		} `json:"sign"`
	}
	err := s.request(map[string]any{
		"action": "sign",
		"sign": map[string]any{
			"backend": "", "key_id": "piv-" + s.slot, "data": digest,
			"hash": opts.HashFunc().String(), "data_is_digest": true,
		},
	}, &result)
	return result.Sign.Signature, err
}

// request sends payload over a new connection and decodes the PKCS#11 part of
// the response into result. It runs in the goroutine of the TLS client, so it
// returns its errors and does not stop the test.
func (s *pivSocketSigner) request(payload map[string]any, result any) error {
	conn, err := net.Dial("unix", s.socketPath)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if err := json.NewEncoder(conn).Encode(map[string]any{"type": "pkcs11", "pkcs11": payload}); err != nil {
		return err
	}
	var resp struct {
		Status string          `json:"status"`
		Error  string          `json:"error"`
		PKCS11 json.RawMessage `json:"pkcs11"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return err
	}
	if resp.Status != "ok" {
		return errors.New("refused by the IPC server: " + resp.Error)
	}
	return json.Unmarshal(resp.PKCS11, result)
}

// TestPKCS11IPC_PIVSlotTLSHandshake authenticates a TLS 1.3 client with the
// key and certificate in slot 9a, through the socket and without a backend.
func TestPKCS11IPC_PIVSlotTLSHandshake(t *testing.T) {
	for _, tc := range []struct{ backend, keyID, statedSlot string }{
		{backend: "software", keyID: "piv-9a"},
		{backend: secondPIVBackend, keyID: "login", statedSlot: "9a"},
	} {
		t.Run(tc.backend, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			stores := map[string]*slotKeyStore{"software": f.software, secondPIVBackend: f.second}
			var clientCert *x509.Certificate
			for name, store := range stores {
				if name == tc.backend {
					clientCert = store.fillSlot(t, "9a", tc.keyID, tc.statedSlot)
				} else {
					store.fillSlot(t, "9a", "piv-9a", "")
				}
			}
			f.piv.SetBackend(tc.backend)

			serverCert, serverPEM := newTLSTestServerCert(t)
			serverCAs := x509.NewCertPool()
			require.True(t, serverCAs.AppendCertsFromPEM(serverPEM))
			signer, err := newPIVSocketSigner(f.serveIPC(t), "9a")
			require.NoError(t, err)
			clientConfig := &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{signer.cert.Raw}, PrivateKey: signer, Leaf: signer.cert,
				}},
				RootCAs:    serverCAs,
				ServerName: tlsTestServer,
				MinVersion: tls.VersionTLS13,
			}
			clientCAs := x509.NewCertPool()
			clientCAs.AddCert(clientCert)

			clientConn, serverConn := net.Pipe()
			t.Cleanup(func() {
				_ = clientConn.Close()
				_ = serverConn.Close()
			})
			deadline := time.Now().Add(30 * time.Second)
			require.NoError(t, clientConn.SetDeadline(deadline))
			require.NoError(t, serverConn.SetDeadline(deadline))

			// Nobody reads the pipe after the handshake, so the server
			// must not send session tickets.
			server := tls.Server(serverConn, &tls.Config{
				Certificates:           []tls.Certificate{serverCert},
				ClientAuth:             tls.RequireAndVerifyClientCert,
				ClientCAs:              clientCAs,
				MinVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
			})
			client := tls.Client(clientConn, clientConfig)
			clientErr := make(chan error, 1)
			go func() { clientErr <- client.Handshake() }()
			require.NoError(t, server.Handshake())
			require.NoError(t, <-clientErr)

			state := server.ConnectionState()
			assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
			require.Len(t, state.PeerCertificates, 1)
			assert.True(t, clientCert.Equal(state.PeerCertificates[0]))
			assert.NotEmpty(t, state.VerifiedChains)
		})
	}
}
