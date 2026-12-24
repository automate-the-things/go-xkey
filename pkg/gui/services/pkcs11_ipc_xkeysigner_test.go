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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/jeremyhahn/go-xkms/pkg/xkeysigner"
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

// TestPKCS11IPC_XkeysignerTLSHandshake authenticates a TLS 1.3 client with the
// key and certificate in slot 9a. xkeysigner names the slot and no backend.
func TestPKCS11IPC_XkeysignerTLSHandshake(t *testing.T) {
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
			clientConfig, err := xkeysigner.TLSClientConfig(&xkeysigner.TLSConfig{
				SignerConfig: &xkeysigner.SignerConfig{SocketPath: f.serveIPC(t), Slot: "9a"},
				CACertPEM:    serverPEM,
				ServerName:   tlsTestServer,
			})
			require.NoError(t, err)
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
