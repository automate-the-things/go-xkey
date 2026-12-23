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

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// testCertBundle generates a CA certificate and a signed server/client
// certificate pair, writing them to disk and returning the file paths.
type testCertBundle struct {
	CACertPath     string
	ServerCertPath string
	ServerKeyPath  string
	ClientCertPath string
	ClientKeyPath  string
	// ClientKey is the client certificate's private key, from which a
	// test derives the agent ID it enrolls.
	ClientKey *ecdsa.PrivateKey
}

func generateTestCerts(t *testing.T) *testCertBundle {
	t.Helper()
	dir := t.TempDir()

	// Generate CA key and certificate.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to create CA cert: %v", err)
	}

	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		t.Fatalf("failed to parse CA cert: %v", err)
	}

	// Write CA cert.
	caCertPath := filepath.Join(dir, "ca.pem")
	writePEM(t, caCertPath, "CERTIFICATE", caCertDER)

	// Generate server cert.
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate server key: %v", err)
	}

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		// server.Addr() returns an IP address, which a client dials and
		// verifies, so the certificate names the loopback addresses too.
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	serverCertDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to create server cert: %v", err)
	}

	serverCertPath := filepath.Join(dir, "server-cert.pem")
	serverKeyPath := filepath.Join(dir, "server-key.pem")
	writePEM(t, serverCertPath, "CERTIFICATE", serverCertDER)
	writeECKey(t, serverKeyPath, serverKey)

	// Generate client cert.
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate client key: %v", err)
	}

	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "test-agent"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	clientCertDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to create client cert: %v", err)
	}

	clientCertPath := filepath.Join(dir, "client-cert.pem")
	clientKeyPath := filepath.Join(dir, "client-key.pem")
	writePEM(t, clientCertPath, "CERTIFICATE", clientCertDER)
	writeECKey(t, clientKeyPath, clientKey)

	return &testCertBundle{
		CACertPath:     caCertPath,
		ServerCertPath: serverCertPath,
		ServerKeyPath:  serverKeyPath,
		ClientCertPath: clientCertPath,
		ClientKeyPath:  clientKeyPath,
		ClientKey:      clientKey,
	}
}

func writePEM(t *testing.T, path, blockType string, data []byte) {
	t.Helper()
	pemData := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: data})
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func writeECKey(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal key: %v", err)
	}
	writePEM(t, path, "EC PRIVATE KEY", keyDER)
}


// testTLSServerConfig returns a server Config on an ephemeral loopback
// port with the bundle's server certificate and key, and no CA file, so
// the server does not ask a client for a certificate.
func testTLSServerConfig(certs *testCertBundle) *Config {
	cfg := DefaultConfig()
	cfg.ListenAddress = "127.0.0.1:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	return cfg
}

// testTLSClientConfig returns a ClientConfig that dials addr with the
// bundle's client certificate and key and trusts the bundle's CA. It does
// not reconnect.
func testTLSClientConfig(certs *testCertBundle, addr string) *ClientConfig {
	cfg := DefaultClientConfig()
	cfg.MasterAddress = addr
	cfg.TLSCertFile = certs.ClientCertPath
	cfg.TLSKeyFile = certs.ClientKeyPath
	cfg.TLSCAFile = certs.CACertPath
	cfg.ReconnectBackoffMax = 0
	return cfg
}

// startTestTLSServer starts a server from testTLSServerConfig and stops it
// when the test ends.
func startTestTLSServer(t *testing.T, certs *testCertBundle) *Server {
	t.Helper()
	enrollment, _ := testEnrollmentService(t)
	server, err := NewServer(testTLSServerConfig(certs), enrollment, testLogger())
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	return server
}

func TestServer_BuildTLSConfig_WithCerts(t *testing.T) {
	certs := generateTestCerts(t)

	cfg := DefaultConfig()
	cfg.ListenAddress = "localhost:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath

	enrollment, _ := testEnrollmentService(t)
	server, _ := NewServer(cfg, enrollment, testLogger())

	tlsConfig, err := server.buildTLSConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsConfig == nil {
		t.Fatal("TLS config should not be nil")
	}
	if len(tlsConfig.Certificates) != 1 {
		t.Errorf("expected 1 certificate, got %d", len(tlsConfig.Certificates))
	}
}

func TestServer_BuildTLSConfig_WithCA(t *testing.T) {
	certs := generateTestCerts(t)

	cfg := DefaultConfig()
	cfg.ListenAddress = "localhost:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	cfg.TLSCAFile = certs.CACertPath

	enrollment, _ := testEnrollmentService(t)
	server, _ := NewServer(cfg, enrollment, testLogger())

	tlsConfig, err := server.buildTLSConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsConfig.ClientCAs == nil {
		t.Error("client CAs should be set when CA file is configured")
	}
}

func TestServer_BuildTLSConfig_InvalidCAFile(t *testing.T) {
	certs := generateTestCerts(t)

	cfg := DefaultConfig()
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	cfg.TLSCAFile = "/nonexistent/ca.pem"

	enrollment, _ := testEnrollmentService(t)
	server, _ := NewServer(cfg, enrollment, testLogger())

	_, err := server.buildTLSConfig()
	if err == nil {
		t.Fatal("expected error for invalid CA file")
	}
}

func TestServer_BuildTLSConfig_InvalidCAPEM(t *testing.T) {
	certs := generateTestCerts(t)

	// Write a file with invalid PEM content.
	badCAPath := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(badCAPath, []byte("not a certificate"), 0600); err != nil {
		t.Fatalf("failed to create bad CA file: %v", err)
	}

	cfg := DefaultConfig()
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	cfg.TLSCAFile = badCAPath

	enrollment, _ := testEnrollmentService(t)
	server, _ := NewServer(cfg, enrollment, testLogger())

	_, err := server.buildTLSConfig()
	if err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
}

func TestClient_BuildTLSConfig_WithCerts(t *testing.T) {
	certs := generateTestCerts(t)

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9443"
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath

	client, _ := NewClient(clientCfg, testLogger())

	tlsConfig, err := client.buildTLSConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsConfig == nil {
		t.Fatal("TLS config should not be nil")
	}
	if len(tlsConfig.Certificates) != 1 {
		t.Errorf("expected 1 certificate, got %d", len(tlsConfig.Certificates))
	}
}

func TestClient_BuildTLSConfig_WithCA(t *testing.T) {
	certs := generateTestCerts(t)

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9443"
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath
	clientCfg.TLSCAFile = certs.CACertPath

	client, _ := NewClient(clientCfg, testLogger())

	tlsConfig, err := client.buildTLSConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tlsConfig.RootCAs == nil {
		t.Error("root CAs should be set when CA file is configured")
	}
}

func TestClient_BuildTLSConfig_InvalidCAFile(t *testing.T) {
	certs := generateTestCerts(t)

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9443"
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath
	clientCfg.TLSCAFile = "/nonexistent/ca.pem"

	client, _ := NewClient(clientCfg, testLogger())

	_, err := client.buildTLSConfig()
	if err == nil {
		t.Fatal("expected error for invalid CA file")
	}
}

func TestClient_BuildTLSConfig_InvalidCAPEM(t *testing.T) {
	certs := generateTestCerts(t)

	badCAPath := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(badCAPath, []byte("not a certificate"), 0600); err != nil {
		t.Fatalf("failed to create bad CA file: %v", err)
	}

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9443"
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath
	clientCfg.TLSCAFile = badCAPath

	client, _ := NewClient(clientCfg, testLogger())

	_, err := client.buildTLSConfig()
	if err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
}

func TestClient_BuildDialOptions_WithTLS(t *testing.T) {
	certs := generateTestCerts(t)

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9443"
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath

	client, _ := NewClient(clientCfg, testLogger())

	opts, err := client.buildDialOptions()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(opts) == 0 {
		t.Error("should have at least one dial option")
	}
}

func TestServer_StartWithTLS(t *testing.T) {
	certs := generateTestCerts(t)

	cfg := DefaultConfig()
	cfg.ListenAddress = "localhost:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath

	enrollment, _ := testEnrollmentService(t)
	server, err := NewServer(cfg, enrollment, testLogger())
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	if err := server.Start(); err != nil {
		t.Fatalf("start with TLS failed: %v", err)
	}
	defer server.Stop()

	if !server.IsRunning() {
		t.Error("server should be running")
	}
}

func TestServer_StartWithMTLS(t *testing.T) {
	certs := generateTestCerts(t)

	cfg := DefaultConfig()
	cfg.ListenAddress = "localhost:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	cfg.TLSCAFile = certs.CACertPath

	enrollment, _ := testEnrollmentService(t)
	server, err := NewServer(cfg, enrollment, testLogger())
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	if err := server.Start(); err != nil {
		t.Fatalf("start with mTLS failed: %v", err)
	}
	defer server.Stop()

	if !server.IsRunning() {
		t.Error("server should be running")
	}
}


// startMTLSTestServer starts a server with the bundle's server certificate,
// key and CA, and enrolls the bundle's client certificate as an agent.
func startMTLSTestServer(t *testing.T, certs *testCertBundle) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.ListenAddress = "127.0.0.1:0"
	cfg.TLSCertFile = certs.ServerCertPath
	cfg.TLSKeyFile = certs.ServerKeyPath
	cfg.TLSCAFile = certs.CACertPath

	enrollment, store := testEnrollmentServiceWithStore(t)
	agentID, err := publicKeyFingerprint(certs.ClientKey.Public())
	if err != nil {
		t.Fatalf("fingerprint agent key: %v", err)
	}
	if err := store.SaveAgent(&AgentInfo{
		ID:                     agentID,
		CertificateFingerprint: agentID,
		CertificateSerial:      "3",
		Status:                 "active",
	}); err != nil {
		t.Fatalf("save agent: %v", err)
	}

	server, err := NewServer(cfg, enrollment, testLogger())
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("start with mTLS failed: %v", err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	return server
}

// invokeUnknown calls a method the server does not implement. A server
// that completed the handshake answers Unimplemented.
func invokeUnknown(t *testing.T, conn *grpc.ClientConn) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return conn.Invoke(ctx, "/xkey.test.Unknown/Method", &emptypb.Empty{}, &emptypb.Empty{})
}

func TestServer_MTLS_EnrolledAgentRPCIsAnswered(t *testing.T) {
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = server.Addr()
	clientCfg.TLSCertFile = certs.ClientCertPath
	clientCfg.TLSKeyFile = certs.ClientKeyPath
	clientCfg.TLSCAFile = certs.CACertPath
	clientCfg.ReconnectBackoffMax = 0

	client, err := NewClient(clientCfg, testLogger())
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer func() { _ = client.Disconnect() }()

	err = invokeUnknown(t, client.Connection())
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("expected the server to answer Unimplemented over mTLS, got %v", err)
	}
}

func TestServer_MTLS_ClientWithoutCertificateGetsNoAnswer(t *testing.T) {
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	caPEM, err := os.ReadFile(certs.CACertPath)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	conn, err := grpc.NewClient(server.Addr(), grpc.WithTransportCredentials(
		credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer func() { _ = conn.Close() }()

	err = invokeUnknown(t, conn)
	if err == nil || status.Code(err) == codes.Unimplemented {
		t.Fatalf("expected no answer for a client with no certificate, got %v", err)
	}
}

func TestServer_MTLS_ClientWithoutTLSGetsNoAnswer(t *testing.T) {
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	conn, err := grpc.NewClient(server.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer func() { _ = conn.Close() }()

	err = invokeUnknown(t, conn)
	if err == nil || status.Code(err) == codes.Unimplemented {
		t.Fatalf("expected no answer for a client without TLS, got %v", err)
	}
}


// freeLoopbackAddr returns a loopback address with a port nothing listens on.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

func TestServer_Start_RefusesWithoutCertificateAndKey(t *testing.T) {
	certs := generateTestCerts(t)
	cases := map[string]struct{ cert, key string }{
		"no certificate or key": {},
		"certificate only":      {cert: certs.ServerCertPath},
		"key only":              {key: certs.ServerKeyPath},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			addr := freeLoopbackAddr(t)
			cfg := DefaultConfig()
			cfg.ListenAddress = addr
			cfg.TLSCertFile = tc.cert
			cfg.TLSKeyFile = tc.key
			cfg.TLSCAFile = certs.CACertPath

			enrollment, _ := testEnrollmentService(t)
			server, err := NewServer(cfg, enrollment, testLogger())
			if err != nil {
				t.Fatalf("failed to create server: %v", err)
			}
			err = server.Start()
			if !errors.Is(err, ErrTLSCertificateRequired) {
				t.Fatalf("expected ErrTLSCertificateRequired, got %v", err)
			}
			if server.IsRunning() {
				t.Error("server should not be running")
			}
			if got := server.Addr(); got != "" {
				t.Errorf("server should have no address, got %q", got)
			}
			// The address is still free: the refused start bound nothing.
			l, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatalf("the refused start left %s bound: %v", addr, err)
			}
			_ = l.Close()
		})
	}
}

func TestClient_Connect_RefusesWithoutCertificateAndKey(t *testing.T) {
	certs := generateTestCerts(t)
	cases := map[string]struct{ cert, key string }{
		"no certificate or key": {},
		"certificate only":      {cert: certs.ClientCertPath},
		"key only":              {key: certs.ClientKeyPath},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			master, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = master.Close() }()
			accepted := make(chan struct{}, 1)
			go func() {
				conn, acceptErr := master.Accept()
				if acceptErr == nil {
					accepted <- struct{}{}
					_ = conn.Close()
				}
			}()

			clientCfg := DefaultClientConfig()
			clientCfg.MasterAddress = master.Addr().String()
			clientCfg.TLSCertFile = tc.cert
			clientCfg.TLSKeyFile = tc.key
			clientCfg.TLSCAFile = certs.CACertPath

			client, err := NewClient(clientCfg, testLogger())
			if err != nil {
				t.Fatalf("failed to create client: %v", err)
			}
			err = client.Connect(context.Background())
			if !errors.Is(err, ErrTLSCertificateRequired) {
				t.Fatalf("expected ErrTLSCertificateRequired, got %v", err)
			}
			if client.IsConnected() {
				t.Error("client should not be connected")
			}
			if client.Connection() != nil {
				t.Error("client should hold no connection")
			}
			select {
			case <-accepted:
				t.Fatal("the refused client opened a connection to the master")
			case <-time.After(300 * time.Millisecond):
			}
		})
	}
}
