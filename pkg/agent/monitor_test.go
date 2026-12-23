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
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// waitUntil polls cond until it reports true, failing the test if timeout
// elapses first. Used in place of a fixed sleep for state this package
// exposes no channel or callback to observe directly (e.g. gRPC's own
// internal connectivity state machine, driven by real timers with no clock
// seam).
func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestClient_MonitorConnection_ContextCancel tests that the monitor exits
// when the context is cancelled immediately.
func TestClient_MonitorConnection_ContextCancel(t *testing.T) {
	certs := generateTestCerts(t)
	server := startTestTLSServer(t, certs)

	clientCfg := testTLSClientConfig(certs, server.Addr())
	clientCfg.ReconnectBackoffMax = 5 * time.Second

	client, _ := NewClient(clientCfg, testLogger())
	ctx, cancel := context.WithCancel(context.Background())

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect failed: %v", err)
	}

	// Cancel immediately to trigger the context.Done path. No wait is
	// needed beforehand: monitorConnection's conn field is now an atomic
	// pointer (#968), so Disconnect below is safe to call regardless of
	// where the monitor goroutine's loop currently is.
	cancel()

	client.Disconnect()
}

// TestClient_MonitorConnection_DisconnectDuringMonitor tests that the
// monitor exits when Disconnect is called while monitoring.
func TestClient_MonitorConnection_DisconnectDuringMonitor(t *testing.T) {
	certs := generateTestCerts(t)
	server := startTestTLSServer(t, certs)

	clientCfg := testTLSClientConfig(certs, server.Addr())
	clientCfg.ReconnectBackoffMax = 5 * time.Second

	client, _ := NewClient(clientCfg, testLogger())
	ctx := context.Background()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect failed: %v", err)
	}

	// Disconnect while monitor is running. The monitor should exit via the
	// done channel. No wait is needed beforehand or after: the conn field
	// is an atomic pointer (#968), so Disconnect racing the monitor
	// goroutine's loop is safe, and there is no assertion here that depends
	// on the goroutine having exited yet.
	client.Disconnect()
}

// TestClient_MonitorConnection_ServerRestart tests reconnection when the
// server restarts.
func TestClient_MonitorConnection_ServerRestart(t *testing.T) {
	certs := generateTestCerts(t)
	server := startTestTLSServer(t, certs)

	addr := server.Addr()

	clientCfg := testTLSClientConfig(certs, addr)
	clientCfg.ReconnectBackoffMax = 2 * time.Second

	client, _ := NewClient(clientCfg, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	waitUntil(t, 5*time.Second, client.IsConnected, "client never reached the initial connected state")

	// Stop server to trigger failure state. grpc.NewClient dials lazily and
	// this test never issues an RPC, so nothing observable (IsConnected
	// included: it treats Idle as connected) proves the client has noticed
	// the server is gone without a keepalive configured -- there is no real
	// signal available here, only the monitor's own poll cycle against
	// gRPC's internal connectivity state, which is real time with no clock
	// seam.
	server.Stop()
	time.Sleep(500 * time.Millisecond)

	// Restart server on the same address.
	serverCfg2 := testTLSServerConfig(certs)
	serverCfg2.ListenAddress = addr
	enrollment2, _ := testEnrollmentService(t)
	server2, err := NewServer(serverCfg2, enrollment2, testLogger())
	if err != nil {
		t.Fatalf("failed to create the second server: %v", err)
	}
	if err := server2.Start(); err != nil {
		t.Fatalf("failed to start the second server: %v", err)
	}
	defer server2.Stop()

	// Give time for reconnection, for the same reason as above.
	time.Sleep(2 * time.Second)

	cancel()
	client.Disconnect()
}

// TestSSHProxy_HandleConnection_WithMasterSocket tests the SSH proxy
// connecting to a real master socket.
func TestSSHProxy_HandleConnection_WithMasterSocket(t *testing.T) {
	// Create a mock "master" TLS server that echoes data.
	certs := generateTestCerts(t)
	serverCert, err := tls.LoadX509KeyPair(certs.ServerCertPath, certs.ServerKeyPath)
	if err != nil {
		t.Fatalf("failed to load server certificate: %v", err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	masterAddr := listener.Addr().String()

	// Echo data back on every connection: the gRPC client may dial this
	// listener too, and take the first connection.
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(buf[:n])
			}(conn)
		}
	}()

	// Create client pointing to the master TLS server.
	client, err := NewClient(testTLSClientConfig(certs, masterAddr), testLogger())
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer client.Disconnect()

	// HandleConnection below refuses to proxy until IsConnected() is true
	// (see ssh_proxy.go), so wait for the real signal rather than a fixed
	// sleep.
	waitUntil(t, 5*time.Second, client.IsConnected, "client never reached the connected state")

	// Create SSH proxy.
	socketPath := filepath.Join(t.TempDir(), "ssh-agent.sock")
	proxy, _ := NewSSHProxy(socketPath, client, testLogger())
	if err := proxy.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer proxy.Stop()

	// Connect to the proxy and send data.
	conn, err := net.DialTimeout("unix", socketPath, 1*time.Second)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	testData := []byte("hello")
	_, err = conn.Write(testData)
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}

	// Read the echoed response.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Errorf("expected 'hello', got %q", string(buf[:n]))
	}
}

// TestSSHProxy_MultipleConnections tests that the SSH proxy handles
// multiple concurrent connections.
func TestSSHProxy_MultipleConnections(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "ssh-agent.sock")
	client := testSSHProxyClient(t)

	proxy, _ := NewSSHProxy(socketPath, client, testLogger())
	if err := proxy.Start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer proxy.Stop()

	// Open multiple connections to the proxy.
	var conns []net.Conn
	for i := 0; i < 5; i++ {
		conn, err := net.DialTimeout("unix", socketPath, 1*time.Second)
		if err != nil {
			t.Fatalf("dial %d failed: %v", i, err)
		}
		conns = append(conns, conn)
	}

	// Close all connections. No assertion follows, and proxy.Stop (deferred)
	// handles any still-draining connections on its own, so no wait is
	// needed here.
	for _, conn := range conns {
		conn.Close()
	}
}

// TestClient_IsConnected_NilConn tests IsConnected when conn is nil.
func TestClient_IsConnected_NilConn(t *testing.T) {
	clientCfg := DefaultClientConfig()
	clientCfg.MasterAddress = "localhost:9999"
	client, _ := NewClient(clientCfg, testLogger())

	// Set running to true but keep conn nil.
	client.running.Store(true)

	if client.IsConnected() {
		t.Error("should not be connected with nil conn")
	}

	// Reset so Disconnect doesn't panic.
	client.running.Store(false)
}

// TestCheckMaxAgents_StoreError tests checkMaxAgents when the store
// returns an error.
func TestCheckMaxAgents_StoreError(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAgents = 5
	cfg.EnrollmentMethods = []EnrollmentMethod{EnrollOneTimeCode}

	errorStore := &errorStore{}
	svc, err := NewEnrollmentService(cfg, &mockCAService{}, errorStore, testLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	code, err := svc.GenerateOneTimeCode(5 * time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, _, err = svc.EnrollWithCode(code.Code, testCSR(t))
	if err == nil {
		t.Fatal("expected error from store failure")
	}
}

// errorStore is a mock that returns errors from ListAgents.
type errorStore struct{}

func (s *errorStore) SaveAgent(agent *AgentInfo) error                { return nil }
func (s *errorStore) GetAgent(id string) (*AgentInfo, error)          { return nil, ErrAgentNotFound }
func (s *errorStore) ListAgents() ([]*AgentInfo, error)               { return nil, errors.New("store error") }
func (s *errorStore) DeleteAgent(id string) error                     { return nil }
func (s *errorStore) SaveCode(hash string, expiresAt time.Time) error { return nil }
func (s *errorStore) ConsumeCode(hash string) error                   { return ErrEnrollmentCodeInvalid }
func (s *errorStore) CleanExpiredCodes() (int, error)                 { return 0, nil }
func (s *errorStore) SavePending(p *PendingEnrollment) error          { return nil }
func (s *errorStore) GetPending(id string) (*PendingEnrollment, error) {
	return nil, ErrRequestNotFound
}
func (s *errorStore) ListPending() ([]*PendingEnrollment, error) { return nil, nil }
func (s *errorStore) DeletePending(id string) error              { return nil }
