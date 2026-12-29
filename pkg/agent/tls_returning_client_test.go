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

package agent

import (
	"crypto/tls"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// countingSessionCache is a ClientSessionCache that counts the sessions
// it is given.
type countingSessionCache struct {
	tls.ClientSessionCache
	mu   sync.Mutex
	puts int
}

func newCountingSessionCache() *countingSessionCache {
	return &countingSessionCache{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
}

func (c *countingSessionCache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.mu.Lock()
		c.puts++
		c.mu.Unlock()
	}
	c.ClientSessionCache.Put(key, cs)
}

func (c *countingSessionCache) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.puts
}

// productClientTLSConfig returns the TLS config a product Client builds
// from the bundle's client certificate, key and CA, with ServerName set
// to the name in the server's certificate.
func productClientTLSConfig(t *testing.T, certs *testCertBundle, addr string) *tls.Config {
	t.Helper()
	client, err := NewClient(testTLSClientConfig(certs, addr), testLogger())
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	cfg, err := client.buildTLSConfig()
	if err != nil {
		t.Fatalf("client buildTLSConfig: %v", err)
	}
	cfg.ServerName = "localhost"
	return cfg
}

// dialAndRead completes a TLS handshake with addr and reads one byte. The
// gRPC server writes its SETTINGS frame first, and a TLS 1.3 client
// handles a session ticket only when it reads, so the read lets the
// client see any ticket the server sent.
func dialAndRead(t *testing.T, addr string, cfg *tls.Config) tls.ConnectionState {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read after the handshake: %v", err)
	}
	return conn.ConnectionState()
}

// TestServer_ReturningClientMakesFullHandshake shows that the agent server
// makes a full handshake for every connection: a client that keeps a
// session cache and connects twice is given no session, and neither
// connection resumes.
func TestServer_ReturningClientMakesFullHandshake(t *testing.T) {
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	cache := newCountingSessionCache()
	cfg := productClientTLSConfig(t, certs, server.Addr())
	cfg.NextProtos = []string{"h2"}
	cfg.ClientSessionCache = cache

	for i := range 2 {
		state := dialAndRead(t, server.Addr(), cfg)
		if state.Version != tls.VersionTLS13 {
			t.Errorf("connection %d: version %#x, want TLS 1.3", i+1, state.Version)
		}
		if state.DidResume {
			t.Errorf("connection %d resumed a session", i+1)
		}
	}
	if n := cache.count(); n != 0 {
		t.Errorf("the server gave the client %d session(s), want none", n)
	}

	// The control shows that this client would resume if the server let
	// it: the server's own config with tickets on gives the client a
	// session, and the second handshake resumes it.
	t.Run("control: tickets on, the client resumes", func(t *testing.T) {
		serverCfg, err := server.buildTLSConfig()
		if err != nil {
			t.Fatalf("server buildTLSConfig: %v", err)
		}
		serverCfg = serverCfg.Clone()
		serverCfg.SessionTicketsDisabled = false
		var (
			mu      sync.Mutex
			resumed []bool
		)
		verify := serverCfg.VerifyConnection
		serverCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			mu.Lock()
			resumed = append(resumed, cs.DidResume)
			mu.Unlock()
			return verify(cs)
		}

		controlCache := newCountingSessionCache()
		clientCfg := productClientTLSConfig(t, certs, server.Addr())
		clientCfg.ClientSessionCache = controlCache

		for i := range 2 {
			serverErr, clientErr := pipeHandshake(t, serverCfg, clientCfg)
			if serverErr != nil || clientErr != nil {
				t.Fatalf("handshake %d: server %v, client %v", i+1, serverErr, clientErr)
			}
		}
		if controlCache.count() == 0 {
			t.Error("the client received no session with tickets on")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(resumed) != 2 || resumed[0] || !resumed[1] {
			t.Errorf("DidResume per handshake = %v, want [false true]", resumed)
		}
	})
}

// TestClient_OffersNoResumptionOrEarlyData shows that the product client
// offers neither a session to resume (pre_shared_key, extension 41) nor
// early data (early_data, extension 42), even to a server that issues
// session tickets.
func TestClient_OffersNoResumptionOrEarlyData(t *testing.T) {
	const (
		extensionPreSharedKey = 41
		extensionEarlyData    = 42
	)
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	serverCfg, err := server.buildTLSConfig()
	if err != nil {
		t.Fatalf("server buildTLSConfig: %v", err)
	}
	serverCfg = serverCfg.Clone()
	serverCfg.SessionTicketsDisabled = false
	var (
		mu    sync.Mutex
		hello [][]uint16
	)
	serverCfg.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		hello = append(hello, slices.Clone(info.Extensions))
		mu.Unlock()
		return nil, nil
	}

	clientCfg := productClientTLSConfig(t, certs, server.Addr())
	for i := range 2 {
		serverErr, clientErr := pipeHandshake(t, serverCfg, clientCfg)
		if serverErr != nil || clientErr != nil {
			t.Fatalf("handshake %d: server %v, client %v", i+1, serverErr, clientErr)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(hello) != 2 {
		t.Fatalf("recorded %d ClientHellos, want 2", len(hello))
	}
	for i, exts := range hello {
		if slices.Contains(exts, extensionPreSharedKey) {
			t.Errorf("ClientHello %d offers a session to resume (pre_shared_key)", i+1)
		}
		if slices.Contains(exts, extensionEarlyData) {
			t.Errorf("ClientHello %d offers early data", i+1)
		}
	}
}
