package cmd

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
)

// stalledTLSListener accepts connections and never answers, so a TLS
// handshake against it blocks until the client gives up.
func stalledTLSListener(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	conns := make(chan net.Conn, 16)
	// The accept loop owns conns and closes it on exit, so a connection
	// accepted while the test ends is never sent on a closed channel.
	// Closing the listener ends the loop; the drain then runs to its close.
	t.Cleanup(func() {
		_ = ln.Close()
		for c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		defer close(conns)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			select {
			case conns <- c:
			default:
				_ = c.Close()
			}
		}
	}()
	return ln.Addr().String(), &accepted
}

// With a populated login store, the server-identity probe that picks the
// stored login runs under the console's setup context: a server that never
// completes the TLS handshake fails the console at the setup bound, not at
// the probe's own longer allowance.
func TestOpenSSHConsole_StalledLoginProbeEndsAtTheBound(t *testing.T) {
	stalledSetupReaches(t, "the server probe", func(t *testing.T, limit time.Duration) (bool, error) {
		withCLIHome(t)
		isolateXKMSdEndpoint(t)
		storeLogin(t, &tokenstore.TokenEntry{ServerURL: "https://x:1", ServerID: "id", Token: "t"})
		addr, accepted := stalledTLSListener(t)
		t.Setenv(envXKMSdURL, "https://"+addr)

		err := openConsoleWithin(t, sshConsoleTestCmd(), sshConsoleResolved{
			host: "server.example.test", port: 22, user: "bob", keyScope: "user", keyName: "laptop",
		}, limit)
		reached := accepted.Load() > 0
		if reached {
			require.ErrorIs(t, err, context.DeadlineExceeded)
		}
		return reached, err
	})
}
