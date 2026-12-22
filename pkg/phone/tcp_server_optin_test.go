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

package phone

import (
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
)

// freeLoopbackAddr returns a loopback address nothing is listening on.
// countListens replaces the server's listener creation point with one that
// counts its calls, restoring it on cleanup. Tests that use it do not run in
// parallel: listenTCP is package state.
func countListens(t *testing.T) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	previous := listenTCP
	listenTCP = func(network, address string) (net.Listener, error) {
		calls.Add(1)
		return previous(network, address)
	}
	t.Cleanup(func() { listenTCP = previous })
	return &calls
}

// SPEC row phone-tcp-opt-in: every exported TCP constructor refuses without
// the opt-in (this package's half; pairing.NewTCPTransport has its own), and
// a refused server binds nothing.
func TestNewTCPPairingServer_EveryConfigRefusesWithoutOptIn_NoListener(t *testing.T) {
	cases := map[string]*TCPPairingConfig{
		"nil config":  nil,
		"zero config": {},
		"full config": {
			ListenAddr:     "127.0.0.1:0",
			RequestHandler: &mockRequestHandler{},
			Logger:         slog.New(slog.DiscardHandler),
			LiveAttest:     alwaysLiveAttestForTest,
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			listens := countListens(t)
			srv, err := NewTCPPairingServer(cfg)
			require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			var typed *pairing.TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			require.Nil(t, srv)

			// Nothing bound, not even briefly: the listener creation point
			// was never reached.
			require.Zero(t, listens.Load(), "a refused server must not create a listener")
		})
	}
}

// A refused construction must leave a transferred key with the caller: it
// is refused before the server adopts anything.
func TestNewTCPPairingServer_RefusalLeavesTheKeyWithTheCaller(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)

	cfg := &TCPPairingConfig{LocalStaticKey: key, OwnsStaticKey: true}
	srv, err := NewTCPPairingServer(cfg)
	require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
	require.Nil(t, srv)
	require.Same(t, key, cfg.LocalStaticKey, "a refused server must not consume the key")
	require.NoError(t, staticKeyAlive(key))
}

// SPEC row phone-tcp-opt-in: enabled, the server is built and binds.
func TestNewTCPPairingServer_EnabledByOptIn(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	listens := countListens(t)
	srv, err := NewTCPPairingServer(&TCPPairingConfig{
		TCPEnabled:     true,
		ListenAddr:     "127.0.0.1:0",
		RequestHandler: &mockRequestHandler{},
		Logger:         slog.New(slog.DiscardHandler),
		LiveAttest:     alwaysLiveAttestForTest,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	require.NotEmpty(t, srv.Addr())
	// The observation the refusal test relies on does see a bind.
	require.Equal(t, int32(1), listens.Load())
	require.NoError(t, srv.Stop())
}
