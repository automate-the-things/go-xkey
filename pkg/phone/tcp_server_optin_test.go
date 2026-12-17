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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
)

// freeLoopbackAddr returns a loopback address nothing is listening on.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

// SPEC row phone-tcp-opt-in: every exported TCP constructor refuses without
// the opt-in (this package's half; pairing.NewTCPTransport has its own), and
// a refused server binds nothing.
func TestNewTCPPairingServer_EveryConfigRefusesWithoutOptIn_NoListener(t *testing.T) {
	addr := freeLoopbackAddr(t)
	cases := map[string]*TCPPairingConfig{
		"nil config":  nil,
		"zero config": {},
		"full config": {
			ListenAddr:     addr,
			RequestHandler: &mockRequestHandler{},
			Logger:         slog.New(slog.DiscardHandler),
			LiveAttest:     alwaysLiveAttestForTest,
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			srv, err := NewTCPPairingServer(cfg)
			require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			var typed *pairing.TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			require.Nil(t, srv)

			// Nothing bound: the configured address is still free.
			l, listenErr := net.Listen("tcp", addr)
			require.NoError(t, listenErr, "a refused server must not bind")
			require.NoError(t, l.Close())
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
	require.NoError(t, srv.Stop())
}
