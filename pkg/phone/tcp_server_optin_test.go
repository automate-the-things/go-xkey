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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/internal/tcpoptin"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
)

// tcpOptInForTest is an enabled opt-in whose audit event is discarded.
func tcpOptInForTest() *pairing.TCPOptIn {
	return tcpoptin.New("test", pairing.TCPOptInSourceFlag, pairing.TCPPolicyStateUnsealed, false, false,
		audit.NewWriterLogger(io.Discard))
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("audit sink unavailable") }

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
		TCPOptIn:       tcpOptInForTest(),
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

// Review finding (direct Go callers): the enable path the constructor itself
// runs writes exactly one audit event per enabled construction, through the
// production writer, with nothing the caller has to remember.
func TestNewTCPPairingServer_EnableWritesOneAuditEvent(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	var buf bytes.Buffer
	srv, err := NewTCPPairingServer(&TCPPairingConfig{
		TCPOptIn: tcpoptin.New("direct caller", pairing.TCPOptInSourceConfigKey, pairing.TCPPolicyStateUnsealed,
			false, false, audit.NewWriterLogger(&buf)),
		ListenAddr:     "127.0.0.1:0",
		RequestHandler: &mockRequestHandler{},
		Logger:         slog.New(slog.DiscardHandler),
		LiveAttest:     alwaysLiveAttestForTest,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop() })

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	require.Len(t, lines, 1, "one audit event per enable")
	var rec map[string]any
	require.NoError(t, json.Unmarshal(lines[0], &rec))
	require.Equal(t, string(audit.OpPhoneTCPTransportEnabled), rec["operation"])
	details := rec["details"].(map[string]any)
	require.Equal(t, "direct caller", details["command"])
	require.Equal(t, pairing.TCPOptInSourceConfigKey, details["source"])
}

// Review findings (direct Go callers): an opt-in without an audit logger,
// whose audit write fails, whose logger cannot confirm a write (round 2: a
// WARN-only SlogLogger drops the event and returns nil), that reports a
// locked denial, or that names an unrecognized source is refused before
// anything is bound.
func TestNewTCPPairingServer_UnauditableEnableRefused_NoListener(t *testing.T) {
	addr := freeLoopbackAddr(t)
	var filteredLogs bytes.Buffer
	filtered := audit.NewSlogLogger(slog.New(slog.NewJSONHandler(&filteredLogs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	type fields struct {
		source, state string
		locked        bool
		audit         audit.Logger
	}
	optIn := func(mutate func(*fields)) *pairing.TCPOptIn {
		f := &fields{source: pairing.TCPOptInSourceFlag, state: pairing.TCPPolicyStateUnsealed,
			audit: audit.NewWriterLogger(io.Discard)}
		mutate(f)
		return tcpoptin.New("direct caller", f.source, f.state, f.locked, false, f.audit)
	}
	cases := map[string]struct {
		optIn  *pairing.TCPOptIn
		reason pairing.TCPRefusalReason
	}{
		"no audit logger":           {optIn(func(f *fields) { f.audit = nil }), pairing.TCPAuditFailed},
		"audit write failed":        {optIn(func(f *fields) { f.audit = audit.NewWriterLogger(failingWriter{}) }), pairing.TCPAuditFailed},
		"filtered audit logger":     {optIn(func(f *fields) { f.audit = filtered }), pairing.TCPAuditFailed},
		"unrecognized source":       {optIn(func(f *fields) { f.source = "anything" }), pairing.TCPOptInInvalid},
		"locked denial":             {optIn(func(f *fields) { f.state = pairing.TCPPolicyStateSealedVerified; f.locked = true }), pairing.TCPPolicyLocked},
		"unrecognized policy state": {optIn(func(f *fields) { f.state = "" }), pairing.TCPOptInInvalid},
		// Round 4 finding: a value the resolver did not issue is refused.
		"zero value": {&pairing.TCPOptIn{}, pairing.TCPOptInInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv, err := NewTCPPairingServer(&TCPPairingConfig{
				TCPOptIn:       c.optIn,
				ListenAddr:     addr,
				RequestHandler: &mockRequestHandler{},
				Logger:         slog.New(slog.DiscardHandler),
				LiveAttest:     alwaysLiveAttestForTest,
			})
			require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			require.Nil(t, srv)
			var typed *pairing.TCPTransportDisabledError
			require.True(t, errors.As(err, &typed))
			require.Equal(t, c.reason, typed.Reason)

			l, listenErr := net.Listen("tcp", addr)
			require.NoError(t, listenErr, "a refused server must not bind")
			require.NoError(t, l.Close())
		})
	}
}
