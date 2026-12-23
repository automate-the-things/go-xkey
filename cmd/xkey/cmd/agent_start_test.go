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

package cmd

import (
	"bytes"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/agent"
)

// TestRunAgentStart_InvalidListenAddressFailsValidation exercises the real
// config-validation guard before any listener is bound: an explicitly empty
// --listen fails cfg.Validate() immediately, so runAgentStart never claims
// run-state, opens an enrollment store, or binds a socket.
func TestRunAgentStart_InvalidListenAddressFailsValidation(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().String("listen", "", "")
	cmd.Flags().String("tls-cert", "", "")
	cmd.Flags().String("tls-key", "", "")
	cmd.Flags().String("tls-ca", "", "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", ""))

	err := runAgentStart(cmd, nil)
	require.ErrorIs(t, err, agent.ErrInvalidAddress)
}

// newAgentStartTestCmd builds a command carrying the agent start flags,
// listening on listen, with a server certificate, key and client CA.
func newAgentStartTestCmd(t *testing.T, listen string) *cobra.Command {
	t.Helper()

	cmd := newAgentStartTestCmdWithoutTLS(t, listen)
	certFile, keyFile, caFile := writeServerTLSFiles(t, newTestCA(t))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tls-cert", certFile))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tls-key", keyFile))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tls-ca", caFile))
	return cmd
}

// newAgentStartTestCmdWithoutTLS builds a command carrying the agent start
// flags, listening on listen, with no TLS flag set.
func newAgentStartTestCmdWithoutTLS(t *testing.T, listen string) *cobra.Command {
	t.Helper()

	cmd := &cobra.Command{}
	cmd.Flags().String("listen", "", "")
	cmd.Flags().String("tls-cert", "", "")
	cmd.Flags().String("tls-key", "", "")
	cmd.Flags().String("tls-ca", "", "")
	cmd.Flags().String("cert-profile", agent.CertProfileDefault, "")
	cmd.Flags().Int("cert-validity-days", 0, "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", listen))
	cmd.SetOut(&bytes.Buffer{})
	return cmd
}

// requireNoAgentServerRecord asserts a failed start left no run-state behind,
// so "agent status" does not report a server that never came up.
func requireNoAgentServerRecord(t *testing.T) {
	t.Helper()

	_, err := readAgentServerState()
	require.ErrorIs(t, err, ErrAgentServerNotRunning)
}

// TestRunAgentStart_RefusesWhileAnotherServerRuns proves a second start fails
// fast on the live run-state record and leaves that record in place.
func TestRunAgentStart_RefusesWhileAnotherServerRuns(t *testing.T) {
	withIsolatedAgentHome(t)
	useTestXKMSdEndpoint(t, "")

	executable := fakeAgentExecutable(t)
	running := seedAgentServerState(t, startFakeAgentServer(t, executable, false), executable)

	err := runAgentStart(newAgentStartTestCmd(t, "127.0.0.1:0"), nil)
	require.ErrorIs(t, err, ErrAgentServerAlreadyRunning)

	kept, err := readAgentServerState()
	require.NoError(t, err)
	assert.Equal(t, running.PID, kept.PID)
	assert.Equal(t, running.ListenAddr, kept.ListenAddr)
}

// TestRunAgentStart_FailsClosedWithoutACertificateAuthority proves the
// server never starts when no xkmsd authority is reachable, and releases the
// run-state it claimed.
func TestRunAgentStart_FailsClosedWithoutACertificateAuthority(t *testing.T) {
	withIsolatedAgentHome(t)

	t.Run("none configured", func(t *testing.T) {
		useTestXKMSdEndpoint(t, "")
		err := runAgentStart(newAgentStartTestCmd(t, "127.0.0.1:0"), nil)
		require.ErrorIs(t, err, ErrAgentCAUnavailable)
		require.ErrorIs(t, err, ErrXKMSdURLRequired)
		requireNoAgentServerRecord(t)
	})

	t.Run("unreachable", func(t *testing.T) {
		// Port 9 (discard) refuses connections.
		useTestXKMSdEndpoint(t, "http://127.0.0.1:9")
		err := runAgentStart(newAgentStartTestCmd(t, "127.0.0.1:0"), nil)
		require.ErrorIs(t, err, ErrAgentCAUnavailable)
		requireNoAgentServerRecord(t)
	})
}

// TestRunAgentStart_RefusesAnUnusableEnrollmentStore proves a store path that
// cannot be a directory stops the start before any CA or listener is used.
func TestRunAgentStart_RefusesAnUnusableEnrollmentStore(t *testing.T) {
	withIsolatedAgentHome(t)
	useTestXKMSdEndpoint(t, "")

	storeDir := mustAgentStoreDir(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(storeDir), 0o700))
	require.NoError(t, os.WriteFile(storeDir, []byte("not a directory"), 0o600))

	err := runAgentStart(newAgentStartTestCmd(t, "127.0.0.1:0"), nil)
	require.ErrorIs(t, err, ErrAgentStartFailed)
	requireNoAgentServerRecord(t)
}

// TestRunAgentStart_ReportsAnOccupiedListenAddress proves a bind failure
// surfaces as ErrAgentStartFailed once the CA is reachable, and the claimed
// run-state is released.
func TestRunAgentStart_ReportsAnOccupiedListenAddress(t *testing.T) {
	withIsolatedAgentHome(t)
	fake := newFakeXKMSd(t, newCATestFixture(t))
	useTestXKMSdEndpoint(t, fake.server.URL)

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, occupied.Close()) })

	err = runAgentStart(newAgentStartTestCmd(t, occupied.Addr().String()), nil)
	require.ErrorIs(t, err, ErrAgentStartFailed)
	requireNoAgentServerRecord(t)
}

// TestRunAgentStart_RefusesWithoutACertificateAndKey proves the server does
// not start without both a certificate and a key: the start fails with
// ErrAgentStartFailed and ErrTLSCertificateRequired, names the flags, and
// claims no run state.
func TestRunAgentStart_RefusesWithoutACertificateAndKey(t *testing.T) {
	withIsolatedAgentHome(t)
	useTestXKMSdEndpoint(t, "")
	withListenerConfig(t, "", "")
	certFile, keyFile, caFile := writeServerTLSFiles(t, newTestCA(t))

	for name, flags := range map[string]map[string]string{
		"no certificate or key": {"tls-ca": caFile},
		"certificate only":      {"tls-cert": certFile, "tls-ca": caFile},
		"key only":              {"tls-key": keyFile, "tls-ca": caFile},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := newAgentStartTestCmdWithoutTLS(t, "127.0.0.1:0")
			for flag, value := range flags {
				require.NoError(t, setFlagForTest(t, cmd.Flags(), flag, value))
			}
			err := runAgentStart(cmd, nil)
			require.ErrorIs(t, err, ErrAgentStartFailed)
			require.ErrorIs(t, err, agent.ErrTLSCertificateRequired)
			assert.Contains(t, err.Error(), "--tls-cert")
			assert.Contains(t, err.Error(), "--tls-key")
			requireNoAgentServerRecord(t)
		})
	}
}

// TestRunAgentStart_StartsWithTheTLSFilesFromConfiguration proves the
// agent.tls_* keys are enough to start the server when no flag is set, and
// that without a CA the output says client certificates are not checked.
func TestRunAgentStart_StartsWithTheTLSFilesFromConfiguration(t *testing.T) {
	// Registered before the server starts so SIGTERM can never kill the
	// test binary, whichever goroutine is scheduled first.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(guard) })

	withIsolatedAgentHome(t)
	fake := newFakeXKMSd(t, newCATestFixture(t))
	useTestXKMSdEndpoint(t, fake.server.URL)

	certFile, keyFile, _ := writeServerTLSFiles(t, newTestCA(t))
	withListenerConfig(t, "", "")
	loadedConfig.Agent.TLSCertFile = certFile
	loadedConfig.Agent.TLSKeyFile = keyFile

	cmd := newAgentStartTestCmdWithoutTLS(t, "127.0.0.1:0")
	out := &bytes.Buffer{}
	cmd.SetOut(out)

	done := make(chan error, 1)
	go func() { done <- runAgentStart(cmd, nil) }()

	deadline := time.Now().Add(daemonWaitBound(t))
	for {
		state, err := readAgentServerState()
		if err == nil && !strings.HasSuffix(state.ListenAddr, ":0") {
			assert.False(t, state.ClientCertsVerified)
			break
		}
		select {
		case err := <-done:
			t.Fatalf("agent server exited before it was listening: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		require.False(t, time.Now().After(deadline), "agent server never recorded its bound address")
	}

	require.NoError(t, c704cStopWithSIGTERM(t, done))
	requireNoAgentServerRecord(t)
	assert.Contains(t, out.String(), "TLS:    enabled (client certificates not checked)")
}
