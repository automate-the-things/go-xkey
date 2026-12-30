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
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

func sshConsoleTestCmd() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().String("key", "", "")
	cmd.Flags().String("key-scope", "user", "")
	cmd.Flags().String("key-owner", "", "")
	cmd.Flags().Int("port", 0, "")
	cmd.Flags().String("user", "", "")
	cmd.Flags().Bool("local", false, "")
	cmd.Flags().String("identity", "", "")
	addBarrierPasswordFlags(cmd)
	return cmd
}

// mustResolveSSHConsole resolves target for a console that must resolve.
func mustResolveSSHConsole(t *testing.T, cmd *cobra.Command, target string) sshConsoleResolved {
	t.Helper()
	r, err := resolveSSHConsole(cmd, target)
	if err != nil {
		t.Fatalf("resolveSSHConsole(%q): %v", target, err)
	}
	return r
}

func TestRunSSHConsole_EmptyTarget(t *testing.T) {
	err := runSSHConsole(sshConsoleTestCmd(), []string{"   "})
	require.ErrorIs(t, err, ErrSSHConnectTarget)
}

// TestSSHConsoleLocal_ReleasesStore proves a console on the caller's own keys
// releases the host-key pin store while its session is still open, and that a
// target which never answers fails the console within the setup bound.
func TestSSHConsoleLocal_ReleasesStore(t *testing.T) {
	localSigner := func(t *testing.T) gossh.Signer {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		signer, err := gossh.NewSignerFromKey(key)
		require.NoError(t, err)
		return signer
	}
	within := func(t *testing.T, what string, run func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- run() }()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not return", what)
			return nil
		}
	}

	t.Run("store reopens while the session is open", func(t *testing.T) {
		withCLIHome(t)
		savedConfig := loadedConfig
		t.Cleanup(func() { loadedConfig = savedConfig })
		// The Pebble engine refuses a second open of a store that is held.
		cfg := xkeyconfig.DefaultConfig()
		cfg.State.StorageEngine = "pebble"
		loadedConfig = cfg
		signer := localSigner(t)
		h := startConsoleTestServer(t, signer.PublicKey())
		pinConsoleHost(t, "local", h.hostKey)

		cons, err := openLocalSSHConsole(sshConsoleTestCmd(), sshConsoleResolved{
			host: "127.0.0.1", port: h.port, user: "u", keyScope: "user", keyOwner: "local", local: true,
		}, []gossh.Signer{signer}, sshsdk.ConsoleConfig{Term: "xterm", Rows: 24, Cols: 80})
		require.NoError(t, err)
		defer func() { _ = cons.Close() }()

		require.NoError(t, within(t, "opening the pin store", func() error {
			_, closeHostKeys, err := xkeyHostKeyStore(nil)
			if err == nil {
				closeHostKeys()
			}
			return err
		}), "the pin store must reopen while a local console is open")
		require.NoError(t, cons.Close(), "the session must still be open")
	})

	t.Run("a blocked dial ends at the bound", func(t *testing.T) {
		withCLIHome(t)
		boundConsoleSetup(t)
		// The listener completes the TCP connection and never sends an SSH
		// version line, so the handshake blocks.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		err = within(t, "a blocked dial", func() error {
			_, err := openLocalSSHConsole(sshConsoleTestCmd(), sshConsoleResolved{
				host: "127.0.0.1", port: ln.Addr().(*net.TCPAddr).Port, user: "u", keyScope: "user", keyOwner: "local", local: true,
			}, []gossh.Signer{localSigner(t)}, sshsdk.ConsoleConfig{})
			return err
		})
		// The bound shows as the context's deadline or, when the handshake
		// read notices first, as the connection's.
		var timeout net.Error
		require.ErrorAs(t, err, &timeout)
		require.True(t, timeout.Timeout(), "not a timeout: %v", err)
	})

	t.Run("a store that cannot open is reported", func(t *testing.T) {
		withCLIHome(t)
		savedConfig := loadedConfig
		t.Cleanup(func() { loadedConfig = savedConfig })
		cfg := xkeyconfig.DefaultConfig()
		cfg.State.StorageEngine = "no-such-engine"
		loadedConfig = cfg
		_, err := openLocalSSHConsole(sshConsoleTestCmd(), sshConsoleResolved{}, []gossh.Signer{localSigner(t)}, sshsdk.ConsoleConfig{})
		require.Error(t, err)
	})
}

// fakeConsole is a minimal, in-memory sshsdk.ConsoleSession: Read reports
// EOF immediately, and every other method is a no-op success. It lets
// runConsoleSession's stdin/stdout pump and cleanup logic run to completion
// without any real network or PTY. CloseWrite fires from the background
// stdin-copy goroutine runConsoleSession starts, so it is signalled through
// a channel rather than a plain field: the test waits on that channel
// (a real signal) instead of racing a shared counter or sleeping.
type fakeConsole struct {
	closed       atomic.Bool
	closeWriteCh chan struct{}
}

func newFakeConsole() *fakeConsole {
	return &fakeConsole{closeWriteCh: make(chan struct{}, 1)}
}

func (f *fakeConsole) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f *fakeConsole) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeConsole) Close() error                { f.closed.Store(true); return nil }
func (f *fakeConsole) Resize(rows, cols int) error { return nil }
func (f *fakeConsole) CloseWrite() error {
	select {
	case f.closeWriteCh <- struct{}{}:
	default:
	}
	return nil
}

// TestRunConsoleSession_EOFBothWays drives the whole bridge with an already
// exhausted local stdin and a console that reports EOF on its first Read: both
// io.Copy pumps return immediately, so this never blocks on a real terminal,
// process, or network connection.
func TestRunConsoleSession_EOFBothWays(t *testing.T) {
	pipeStdin(t, "")

	fd := int(os.Stdin.Fd())
	cons := newFakeConsole()

	err := runConsoleSession(cons, fd)
	require.NoError(t, err)
	require.True(t, cons.closed.Load(), "runConsoleSession must always close the session")

	// The stdin->console copy goroutine calls CloseWrite once it observes
	// EOF on the (already exhausted) stdin pipe; runConsoleSession itself
	// returns as soon as the console->stdout copy sees EOF, without waiting
	// on that goroutine, so this is a genuine async signal, not a race.
	select {
	case <-cons.closeWriteCh:
	case <-time.After(2 * time.Second):
		t.Fatal("an exhausted stdin must half-close the remote write side")
	}
}
