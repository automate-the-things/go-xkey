package cmd

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// TestOpenSSHConsole_RemoteConsoleReleasesThePinStore proves a server-backed
// console releases the local host-key pin store once it is open: a second
// command on the same xkey home can open the store while the first remote
// shell is still running. The Pebble engine refuses a second open of a store
// its own process still holds, so the reopen fails while the console keeps it.
func TestOpenSSHConsole_RemoteConsoleReleasesThePinStore(t *testing.T) {
	owners := withServerBackedConnect(t)
	savedConfig := loadedConfig
	t.Cleanup(func() { loadedConfig = savedConfig })
	cfg := xkeyconfig.DefaultConfig()
	cfg.State.StorageEngine = "pebble"
	loadedConfig = cfg
	clientKey := standInSignerKey(t, owners)
	h := startConsoleTestServer(t, clientKey)
	pinConsoleHost(t, "local", h.hostKey)

	cmd := sshConsoleTestCmd()
	require.NoError(t, cmd.Flags().Set("key", "bob-key"))
	require.NoError(t, cmd.Flags().Set("port", strconv.Itoa(h.port)))
	r := mustResolveSSHConsole(t, cmd, "u@127.0.0.1")
	cons, err := openSSHConsole(cmd, r, sshsdk.ConsoleConfig{Term: "xterm", Rows: 24, Cols: 80})
	require.NoError(t, err)
	defer func() { _ = cons.Close() }()

	// Open and close the pin store the way every other xkey command does,
	// while the console above is still open.
	reopened := make(chan error, 1)
	go func() {
		_, closeHostKeys, err := xkeyHostKeyStore(nil)
		if err == nil {
			closeHostKeys()
		}
		reopened <- err
	}()
	select {
	case err := <-reopened:
		require.NoError(t, err, "the pin store must reopen while a remote console is open")
	case <-time.After(10 * time.Second):
		t.Fatal("opening the pin store blocked while a remote console is open")
	}

	require.NoError(t, cons.Close())
}

// TestOpenSSHConsole_StalledCleanupKeepsTheSetupBound proves a console whose
// server connection and health check succeeded, but whose key lookup then
// timed out, returns within the setup bound even when the server's session
// DELETE stalls: the client release is bounded by the setup context, not
// left to run on its own timeout.
func TestOpenSSHConsole_StalledCleanupKeepsTheSetupBound(t *testing.T) {
	savedClient, savedBound := sshConnectClient, sshConsoleRemoteTimeout
	t.Cleanup(func() { sshConnectClient, sshConsoleRemoteTimeout = savedClient, savedBound })
	const bound = 200 * time.Millisecond
	sshConsoleRemoteTimeout = bound

	unblock := make(chan struct{})
	closed := make(chan struct{})
	t.Cleanup(func() {
		close(unblock)
		<-closed
	})
	hostKeysReleased := make(chan struct{})
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		return pinOwnerClient{keys: stalledKeys{}}, nil, sshConnectRelease{
			hostKeys: func() { close(hostKeysReleased) },
			// A stalled session DELETE: the release blocks until the
			// test lets it go.
			client: func() {
				defer close(closed)
				<-unblock
			},
		}, nil
	}

	done := make(chan error, 1)
	go func() {
		_, err := openSSHConsole(&cobra.Command{}, sshConsoleResolved{
			host: "server.example.test", port: 22, user: "bob", keyScope: "user", keyName: "laptop",
		}, sshsdk.ConsoleConfig{})
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(bound + time.Second):
		t.Fatalf("the console setup did not return within the %v setup bound; the stalled cleanup outlived it", bound)
	}
	select {
	case <-hostKeysReleased:
	default:
		t.Fatal("the pin store was not released")
	}
}
