// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package cmd

import (
	"context"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// stalledKeys stands for a server that never answers: Signer blocks until
// the request context ends.
type stalledKeys struct {
	sshsdk.KeysClient
}

func (stalledKeys) Signer(ctx context.Context, _ sshsdk.GetKeyRequest) (gossh.Signer, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A remote console whose key request never answers returns within the
// command bound and releases the pin store (Codex round 4 on #2360).
func TestSSHConsole_StalledRemoteKeyIsBounded(t *testing.T) {
	savedClient, savedBound := sshConnectClient, sshConsoleRemoteTimeout
	t.Cleanup(func() { sshConnectClient, sshConsoleRemoteTimeout = savedClient, savedBound })
	sshConsoleRemoteTimeout = 200 * time.Millisecond

	released := make(chan struct{})
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		return pinOwnerClient{keys: stalledKeys{}}, nil, sshConnectRelease{hostKeys: func() { close(released) }}, nil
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
	case <-time.After(10 * time.Second):
		t.Fatal("the console did not return within the bound")
	}
	select {
	case <-released:
	default:
		t.Fatal("the pin store was not released")
	}
}
