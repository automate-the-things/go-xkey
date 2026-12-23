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

//go:build linux

package gui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// touchTestLimit bounds each wait. The pending request itself is given a much
// longer timeout, so it can only complete within the limit if a touch did it.
const touchTestLimit = 10 * time.Second

// promptNotifier signals each touch prompt. The handler raises the prompt
// after the request is pending, so a receive means a touch can approve it.
type promptNotifier struct {
	prompts chan struct{}
}

func (n *promptNotifier) NotifyTouchRequired(*notify.TouchRequest) error {
	n.prompts <- struct{}{}
	return nil
}

func (n *promptNotifier) Close() error { return nil }

// maxTestSocketPathLen keeps test socket paths within AF_UNIX's sun_path:
// 108 bytes on Linux and 104 on macOS, each including the trailing NUL.
const maxTestSocketPathLen = 103

// privateSocketPath returns a socket path in a fresh directory with mode 0700.
// The directory is under TMPDIR unless that makes the path too long to bind.
func privateSocketPath(t *testing.T) string {
	t.Helper()
	const name = "xkey-ipc.sock"
	path := filepath.Join(t.TempDir(), name)
	if len(path) > maxTestSocketPathLen {
		short, err := os.MkdirTemp("/tmp", "xk-")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(short) })
		path = filepath.Join(short, name)
	}
	require.NoError(t, os.Chmod(filepath.Dir(path), 0o700))
	return path
}

// TestGUIIPCHandler_TouchCompletesPendingRequest sends a touch over the app's
// socket while the shared authenticator waits for user presence, and proves
// the waiting request completes.
func TestGUIIPCHandler_TouchCompletesPendingRequest(t *testing.T) {
	config := authenticator.DefaultConfig()
	config.Storage = authenticator.NewMemoryStorage()
	config.UserPresenceHandler = authenticator.NewAutoGrantHandler()
	auth, err := authenticator.NewAuthenticator(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	app := newLifecycleApp(t)
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	app.fido2DeviceService.SetAuthenticator(auth)
	app.fido2DeviceService.AttachPresenceHandler(notifier)

	sockPath := privateSocketPath(t)
	srv, err := ipc.NewServer(sockPath, &guiIPCHandler{app: app}, app.log)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = srv.Close() })

	type outcome struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := auth.UserPresenceHandler().RequestUserPresence(ctx, &authenticator.UserPresenceRequest{
			Operation: "register",
			RPID:      "example.com",
			Timeout:   time.Hour,
		})
		done <- outcome{result, err}
	}()

	select {
	case <-notifier.prompts:
	case <-time.After(touchTestLimit):
		t.Fatal("the presence request raised no touch prompt")
	}

	client := ipc.NewClient(sockPath)
	t.Cleanup(func() { _ = client.Close() })
	resp, err := client.Touch()
	require.NoError(t, err)
	require.Equal(t, ipc.StatusOK, resp.Status)
	require.Equal(t, ipc.ActionApprovedUP, resp.Action)

	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.True(t, got.result.Approved)
	case <-time.After(touchTestLimit):
		t.Fatal("the touch was answered as approved but the waiting request did not complete")
	}
	require.False(t, app.fido2DeviceService.HasPendingTouch())
}
