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
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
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

// TestFido2Device_TouchCompletesPendingRequest sends a touch over the daemon's
// socket while a presence request waits, and proves the request completes.
func TestFido2Device_TouchCompletesPendingRequest(t *testing.T) {
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	device := &fido2Device{
		logger:        discardLogger(),
		socketHandler: presence.NewSocketHandler(notifier, discardLogger()),
		// A touch with a request pending must approve it, not type this:
		// with no password store, typing would answer with an error.
		defaultPassword: "default",
	}

	sockPath := filepath.Join(privateTempDir(t), "xkey-ipc.sock")
	srv, err := ipc.NewServer(sockPath, device, discardLogger())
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
		result, err := device.socketHandler.RequestUserPresence(ctx, &authenticator.UserPresenceRequest{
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
	require.False(t, device.socketHandler.HasPending())
}
