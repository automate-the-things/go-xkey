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
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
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

// claimLogHook runs hook when the service logs an approval attempt, which is
// after it looked for a waiting request and before it approves one.
type claimLogHook struct {
	slog.Handler
	hook func()
}

func (h *claimLogHook) Enabled(context.Context, slog.Level) bool { return true }

func (h *claimLogHook) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "ApproveTouchRequest: attempting approval" {
		h.hook()
	}
	return nil
}

// TestGUIIPCHandler_HandleTouch_NoService answers a touch before the FIDO2
// device service exists.
func TestGUIIPCHandler_HandleTouch_NoService(t *testing.T) {
	resp, err := (&guiIPCHandler{app: &App{}}).HandleTouch()
	require.NoError(t, err)
	require.Equal(t, ipc.StatusOK, resp.Status)
	require.Equal(t, ipc.ActionNoPending, resp.Action)
}

// failingPresenceAudit fails every user presence record.
type failingPresenceAudit struct {
	audit.Logger
	err error
}

func (l *failingPresenceAudit) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return l.err
}

// TestGUIIPCHandler_HandleTouch_FailedAuditWrite answers the touch with the
// failure when the approval could not be recorded.
func TestGUIIPCHandler_HandleTouch_FailedAuditWrite(t *testing.T) {
	config := authenticator.DefaultConfig()
	config.Storage = authenticator.NewMemoryStorage()
	config.UserPresenceHandler = authenticator.NewAutoGrantHandler()
	auth, err := authenticator.NewAuthenticator(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	svc := services.NewFIDO2DeviceService(slog.New(slog.DiscardHandler))
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	svc.SetAuthenticator(auth)
	svc.AttachPresenceHandler(notifier)

	done := make(chan error, 1)
	go func() {
		_, err := auth.UserPresenceHandler().RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
			Operation: "register",
			RPID:      "example.com",
			Timeout:   time.Hour,
		})
		done <- err
	}()
	select {
	case <-notifier.prompts:
	case <-time.After(touchTestLimit):
		t.Fatal("the presence request raised no touch prompt")
	}

	errWrite := errors.New("audit store full")
	svc.SetAuditLogger(&failingPresenceAudit{err: errWrite})
	resp, err := (&guiIPCHandler{app: &App{fido2DeviceService: svc}}).HandleTouch()
	require.ErrorIs(t, err, errWrite)
	require.Nil(t, resp)
	select {
	case err := <-done:
		require.ErrorIs(t, err, errWrite)
	case <-time.After(touchTestLimit):
		t.Fatal("the presence request did not complete")
	}
}

// TestGUIIPCHandler_HandleTouch_ClaimsOnce proves the touch answers for the one
// request it looked at, and leaves alone a request published after that look.
func TestGUIIPCHandler_HandleTouch_ClaimsOnce(t *testing.T) {
	for _, tt := range []struct {
		name         string
		waiting      bool // a request waits before the touch
		settledFirst bool // another responder denies it after the look
		laterRequest bool // another request is published after the look
		wantAction   string
	}{
		{name: "nothing waiting", wantAction: ipc.ActionNoPending},
		{name: "nothing waiting, request published after the look", laterRequest: true, wantAction: ipc.ActionNoPending},
		{name: "request approved", waiting: true, wantAction: ipc.ActionApprovedUP},
		{name: "settled first by another responder", waiting: true, settledFirst: true, wantAction: ipc.ActionNoPending},
		{name: "settled first and replaced", waiting: true, settledFirst: true, laterRequest: true, wantAction: ipc.ActionNoPending},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := authenticator.DefaultConfig()
			config.Storage = authenticator.NewMemoryStorage()
			config.UserPresenceHandler = authenticator.NewAutoGrantHandler()
			auth, err := authenticator.NewAuthenticator(config)
			require.NoError(t, err)
			t.Cleanup(func() { _ = auth.Close() })

			looks := 0
			afterLook := func() {}
			svc := services.NewFIDO2DeviceService(slog.New(&claimLogHook{
				Handler: slog.DiscardHandler,
				hook:    func() { looks++; afterLook() },
			}))
			notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
			svc.SetAuthenticator(auth)
			svc.AttachPresenceHandler(notifier)

			// request publishes a presence request and returns once it waits.
			request := func() <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := auth.UserPresenceHandler().RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
						Operation: "register",
						RPID:      "example.com",
						Timeout:   time.Hour,
					})
					done <- err
				}()
				select {
				case <-notifier.prompts:
				case <-time.After(touchTestLimit):
					t.Fatal("the presence request raised no touch prompt")
				}
				return done
			}
			result := func(done <-chan error) error {
				select {
				case err := <-done:
					return err
				case <-time.After(touchTestLimit):
					t.Fatal("the presence request did not complete")
					return nil
				}
			}

			var first, later <-chan error
			if tt.waiting {
				first = request()
			}
			afterLook = func() {
				if tt.settledFirst {
					require.True(t, svc.DenyTouchRequest())
				}
				if tt.laterRequest {
					later = request()
				}
			}

			resp, err := (&guiIPCHandler{app: &App{fido2DeviceService: svc}}).HandleTouch()
			require.NoError(t, err)
			require.Equal(t, ipc.StatusOK, resp.Status)
			require.Equal(t, tt.wantAction, resp.Action)
			require.Equal(t, 1, looks, "the touch must make exactly one claim")

			if tt.waiting {
				if tt.settledFirst {
					require.ErrorIs(t, result(first), authenticator.ErrUserPresenceDenied)
				} else {
					require.NoError(t, result(first))
				}
			}
			if tt.laterRequest {
				require.True(t, svc.HasPendingTouch(), "the later request must still wait")
				require.True(t, svc.DenyTouchRequest())
				require.ErrorIs(t, result(later), authenticator.ErrUserPresenceDenied)
			}
			require.False(t, svc.HasPendingTouch())
		})
	}
}
