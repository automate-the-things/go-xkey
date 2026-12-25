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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/keyboard"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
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

// reportRecorder is a keyboard device that counts the reports typed into it.
type reportRecorder struct {
	reports int
}

func (r *reportRecorder) WriteInput([]byte) error { r.reports++; return nil }
func (r *reportRecorder) Close() error            { return nil }

// newTypingDevice returns a daemon device whose default password can really be
// typed, into the returned recorder.
func newTypingDevice(t *testing.T, notifier notify.Notifier) (*fido2Device, *reportRecorder) {
	t.Helper()
	store, err := openPasswordStore(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Add(&xkms.StaticPassword{Name: "default", Password: "x"}))

	typed := &reportRecorder{}
	return &fido2Device{
		logger:          discardLogger(),
		socketHandler:   presence.NewSocketHandler(notifier, discardLogger()),
		pwStore:         store,
		keyboard:        keyboard.NewWithDevice(typed, discardLogger()),
		defaultPassword: "default",
	}, typed
}

// requestPresence starts a presence request and returns once it is pending.
// The channel carries the error the waiting request ends with.
func requestPresence(t *testing.T, device *fido2Device, notifier *promptNotifier) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := device.socketHandler.RequestUserPresence(context.Background(), &authenticator.UserPresenceRequest{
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

func awaitPresence(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(touchTestLimit):
		t.Fatal("the presence request did not complete")
		return nil
	}
}

// TestFido2Device_TouchThatLostItsRequest lets another responder answer the
// request a touch saw before the touch claims it. The touch approves nothing,
// not even a request published since, and types nothing.
func TestFido2Device_TouchThatLostItsRequest(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer func(*presence.SocketHandler) bool
		want   error
		next   bool // a second request is waiting when the touch claims
	}{
		{name: "approved by another responder", answer: (*presence.SocketHandler).Approve},
		{name: "denied by another responder", answer: (*presence.SocketHandler).Deny,
			want: authenticator.ErrUserPresenceDenied},
		{name: "another request is waiting", answer: (*presence.SocketHandler).Deny,
			want: authenticator.ErrUserPresenceDenied, next: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
			device, typed := newTypingDevice(t, notifier)

			first := requestPresence(t, device, notifier)
			seen := device.socketHandler.PendingRequest()
			require.NotEmpty(t, seen)
			require.True(t, tt.answer(device.socketHandler))
			require.ErrorIs(t, awaitPresence(t, first), tt.want)

			var second <-chan error
			if tt.next {
				second = requestPresence(t, device, notifier)
			}

			resp, err := device.answerTouch(seen)
			require.NoError(t, err)
			require.Equal(t, ipc.StatusOK, resp.Status)
			require.Equal(t, ipc.ActionNoPending, resp.Action)
			require.Zero(t, typed.reports, "a touch meant for a request must not type")

			require.Equal(t, tt.next, device.socketHandler.HasPending())
			if tt.next {
				require.True(t, device.socketHandler.Deny())
				require.ErrorIs(t, awaitPresence(t, second), authenticator.ErrUserPresenceDenied)
			}
		})
	}
}

// presenceAuditHook runs hook for each user presence record and returns its
// error as the result of the write.
type presenceAuditHook struct {
	audit.Logger
	hook func(audit.OperationType) error
}

func (l *presenceAuditHook) LogUserPresenceEvent(op audit.OperationType, _ string, _ bool, _ map[string]any) error {
	return l.hook(op)
}

// TestFido2Device_TouchWhileRequestIsBeingSettled sends a touch while another
// responder's denial is being recorded. The request is there to be seen, so
// the touch must not type.
func TestFido2Device_TouchWhileRequestIsBeingSettled(t *testing.T) {
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	device, typed := newTypingDevice(t, notifier)
	done := requestPresence(t, device, notifier)

	touched := false
	device.socketHandler.SetAuditLogger(&presenceAuditHook{hook: func(audit.OperationType) error {
		touched = true
		resp, err := device.HandleTouch()
		require.NoError(t, err)
		require.Equal(t, ipc.ActionNoPending, resp.Action)
		return nil
	}})
	require.True(t, device.socketHandler.Deny())
	require.True(t, touched)
	require.ErrorIs(t, awaitPresence(t, done), authenticator.ErrUserPresenceDenied)
	require.Zero(t, typed.reports, "a touch meant for a request must not type")
}

// TestFido2Device_TouchReportsFailedAuditWrite answers the touch with the
// failure, not with an approval and not with "nothing pending".
func TestFido2Device_TouchReportsFailedAuditWrite(t *testing.T) {
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	device, typed := newTypingDevice(t, notifier)
	done := requestPresence(t, device, notifier)

	errWrite := errors.New("audit store full")
	device.socketHandler.SetAuditLogger(&failingAuditLogger{err: errWrite})
	resp, err := device.HandleTouch()
	require.ErrorIs(t, err, errWrite)
	require.Nil(t, resp)
	require.ErrorIs(t, awaitPresence(t, done), errWrite)
	require.Zero(t, typed.reports)
}

// TestFido2Device_TouchIsAudited resolves a touch through the presence handler
// the daemon builds for itself and reads the record in the daemon's log.
func TestFido2Device_TouchIsAudited(t *testing.T) {
	var log bytes.Buffer
	logger := bufferLogger(&log)
	_, handler, _, err := createFIDO2UserPresenceHandler(&FIDO2Config{NotifyType: "none"}, logger, audit.NewSlogLogger(logger))
	require.NoError(t, err)
	device := &fido2Device{logger: discardLogger(), socketHandler: handler}

	done := make(chan error, 1)
	go func() {
		_, err := handler.RequestUserPresence(context.Background(), &authenticator.UserPresenceRequest{
			Operation: "register", RPID: "example.com", Timeout: time.Hour,
		})
		done <- err
	}()
	require.Eventually(t, handler.HasPending, touchTestLimit, time.Millisecond)
	resp, err := device.HandleTouch()
	require.NoError(t, err)
	require.Equal(t, ipc.ActionApprovedUP, resp.Action)
	require.NoError(t, awaitPresence(t, done))

	require.Contains(t, log.String(), string(audit.OpUserPresenceRequested))
	require.Contains(t, log.String(), string(audit.OpUserPresenceConfirmed))
}

// daemonWithLog returns a daemon device with the presence handler the daemon
// builds for itself, logging to w at level warn.
// TestCreateFIDO2UserPresenceHandler_NotifierError gives no handler when its
// notifier cannot be made.
func TestCreateFIDO2UserPresenceHandler_NotifierError(t *testing.T) {
	handler, socketHandler, notifier, err := createFIDO2UserPresenceHandler(
		&FIDO2Config{NotifyType: "dialog", NotifyCommand: "   "}, discardLogger(), audit.NewSlogLogger(discardLogger()))
	require.ErrorIs(t, err, ErrFIDO2InvalidNotifyCommand)
	require.Nil(t, handler)
	require.Nil(t, socketHandler)
	require.Nil(t, notifier)
}

func daemonWithLog(t *testing.T, w io.Writer) (*fido2Device, *promptNotifier) {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelWarn}))
	notifier := &promptNotifier{prompts: make(chan struct{}, 1)}
	handler, err := newDaemonPresenceHandler(logger, audit.NewSlogLogger(logger), func(*presence.SocketHandler) (notify.Notifier, error) {
		return notifier, nil
	})
	require.NoError(t, err)
	return &fido2Device{logger: discardLogger(), socketHandler: handler}, notifier
}

// TestFido2Device_TouchIsAuditedAtLevelWarn reads the records of an approved
// touch from the log of a daemon that runs with --log-level warn.
func TestFido2Device_TouchIsAuditedAtLevelWarn(t *testing.T) {
	var log bytes.Buffer
	device, notifier := daemonWithLog(t, &log)

	done := requestPresence(t, device, notifier)
	resp, err := device.HandleTouch()
	require.NoError(t, err)
	require.Equal(t, ipc.ActionApprovedUP, resp.Action)
	require.NoError(t, awaitPresence(t, done))

	decoder := json.NewDecoder(&log)
	for _, op := range []audit.OperationType{audit.OpUserPresenceRequested, audit.OpUserPresenceConfirmed} {
		var record map[string]any
		require.NoError(t, decoder.Decode(&record), "the log has no %s record", op)
		require.Equal(t, "audit", record["component"])
		require.Equal(t, string(op), record["operation"])
		require.Equal(t, "register", record["ceremony"])
		require.Equal(t, "example.com", record["rpid"])
		require.Equal(t, true, record["success"])
	}
	require.False(t, decoder.More(), "the log has more than the two records")
}

// TestFido2Device_TouchIsRefusedWhenTheLogFails closes the daemon's log file
// before the request and before the touch.
func TestFido2Device_TouchIsRefusedWhenTheLogFails(t *testing.T) {
	openLog := func(t *testing.T) *os.File {
		t.Helper()
		file, err := os.OpenFile(filepath.Join(t.TempDir(), "xkey.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		require.NoError(t, err)
		t.Cleanup(func() { _ = file.Close() })
		return file
	}

	t.Run("request", func(t *testing.T) {
		file := openLog(t)
		device, notifier := daemonWithLog(t, file)
		require.NoError(t, file.Close())

		result, err := device.socketHandler.RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
			Operation: "register", RPID: "example.com", Timeout: time.Millisecond,
		})
		require.ErrorIs(t, err, os.ErrClosed)
		require.Nil(t, result)
		require.Empty(t, notifier.prompts, "a request without a record raised a prompt")
	})

	t.Run("touch", func(t *testing.T) {
		file := openLog(t)
		device, notifier := daemonWithLog(t, file)
		done := requestPresence(t, device, notifier)
		require.NoError(t, file.Close())

		resp, err := device.HandleTouch()
		require.ErrorIs(t, err, os.ErrClosed)
		require.Nil(t, resp)
		require.ErrorIs(t, awaitPresence(t, done), os.ErrClosed)
	})
}

// TestFido2Device_TouchTypesDefaultPasswordWhenNothingWaits is the one case
// the default password is meant for.
func TestFido2Device_TouchTypesDefaultPasswordWhenNothingWaits(t *testing.T) {
	device, typed := newTypingDevice(t, nil)

	resp, err := device.HandleTouch()
	require.NoError(t, err)
	require.Equal(t, ipc.ActionTypedPassword, resp.Action)
	require.NotZero(t, typed.reports)
}
