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

package services

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// touchPrompt is one prompt as the frontend sees it.
type touchPrompt struct {
	request string // the name fido2:touch_request carried
}

// touchHost is a service with its own touch prompt, and what it emitted.
type touchHost struct {
	svc      *FIDO2DeviceService
	named    string
	prompts  chan touchPrompt
	resolved chan bool
}

// NotifyTouchRequired is the app's own notifier. It runs after the event that
// names the request, on the same goroutine.
func (h *touchHost) NotifyTouchRequired(*notify.TouchRequest) error {
	h.prompts <- touchPrompt{request: h.named}
	return nil
}

func (h *touchHost) Close() error { return nil }

func newTouchHost(t *testing.T) *touchHost {
	t.Helper()
	h := &touchHost{
		svc:      NewFIDO2DeviceService(slog.New(slog.DiscardHandler)),
		prompts:  make(chan touchPrompt, 1),
		resolved: make(chan bool, 4),
	}
	h.svc.SetEmitFunc(func(eventType string, data any) {
		switch eventType {
		case "fido2:touch_request":
			h.named = data.(map[string]string)["request"]
		case "fido2:touch_resolved":
			h.resolved <- data.(map[string]bool)["approved"]
		}
	})
	return h
}

// request starts a presence request and returns once its prompt is up.
func (h *touchHost) request(t *testing.T) (touchPrompt, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := h.svc.presenceHandler().RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
			Operation: "register", RPID: "example.com", Timeout: time.Hour,
		})
		done <- err
	}()
	select {
	case prompt := <-h.prompts:
		require.NotEmpty(t, prompt.request, "the prompt has no name to answer with")
		return prompt, done
	case <-time.After(10 * time.Second):
		t.Fatal("the presence request raised no touch prompt")
		return touchPrompt{}, nil
	}
}

func awaitTouch(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the presence request did not complete")
		return nil
	}
}

// TestFIDO2DeviceService_AnswerByName_OnlyItsOwnRequest answers the prompt of
// request A after A was settled and B took its place.
func TestFIDO2DeviceService_AnswerByName_OnlyItsOwnRequest(t *testing.T) {
	h := newTouchHost(t)
	h.svc.AttachPresenceHandler(h)

	promptA, doneA := h.request(t)
	require.True(t, h.svc.DenyTouchRequest())
	require.ErrorIs(t, awaitTouch(t, doneA), authenticator.ErrUserPresenceDenied)

	promptB, doneB := h.request(t)
	require.NotEqual(t, promptA.request, promptB.request)
	for _, stale := range []string{promptA.request, ""} {
		approved, err := h.svc.approveTouchRequestByName(stale)
		require.NoError(t, err)
		require.False(t, approved, "the answer to A approved B")
		denied, err := h.svc.denyTouchRequestByName(stale)
		require.NoError(t, err)
		require.False(t, denied, "the answer to A denied B")
	}
	require.True(t, h.svc.HasPendingTouch())

	approved, err := h.svc.approveTouchRequestByName(promptB.request)
	require.NoError(t, err)
	require.True(t, approved)
	require.NoError(t, awaitTouch(t, doneB))

	promptC, doneC := h.request(t)
	denied, err := h.svc.denyTouchRequestByName(promptC.request)
	require.NoError(t, err)
	require.True(t, denied)
	require.ErrorIs(t, awaitTouch(t, doneC), authenticator.ErrUserPresenceDenied)
}

// TestFIDO2DeviceService_AnswerByName_NoHandler answers before any prompt
// exists.
func TestFIDO2DeviceService_AnswerByName_NoHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))
	for _, answer := range []func(string) (bool, error){svc.approveTouchRequestByName, svc.denyTouchRequestByName} {
		answered, err := answer("any")
		require.NoError(t, err)
		require.False(t, answered)
	}
}

// TestFIDO2DeviceService_TouchIsAudited resolves a touch through the service
// and reads the record. The app sets the logger after it attached the prompt.
func TestFIDO2DeviceService_TouchIsAudited(t *testing.T) {
	for _, tt := range []struct {
		name        string
		loggerFirst bool
	}{
		{name: "logger set before the prompt exists", loggerFirst: true},
		{name: "logger set after the prompt exists"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTouchHost(t)
			records := &recordingAuditLogger{}
			if tt.loggerFirst {
				h.svc.SetAuditLogger(records)
			}
			h.svc.AttachPresenceHandler(h)
			if !tt.loggerFirst {
				h.svc.SetAuditLogger(records)
			}

			_, done := h.request(t)
			require.True(t, h.svc.ApproveTouchRequest())
			require.NoError(t, awaitTouch(t, done))

			require.Len(t, records.entries, 2)
			require.Equal(t, audit.OpUserPresenceRequested, records.entries[0].Operation)
			require.Equal(t, audit.OpUserPresenceConfirmed, records.entries[1].Operation)
			require.True(t, records.entries[1].Success)
			require.Equal(t, "example.com", records.entries[1].Details["rpid"])
		})
	}
}

// failingPresenceAudit fails every user presence record.
type failingPresenceAudit struct {
	audit.Logger
	err error
}

func (l *failingPresenceAudit) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return l.err
}

// TestFIDO2DeviceService_FailedAuditWriteIsNoApproval fails the record of the
// approval: the caller, the resolved event and the waiter all see no approval.
func TestFIDO2DeviceService_FailedAuditWriteIsNoApproval(t *testing.T) {
	errWrite := errors.New("audit store full")
	for _, tt := range []struct {
		name   string
		answer func(*FIDO2DeviceService, touchPrompt) (bool, error)
		want   error
	}{
		{name: "by name", want: errWrite, answer: func(s *FIDO2DeviceService, p touchPrompt) (bool, error) {
			return s.approveTouchRequestByName(p.request)
		}},
		{name: "whichever is pending", answer: func(s *FIDO2DeviceService, _ touchPrompt) (bool, error) {
			return s.ApproveTouchRequest(), nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTouchHost(t)
			h.svc.AttachPresenceHandler(h)
			prompt, done := h.request(t)
			h.svc.SetAuditLogger(&failingPresenceAudit{err: errWrite})

			approved, err := tt.answer(h.svc, prompt)
			require.ErrorIs(t, err, tt.want)
			require.False(t, approved)
			require.ErrorIs(t, awaitTouch(t, done), errWrite)
			require.False(t, <-h.resolved)
		})
	}
}

// breakableSink is a go-qrdb audit sink whose writes fail once broken is set.
type breakableSink struct {
	xkms.QRDBNodeAuditLogger
	broken atomic.Bool
}

var errSinkBroken = errors.New("audit sink broken")

func (s *breakableSink) Emit(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	if s.broken.Load() {
		return errSinkBroken
	}
	return s.QRDBNodeAuditLogger.Emit(ctx, ev)
}

// newBreakableStore returns the audit store the app uses, moved from its
// start-up ring to a sink that can break.
func newBreakableStore(t *testing.T) (*audit.QRDBStore, *breakableSink) {
	t.Helper()
	store, err := audit.NewQRDBStartupStore(16)
	require.NoError(t, err)
	sink := &breakableSink{QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(16)}
	require.NoError(t, store.MoveTo(sink))
	t.Cleanup(func() { _ = store.Close() })
	return store, sink
}

// TestFIDO2DeviceService_BrokenAuditStoreRefusesTheTouch breaks the sink of the
// app's own audit store, before the request and before its answer.
func TestFIDO2DeviceService_BrokenAuditStoreRefusesTheTouch(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		h := newTouchHost(t)
		store, sink := newBreakableStore(t)
		h.svc.SetAuditLogger(store)
		h.svc.AttachPresenceHandler(h)
		sink.broken.Store(true)

		result, err := h.svc.presenceHandler().RequestUserPresence(t.Context(), &authenticator.UserPresenceRequest{
			Operation: "register", RPID: "example.com", Timeout: time.Millisecond,
		})
		require.ErrorIs(t, err, errSinkBroken)
		require.Nil(t, result)
		require.Empty(t, h.prompts, "a request without a record raised a prompt")
	})

	for _, tt := range []struct {
		name   string
		answer func(*FIDO2DeviceService, string) (bool, error)
	}{
		{name: "approval", answer: (*FIDO2DeviceService).approveTouchRequestByName},
		{name: "denial", answer: (*FIDO2DeviceService).denyTouchRequestByName},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTouchHost(t)
			store, sink := newBreakableStore(t)
			h.svc.SetAuditLogger(store)
			h.svc.AttachPresenceHandler(h)
			prompt, done := h.request(t)
			sink.broken.Store(true)

			answered, err := tt.answer(h.svc, prompt.request)
			require.ErrorIs(t, err, errSinkBroken)
			require.False(t, answered)
			require.ErrorIs(t, awaitTouch(t, done), errSinkBroken)
			require.False(t, <-h.resolved)

			entries, err := store.Query(audit.QueryFilter{})
			require.NoError(t, err)
			require.Len(t, entries, 1)
			require.Equal(t, audit.OpUserPresenceRequested, entries[0].Operation)
		})
	}
}

// TestFIDO2DeviceService_LoggerSetWhileThePromptIsCreated sets the logger from
// one goroutine while another creates the prompt. Whichever comes first, the
// prompt ends with the new logger.
func TestFIDO2DeviceService_LoggerSetWhileThePromptIsCreated(t *testing.T) {
	for range 200 {
		h := newTouchHost(t)
		before, after := &recordingAuditLogger{}, &recordingAuditLogger{}
		h.svc.SetAuditLogger(before)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { <-start; h.svc.AttachPresenceHandler(h) })
		wg.Go(func() { <-start; h.svc.SetAuditLogger(after) })
		close(start)
		wg.Wait()

		_, done := h.request(t)
		require.True(t, h.svc.ApproveTouchRequest())
		require.NoError(t, awaitTouch(t, done))
		require.Empty(t, before.entries, "the prompt kept the replaced logger")
		require.Len(t, after.entries, 2)
	}
}

// TestFIDO2DeviceService_LoggerSetWhileTheDeviceStops sets the logger while
// Stop writes its record: exactly one of the two loggers gets it.
func TestFIDO2DeviceService_LoggerSetWhileTheDeviceStops(t *testing.T) {
	for range 200 {
		svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))
		before, after := &recordingAuditLogger{}, &recordingAuditLogger{}
		svc.SetAuditLogger(before)
		svc.running.Store(true)
		svc.stopCh = make(chan struct{})

		start := make(chan struct{})
		var stopErr error
		var wg sync.WaitGroup
		wg.Go(func() { <-start; stopErr = svc.Stop() })
		wg.Go(func() { <-start; svc.SetAuditLogger(after) })
		close(start)
		wg.Wait()

		require.NoError(t, stopErr)
		entries := append(before.entries, after.entries...)
		require.Len(t, entries, 1)
		require.Equal(t, audit.OpServiceStopped, entries[0].Operation)
		require.Equal(t, "fido2_virtual_device", entries[0].Details["service"])
	}
}
