// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package presence

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// mockNotifier records calls to NotifyTouchRequired for test assertions.
type mockNotifier struct {
	calls   atomic.Int32
	lastReq atomic.Pointer[notify.TouchRequest]
	err     error
	closed  atomic.Bool
}

func (m *mockNotifier) NotifyTouchRequired(req *notify.TouchRequest) error {
	m.calls.Add(1)
	m.lastReq.Store(req)
	return m.err
}

func (m *mockNotifier) Close() error {
	m.closed.Store(true)
	return nil
}

// newTestLogger returns a no-op logger suitable for unit tests.
func newTestLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// TestSocketHandler_NewSocketHandler verifies the constructor creates a valid
// handler with no pending request.
func TestSocketHandler_NewSocketHandler(t *testing.T) {
	t.Parallel()

	n := &mockNotifier{}
	logger := newTestLogger()

	h := NewSocketHandler(n, logger)

	if h == nil {
		t.Fatal("NewSocketHandler returned nil")
	}
	if *h.notifier.Load() != n {
		t.Error("notifier not set correctly")
	}
	if h.logger != logger {
		t.Error("logger not set correctly")
	}
	if h.HasPending() {
		t.Error("new handler should have no pending request")
	}
}

// TestSocketHandler_NewSocketHandler_NilNotifier verifies the constructor
// accepts a nil notifier without panicking.
func TestSocketHandler_NewSocketHandler_NilNotifier(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(nil, newTestLogger())

	if h == nil {
		t.Fatal("NewSocketHandler returned nil with nil notifier")
	}
}

// TestSocketHandler_NewSocketHandlerWith verifies that the notifier made for
// the handler receives its first request and can answer it.
func TestSocketHandler_NewSocketHandlerWith(t *testing.T) {
	t.Parallel()

	var given *SocketHandler
	n := &mockNotifier{}
	h, err := NewSocketHandlerWith(func(h *SocketHandler) (notify.Notifier, error) {
		given = h
		return n, nil
	}, newTestLogger())
	if err != nil {
		t.Fatalf("NewSocketHandlerWith: %v", err)
	}
	if given != h {
		t.Fatal("the notifier was made for another handler")
	}

	done := make(chan error, 1)
	go func() {
		_, err := h.RequestUserPresence(context.Background(), &authenticator.UserPresenceRequest{
			RPID: "example.com", Operation: "register", Timeout: 5 * time.Second,
		})
		done <- err
	}()
	waitForPending(t, h, true)
	if !given.Approve() {
		t.Fatal("Approve returned false, expected true")
	}
	if err := <-done; err != nil {
		t.Fatalf("RequestUserPresence: %v", err)
	}

	if got := n.calls.Load(); got != 1 {
		t.Fatalf("the notifier received %d requests, want 1", got)
	}
	if got := n.lastReq.Load().RPID; got != "example.com" {
		t.Errorf("the notifier received RPID %q", got)
	}
}

// TestSocketHandler_NewSocketHandlerWith_Error verifies that a notifier that
// cannot be made leaves no handler.
func TestSocketHandler_NewSocketHandlerWith_Error(t *testing.T) {
	t.Parallel()

	errMake := errors.New("no notifier")
	h, err := NewSocketHandlerWith(func(*SocketHandler) (notify.Notifier, error) {
		return nil, errMake
	}, newTestLogger())
	if !errors.Is(err, errMake) {
		t.Errorf("got error %v, want %v", err, errMake)
	}
	if h != nil {
		t.Error("got a handler with the error")
	}
}

// TestSocketHandler_RequestUserPresence_Approved verifies that calling Approve
// unblocks RequestUserPresence with an approved result.
func TestSocketHandler_RequestUserPresence_Approved(t *testing.T) {
	t.Parallel()

	n := &mockNotifier{}
	h := NewSocketHandler(n, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:      "example.com",
		RPName:    "Example Corp",
		UserName:  "alice",
		Operation: "register",
		Timeout:   5 * time.Second,
	}

	type presenceResult struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan presenceResult, 1)

	go func() {
		r, err := h.RequestUserPresence(context.Background(), req)
		done <- presenceResult{result: r, err: err}
	}()

	// Wait until the pending request is visible.
	waitForPending(t, h, true)

	if !h.Approve() {
		t.Fatal("Approve returned false, expected true")
	}

	select {
	case pr := <-done:
		if pr.err != nil {
			t.Fatalf("unexpected error: %v", pr.err)
		}
		if pr.result == nil || !pr.result.Approved {
			t.Fatalf("expected approved result, got %+v", pr.result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestUserPresence did not return after Approve")
	}
}

// TestSocketHandler_RequestUserPresence_Timeout verifies that
// RequestUserPresence returns authenticator.ErrUserPresenceTimeout when the timeout elapses.
func TestSocketHandler_RequestUserPresence_Timeout(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "timeout.example.com",
		Timeout: 50 * time.Millisecond,
	}

	result, err := h.RequestUserPresence(context.Background(), req)

	if !errors.Is(err, authenticator.ErrUserPresenceTimeout) {
		t.Fatalf("expected authenticator.ErrUserPresenceTimeout, got %v", err)
	}
	if result != nil {
		t.Fatalf("expected nil result, got %+v", result)
	}
	if h.HasPending() {
		t.Error("pending request should be cleared after timeout")
	}
}

// TestSocketHandler_RequestUserPresence_ContextCancellation verifies that
// a cancelled parent context propagates correctly.
func TestSocketHandler_RequestUserPresence_ContextCancellation(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	ctx, cancel := context.WithCancel(context.Background())

	req := &authenticator.UserPresenceRequest{
		RPID:    "cancel.example.com",
		Timeout: 5 * time.Second,
	}

	type presenceResult struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan presenceResult, 1)

	go func() {
		r, err := h.RequestUserPresence(ctx, req)
		done <- presenceResult{result: r, err: err}
	}()

	waitForPending(t, h, true)
	cancel()

	select {
	case pr := <-done:
		if !errors.Is(pr.err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", pr.err)
		}
		if pr.result != nil {
			t.Fatalf("expected nil result, got %+v", pr.result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestUserPresence did not return after context cancel")
	}

	if h.HasPending() {
		t.Error("pending request should be cleared after cancellation")
	}
}

// TestSocketHandler_RequestUserPresence_DefaultTimeout verifies that a zero
// Timeout field uses authenticator.DefaultUserPresenceTimeout. We test indirectly by
// confirming the request blocks and can be approved before the default fires.
func TestSocketHandler_RequestUserPresence_DefaultTimeout(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "default-timeout.example.com",
		Timeout: 0, // should use authenticator.DefaultUserPresenceTimeout
	}

	type presenceResult struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan presenceResult, 1)

	go func() {
		r, err := h.RequestUserPresence(context.Background(), req)
		done <- presenceResult{result: r, err: err}
	}()

	waitForPending(t, h, true)

	if !h.Approve() {
		t.Fatal("Approve returned false")
	}

	select {
	case pr := <-done:
		if pr.err != nil {
			t.Fatalf("unexpected error: %v", pr.err)
		}
		if pr.result == nil || !pr.result.Approved {
			t.Fatal("expected approved result")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestUserPresence did not return")
	}
}

// TestSocketHandler_RequestUserPresence_NotificationFired verifies that
// the Notifier receives the correct TouchRequest when UP is requested.
func TestSocketHandler_RequestUserPresence_NotificationFired(t *testing.T) {
	t.Parallel()

	n := &mockNotifier{}
	h := NewSocketHandler(n, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:      "notify.example.com",
		RPName:    "Notify Corp",
		UserName:  "bob",
		Operation: "authenticate",
		Timeout:   5 * time.Second,
	}

	go func() {
		waitForPending(t, h, true)
		h.Approve()
	}()

	result, err := h.RequestUserPresence(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Approved {
		t.Fatal("expected approved")
	}

	if n.calls.Load() != 1 {
		t.Fatalf("expected 1 notification call, got %d", n.calls.Load())
	}

	touchReq := n.lastReq.Load()
	if touchReq == nil {
		t.Fatal("notification touch request is nil")
	}
	if touchReq.RPID != "notify.example.com" {
		t.Errorf("RPID = %q, want %q", touchReq.RPID, "notify.example.com")
	}
	if touchReq.RPName != "Notify Corp" {
		t.Errorf("RPName = %q, want %q", touchReq.RPName, "Notify Corp")
	}
	if touchReq.UserName != "bob" {
		t.Errorf("UserName = %q, want %q", touchReq.UserName, "bob")
	}
	if touchReq.Operation != "authenticate" {
		t.Errorf("Operation = %q, want %q", touchReq.Operation, "authenticate")
	}
}

// TestSocketHandler_RequestUserPresence_NotificationError verifies that a
// notification failure is logged but does not prevent the UP request from
// completing.
func TestSocketHandler_RequestUserPresence_NotificationError(t *testing.T) {
	t.Parallel()

	n := &mockNotifier{err: errors.New("dbus unavailable")}
	h := NewSocketHandler(n, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "notify-err.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		waitForPending(t, h, true)
		h.Approve()
	}()

	result, err := h.RequestUserPresence(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Approved {
		t.Fatal("expected approved despite notification error")
	}

	if n.calls.Load() != 1 {
		t.Fatalf("expected 1 notification call, got %d", n.calls.Load())
	}
}

// TestSocketHandler_HasPending_NoPending verifies HasPending returns false
// when no request is pending.
func TestSocketHandler_HasPending_NoPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	if h.HasPending() {
		t.Error("expected HasPending to return false on new handler")
	}
}

// TestSocketHandler_HasPending_WithPending verifies HasPending returns true
// while a request is blocking on approval.
func TestSocketHandler_HasPending_WithPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "has-pending.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		h.RequestUserPresence(context.Background(), req)
	}()

	waitForPending(t, h, true)

	if !h.HasPending() {
		t.Error("expected HasPending to return true during pending request")
	}

	h.Approve()
}

// TestSocketHandler_Approve_NoPending verifies Approve returns false when
// there is no pending request.
func TestSocketHandler_Approve_NoPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	if h.Approve() {
		t.Error("Approve should return false when no request is pending")
	}
}

// TestSocketHandler_Approve_WithPending verifies Approve claims the pending
// request, unblocks RequestUserPresence, and returns true.
func TestSocketHandler_Approve_WithPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "approve.example.com",
		Timeout: 5 * time.Second,
	}

	type presenceResult struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan presenceResult, 1)

	go func() {
		r, err := h.RequestUserPresence(context.Background(), req)
		done <- presenceResult{result: r, err: err}
	}()

	waitForPending(t, h, true)

	if !h.Approve() {
		t.Fatal("Approve returned false")
	}

	if h.HasPending() {
		t.Error("pending should be cleared after Approve")
	}

	select {
	case pr := <-done:
		if pr.err != nil {
			t.Fatalf("unexpected error: %v", pr.err)
		}
		if pr.result == nil || !pr.result.Approved {
			t.Fatal("expected approved result")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestUserPresence did not return after Approve")
	}
}

// TestSocketHandler_Deny_NoPending verifies Deny returns false when there
// is no pending request.
func TestSocketHandler_Deny_NoPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	if h.Deny() {
		t.Error("Deny should return false when no request is pending")
	}
}

// TestSocketHandler_Deny_WithPending verifies Deny closes the result channel,
// causing RequestUserPresence to return authenticator.ErrUserPresenceDenied.
func TestSocketHandler_Deny_WithPending(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "deny.example.com",
		Timeout: 5 * time.Second,
	}

	type presenceResult struct {
		result *authenticator.UserPresenceResult
		err    error
	}
	done := make(chan presenceResult, 1)

	go func() {
		r, err := h.RequestUserPresence(context.Background(), req)
		done <- presenceResult{result: r, err: err}
	}()

	waitForPending(t, h, true)

	if !h.Deny() {
		t.Fatal("Deny returned false")
	}

	select {
	case pr := <-done:
		if !errors.Is(pr.err, authenticator.ErrUserPresenceDenied) {
			t.Fatalf("expected authenticator.ErrUserPresenceDenied, got %v", pr.err)
		}
		if pr.result != nil {
			t.Fatalf("expected nil result, got %+v", pr.result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RequestUserPresence did not return after Deny")
	}

	if h.HasPending() {
		t.Error("pending should be cleared after Deny")
	}
}

// TestSocketHandler_RequestUserVerification_ReturnsTerminalUnavailable
// verifies that user verification returns authenticator.ErrTerminalUnavailable since
// PIN entry over IPC is not supported.
func TestSocketHandler_RequestUserVerification_ReturnsTerminalUnavailable(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserVerificationRequest{
		RPID:        "example.com",
		PINRequired: true,
		Timeout:     5 * time.Second,
	}

	result, err := h.RequestUserVerification(context.Background(), req)

	if !errors.Is(err, authenticator.ErrTerminalUnavailable) {
		t.Fatalf("expected authenticator.ErrTerminalUnavailable, got %v", err)
	}
	if result != nil {
		t.Fatalf("expected nil result, got %+v", result)
	}
}

// TestSocketHandler_RequestUserVerification_NoPIN verifies that user
// verification without PIN still returns authenticator.ErrTerminalUnavailable.
func TestSocketHandler_RequestUserVerification_NoPIN(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserVerificationRequest{
		RPID:        "example.com",
		PINRequired: false,
	}

	result, err := h.RequestUserVerification(context.Background(), req)

	if !errors.Is(err, authenticator.ErrTerminalUnavailable) {
		t.Fatalf("expected authenticator.ErrTerminalUnavailable, got %v", err)
	}
	if result != nil {
		t.Fatalf("expected nil result, got %+v", result)
	}
}

// TestSocketHandler_ImplementsInterface is a compile-time check that
// SocketHandler satisfies the authenticator.UserPresenceHandler interface.
func TestSocketHandler_ImplementsInterface(t *testing.T) {
	t.Parallel()

	var _ authenticator.UserPresenceHandler = (*SocketHandler)(nil)
	var _ authenticator.UserPresenceHandler = NewSocketHandler(&mockNotifier{}, newTestLogger())
}

// TestSocketHandler_ConcurrentAccess verifies that multiple goroutines
// calling HasPending and Approve concurrently do not race.
func TestSocketHandler_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "concurrent.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		h.RequestUserPresence(context.Background(), req)
	}()

	waitForPending(t, h, true)

	var wg sync.WaitGroup
	const workers = 50

	approvedCount := atomic.Int32{}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.HasPending()
			if h.Approve() {
				approvedCount.Add(1)
			}
		}()
	}

	wg.Wait()

	if count := approvedCount.Load(); count != 1 {
		t.Fatalf("expected exactly 1 successful Approve, got %d", count)
	}
}

// TestSocketHandler_SequentialRequests verifies that two user presence
// requests can be handled one after the other without interference.
func TestSocketHandler_SequentialRequests(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())

	for i := 0; i < 3; i++ {
		req := &authenticator.UserPresenceRequest{
			RPID:    "sequential.example.com",
			Timeout: 5 * time.Second,
		}

		type presenceResult struct {
			result *authenticator.UserPresenceResult
			err    error
		}
		done := make(chan presenceResult, 1)

		go func() {
			r, err := h.RequestUserPresence(context.Background(), req)
			done <- presenceResult{result: r, err: err}
		}()

		waitForPending(t, h, true)

		if !h.Approve() {
			t.Fatalf("iteration %d: Approve returned false", i)
		}

		select {
		case pr := <-done:
			if pr.err != nil {
				t.Fatalf("iteration %d: unexpected error: %v", i, pr.err)
			}
			if pr.result == nil || !pr.result.Approved {
				t.Fatalf("iteration %d: expected approved", i)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d: timed out waiting for result", i)
		}

		if h.HasPending() {
			t.Fatalf("iteration %d: pending should be cleared", i)
		}
	}
}

// TestSocketHandler_ApproveRacesTimeout verifies that when Approve and a
// timeout fire concurrently, exactly one outcome wins cleanly without panics
// or data races.
func TestSocketHandler_ApproveRacesTimeout(t *testing.T) {
	t.Parallel()

	for attempt := 0; attempt < 20; attempt++ {
		h := NewSocketHandler(&mockNotifier{}, newTestLogger())

		req := &authenticator.UserPresenceRequest{
			RPID:    "race.example.com",
			Timeout: 1 * time.Millisecond,
		}

		type presenceResult struct {
			result *authenticator.UserPresenceResult
			err    error
		}
		done := make(chan presenceResult, 1)

		go func() {
			r, err := h.RequestUserPresence(context.Background(), req)
			done <- presenceResult{result: r, err: err}
		}()

		// Try to approve at roughly the same time the timeout fires.
		time.Sleep(500 * time.Microsecond)
		h.Approve()

		select {
		case pr := <-done:
			// Either outcome is acceptable: approved or timed out.
			if pr.err != nil && !errors.Is(pr.err, authenticator.ErrUserPresenceTimeout) {
				t.Fatalf("attempt %d: unexpected error: %v", attempt, pr.err)
			}
			if pr.err == nil && (pr.result == nil || !pr.result.Approved) {
				t.Fatalf("attempt %d: nil error but not approved", attempt)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("attempt %d: timed out waiting for result", attempt)
		}

		if h.HasPending() {
			t.Fatalf("attempt %d: pending should be cleared", attempt)
		}
	}
}

// TestSocketHandler_NilNotifier verifies that RequestUserPresence works
// correctly when no notifier is configured.
func TestSocketHandler_NilNotifier(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(nil, newTestLogger())

	req := &authenticator.UserPresenceRequest{
		RPID:    "nil-notifier.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		waitForPending(t, h, true)
		h.Approve()
	}()

	result, err := h.RequestUserPresence(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Approved {
		t.Fatal("expected approved")
	}
}

// TestSocketHandler_OnResolved_Approved verifies that the onResolved callback
// fires with approved=true when the request is approved.
func TestSocketHandler_OnResolved_Approved(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())
	var called atomic.Bool
	var gotApproved atomic.Bool
	h.SetOnResolved(func(_ string, _ uint64, approved bool) {
		gotApproved.Store(approved)
		called.Store(true)
	})

	req := &authenticator.UserPresenceRequest{
		RPID:    "resolved-approved.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		waitForPending(t, h, true)
		h.Approve()
	}()

	result, err := h.RequestUserPresence(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Approved {
		t.Fatal("expected approved")
	}
	if !called.Load() {
		t.Fatal("onResolved callback was not called")
	}
	if !gotApproved.Load() {
		t.Fatal("onResolved should have been called with approved=true")
	}
}

// TestSocketHandler_OnResolved_Timeout verifies that the onResolved callback
// fires with approved=false when the request times out.
func TestSocketHandler_OnResolved_Timeout(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())
	var called atomic.Bool
	var gotApproved atomic.Bool
	gotApproved.Store(true) // set true so we can verify it changes to false
	h.SetOnResolved(func(_ string, _ uint64, approved bool) {
		gotApproved.Store(approved)
		called.Store(true)
	})

	req := &authenticator.UserPresenceRequest{
		RPID:    "resolved-timeout.example.com",
		Timeout: 50 * time.Millisecond,
	}

	_, err := h.RequestUserPresence(context.Background(), req)
	if !errors.Is(err, authenticator.ErrUserPresenceTimeout) {
		t.Fatalf("expected timeout error, got: %v", err)
	}
	if !called.Load() {
		t.Fatal("onResolved callback was not called on timeout")
	}
	if gotApproved.Load() {
		t.Fatal("onResolved should have been called with approved=false on timeout")
	}
}

// TestSocketHandler_OnResolved_Denied verifies that the onResolved callback
// fires with approved=false when the request is denied.
func TestSocketHandler_OnResolved_Denied(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())
	var called atomic.Bool
	var gotApproved atomic.Bool
	gotApproved.Store(true) // set true so we can verify it changes to false
	h.SetOnResolved(func(_ string, _ uint64, approved bool) {
		gotApproved.Store(approved)
		called.Store(true)
	})

	req := &authenticator.UserPresenceRequest{
		RPID:    "resolved-denied.example.com",
		Timeout: 5 * time.Second,
	}

	go func() {
		waitForPending(t, h, true)
		h.Deny()
	}()

	_, err := h.RequestUserPresence(context.Background(), req)
	if !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("expected denied error, got: %v", err)
	}
	if !called.Load() {
		t.Fatal("onResolved callback was not called on denial")
	}
	if gotApproved.Load() {
		t.Fatal("onResolved should have been called with approved=false on denial")
	}
}

// TestSocketHandler_OnResolved_Nil verifies that a nil onResolved callback
// does not cause a panic.
func TestSocketHandler_OnResolved_Nil(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(&mockNotifier{}, newTestLogger())
	// Do NOT set onResolved — verify no panic.

	req := &authenticator.UserPresenceRequest{
		RPID:    "resolved-nil.example.com",
		Timeout: 50 * time.Millisecond,
	}

	_, err := h.RequestUserPresence(context.Background(), req)
	if !errors.Is(err, authenticator.ErrUserPresenceTimeout) {
		t.Fatalf("expected timeout error, got: %v", err)
	}
}

// storedWithError is an audit logger that stores every record and still returns
// the error that errs holds for its operation, as a store does whose checkpoint
// fails after the record was written.
type storedWithError struct {
	audit.Logger
	errs   map[audit.OperationType]error
	stored []presenceEvent
}

func (l *storedWithError) LogUserPresenceEvent(op audit.OperationType, source string, success bool, details map[string]any) error {
	l.stored = append(l.stored, presenceEvent{op: op, source: source, success: success, details: details})
	return l.errs[op]
}

// TestSocketHandler_StoredConfirmationWithErrorIsCorrected refuses a touch whose
// confirmation was stored by a write that returned an error, and ends the
// history of the request with a record of the refusal.
func TestSocketHandler_StoredConfirmationWithErrorIsCorrected(t *testing.T) {
	t.Parallel()

	errCheckpoint := errors.New("checkpoint failed")
	errRefusal := errors.New("refusal not recorded")
	for _, tt := range []struct {
		name string
		errs map[audit.OperationType]error
		want []error
	}{
		{name: "refusal recorded",
			errs: map[audit.OperationType]error{audit.OpUserPresenceConfirmed: errCheckpoint},
			want: []error{errCheckpoint}},
		{name: "refusal fails too",
			errs: map[audit.OperationType]error{
				audit.OpUserPresenceConfirmed: errCheckpoint, audit.OpUserPresenceCancelled: errRefusal},
			want: []error{errCheckpoint, errRefusal}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var h *SocketHandler
			var approved bool
			var answerErr error
			h = NewSocketHandler(promptHook(func() {
				approved, answerErr = h.ApproveRequest(h.PendingRequest())
			}), newTestLogger())
			logger := &storedWithError{errs: tt.errs}
			h.SetAuditLogger(logger)

			result, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Hour))
			if approved || result != nil {
				t.Errorf("the touch counted: answer %v, result %+v", approved, result)
			}
			for _, want := range tt.want {
				if !errors.Is(answerErr, want) || !errors.Is(err, want) {
					t.Errorf("answer error = %v, waiter error = %v; want both to hold %v", answerErr, err, want)
				}
			}

			assertOps(t, logger.stored, audit.OpUserPresenceRequested,
				audit.OpUserPresenceConfirmed, audit.OpUserPresenceCancelled)
			confirmed, last := logger.stored[1], logger.stored[2]
			if last.success || last.details["cause"] != errCheckpoint.Error() || last.details["reason"] == nil {
				t.Errorf("the last record does not name the refusal and its cause: %+v", last)
			}
			for _, key := range []string{"ceremony", "rpid"} {
				if last.details[key] != confirmed.details[key] {
					t.Errorf("%s = %v, want %v as in the confirmation", key, last.details[key], confirmed.details[key])
				}
			}
		})
	}
}

// waitForPending polls HasPending until the desired state is observed
// or a reasonable deadline is exceeded.
// replacingAuditLogger is an audit logger that replaces itself in the handler
// while it writes a confirmation, and then reports that the write failed.
type replacingAuditLogger struct {
	storedWithError
	replace func()
}

func (l *replacingAuditLogger) LogUserPresenceEvent(op audit.OperationType, source string, success bool, details map[string]any) error {
	if op == audit.OpUserPresenceConfirmed {
		l.replace()
	}
	return l.storedWithError.LogUserPresenceEvent(op, source, success, details)
}

// TestSocketHandler_RefusalFollowsItsConfirmation replaces the audit logger
// during the write of a confirmation: the refusal that corrects this record must
// reach the logger that holds it.
func TestSocketHandler_RefusalFollowsItsConfirmation(t *testing.T) {
	t.Parallel()

	var h *SocketHandler
	h = NewSocketHandler(promptHook(func() { h.Approve() }), newTestLogger())
	later := &recordingAuditLogger{}
	first := &replacingAuditLogger{
		storedWithError: storedWithError{errs: map[audit.OperationType]error{audit.OpUserPresenceConfirmed: errAuditWrite}},
		replace:         func() { h.SetAuditLogger(later) },
	}
	h.SetAuditLogger(first)

	if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Hour)); !errors.Is(err, errAuditWrite) {
		t.Fatalf("error = %v, want the audit write error", err)
	}
	assertOps(t, first.stored, audit.OpUserPresenceRequested,
		audit.OpUserPresenceConfirmed, audit.OpUserPresenceCancelled)
	assertOps(t, later.recorded())
}

// TestSocketHandler_RecordsShareTheRequestID checks that the records of one
// request carry one id, and that another request gets another one.
func TestSocketHandler_RecordsShareTheRequestID(t *testing.T) {
	t.Parallel()

	var h *SocketHandler
	h = NewSocketHandler(promptHook(func() { h.Approve() }), newTestLogger())
	logger := &storedWithError{errs: map[audit.OperationType]error{audit.OpUserPresenceConfirmed: errAuditWrite}}
	h.SetAuditLogger(logger)

	seen := map[any]bool{}
	for range 2 {
		logger.stored = nil
		if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Hour)); !errors.Is(err, errAuditWrite) {
			t.Fatalf("error = %v, want the audit write error", err)
		}
		assertOps(t, logger.stored, audit.OpUserPresenceRequested,
			audit.OpUserPresenceConfirmed, audit.OpUserPresenceCancelled)
		id := logger.stored[0].details["request_id"]
		if id == nil || id == "" || seen[id] {
			t.Fatalf("request_id = %v, want a new one for each request", id)
		}
		seen[id] = true
		for _, ev := range logger.stored {
			if ev.details["request_id"] != id {
				t.Errorf("%s: request_id = %v, want %v", ev.op, ev.details["request_id"], id)
			}
		}
	}
}

// TestSocketHandler_SetNotifier replaces the notifier while requests run, for
// the race detector, and checks that a request uses the one set before it.
func TestSocketHandler_SetNotifier(t *testing.T) {
	t.Parallel()

	h := NewSocketHandler(nil, newTestLogger())
	approve := promptHook(func() { h.Approve() })
	h.SetNotifier(approve)
	var setters sync.WaitGroup
	stop := make(chan struct{})
	setters.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				h.SetNotifier(approve)
			}
		}
	})
	for range 50 {
		if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(3*time.Second)); err != nil {
			t.Errorf("RequestUserPresence: %v", err)
		}
	}
	close(stop)
	setters.Wait()

	n := &mockNotifier{}
	h.SetNotifier(n)
	_, _ = h.RequestUserPresence(t.Context(), auditTestRequest(time.Millisecond))
	if n.calls.Load() != 1 {
		t.Errorf("the new notifier got %d prompts, want 1", n.calls.Load())
	}
	h.SetNotifier(nil)
	_, _ = h.RequestUserPresence(t.Context(), auditTestRequest(time.Millisecond))
	if n.calls.Load() != 1 {
		t.Errorf("the removed notifier got %d prompts, want 1", n.calls.Load())
	}
}

// TestSocketHandler_ZeroValue: a handler that no constructor made has no
// notifier, no audit log and no logger, and serves requests all the same.
func TestSocketHandler_ZeroValue(t *testing.T) {
	t.Parallel()

	var h SocketHandler
	if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Millisecond)); !errors.Is(err, authenticator.ErrUserPresenceTimeout) {
		t.Fatalf("error = %v, want a timeout", err)
	}

	// A failed prompt and a failed audit record are both logged.
	prompt := promptHook(func() { h.Approve() })
	h.SetNotifier(failingPrompt{prompt})
	h.SetAuditLogger(&storedWithError{errs: map[audit.OperationType]error{audit.OpUserPresenceConfirmed: errAuditWrite}})
	if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Hour)); !errors.Is(err, errAuditWrite) {
		t.Fatalf("error = %v, want the audit write error", err)
	}
}

// failingPrompt prompts and then reports that it did not.
type failingPrompt struct{ notify.Notifier }

func (p failingPrompt) NotifyTouchRequired(req *notify.TouchRequest) error {
	return errors.Join(p.Notifier.NotifyTouchRequired(req), errors.New("no prompt"))
}

// checkpointFault is a storage backend whose write of the chain checkpoint
// fails while failing is set.
type checkpointFault struct {
	xkms.StorageBackend
	failing bool
}

func (b *checkpointFault) Put(ctx context.Context, key string, value []byte) error {
	if b.failing && key == "checkpoint" {
		return errAuditWrite
	}
	return b.StorageBackend.Put(ctx, key, value)
}

// TestSocketHandler_RefusalReachesTheChainAfterRecovery refuses a touch while
// the checkpoint of the audit chain fails for its confirmation and for its
// refusal. After the recovery the chain holds the refusal before the next record.
func TestSocketHandler_RefusalReachesTheChainAfterRecovery(t *testing.T) {
	t.Parallel()

	memory, err := xkms.NewMemoryBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = memory.Close() }()
	backend := &checkpointFault{StorageBackend: memory}
	sink, err := audit.OpenBarrierSink(t.Context(), backend, 100)
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.NewQRDBStore(sink)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	var h *SocketHandler
	h = NewSocketHandler(promptHook(func() {
		backend.failing = true
		h.Approve()
	}), newTestLogger())
	h.SetAuditLogger(store)
	if _, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Hour)); !errors.Is(err, errAuditWrite) {
		t.Fatalf("error = %v, want the injected write error", err)
	}
	backend.failing = false
	h.SetNotifier(nil)
	_, _ = h.RequestUserPresence(t.Context(), auditTestRequest(time.Millisecond))

	page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []audit.OperationType
	for _, ev := range page.Events {
		got = append(got, audit.OperationType(ev.Action))
	}
	want := []audit.OperationType{
		audit.OpUserPresenceRequested, audit.OpUserPresenceConfirmed, audit.OpUserPresenceCancelled,
		audit.OpUserPresenceRequested, audit.OpUserPresenceTimedOut,
	}
	if !slices.Equal(got, want) {
		t.Errorf("the chain holds %v, want %v", got, want)
	}
	if err := store.VerifyChain(t.Context()); err != nil {
		t.Errorf("VerifyChain: %v", err)
	}
}

// TestSocketHandler_OrderedRequestFor verifies that the number of a request
// grows from one request to the next, also over a new handler, and that a prompt
// that no longer waits has none.
func TestSocketHandler_OrderedRequestFor(t *testing.T) {
	t.Parallel()

	var last uint64
	for range 2 {
		var h *SocketHandler
		raised := make(promptCapture, 1)
		h = NewSocketHandler(raised, newTestLogger())
		for range 2 {
			done := runPresence(h, auditTestRequest(time.Hour))
			prompt := <-raised
			name, order := h.OrderedRequestFor(prompt)
			if name == "" || name != h.PendingRequest() || order <= last {
				t.Errorf("OrderedRequestFor = %q, %d; want %q and more than %d", name, order, h.PendingRequest(), last)
			}
			last = order
			h.Deny()
			if err := awaitResult(t, done); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
				t.Fatalf("request error = %v", err)
			}
			if name, order := h.OrderedRequestFor(prompt); name != "" || order != 0 {
				t.Errorf("OrderedRequestFor a settled request = %q, %d", name, order)
			}
		}
	}
}

// TestSocketHandler_RegisterOrder lets requests take the handler at the same
// time: the one that ends up current must have the highest number of all.
func TestSocketHandler_RegisterOrder(t *testing.T) {
	t.Parallel()

	for range 500 {
		h := NewSocketHandler(nil, newTestLogger())
		requests := make([]pendingRequest, 8)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range requests {
			wg.Go(func() {
				<-start
				h.register(&requests[i])
			})
		}
		close(start)
		wg.Wait()

		current := h.pendingReq.Load()
		for i := range requests {
			if requests[i].order > current.order {
				t.Fatalf("request %d is current, but %d was numbered after it", current.order, requests[i].order)
			}
		}
	}
}

func waitForPending(t *testing.T, h *SocketHandler, want bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		if h.HasPending() == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for HasPending() == %v", want)
		default:
			time.Sleep(time.Millisecond)
		}
	}
}
