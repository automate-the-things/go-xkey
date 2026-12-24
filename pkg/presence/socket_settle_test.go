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

package presence

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// promptHook runs in the waiter's own goroutine, after its request is
// published and before it waits: whatever the hook does comes first.
type promptHook func()

func (f promptHook) NotifyTouchRequired(*notify.TouchRequest) error {
	f()
	return nil
}

func (f promptHook) Close() error { return nil }

// startRequest publishes a long-lived request and returns once it is pending.
func startRequest(t *testing.T, h *SocketHandler, prompts <-chan struct{}) <-chan error {
	t.Helper()
	done := runPresence(h, auditTestRequest(time.Hour))
	select {
	case <-prompts:
	case <-time.After(3 * time.Second):
		t.Fatal("the request was not published")
	}
	return done
}

// approveNamed approves the named request and fails the test on an audit error.
func approveNamed(t *testing.T, h *SocketHandler, name string) bool {
	t.Helper()
	approved, err := h.ApproveRequest(name)
	if err != nil {
		t.Errorf("ApproveRequest: %v", err)
	}
	return approved
}

// TestSocketHandler_ApproveRequestNeverReachesALaterRequest settles the request a
// touch saw and publishes another one before the touch claims.
func TestSocketHandler_ApproveRequestNeverReachesALaterRequest(t *testing.T) {
	t.Parallel()

	prompts := make(chan struct{}, 1)
	h := NewSocketHandler(promptHook(func() { prompts <- struct{}{} }), newTestLogger())

	first := startRequest(t, h, prompts)
	seen := h.PendingRequest()
	if seen == "" {
		t.Fatal("PendingRequest named nothing with a request waiting")
	}
	if !h.Deny() {
		t.Fatal("Deny did not settle the first request")
	}
	if err := awaitResult(t, first); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("first request error = %v, want ErrUserPresenceDenied", err)
	}

	second := startRequest(t, h, prompts)
	if approveNamed(t, h, seen) {
		t.Error("ApproveRequest claimed a request that was already denied")
	}
	if !h.HasPending() {
		t.Fatal("the touch for the first request settled the second one")
	}
	if !h.Deny() {
		t.Fatal("Deny did not settle the second request")
	}
	if err := awaitResult(t, second); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("second request error = %v, want ErrUserPresenceDenied", err)
	}
}

// TestSocketHandler_ExpiryMeetsAnswer lets an answer and an expiry meet on one
// request, in each order, and checks that everyone is told of the same winner.
// Both happen while the notifier still blocks, before the waiter waits.
func TestSocketHandler_ExpiryMeetsAnswer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		answer       func(*SocketHandler) bool
		answerFirst  bool
		cancelled    bool // the context is cancelled instead of the timeout elapsing
		wantErr      error
		wantApproved bool
		wantAudit    audit.OperationType
	}{
		{name: "approval before timeout", answer: (*SocketHandler).Approve, answerFirst: true,
			wantApproved: true, wantAudit: audit.OpUserPresenceConfirmed},
		{name: "approval before cancel", answer: (*SocketHandler).Approve, answerFirst: true, cancelled: true,
			wantApproved: true, wantAudit: audit.OpUserPresenceConfirmed},
		{name: "denial before timeout", answer: (*SocketHandler).Deny, answerFirst: true,
			wantErr: authenticator.ErrUserPresenceDenied, wantAudit: audit.OpUserPresenceCancelled},
		{name: "timeout before approval", answer: (*SocketHandler).Approve,
			wantErr: authenticator.ErrUserPresenceTimeout, wantAudit: audit.OpUserPresenceTimedOut},
		{name: "timeout before denial", answer: (*SocketHandler).Deny,
			wantErr: authenticator.ErrUserPresenceTimeout, wantAudit: audit.OpUserPresenceTimedOut},
		{name: "cancel before approval", answer: (*SocketHandler).Approve, cancelled: true,
			wantErr: context.Canceled, wantAudit: audit.OpUserPresenceTimedOut},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// With both events ready the waiter may wake up for either one,
			// so repeat until both wake-ups have certainly been seen.
			for range 64 {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()

					var (
						h        *SocketHandler
						answered bool
						resolved []bool
					)
					h = NewSocketHandler(promptHook(func() {
						seen := h.PendingRequest()
						if tt.answerFirst {
							answered = tt.answer(h)
						}
						if tt.cancelled {
							cancel()
						} else {
							// Fake time: returns once the deadline passed.
							<-time.After(2 * time.Minute)
						}
						if !tt.answerFirst {
							answered = tt.answer(h) || approveNamed(t, h, seen)
						}
					}), newTestLogger())
					logger := &recordingAuditLogger{}
					h.SetAuditLogger(logger)
					h.SetOnResolved(func(approved bool) {
						resolved = append(resolved, approved)
					})

					result, err := h.RequestUserPresence(ctx, auditTestRequest(time.Minute))

					if answered != tt.answerFirst {
						t.Fatalf("the answer reported %v, want %v", answered, tt.answerFirst)
					}
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("waiter error = %v, want %v", err, tt.wantErr)
					}
					if approved := result != nil && result.Approved; approved != tt.wantApproved {
						t.Fatalf("waiter approved = %v, want %v", approved, tt.wantApproved)
					}
					if len(resolved) != 1 || resolved[0] != tt.wantApproved {
						t.Fatalf("onResolved calls = %v, want one %v", resolved, tt.wantApproved)
					}
					assertOps(t, logger.recorded(), audit.OpUserPresenceRequested, tt.wantAudit)
					if h.HasPending() || h.PendingRequest() != "" {
						t.Fatal("a settled request is still pending")
					}
				})
			}
		})
	}
}

// TestSocketHandler_LateAnswerAfterExpiry lets the waiter itself expire the
// request, and answers it from the callback that reports the expiry.
func TestSocketHandler_LateAnswerAfterExpiry(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var seen string
		var h *SocketHandler
		h = NewSocketHandler(promptHook(func() { seen = h.PendingRequest() }), newTestLogger())
		resolved := 0
		h.SetOnResolved(func(approved bool) {
			resolved++
			if approved {
				t.Error("the callback saw an approval")
			}
			if h.Approve() || h.Deny() || approveNamed(t, h, seen) {
				t.Error("an answer claimed an expired request")
			}
		})
		_, err := h.RequestUserPresence(t.Context(), auditTestRequest(time.Minute))
		if !errors.Is(err, authenticator.ErrUserPresenceTimeout) {
			t.Fatalf("waiter error = %v, want ErrUserPresenceTimeout", err)
		}
		if resolved != 1 {
			t.Fatalf("onResolved ran %d times, want 1", resolved)
		}
	})
}

// settlingAudit is an audit logger that calls during while the record of op is
// being written, and then fails the write with err.
type settlingAudit struct {
	audit.Logger
	op     audit.OperationType
	during func()
	err    error
}

func (l *settlingAudit) LogUserPresenceEvent(op audit.OperationType, _ string, _ bool, _ map[string]any) error {
	if op != l.op {
		return nil
	}
	l.during()
	return l.err
}

// TestSocketHandler_ApprovalWaitsForItsRecord checks that nobody is told of an
// approval while its record is being written, nor after that write failed, and
// that the request still holds the handler meanwhile.
func TestSocketHandler_ApprovalWaitsForItsRecord(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
	}{
		{name: "recorded"},
		{name: "write failed", err: errAuditWrite},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			prompts := make(chan struct{}, 1)
			h := NewSocketHandler(promptHook(func() { prompts <- struct{}{} }), newTestLogger())
			callback := make(chan bool, 1)
			h.SetOnResolved(func(approved bool) { callback <- approved })

			var done <-chan error
			var seen string
			h.SetAuditLogger(&settlingAudit{op: audit.OpUserPresenceConfirmed, err: tt.err, during: func() {
				if len(done) != 0 || len(callback) != 0 {
					t.Error("the request was resolved before its record was written")
				}
				if h.HasPending() || h.Deny() {
					t.Error("a claimed request can still be answered")
				}
				if h.PendingRequest() != seen {
					t.Error("a claimed request no longer holds the handler")
				}
			}})
			done = startRequest(t, h, prompts)
			seen = h.PendingRequest()

			approved, err := h.ApproveRequest(seen)
			if !errors.Is(err, tt.err) || approved != (tt.err == nil) {
				t.Errorf("ApproveRequest = %v, %v; want error %v", approved, err, tt.err)
			}
			if err := awaitResult(t, done); !errors.Is(err, tt.err) {
				t.Errorf("waiter error = %v, want %v", err, tt.err)
			}
			if got := <-callback; got != (tt.err == nil) {
				t.Errorf("callback approved = %v", got)
			}
		})
	}
}

// TestSocketHandler_RequestFor names a request only by the prompt it raised.
func TestSocketHandler_RequestFor(t *testing.T) {
	t.Parallel()

	raised := make(promptCapture, 1)
	h := NewSocketHandler(raised, newTestLogger())

	first := runPresence(h, auditTestRequest(time.Hour))
	promptA := <-raised
	nameA := h.RequestFor(promptA)
	if nameA == "" || nameA != h.PendingRequest() {
		t.Fatalf("RequestFor = %q, want the pending request %q", nameA, h.PendingRequest())
	}
	same := *promptA
	if h.RequestFor(&same) != "" || h.RequestFor(nil) != "" {
		t.Error("a prompt that no request raised was given a name")
	}
	h.Deny()
	if err := awaitResult(t, first); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("first request error = %v", err)
	}
	if h.RequestFor(promptA) != "" {
		t.Error("RequestFor named a settled request")
	}

	second := runPresence(h, auditTestRequest(time.Hour))
	promptB := <-raised
	if h.RequestFor(promptA) != "" || h.RequestFor(promptB) == nameA {
		t.Error("the prompt of the first request leads to the second one")
	}
	if denied, err := h.DenyRequest(nameA); denied || err != nil {
		t.Errorf("DenyRequest for a settled request = %v, %v", denied, err)
	}
	if denied, err := h.DenyRequest(h.RequestFor(promptB)); !denied || err != nil {
		t.Errorf("DenyRequest for the pending request = %v, %v", denied, err)
	}
	if err := awaitResult(t, second); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("second request error = %v", err)
	}
}

// promptCapture passes on each prompt it is given.
type promptCapture chan *notify.TouchRequest

func (p promptCapture) NotifyTouchRequired(req *notify.TouchRequest) error {
	p <- req
	return nil
}

func (p promptCapture) Close() error { return nil }

// TestSocketHandler_OneAnswerWins answers one request from many goroutines:
// exactly one answer is accepted, and the waiter gets that one.
func TestSocketHandler_OneAnswerWins(t *testing.T) {
	t.Parallel()

	prompts := make(chan struct{}, 1)
	h := NewSocketHandler(promptHook(func() { prompts <- struct{}{} }), newTestLogger())
	done := startRequest(t, h, prompts)
	seen := h.PendingRequest()

	var approvals, denials atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if approveNamed(t, h, seen) {
				approvals.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			if h.Deny() {
				denials.Add(1)
			}
		}()
	}
	wg.Wait()

	if total := approvals.Load() + denials.Load(); total != 1 {
		t.Fatalf("%d answers were accepted, want 1", total)
	}
	err := awaitResult(t, done)
	if approvals.Load() == 1 && err != nil {
		t.Fatalf("the approval won but the waiter got %v", err)
	}
	if denials.Load() == 1 && !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("the denial won but the waiter got %v", err)
	}
}
