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
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// alreadyExpired is a request timeout that has elapsed before the request is
// published, so its waiter never has to be waited for.
const alreadyExpired = -time.Second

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

// TestPendingRequest_ApproveNeverReachesALaterRequest settles the request a
// touch saw and publishes another one before the touch claims.
func TestPendingRequest_ApproveNeverReachesALaterRequest(t *testing.T) {
	t.Parallel()

	prompts := make(chan struct{}, 1)
	h := NewSocketHandler(promptHook(func() { prompts <- struct{}{} }), newTestLogger())

	first := startRequest(t, h, prompts)
	seen := h.Pending()
	if seen == nil {
		t.Fatal("Pending returned nil with a request waiting")
	}
	if !h.Deny() {
		t.Fatal("Deny did not settle the first request")
	}
	if err := awaitResult(t, first); !errors.Is(err, authenticator.ErrUserPresenceDenied) {
		t.Fatalf("first request error = %v, want ErrUserPresenceDenied", err)
	}

	second := startRequest(t, h, prompts)
	if seen.Approve() {
		t.Error("Approve claimed a request that was already denied")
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
				ctx, cancel := context.WithCancel(context.Background())
				req := auditTestRequest(alreadyExpired)
				if tt.cancelled {
					req.Timeout = time.Hour
				}

				var (
					h        *SocketHandler
					seen     *PendingRequest
					answered bool
					resolved []bool
				)
				h = NewSocketHandler(promptHook(func() {
					seen = h.Pending()
					if tt.answerFirst {
						answered = tt.answer(h)
					}
					if tt.cancelled {
						cancel()
					}
				}), newTestLogger())
				logger := &recordingAuditLogger{}
				h.SetAuditLogger(logger)
				h.SetOnResolved(func(approved bool) {
					resolved = append(resolved, approved)
					if !tt.answerFirst {
						answered = tt.answer(h) || seen.Approve()
					}
				})

				result, err := h.RequestUserPresence(ctx, req)
				cancel()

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
				if h.HasPending() {
					t.Fatal("a settled request is still pending")
				}
			}
		})
	}
}

// TestPendingRequest_OneAnswerWins answers one request from many goroutines:
// exactly one answer is accepted, and the waiter gets that one.
func TestPendingRequest_OneAnswerWins(t *testing.T) {
	t.Parallel()

	prompts := make(chan struct{}, 1)
	h := NewSocketHandler(promptHook(func() { prompts <- struct{}{} }), newTestLogger())
	done := startRequest(t, h, prompts)
	seen := h.Pending()

	var approvals, denials atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if seen.Approve() {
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
