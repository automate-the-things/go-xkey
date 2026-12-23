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

// Package presence approves the virtual FIDO2 authenticator's user-presence
// requests over xkey's IPC socket when the daemon runs without a terminal.
package presence

import (
	"context"
	"log/slog"
	"sync/atomic"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// outcome is how a user presence request was settled.
type outcome int32

const (
	outcomeWaiting outcome = iota
	outcomeApproved
	outcomeDenied
	outcomeExpired // timed out, or its context was cancelled
)

// PendingRequest is one user presence request waiting for an answer. It is
// settled exactly once: an approval, a denial and an expiry all go through
// settle, and only the first of them takes effect.
type PendingRequest struct {
	handler *SocketHandler
	state   atomic.Int32  // holds an outcome
	settled chan struct{} // closed once state is final
}

// Approve approves this request, and never any other. It returns true only if
// this call settled the request, in which case the waiter gets the approval.
func (p *PendingRequest) Approve() bool {
	return p.settle(outcomeApproved)
}

// settle records result as the request's outcome unless it already has one,
// and reports whether it did.
func (p *PendingRequest) settle(result outcome) bool {
	if !p.state.CompareAndSwap(int32(outcomeWaiting), int32(result)) {
		return false
	}
	// A newer request may have taken the slot: leave that one alone.
	p.handler.pendingReq.CompareAndSwap(p, nil)
	close(p.settled)
	return true
}

// outcome returns the request's current outcome.
func (p *PendingRequest) outcome() outcome {
	return outcome(p.state.Load())
}

// SocketHandler implements authenticator.UserPresenceHandler for daemon mode. Instead of
// interactive terminal prompts, it receives user presence approvals via IPC
// (e.g. from a CLI touch command or desktop agent).
//
// The handler uses lock-free atomic operations for pending request management.
// All methods are safe for concurrent use.
type SocketHandler struct {
	pendingReq atomic.Pointer[PendingRequest]
	notifier   notify.Notifier
	logger     *slog.Logger
	auditLog   atomic.Pointer[audit.Logger]
	onResolved func(approved bool) // optional callback fired when a request resolves
}

// NewSocketHandler creates a SocketHandler that dispatches touch notifications
// through the provided Notifier and logs diagnostic messages to logger.
func NewSocketHandler(notifier notify.Notifier, logger *slog.Logger) *SocketHandler {
	return &SocketHandler{
		notifier: notifier,
		logger:   logger,
	}
}

// SetAuditLogger sets the audit logger for security event logging.
func (h *SocketHandler) SetAuditLogger(logger audit.Logger) {
	h.auditLog.Store(&logger)
}

// logUserPresence logs a user presence event to the audit log. Callers
// must propagate a non-nil return: op.Severity() (audit package) decides
// whether that failure is required to fail the caller.
func (h *SocketHandler) logUserPresence(op audit.OperationType, source string, success bool, details map[string]any) error {
	ptr := h.auditLog.Load()
	if ptr == nil {
		return nil
	}
	return (*ptr).LogUserPresenceEvent(op, source, success, details)
}

// SetOnResolved registers a callback that is invoked whenever a user presence
// request resolves — by approval, denial, or timeout. The approved parameter
// is true only when the user explicitly approved. This allows the GUI layer
// to clear pending UI state on timeout without polling.
func (h *SocketHandler) SetOnResolved(fn func(approved bool)) {
	h.onResolved = fn
}

// RequestUserPresence blocks until the pending request is approved, denied,
// timed out, or the context is cancelled. The Notifier is informed that touch
// is required so external agents can prompt the user.
func (h *SocketHandler) RequestUserPresence(ctx context.Context, req *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	timeout := req.Timeout
	if timeout == 0 {
		timeout = authenticator.DefaultUserPresenceTimeout
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Log the request before publishing it: a request whose audit record
	// cannot be written fails closed and leaves nothing for Approve to resolve.
	if auditErr := h.logUserPresence(audit.OpUserPresenceRequested, "fido2", true, map[string]any{
		"operation": req.Operation,
		"rpid":      req.RPID,
		"rp_name":   req.RPName,
		"user_name": req.UserName,
	}); auditErr != nil {
		return nil, auditErr
	}

	pending := &PendingRequest{
		handler: h,
		settled: make(chan struct{}),
	}
	h.pendingReq.Store(pending)

	// Fire notification; failures are logged but do not abort the UP request.
	if h.notifier != nil {
		touchReq := &notify.TouchRequest{
			Operation: req.Operation,
			RPID:      req.RPID,
			RPName:    req.RPName,
			UserName:  req.UserName,
		}
		if err := h.notifier.NotifyTouchRequired(touchReq); err != nil {
			h.logger.Warn("failed to send touch notification",
				slog.String("error", err.Error()),
				slog.String("rpid", req.RPID))
		}
	}

	select {
	case <-pending.settled:
	case <-timeoutCtx.Done():
		// Has no effect when an answer settled the request first: that
		// answer was reported to its caller, so it stands here too.
		pending.settle(outcomeExpired)
	}

	result := pending.outcome()
	if h.onResolved != nil {
		h.onResolved(result == outcomeApproved)
	}

	details := map[string]any{
		"operation": req.Operation,
		"rpid":      req.RPID,
	}
	switch result {
	case outcomeApproved:
		if auditErr := h.logUserPresence(audit.OpUserPresenceConfirmed, "fido2", true, details); auditErr != nil {
			return nil, auditErr
		}
		return &authenticator.UserPresenceResult{Approved: true}, nil

	case outcomeDenied:
		if auditErr := h.logUserPresence(audit.OpUserPresenceCancelled, "fido2", false, details); auditErr != nil {
			return nil, auditErr
		}
		return nil, authenticator.ErrUserPresenceDenied

	default:
		if auditErr := h.logUserPresence(audit.OpUserPresenceTimedOut, "fido2", false, details); auditErr != nil {
			return nil, auditErr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, authenticator.ErrUserPresenceTimeout
	}
}

// RequestUserVerification returns authenticator.ErrTerminalUnavailable because PIN entry
// over IPC is not supported in Phase 2. Callers that need user verification
// should compose this handler with an InteractiveHandler fallback.
func (h *SocketHandler) RequestUserVerification(ctx context.Context, req *authenticator.UserVerificationRequest) (*authenticator.UserVerificationResult, error) {
	return nil, authenticator.ErrTerminalUnavailable
}

// Pending returns the user presence request currently awaiting an answer, or
// nil if there is none. A caller that looks before it answers must answer the
// returned request: the handler may hold a different one by then.
func (h *SocketHandler) Pending() *PendingRequest {
	pending := h.pendingReq.Load()
	if pending == nil || pending.outcome() != outcomeWaiting {
		return nil
	}
	return pending
}

// HasPending reports whether a user presence request is currently awaiting
// approval or denial.
func (h *SocketHandler) HasPending() bool {
	return h.Pending() != nil
}

// Approve fulfills the pending user presence request with an approval. It
// returns true if a pending request was successfully claimed and approved,
// or false if there was no pending request.
func (h *SocketHandler) Approve() bool {
	pending := h.Pending()
	return pending != nil && pending.settle(outcomeApproved)
}

// Deny fulfills the pending user presence request with a denial. It returns
// true if a pending request was successfully claimed and denied, or false
// if there was no pending request.
func (h *SocketHandler) Deny() bool {
	pending := h.Pending()
	return pending != nil && pending.settle(outcomeDenied)
}

// Ensure SocketHandler implements authenticator.UserPresenceHandler at compile time.
var _ authenticator.UserPresenceHandler = (*SocketHandler)(nil)
