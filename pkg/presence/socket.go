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
	"crypto/rand"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// outcome is how a user presence request was settled.
type outcome int32

const (
	outcomeWaiting  outcome = iota
	outcomeSettling         // claimed; its audit record is being written
	outcomeApproved
	outcomeDenied
	outcomeExpired // timed out, or its context was cancelled
	outcomeFailed  // the audit record of its outcome could not be written
)

// auditRecord is how an outcome is recorded in the audit log.
type auditRecord struct {
	op      audit.OperationType
	success bool
}

var auditRecords = map[outcome]auditRecord{
	outcomeApproved: {op: audit.OpUserPresenceConfirmed, success: true},
	outcomeDenied:   {op: audit.OpUserPresenceCancelled},
	outcomeExpired:  {op: audit.OpUserPresenceTimedOut},
}

// pendingRequest is one user presence request waiting for an answer. It is
// settled exactly once: an approval, a denial and an expiry all go through
// settle, and only the first of them takes effect.
type pendingRequest struct {
	handler *SocketHandler
	name    string               // identifies this request, also in its audit records; never reused
	order   uint64               // grows with each request that takes the handler; set by register
	prompt  *notify.TouchRequest // the prompt raised for this request
	ctx     context.Context      // carries the request's deadline
	state   atomic.Int32         // holds an outcome
	err     error                // set with outcomeFailed; read only once settled is closed
	settled chan struct{}        // closed once state is final
}

// settle gives the request the outcome result unless another call claimed it
// first, and reports whether it did. An approval or a denial has no effect on
// a request whose deadline passed or whose context was cancelled: the request
// expires instead, even if its waiter has not noticed yet.
//
// The outcome's audit record is written before anyone learns the outcome. If
// that fails, the request fails, and settle, the waiter and the onResolved
// callback all see it, also when the outcome is the expiry a late answer found.
// A failed approval gets a further record that says it did not count.
func (p *pendingRequest) settle(result outcome) (bool, error) {
	if !p.state.CompareAndSwap(int32(outcomeWaiting), int32(outcomeSettling)) {
		return false, nil
	}
	settled := result
	if p.expired() {
		settled = outcomeExpired
	}

	err := recordOutcome(p.handler.auditLogger(), p.name, p.prompt.Operation, p.prompt.RPID, settled)
	if err != nil {
		p.err = err
		p.state.Store(int32(outcomeFailed))
	} else {
		p.state.Store(int32(settled))
	}
	// A newer request may have taken the slot: leave that one alone.
	p.handler.pendingReq.CompareAndSwap(p, nil)
	close(p.settled)

	return err == nil && settled == result, err
}

// recordRequest records in auditLog that a user presence request was made. name
// is its request id.
func recordRequest(auditLog audit.Logger, name string, req *authenticator.UserPresenceRequest) error {
	return logUserPresence(auditLog, audit.OpUserPresenceRequested, "fido2", true, map[string]any{
		audit.DetailRequestID: name,
		"ceremony":            req.Operation,
		"rpid":                req.RPID,
		"rp_name":             req.RPName,
		"user_name":           req.UserName,
	})
}

// recordOutcome records how the request name was settled. An error means that the
// outcome does not count. The record of an approval may be stored although its
// write failed, and the audit history is append-only, so a further record then
// says that the touch was refused. Both go to auditLog: a correction in another
// log than the record it corrects would leave that record standing.
func recordOutcome(auditLog audit.Logger, name, ceremony, rpid string, settled outcome) error {
	details := func() map[string]any {
		return map[string]any{audit.DetailRequestID: name, "ceremony": ceremony, "rpid": rpid}
	}
	record := auditRecords[settled]
	cause := logUserPresence(auditLog, record.op, "fido2", record.success, details())
	if cause == nil || settled != outcomeApproved {
		return cause
	}
	refusal := details()
	refusal["reason"] = "the touch was refused: the record of its confirmation failed"
	refusal["cause"] = cause.Error()
	if err := logUserPresence(auditLog, audit.OpUserPresenceCancelled, "fido2", false, refusal); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// expired reports whether the request's context was cancelled or its deadline
// passed. The deadline is compared too, because the context reports it only
// once its timer has run.
func (p *pendingRequest) expired() bool {
	if p.ctx.Err() != nil {
		return true
	}
	deadline, ok := p.ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// outcome returns the request's current outcome.
func (p *pendingRequest) outcome() outcome {
	return outcome(p.state.Load())
}

// SocketHandler implements authenticator.UserPresenceHandler for daemon mode. Instead of
// interactive terminal prompts, it receives user presence approvals via IPC
// (e.g. from a CLI touch command or desktop agent).
//
// The handler answers and settles requests with lock-free atomic operations; only
// taking the handler for a new request holds a lock, for its number.
// All methods are safe for concurrent use. The zero value is ready to use, with
// notifications and the audit log off.
type SocketHandler struct {
	registerMu sync.Mutex // makes numbering a request and publishing it one step
	pendingReq atomic.Pointer[pendingRequest]
	notifier   atomic.Pointer[notify.Notifier]
	logger     *slog.Logger
	auditLog   atomic.Pointer[audit.Logger]
	onResolved func(request string, order uint64, approved bool) // optional callback fired when a request resolves
}

// NewSocketHandler creates a SocketHandler that dispatches touch notifications
// through the provided Notifier and logs diagnostic messages to logger.
func NewSocketHandler(notifier notify.Notifier, logger *slog.Logger) *SocketHandler {
	h := &SocketHandler{logger: logger}
	h.SetNotifier(notifier)
	return h
}

// NewSocketHandlerWith creates a SocketHandler whose notifier needs the handler
// itself, for example to answer the request it prompts for. makeNotifier gets
// the handler while it is still being made: it must only keep it, and not use
// it before NewSocketHandlerWith returns. An error of makeNotifier is returned
// as it is, with no handler.
func NewSocketHandlerWith(makeNotifier func(*SocketHandler) (notify.Notifier, error), logger *slog.Logger) (*SocketHandler, error) {
	h := NewSocketHandler(nil, logger)
	notifier, err := makeNotifier(h)
	if err != nil {
		return nil, err
	}
	h.SetNotifier(notifier)
	return h, nil
}

// SetNotifier replaces the notifier that later requests prompt through. A nil
// notifier turns the prompts off. A request that has already loaded the old
// notifier may still call it, so the caller must not close that one before the
// request has ended.
func (h *SocketHandler) SetNotifier(notifier notify.Notifier) {
	h.notifier.Store(&notifier)
}

// currentNotifier returns the current notifier, or nil if there is none.
func (h *SocketHandler) currentNotifier() notify.Notifier {
	if ptr := h.notifier.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

// log returns the logger for diagnostic messages, slog's default if none is set.
func (h *SocketHandler) log() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return slog.Default()
}

// SetAuditLogger sets the audit logger for security event logging. A nil
// logger turns it off.
func (h *SocketHandler) SetAuditLogger(logger audit.Logger) {
	h.auditLog.Store(&logger)
}

// auditLogger returns the current audit logger, or nil if there is none.
func (h *SocketHandler) auditLogger() audit.Logger {
	if ptr := h.auditLog.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

// logUserPresence logs a user presence event to logger; a nil logger drops it.
// Callers must propagate a non-nil return: op.Severity() (audit package)
// decides whether that failure is required to fail the caller.
func logUserPresence(logger audit.Logger, op audit.OperationType, source string, success bool, details map[string]any) error {
	if logger == nil {
		return nil
	}
	return logger.LogUserPresenceEvent(op, source, success, details)
}

// SetOnResolved registers a callback that is invoked whenever a user presence
// request resolves — by approval, denial, or timeout. The approved parameter
// is true only when the user explicitly approved and the approval was recorded. This allows the GUI layer
// to clear pending UI state on timeout without polling.
//
// request is the name of the request that resolved, and order its number, the one
// OrderedRequestFor gives. By the time the callback runs the handler may hold a
// newer request, so a caller that shows a prompt must compare the number before
// it closes it: a prompt with a higher number is still open.
func (h *SocketHandler) SetOnResolved(fn func(request string, order uint64, approved bool)) {
	h.onResolved = fn
}

// lastOrder is the number of the newest request of any SocketHandler in this
// process. It is not a field of the handler: a client that ignores numbers lower
// than the newest it saw must accept the requests of a handler made later.
var lastOrder atomic.Uint64

// register makes p the current request and numbers it. The lock keeps the numbers
// in the order in which the requests became current.
func (h *SocketHandler) register(p *pendingRequest) {
	h.registerMu.Lock()
	defer h.registerMu.Unlock()
	p.order = lastOrder.Add(1)
	h.pendingReq.Store(p)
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
	name := rand.Text()
	if auditErr := recordRequest(h.auditLogger(), name, req); auditErr != nil {
		return nil, auditErr
	}

	pending := &pendingRequest{
		handler: h,
		name:    name,
		prompt: &notify.TouchRequest{
			Operation: req.Operation,
			RPID:      req.RPID,
			RPName:    req.RPName,
			UserName:  req.UserName,
		},
		ctx:     timeoutCtx,
		settled: make(chan struct{}),
	}
	h.register(pending)

	// Fire notification; failures are logged but do not abort the UP request.
	if notifier := h.currentNotifier(); notifier != nil {
		if err := notifier.NotifyTouchRequired(pending.prompt); err != nil {
			h.log().Warn("failed to send touch notification",
				slog.String("error", err.Error()),
				slog.String("rpid", req.RPID))
		}
	}

	select {
	case <-pending.settled:
	case <-timeoutCtx.Done():
		// Has no effect when an answer claimed the request first: that
		// answer is reported to its caller, so it stands here too. The
		// audit error, if any, is read from the request below.
		_, _ = pending.settle(outcomeExpired)
		<-pending.settled
	}

	result := pending.outcome()
	if h.onResolved != nil {
		h.onResolved(name, pending.order, result == outcomeApproved)
	}

	switch result {
	case outcomeApproved:
		return &authenticator.UserPresenceResult{Approved: true}, nil
	case outcomeDenied:
		return nil, authenticator.ErrUserPresenceDenied
	case outcomeFailed:
		return nil, pending.err
	default:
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

// PendingRequest names the user presence request that holds the handler, or
// returns "" if there is none. A request that is being settled still counts,
// so a caller that gets "" knows that no request was there at all. A caller
// that looks before it answers must answer the request it saw, by name: the
// handler may hold a different one by then.
func (h *SocketHandler) PendingRequest() string {
	if pending := h.pendingReq.Load(); pending != nil {
		return pending.name
	}
	return ""
}

// RequestFor names the request that raised the given prompt, or returns "" if
// that request no longer holds the handler. prompt must be the value the
// notifier received, not a copy.
func (h *SocketHandler) RequestFor(prompt *notify.TouchRequest) string {
	name, _ := h.OrderedRequestFor(prompt)
	return name
}

// OrderedRequestFor is RequestFor with the number of the request, which is 0 if
// there is no name. A request that became current later has a higher number, also
// when its notification runs first.
func (h *SocketHandler) OrderedRequestFor(prompt *notify.TouchRequest) (name string, order uint64) {
	if pending := h.pendingReq.Load(); pending != nil && pending.prompt == prompt {
		return pending.name, pending.order
	}
	return "", 0
}

// HasPending reports whether a user presence request is currently awaiting
// approval or denial.
func (h *SocketHandler) HasPending() bool {
	pending := h.pendingReq.Load()
	return pending != nil && pending.outcome() == outcomeWaiting && !pending.expired()
}

// ApproveRequest approves the named request, and never any other. It returns
// true only if this call settled the request and the approval was recorded, in
// which case the waiter gets the approval. It returns false for a request that
// was answered, expired or replaced, and an error if the audit record it had
// to write, of the approval or of an expiry it found, could not be written, in
// which case the request fails.
func (h *SocketHandler) ApproveRequest(name string) (bool, error) {
	return h.answer(name, outcomeApproved)
}

// DenyRequest denies the named request, with the same rules as ApproveRequest.
func (h *SocketHandler) DenyRequest(name string) (bool, error) {
	return h.answer(name, outcomeDenied)
}

func (h *SocketHandler) answer(name string, result outcome) (bool, error) {
	pending := h.pendingReq.Load()
	if pending == nil || pending.name != name {
		return false, nil
	}
	return pending.settle(result)
}

// Approve approves whichever request is pending. It returns true if a request
// was claimed and approved, or false if there was none or its approval could
// not be recorded.
func (h *SocketHandler) Approve() bool {
	approved, err := h.ApproveRequest(h.PendingRequest())
	h.logAnswerFailure(err)
	return approved
}

// Deny denies whichever request is pending. It returns true if a request was
// claimed and denied, or false if there was none or its denial could not be
// recorded.
func (h *SocketHandler) Deny() bool {
	denied, err := h.DenyRequest(h.PendingRequest())
	h.logAnswerFailure(err)
	return denied
}

// logAnswerFailure logs an audit failure for the callers that only get a bool.
func (h *SocketHandler) logAnswerFailure(err error) {
	if err != nil {
		h.log().Error("failed to record the answer to a user presence request",
			slog.String("error", err.Error()))
	}
}

// AuditedHandler records the user presence requests of a handler that keeps no
// audit records itself, such as the terminal prompt, by the same rules as
// SocketHandler: the request is recorded before the user is asked, and an answer
// counts only once it is recorded. User verification is passed on as it is.
type AuditedHandler struct {
	authenticator.UserPresenceHandler
	auditLog audit.Logger
}

// NewAuditedHandler returns an AuditedHandler that asks handler and writes its
// records to auditLog.
func NewAuditedHandler(handler authenticator.UserPresenceHandler, auditLog audit.Logger) *AuditedHandler {
	return &AuditedHandler{UserPresenceHandler: handler, auditLog: auditLog}
}

// RequestUserPresence asks the wrapped handler and returns its answer. If a record
// cannot be written, it returns that error instead, and the touch is refused.
func (h *AuditedHandler) RequestUserPresence(ctx context.Context, req *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	name := rand.Text()
	if err := recordRequest(h.auditLog, name, req); err != nil {
		return nil, err
	}
	result, err := h.UserPresenceHandler.RequestUserPresence(ctx, req)
	if err == nil {
		// An answer that came after the request was cancelled does not count.
		err = ctx.Err()
	}
	settled := outcomeDenied
	switch {
	case err == nil && result != nil && result.Approved:
		settled = outcomeApproved
	case errors.Is(err, authenticator.ErrUserPresenceTimeout), ctx.Err() != nil:
		settled = outcomeExpired
	case err == nil:
		err = authenticator.ErrUserPresenceDenied
	}
	if auditErr := recordOutcome(h.auditLog, name, req.Operation, req.RPID, settled); auditErr != nil {
		return nil, auditErr
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Ensure the handlers implement authenticator.UserPresenceHandler at compile time.
var (
	_ authenticator.UserPresenceHandler = (*SocketHandler)(nil)
	_ authenticator.UserPresenceHandler = (*AuditedHandler)(nil)
)
