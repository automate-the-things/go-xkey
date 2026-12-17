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

package pairing

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/internal/tcpoptin"
)

// TCP transport opt-in (SPEC row phone-tcp-opt-in, go-xkey #39).
//
// The desktop's TCP pairing transport and relay are off by default. Every
// TCP constructor -- NewTCPTransport here and phone.NewTCPPairingServer --
// calls EnableTCPTransport first, before anything is dialled or bound, with
// the *TCPOptIn its config carries. A nil opt-in (the zero value of either
// config, or a nil config) refuses.
//
// EnableTCPTransport is also where the enable is audited: it writes exactly
// one OpPhoneTCPTransportEnabled event through the opt-in's audit logger
// before it lets the constructor proceed, and a missing logger or a failed
// write refuses. A direct Go caller of either constructor therefore cannot
// enable TCP without the audit event.
//
// Resolving the opt-in (the config key, the flag and the enterprise policy)
// is the shared resolver's job: pkg/config imports this package, so the
// resolution lives there (config.ResolveTCPTransport), and it is the only
// producer of a *TCPOptIn the gate accepts (an opaque value from
// pkg/internal/tcpoptin, which code outside pkg/ cannot construct).

const (
	// TCPTransportConfigKey is the configuration key that enables the TCP
	// pairing transport and relay (default false).
	TCPTransportConfigKey = "phone.tcp_transport_enabled"

	// TCPTransportFlag is the command-line flag that enables the TCP
	// pairing transport and relay for one invocation.
	TCPTransportFlag = "--enable-tcp"

	// TCPOptInSourceFlag and TCPOptInSourceConfigKey are the sources of an
	// enable, as the audit event names them.
	TCPOptInSourceFlag      = "flag " + TCPTransportFlag
	TCPOptInSourceConfigKey = "config " + TCPTransportConfigKey
)

// The enterprise policy fields that can lock TCP off.
const (
	tcpPolicyAllowField = "policy.phone_allow_tcp_transport"
	tcpPolicyLockField  = "policy.lock_phone_transport_policy"
)

// ErrTCPTransportDisabled is the sentinel every TCP transport refusal
// matches with errors.Is. The concrete error is *TCPTransportDisabledError.
var ErrTCPTransportDisabled = errors.New("pairing: TCP transport is disabled")

// TCPRefusalReason says why the TCP transport was refused.
type TCPRefusalReason int

const (
	// TCPNotEnabled: neither the config key nor the flag enabled it (the
	// default).
	TCPNotEnabled TCPRefusalReason = iota
	// TCPPolicyLocked: a sealed, verified enterprise policy locks the phone
	// transport and does not allow TCP; the key and the flag cannot
	// override it.
	TCPPolicyLocked
	// TCPPolicyUnverified: the xkey home or the config directory is sealed
	// (enterprise mode) but the policy was not verified, so whether it locks TCP off is
	// unknown and the enable fails closed.
	TCPPolicyUnverified
	// TCPAuditFailed: the enable could not be audited (no audit logger, or
	// the write failed, or the logger cannot confirm a write); Cause
	// carries the write error.
	TCPAuditFailed
	// TCPOptInInvalid: the opt-in is not one the resolver issued (the zero
	// value or a hand-built one, an unrecognized source or policy state, or
	// a lock reported outside a sealed, verified policy); Cause says which.
	TCPOptInInvalid
	// TCPIdentityMismatch: the process runs as a different account from
	// the one that owns the config and the store it would use (sudo), so
	// whose policy applies is not this process's to decide; Cause says
	// which account or path.
	TCPIdentityMismatch
)

// The xkey CLI's SO PIN inputs, named in the unverified-policy refusal.
const (
	soPINStdinFlag = "so-pin-stdin"
	soPINEnvVar    = "XKEY_SO_PIN"
)

// TCPPolicyStateUnsealed and TCPPolicyStateSealedVerified are the policy
// states a resolved opt-in may carry (config.PolicyState's String values);
// any other state is refused.
const (
	TCPPolicyStateUnsealed       = "unsealed"
	TCPPolicyStateSealedVerified = "sealed-verified"
)

// TCPTransportDisabledError is the typed refusal of the TCP pairing
// transport. Its message names what enables it or what refused it.
type TCPTransportDisabledError struct {
	Reason TCPRefusalReason
	// Cause is the underlying error, for TCPAuditFailed.
	Cause error
}

// Error implements error.
func (e *TCPTransportDisabledError) Error() string {
	// Every refusal names both opt-ins (SPEC row phone-tcp-opt-in), with
	// the cause that stopped them.
	switch e.Reason {
	case TCPPolicyLocked:
		return fmt.Sprintf("%v: refused by the enterprise policy (%s: true, %s: false); the config key %s and the flag %s cannot override a locked policy",
			ErrTCPTransportDisabled, tcpPolicyLockField, tcpPolicyAllowField, TCPTransportConfigKey, TCPTransportFlag)
	case TCPPolicyUnverified:
		return fmt.Sprintf("%v: the xkey home or the config directory is sealed by an enterprise policy that was not verified, so whether %s locks TCP off is unknown "+
			"and neither the config key %s nor the flag %s can enable it; supply the SO PIN to verify the policy "+
			"(the xkey CLI: --%s or %s; e2eprobe: %s)",
			ErrTCPTransportDisabled, tcpPolicyLockField, TCPTransportConfigKey, TCPTransportFlag, soPINStdinFlag, soPINEnvVar, soPINEnvVar)
	case TCPAuditFailed:
		return fmt.Sprintf("%v: the enable by the config key %s or the flag %s could not be audited: %v",
			ErrTCPTransportDisabled, TCPTransportConfigKey, TCPTransportFlag, e.Cause)
	case TCPIdentityMismatch:
		return fmt.Sprintf("%v: %v; neither the config key %s nor the flag %s enables TCP for another account's config or store: "+
			"run the command as the account that owns them, without sudo",
			ErrTCPTransportDisabled, e.Cause, TCPTransportConfigKey, TCPTransportFlag)
	case TCPOptInInvalid:
		return fmt.Sprintf("%v: the opt-in is not a resolved enable (%v); enable it with the config key %s: true or the flag %s",
			ErrTCPTransportDisabled, e.Cause, TCPTransportConfigKey, TCPTransportFlag)
	default:
		return fmt.Sprintf("%v: it is off by default; enable it with the config key %s: true or the flag %s",
			ErrTCPTransportDisabled, TCPTransportConfigKey, TCPTransportFlag)
	}
}

// Is makes errors.Is(err, ErrTCPTransportDisabled) match.
func (e *TCPTransportDisabledError) Is(target error) bool {
	return target == ErrTCPTransportDisabled
}

// Unwrap exposes the cause (an *audit.ErrAuditWriteFailed for a failed
// write).
func (e *TCPTransportDisabledError) Unwrap() error {
	return e.Cause
}

// TCPOptIn is a resolved enable of the TCP pairing transport: what enabled
// it, the enterprise policy it was checked against, and the audit logger
// the enable is recorded through. It is opaque: its fields are unexported
// and only config.ResolveTCPTransport (the shared resolver) issues one, so
// a caller cannot declare its own source, policy state or lock decision.
// The zero value, or any value the resolver did not issue, refuses with
// TCPOptInInvalid.
//
// The audit logger the resolver was given must be an
// audit.ConfirmingLogger (audit.WriterLogger): a logger whose nil return
// may mean "filtered out" (audit.SlogLogger under a level that drops the
// event) is refused.
type TCPOptIn = tcpoptin.Decision

// EnableTCPTransport is the one gate in front of every TCP constructor. It
// refuses a nil opt-in and one the resolver did not issue or could not
// have produced (checkTCPOptIn), and otherwise writes the
// OpPhoneTCPTransportEnabled audit event, refusing when that is impossible.
// Each call that returns nil has written exactly one event.
func EnableTCPTransport(o *TCPOptIn) error {
	if o == nil {
		return &TCPTransportDisabledError{Reason: TCPNotEnabled}
	}
	if err := checkTCPOptIn(o); err != nil {
		return err
	}
	if isNilLogger(o.Audit()) {
		return &TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: errors.New("no audit logger")}
	}
	sink, ok := o.Audit().(audit.ConfirmingLogger)
	if !ok {
		return &TCPTransportDisabledError{Reason: TCPAuditFailed,
			Cause: fmt.Errorf("audit logger %T does not confirm its writes", o.Audit())}
	}
	if err := sink.LogServiceEvent(audit.OpPhoneTCPTransportEnabled, map[string]any{
		"command":       o.Command(),
		"source":        o.Source(),
		"policy_state":  o.PolicyState(),
		"policy_locked": o.PolicyLocked(),
		"policy_allows": o.PolicyAllows(),
	}); err != nil {
		return &TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: err}
	}
	return nil
}

// isNilLogger reports whether l is nil or an interface holding a nil
// pointer (a typed nil such as (*audit.WriterLogger)(nil)), which would
// panic on its first write rather than return the refusal.
func isNilLogger(l audit.Logger) bool {
	if l == nil {
		return true
	}
	v := reflect.ValueOf(l)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// checkTCPOptIn enforces what a resolved opt-in can say: issued by the
// resolver (never the zero value or a hand-built one), a recognized source
// and policy state, a lock only under a sealed, verified policy, and never
// a locked denial.
func checkTCPOptIn(o *TCPOptIn) error {
	if !o.Issued() {
		return &TCPTransportDisabledError{Reason: TCPOptInInvalid,
			Cause: errors.New("the opt-in was not issued by the TCP transport resolver (config.ResolveTCPTransport)")}
	}
	switch o.Source() {
	case TCPOptInSourceFlag, TCPOptInSourceConfigKey:
	default:
		return &TCPTransportDisabledError{Reason: TCPOptInInvalid,
			Cause: fmt.Errorf("unrecognized source %q", o.Source())}
	}
	switch o.PolicyState() {
	case TCPPolicyStateUnsealed, TCPPolicyStateSealedVerified:
	default:
		return &TCPTransportDisabledError{Reason: TCPOptInInvalid,
			Cause: fmt.Errorf("unrecognized policy state %q", o.PolicyState())}
	}
	if o.PolicyLocked() && o.PolicyState() != TCPPolicyStateSealedVerified {
		return &TCPTransportDisabledError{Reason: TCPOptInInvalid,
			Cause: fmt.Errorf("a locked policy in state %q", o.PolicyState())}
	}
	if o.PolicyLocked() && !o.PolicyAllows() {
		return &TCPTransportDisabledError{Reason: TCPPolicyLocked}
	}
	return nil
}
