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

	"github.com/automate-the-things/go-xkey/pkg/audit"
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
// is the caller's job: pkg/config imports this package, so the resolution
// lives there (config.ResolveTCPTransport) and produces the *TCPOptIn.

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
	// TCPPolicyUnverified: the config directory is sealed (enterprise mode)
	// but its policy was not verified, so whether it locks TCP off is
	// unknown and the enable fails closed.
	TCPPolicyUnverified
	// TCPAuditFailed: the enable could not be audited (no audit logger, or
	// the write failed); Cause carries the write error.
	TCPAuditFailed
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
	switch e.Reason {
	case TCPPolicyLocked:
		return fmt.Sprintf("%v: refused by the enterprise policy (%s: true, %s: false); %s and %s cannot override a locked policy",
			ErrTCPTransportDisabled, tcpPolicyLockField, tcpPolicyAllowField, TCPTransportConfigKey, TCPTransportFlag)
	case TCPPolicyUnverified:
		return fmt.Sprintf("%v: the config directory is sealed by an enterprise policy that was not verified (no SO PIN), "+
			"so %s cannot be checked; supply the SO PIN to verify the policy", ErrTCPTransportDisabled, tcpPolicyLockField)
	case TCPAuditFailed:
		return fmt.Sprintf("%v: the enable could not be audited: %v", ErrTCPTransportDisabled, e.Cause)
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
// the enable is recorded through.
type TCPOptIn struct {
	// Command names the caller ("device relay", "e2eprobe").
	Command string
	// Source is TCPOptInSourceFlag or TCPOptInSourceConfigKey; empty
	// refuses.
	Source string
	// PolicyState, PolicyLocked and PolicyAllows describe the enterprise
	// policy for the audit event.
	PolicyState  string
	PolicyLocked bool
	PolicyAllows bool
	// Audit receives the OpPhoneTCPTransportEnabled event. It must not be
	// nil, and it must return write errors (audit.WriterLogger does).
	Audit audit.Logger
}

// EnableTCPTransport is the one gate in front of every TCP constructor. It
// refuses a nil opt-in or one with no source, and otherwise writes the
// OpPhoneTCPTransportEnabled audit event, refusing when that is impossible.
// Each call that returns nil has written exactly one event.
func EnableTCPTransport(o *TCPOptIn) error {
	if o == nil || o.Source == "" {
		return &TCPTransportDisabledError{Reason: TCPNotEnabled}
	}
	if o.Audit == nil {
		return &TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: errors.New("no audit logger")}
	}
	if err := o.Audit.LogServiceEvent(audit.OpPhoneTCPTransportEnabled, map[string]any{
		"command":       o.Command,
		"source":        o.Source,
		"policy_state":  o.PolicyState,
		"policy_locked": o.PolicyLocked,
		"policy_allows": o.PolicyAllows,
	}); err != nil {
		return &TCPTransportDisabledError{Reason: TCPAuditFailed, Cause: err}
	}
	return nil
}
