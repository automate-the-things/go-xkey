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

package config

import (
	"fmt"
	"log/slog"
	"strconv"

	"github.com/spf13/viper"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// TCPTransportSource names what enabled the TCP phone transport.
type TCPTransportSource string

const (
	// TCPTransportSourceNone means that nothing enabled TCP.
	TCPTransportSourceNone TCPTransportSource = ""
	// TCPTransportSourceKey is the config key phone.tcp_transport_enabled.
	TCPTransportSourceKey TCPTransportSource = "key"
	// TCPTransportSourceFlag is the --enable-tcp flag.
	TCPTransportSourceFlag TCPTransportSource = "flag"
)

// Enabled reports whether TCP is enabled.
func (s TCPTransportSource) Enabled() bool { return s != TCPTransportSourceNone }

// LockPhoneTransportPolicyKey is the policy field that makes
// phone_allow_tcp_transport binding.
const LockPhoneTransportPolicyKey = "lock_phone_transport_policy"

// TCPTransportPolicyError refuses the TCP phone transport because the sealed
// policy locks it off. The config key and the flag cannot lift the refusal, so
// the message does not offer them. It matches pairing.ErrTCPTransportDisabled,
// the sentinel of every TCP transport refusal.
type TCPTransportPolicyError struct {
	// Policy is the policy field that refuses, LockPhoneTransportPolicyKey.
	Policy string
}

// Error implements error.
func (e *TCPTransportPolicyError) Error() string {
	return fmt.Sprintf("the TCP transport is refused by the enterprise policy: %s is set and phone_allow_tcp_transport is not", e.Policy)
}

// Is matches pairing.ErrTCPTransportDisabled.
func (e *TCPTransportPolicyError) Is(target error) bool {
	return target == pairing.ErrTCPTransportDisabled
}

// TCPTransportPolicyUnverifiedError refuses the TCP phone transport because
// the enterprise policy is sealed and the run cannot verify it: the run cannot
// know whether the Security Officer locked TCP off. It matches
// pairing.ErrTCPTransportDisabled, the sentinel of every TCP transport refusal.
type TCPTransportPolicyUnverifiedError struct {
	// Cause is why the check of the policy failed. It is nil when no SO PIN
	// was supplied, so that nothing was checked.
	Cause error
}

// Error implements error.
func (e *TCPTransportPolicyUnverifiedError) Error() string {
	const help = "supply the SO PIN with XKEY_SO_PIN, or with --so-pin-stdin where the command has it"
	if e.Cause == nil {
		return "the TCP transport is refused: the enterprise policy is sealed and no SO PIN was supplied to verify it; " + help
	}
	return fmt.Sprintf("the TCP transport is refused: the sealed enterprise policy could not be verified: %v; %s", e.Cause, help)
}

// Is matches pairing.ErrTCPTransportDisabled.
func (e *TCPTransportPolicyUnverifiedError) Is(target error) bool {
	return target == pairing.ErrTCPTransportDisabled
}

// Unwrap returns the cause.
func (e *TCPTransportPolicyUnverifiedError) Unwrap() error { return e.Cause }

// ResolveTCPTransport decides whether the TCP phone transport is enabled, and
// by what. It is the one place that combines the config key, the --enable-tcp
// flag and the enterprise policy:
//
//   - a nil policy means that the section is sealed and was not verified. An
//     opt-in is then refused with a *TCPTransportPolicyUnverifiedError; with
//     no opt-in there is nothing to refuse;
//   - verified, locked and not allowed: a *TCPTransportPolicyError, whatever
//     the key and the flag say;
//   - otherwise the key or the flag decides, and the flag is the source when
//     both are set. The policy alone never enables TCP. When a verified policy
//     does not allow TCP and does not lock it, one warning is logged.
//
// An unsealed section is the user's own file. The caller passes it as such
// (PolicyUnsealed), and it decides nothing here. A section that was checked
// and failed never gets here; the caller refuses on LoadVerifiedPolicy's error.
func ResolveTCPTransport(keyEnabled, flagEnabled bool, policy *VerifiedPolicy, logger *slog.Logger) (TCPTransportSource, error) {
	source := TCPTransportSourceNone
	switch {
	case flagEnabled:
		source = TCPTransportSourceFlag
	case keyEnabled:
		source = TCPTransportSourceKey
	}

	if policy == nil {
		if source.Enabled() {
			return TCPTransportSourceNone, &TCPTransportPolicyUnverifiedError{}
		}
		return source, nil
	}
	if policy.State != PolicySealedVerified || policy.Policy.PhoneAllowTCPTransport {
		return source, nil
	}
	if policy.Policy.LockPhoneTransportPolicy {
		return TCPTransportSourceNone, &TCPTransportPolicyError{Policy: LockPhoneTransportPolicyKey}
	}
	if source.Enabled() {
		logger.Warn("the TCP phone transport is enabled but the enterprise policy does not allow it; the policy is not locked, so it stays enabled",
			"source", string(source), "policy", "phone_allow_tcp_transport", "lock", LockPhoneTransportPolicyKey)
	}
	return source, nil
}

// checkTCPTransportEnabledType refuses a phone.tcp_transport_enabled that is
// not a boolean. It runs on the raw value, before the weakly typed decoder
// turns a nonzero number into true: by the time Config.Validate runs the
// original type is gone, so `tcp_transport_enabled: 8444` would enable the
// TCP transport. A string is accepted only when it parses as a boolean,
// which is how XKEY_PHONE_TCP_TRANSPORT_ENABLED arrives.
func checkTCPTransportEnabledType(v *viper.Viper) error {
	switch raw := v.Get(tcpoptin.ConfigKey).(type) {
	case nil, bool:
		return nil
	case string:
		if _, err := strconv.ParseBool(raw); err == nil {
			return nil
		}
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s must be true or false, not %q", tcpoptin.ConfigKey, raw)}
	default:
		return &DetailError{Err: ErrConfigInvalid, Detail: fmt.Sprintf(": %s must be true or false, not the %T %v", tcpoptin.ConfigKey, raw, raw)}
	}
}
