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
	"log/slog"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/spf13/cobra"
)

// enableTCPFlag is the flag that opts one invocation in to the TCP pairing
// transport (SPEC row phone-tcp-opt-in); pairing.TCPTransportFlag is its
// spelling on the command line.
const enableTCPFlag = "enable-tcp"

// Sources of a TCP transport enable, as the audit event names them.
const (
	tcpOptInSourceFlag      = "flag " + pairing.TCPTransportFlag
	tcpOptInSourceConfigKey = "config " + pairing.TCPTransportConfigKey
)

// addEnableTCPFlag registers --enable-tcp on a command that constructs a
// TCP pairing transport or server.
func addEnableTCPFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(enableTCPFlag, false,
		"Enable the TCP pairing transport for this invocation (off by default; config key "+pairing.TCPTransportConfigKey+")")
}

// newTCPOptInAuditLogger builds the audit logger a TCP transport enable is
// recorded through; a variable so tests can observe the event.
var newTCPOptInAuditLogger = func(logger *slog.Logger) audit.Logger {
	return audit.NewSlogLogger(logger)
}

// resolvePhoneTCPTransport decides whether this invocation may construct a
// TCP pairing transport or server (SPEC row phone-tcp-opt-in), and returns
// the source that enabled it.
//
// keyEnabled is phone.tcp_transport_enabled, flagEnabled is --enable-tcp.
// policy is what resolvePairingPolicy produced: nil when the config
// directory is sealed and no SO PIN was supplied.
//
// It follows allowPhoneSyncExport's lock pattern:
//   - a sealed, verified policy that locks the phone transport governs
//     outright: not allowed refuses even with the key or the flag, and the
//     error names the policy;
//   - otherwise the key or the flag decides, with a warning when the policy
//     does not allow TCP. An unknown policy (nil) fails closed: it is read
//     as "not allowed", so the warning is logged;
//   - allowed never enables TCP by itself: without the key or the flag it
//     is refused.
func resolvePhoneTCPTransport(keyEnabled, flagEnabled bool, policy *xkeyconfig.VerifiedPolicy, logger *slog.Logger) (string, error) {
	locked := policy != nil && policy.State == xkeyconfig.PolicySealedVerified && policy.Policy.LockPhoneTransportPolicy
	policyAllows := policy != nil && policy.Policy.PhoneAllowTCPTransport

	if locked && !policyAllows {
		return "", &pairing.TCPTransportDisabledError{PolicyLocked: true}
	}

	var source string
	switch {
	case flagEnabled:
		source = tcpOptInSourceFlag
	case keyEnabled:
		source = tcpOptInSourceConfigKey
	default:
		return "", pairing.CheckTCPTransportEnabled(false)
	}

	if !policyAllows {
		logger.Warn("TCP pairing transport enabled although the enterprise policy does not allow it",
			"source", source,
			"policy_state", tcpPolicyState(policy),
			"policy_field", "policy.phone_allow_tcp_transport")
	}
	return source, nil
}

// tcpPolicyState names the policy plane's state for the log and the audit
// event.
func tcpPolicyState(policy *xkeyconfig.VerifiedPolicy) string {
	if policy == nil {
		return "not_consulted"
	}
	return policy.State.String()
}

// auditTCPTransportEnabled writes the one audit event a TCP transport
// enable produces. It is a security event: a failed write is returned and
// the caller refuses the enable.
func auditTCPTransportEnabled(auditLogger audit.Logger, command, source string, policy *xkeyconfig.VerifiedPolicy) error {
	return auditLogger.LogServiceEvent(audit.OpPhoneTCPTransportEnabled, map[string]any{
		"command":       command,
		"source":        source,
		"policy_state":  tcpPolicyState(policy),
		"policy_locked": policy != nil && policy.State == xkeyconfig.PolicySealedVerified && policy.Policy.LockPhoneTransportPolicy,
		"policy_allows": policy != nil && policy.Policy.PhoneAllowTCPTransport,
	})
}
