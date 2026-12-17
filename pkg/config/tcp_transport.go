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
	"log/slog"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// LoadResolved loads the configuration the way the xkey CLI does, so every
// TCP caller (the relay and cmd/e2eprobe) reads phone.tcp_transport_enabled
// from the same file: an explicit path wins, then the resolved xkey home
// (LoadFromHome: $XKEY_HOME/config.yaml, then the system config), then
// the XDG/system search of Load.
func LoadResolved(cfgFile string, home *xhome.Home) (*Config, error) {
	switch {
	case cfgFile != "":
		return LoadFromPath(cfgFile)
	case home != nil:
		return LoadFromHome(home)
	default:
		return Load()
	}
}

// PolicyForUnattended is the enterprise policy a command that takes no SO
// PIN sees: the unsealed policy section when configDir is not sealed, and
// nil -- not verified -- when it is. ResolveTCPTransport refuses an enable
// against a nil policy.
func PolicyForUnattended(cfg *Config, configDir string) (*VerifiedPolicy, error) {
	if IsEnterpriseMode(configDir) {
		return nil, nil
	}
	return LoadVerifiedPolicy(cfg, configDir, "")
}

// ResolveTCPTransport decides whether this invocation may construct a TCP
// pairing transport or server (SPEC row phone-tcp-opt-in). Every TCP caller
// goes through it, so the relay and the probe apply the same decision.
//
// keyEnabled is phone.tcp_transport_enabled and flagEnabled is
// --enable-tcp. policy is the verified enterprise policy, nil when the
// config directory is sealed and the policy was not verified (no SO PIN).
//
//   - a sealed, verified policy that locks the phone transport and does not
//     allow TCP refuses even with the key or the flag;
//   - without the key or the flag it is refused (the default; an allowing
//     policy never enables TCP by itself);
//   - a nil policy refuses: a sealed policy that could not be verified may
//     lock TCP off, so the enable fails closed;
//   - otherwise the key or the flag decides, with a warning on logger when
//     the policy does not allow TCP.
//
// The returned opt-in goes in the constructor's config; the constructor
// writes the audit event through auditLogger (pairing.EnableTCPTransport).
func ResolveTCPTransport(keyEnabled, flagEnabled bool, policy *VerifiedPolicy, command string,
	auditLogger audit.Logger, logger *slog.Logger) (*pairing.TCPOptIn, error) {
	locked := policy != nil && policy.State == PolicySealedVerified && policy.Policy.LockPhoneTransportPolicy
	allows := policy != nil && policy.Policy.PhoneAllowTCPTransport

	if locked && !allows {
		return nil, &pairing.TCPTransportDisabledError{Reason: pairing.TCPPolicyLocked}
	}

	var source string
	switch {
	case flagEnabled:
		source = pairing.TCPOptInSourceFlag
	case keyEnabled:
		source = pairing.TCPOptInSourceConfigKey
	default:
		return nil, &pairing.TCPTransportDisabledError{Reason: pairing.TCPNotEnabled}
	}

	if policy == nil {
		return nil, &pairing.TCPTransportDisabledError{Reason: pairing.TCPPolicyUnverified}
	}

	if !allows && logger != nil {
		logger.Warn("TCP pairing transport enabled although the enterprise policy does not allow it",
			"source", source,
			"policy_state", policy.State.String(),
			"policy_field", "policy.phone_allow_tcp_transport")
	}
	return &pairing.TCPOptIn{
		Command:      command,
		Source:       source,
		PolicyState:  policy.State.String(),
		PolicyLocked: locked,
		PolicyAllows: allows,
		Audit:        auditLogger,
	}, nil
}
