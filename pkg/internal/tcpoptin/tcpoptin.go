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

// Package tcpoptin holds the resolved TCP transport opt-in (SPEC row
// phone-tcp-opt-in) as an opaque value. Its fields are unexported and New
// is the only way to produce a non-zero one; the package is internal to
// pkg/, so code outside pkg/ (cmd/, test/, another module) cannot call New
// and can only obtain a decision from the shared resolver,
// config.ResolveTCPTransport. pairing.TCPOptIn is an alias of Decision.
package tcpoptin

import "github.com/automate-the-things/go-xkey/pkg/audit"

// Decision is a resolved enable of the TCP pairing transport: what enabled
// it, the enterprise policy it was checked against, and the audit logger
// the enable is recorded through. The zero value (or a hand-built one, the
// only kind a caller outside pkg/ can make) is not issued and refuses.
type Decision struct {
	issued       bool
	command      string
	source       string
	policyState  string
	policyLocked bool
	policyAllows bool
	audit        audit.Logger
}

// New issues a decision. Only the shared resolver calls it.
func New(command, source, policyState string, policyLocked, policyAllows bool, auditLogger audit.Logger) *Decision {
	return &Decision{
		issued:       true,
		command:      command,
		source:       source,
		policyState:  policyState,
		policyLocked: policyLocked,
		policyAllows: policyAllows,
		audit:        auditLogger,
	}
}

// Issued reports whether New produced the decision.
func (d *Decision) Issued() bool { return d != nil && d.issued }

// Command names the caller ("device relay", "e2eprobe").
func (d *Decision) Command() string { return d.command }

// Source is the opt-in that enabled TCP: the flag or the config key.
func (d *Decision) Source() string { return d.source }

// PolicyState is the enterprise policy's state ("unsealed",
// "sealed-verified").
func (d *Decision) PolicyState() string { return d.policyState }

// PolicyLocked reports whether the verified policy locks the transport.
func (d *Decision) PolicyLocked() bool { return d.policyLocked }

// PolicyAllows reports whether the policy allows the TCP transport.
func (d *Decision) PolicyAllows() bool { return d.policyAllows }

// Audit is the logger the enable is recorded through.
func (d *Decision) Audit() audit.Logger { return d.audit }
