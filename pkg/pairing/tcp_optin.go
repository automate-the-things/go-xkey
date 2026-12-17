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
)

// TCP transport opt-in (SPEC row phone-tcp-opt-in, go-xkey #39).
//
// The desktop's TCP pairing transport and relay are off by default. Every
// TCP constructor -- NewTCPTransport here and phone.NewTCPPairingServer --
// calls CheckTCPTransportEnabled first, before anything is dialled or bound,
// with the opt-in its config carries. The opt-in is a plain bool whose zero
// value refuses, so a zero-value or nil config refuses too.
//
// Resolving the opt-in (the config key and the flag) is the caller's job:
// pkg/config imports this package, so the resolution cannot live here. The
// cmd layer resolves it and hands the result to the constructor's config.

const (
	// TCPTransportConfigKey is the configuration key that enables the TCP
	// pairing transport and relay (default false).
	TCPTransportConfigKey = "phone.tcp_transport_enabled"

	// TCPTransportFlag is the command-line flag that enables the TCP
	// pairing transport and relay for one invocation.
	TCPTransportFlag = "--enable-tcp"
)

// ErrTCPTransportDisabled is the sentinel every TCP transport refusal
// matches with errors.Is. The concrete error is *TCPTransportDisabledError.
var ErrTCPTransportDisabled = errors.New("pairing: TCP transport is disabled")

// TCPTransportDisabledError is the typed refusal of the TCP pairing
// transport. Its message names the config key and the flag that enable it.
type TCPTransportDisabledError struct{}

// Error implements error.
func (*TCPTransportDisabledError) Error() string {
	return fmt.Sprintf("%v: it is off by default; enable it with the config key %s: true or the flag %s",
		ErrTCPTransportDisabled, TCPTransportConfigKey, TCPTransportFlag)
}

// Is makes errors.Is(err, ErrTCPTransportDisabled) match.
func (*TCPTransportDisabledError) Is(target error) bool {
	return target == ErrTCPTransportDisabled
}

// CheckTCPTransportEnabled is the one check in front of every TCP
// constructor. It returns nil when enabled is true and the typed refusal
// otherwise.
func CheckTCPTransportEnabled(enabled bool) error {
	if enabled {
		return nil
	}
	return &TCPTransportDisabledError{}
}
