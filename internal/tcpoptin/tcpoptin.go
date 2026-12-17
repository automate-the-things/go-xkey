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

// Package tcpoptin holds the spellings of the TCP pairing transport opt-in
// (SPEC row phone-tcp-opt-in, go-xkey #39): the config key and the flag.
// pkg/pairing names them in its refusal, and the xkey relay and the e2e
// probe register and document them. They live here, not in pkg/pairing, so
// the command-line spellings are not part of the public Go API.
package tcpoptin

const (
	// ConfigKey is the configuration key that enables the TCP pairing
	// transport and relay (default false).
	ConfigKey = "phone.tcp_transport_enabled"

	// FlagName is the name of the flag that enables the TCP pairing
	// transport and relay for one invocation.
	FlagName = "enable-tcp"

	// Flag is FlagName as it is written on the command line.
	Flag = "--" + FlagName
)
