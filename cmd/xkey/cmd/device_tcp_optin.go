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
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/spf13/cobra"
)

// enableTCPFlag is the flag that opts one invocation in to the TCP pairing
// transport (SPEC row phone-tcp-opt-in); pairing.TCPTransportFlag is its
// spelling on the command line.
const enableTCPFlag = "enable-tcp"

// addEnableTCPFlag registers --enable-tcp on a command that constructs a
// TCP pairing transport or server.
func addEnableTCPFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(enableTCPFlag, false,
		"Enable the TCP pairing transport for this invocation (off by default; config key "+pairing.TCPTransportConfigKey+")")
}

// phoneTCPTransportEnabled resolves the TCP transport opt-in for cmd: the
// flag --enable-tcp, or the config key phone.tcp_transport_enabled. Either
// enables it; neither leaves it off (the default).
func phoneTCPTransportEnabled(cmd *cobra.Command) bool {
	if flagEnabled, err := cmd.Flags().GetBool(enableTCPFlag); err == nil && flagEnabled {
		return true
	}
	_, phoneCfg := listenerConfig()
	return phoneCfg.TCPTransportEnabled
}
