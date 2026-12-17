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
	"io"
	"log/slog"
	"os"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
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

// tcpOptInAuditWriter receives the TCP transport enable audit event, one
// JSON line per enable, independent of --log-level. A variable so tests
// can observe the production writer's output or make it fail.
var tcpOptInAuditWriter io.Writer = os.Stderr

// resolvePhoneTCPTransport decides whether this invocation may construct a
// TCP pairing transport or server, with the decision every TCP caller
// shares (xkeyconfig.ResolveTCPTransport). keyEnabled is
// phone.tcp_transport_enabled, flagEnabled is --enable-tcp, and policy is
// what resolvePairingPolicy produced: nil when the config directory is
// sealed and no SO PIN was supplied, which refuses an enable.
//
// The returned opt-in goes in the server's config; the constructor writes
// the audit event through audit.WriterLogger(tcpOptInAuditWriter).
func resolvePhoneTCPTransport(command string, keyEnabled, flagEnabled bool, policy *xkeyconfig.VerifiedPolicy, logger *slog.Logger) (*pairing.TCPOptIn, error) {
	return xkeyconfig.ResolveTCPTransport(keyEnabled, flagEnabled, policy, command,
		audit.NewWriterLogger(tcpOptInAuditWriter), logger)
}
