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
	"os"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

// enableTCPFlag is the flag that opts one invocation in to the TCP pairing
// transport (SPEC row phone-tcp-opt-in).
const enableTCPFlag = tcpoptin.FlagName

// addEnableTCPFlag registers --enable-tcp on a command that constructs a
// TCP pairing transport or server.
func addEnableTCPFlag(cmd *cobra.Command) {
	cmd.Flags().Bool(enableTCPFlag, false,
		"Enable the TCP pairing transport for this invocation (off by default; config key "+tcpoptin.ConfigKey+")")
}

// phoneTCPTransportOptIn reads the operator's two TCP opt-ins for cmd: the
// config key phone.tcp_transport_enabled and the flag --enable-tcp. Whether
// they enable TCP is xkeyconfig.ResolveTCPTransport's decision, which also
// takes the enterprise policy. The key is read from the account the paired
// devices are read from; when that account's configuration cannot be read,
// the key counts as off.
func phoneTCPTransportOptIn(cmd *cobra.Command) (keyEnabled, flagEnabled bool) {
	if v, err := cmd.Flags().GetBool(enableTCPFlag); err == nil {
		flagEnabled = v
	}
	phoneCfg, err := deviceAccountPhoneConfig()
	if err != nil {
		slog.Warn("phone.tcp_transport_enabled counts as off: the invoking user's configuration cannot be read",
			slog.String("error", err.Error()))
		return false, flagEnabled
	}
	return phoneCfg.TCPTransportEnabled, flagEnabled
}

// newTCPTransportAuditLogger builds the audit sink of the TCP opt-in: the
// slog-backed logger the other headless commands use. Tests replace it.
var newTCPTransportAuditLogger = func(logger *slog.Logger) audit.Logger {
	return audit.NewSlogLogger(logger)
}

// auditTCPTransportEnabled records that service started with the TCP
// transport enabled: what enabled it, and the address it listens on. The
// caller must stop the service on an error, as the audit.Logger contract asks.
func auditTCPTransportEnabled(logger *slog.Logger, service string, source xkeyconfig.TCPTransportSource, listenAddr string) error {
	return newTCPTransportAuditLogger(logger).LogServiceEvent(audit.OpServiceStarted, map[string]any{
		"service":        service,
		"transport":      "tcp",
		"enabled_by":     string(source),
		"listen_address": listenAddr,
	})
}

// deviceAccountPhoneConfig returns the phone section of the configuration
// that belongs to the devices file. The root command loads the configuration
// from the process's own home, which under sudo is root's, while the device
// commands use the invoking user's home (resolveInvokingUserHome). When the
// two homes differ, the invoking user's configuration is read. A file named
// with --config is used as it is, for every account.
func deviceAccountPhoneConfig() (xkeyconfig.PhoneConfig, error) {
	_, loaded := listenerConfig()
	if cfgFile != "" || os.Getenv("SUDO_USER") == "" {
		return loaded, nil
	}
	home, err := resolveInvokingUserHome()
	if err != nil {
		return xkeyconfig.PhoneConfig{}, err
	}
	if resolvedHome != nil && home.Root == resolvedHome.Root {
		return loaded, nil
	}
	cfg, err := xkeyconfig.LoadFromHome(home)
	if err != nil {
		return xkeyconfig.PhoneConfig{}, err
	}
	return cfg.Phone, nil
}
