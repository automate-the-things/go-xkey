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

// phoneTCPTransportEnabled resolves the TCP transport opt-in for cmd: the
// flag --enable-tcp, or the config key phone.tcp_transport_enabled. Either
// enables it; neither leaves it off (the default). The key is read from the
// account the paired devices are read from; when that account's
// configuration cannot be read, the transport stays off.
func phoneTCPTransportEnabled(cmd *cobra.Command) bool {
	if flagEnabled, err := cmd.Flags().GetBool(enableTCPFlag); err == nil && flagEnabled {
		return true
	}
	phoneCfg, err := deviceAccountPhoneConfig()
	if err != nil {
		slog.Warn("TCP pairing transport stays off: the invoking user's configuration cannot be read",
			slog.String("error", err.Error()))
		return false
	}
	return phoneCfg.TCPTransportEnabled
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
