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


// resolveRelayTCPInputs resolves the relay's TCP key and enterprise policy
// for the identity that owns the paired device. Without sudo that is this
// process's: the loaded config (LoadResolved) and xkeyconfig.ConfigDir().
// Under sudo it is SUDO_USER's, the same identity resolveInvokingUserHome
// gives the devices file and the barrier: that user's xkey home and config
// directory, so root's unsealed configuration cannot enable TCP for a
// device whose owner's sealed policy locks it off.
//
// It replaces resolvePairingPolicy for the relay (the SO PIN is read once):
// an SO PIN that does not verify the sealed section, or a seal lookup that
// fails, refuses with ErrPairingPolicyRefused.
func resolveRelayTCPInputs(cmd *cobra.Command, logger *slog.Logger) (*xkeyconfig.TCPTransportInputs, error) {
	soPIN, err := resolveSOPINInput(cmd)
	if err != nil {
		return nil, err
	}

	var inputs *xkeyconfig.TCPTransportInputs
	configDir := xkeyconfig.ConfigDir()
	if userHome, ok := sudoInvokingUserHomeDir(); ok {
		configDir = xkeyconfig.ConfigDirForUserHome(userHome)
		home, homeErr := resolveInvokingUserHome()
		if homeErr != nil {
			return nil, homeErr
		}
		inputs, err = xkeyconfig.LoadTCPTransportInputs(cfgFile, home, configDir, soPIN)
	} else {
		inputs, err = xkeyconfig.TCPTransportInputsFor(unifiedConfigOrDefault(), configDir, soPIN)
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrPairingPolicyRefused, Cause: err}
	}
	switch {
	case inputs.Policy == nil:
		logger.Info("sealed enterprise policy not consulted: no SO PIN supplied", "config_dir", configDir)
	case inputs.Policy.State == xkeyconfig.PolicySealedVerified:
		logger.Info("enterprise policy verified", "state", inputs.Policy.State.String())
	}
	return inputs, nil
}

// sudoInvokingUserHomeDir returns SUDO_USER's home directory when this
// process runs under sudo and the account resolves, as
// resolveInvokingUserHome does.
func sudoInvokingUserHomeDir() (string, bool) {
	sudoUser := os.Getenv("SUDO_USER")
	if sudoUser == "" {
		return "", false
	}
	homeDir, err := lookupUserHome(sudoUser)
	if err != nil || homeDir == "" {
		return "", false
	}
	return homeDir, true
}
