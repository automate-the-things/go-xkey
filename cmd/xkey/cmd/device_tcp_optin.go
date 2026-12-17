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
	"github.com/automate-the-things/go-xkey/pkg/xhome"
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

// resolveRelayTCPInputs resolves the relay's TCP key and enterprise policy:
// the key from the CLI's loaded config, the policy from the policy seals of
// the xkey home that holds devices.yaml and the barrier and of the XDG
// config directory (xkeyconfig.TCPTransportInputsFor): a seal in either
// counts, so moving XDG_CONFIG_HOME away from a seal does not unseal the
// store.
//
// The relay refuses first under sudo as another account
// (xkeyconfig.CheckTCPIdentity): the devices file, the barrier and the sync
// stores can be another account's, and this process does not pick whose
// policy governs them.
//
// It replaces resolvePairingPolicy for the relay (the SO PIN is read once):
// an SO PIN that does not verify the sealed section, or a seal lookup that
// fails, refuses with ErrPairingPolicyRefused.
func resolveRelayTCPInputs(cmd *cobra.Command, logger *slog.Logger) (*xkeyconfig.TCPTransportInputs, error) {
	configDir := xkeyconfig.ConfigDir()
	homeRoot := ""
	if home, homeErr := xhome.ResolveExisting(); homeErr == nil {
		homeRoot = home.Root
	}
	if err := xkeyconfig.CheckTCPIdentity(); err != nil {
		return nil, err
	}

	soPIN, err := resolveSOPINInput(cmd)
	if err != nil {
		return nil, err
	}
	inputs, err := xkeyconfig.TCPTransportInputsFor(unifiedConfigOrDefault(), homeRoot, configDir, soPIN)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrPairingPolicyRefused, Cause: err}
	}
	switch {
	case inputs.Policy == nil:
		logger.Info("sealed enterprise policy not consulted: no SO PIN supplied", "config_dir", configDir, "xkey_home", homeRoot)
	case inputs.Policy.State == xkeyconfig.PolicySealedVerified:
		logger.Info("enterprise policy verified", "state", inputs.Policy.State.String())
	}
	return inputs, nil
}
