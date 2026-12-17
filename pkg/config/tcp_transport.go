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
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// LoadResolved loads the configuration the way the xkey CLI does, so every
// TCP caller (the relay and cmd/e2eprobe) reads phone.tcp_transport_enabled
// from the same file: an explicit path wins, then the resolved xkey home's
// config.yaml, then the XDG xkey.yaml that `xkey config init` and SO
// provisioning write (ConfigPath), then the system config.
func LoadResolved(cfgFile string, home *xhome.Home) (*Config, error) {
	return loadDiscovered(cfgFile, home, ConfigDir())
}

// loadDiscovered is LoadResolved for an explicit config directory: an
// explicit path wins; otherwise the first of the xkey home's config.yaml
// (home may be nil), configDir's xkey.yaml -- the file `xkey config init`
// and SO provisioning write, next to the policy seal -- and the system
// config that exists is loaded, and with none of them, the defaults and
// the environment. A lookup error other than "does not exist" fails.
func loadDiscovered(cfgFile string, home *xhome.Home, configDir string) (*Config, error) {
	if cfgFile != "" {
		return LoadFromPath(cfgFile)
	}
	var candidates []string
	if home != nil {
		candidates = append(candidates, home.ConfigPath())
	}
	candidates = append(candidates, filepath.Join(configDir, configFileName), SystemConfigPath())
	for _, path := range candidates {
		_, err := os.Stat(path)
		switch {
		case err == nil:
			return LoadFromPath(path)
		case errors.Is(err, fs.ErrNotExist):
			continue
		default:
			return nil, errors.Join(ErrConfigLoadFailed, err)
		}
	}
	return unmarshalAndValidate(newViperInstance())
}

// TCPTransportInputs is what a TCP enable is decided from, for one
// identity: the config key and the enterprise policy.
type TCPTransportInputs struct {
	// KeyEnabled is phone.tcp_transport_enabled.
	KeyEnabled bool
	// Policy is the enterprise policy: unsealed (the user's own file) or
	// sealed and verified under the SO PIN. It is nil when configDir is
	// sealed and no SO PIN was supplied; ResolveTCPTransport refuses an
	// enable against nil.
	Policy *VerifiedPolicy
}

// LoadTCPTransportInputs reads the TCP opt-in and the enterprise policy of
// one identity: cfgFile (the --config flag, may be empty), that identity's
// xkey home (may be nil) and its config directory (the one holding
// xkey.yaml and the policy seal). Every TCP caller goes through it, so the
// relay and cmd/e2eprobe discover the same files the writers wrote.
//
//   - The seal lookup comes first. Only a confirmed missing seal is
//     personal mode; any other lookup error refuses (ErrPolicyUnverifiable
//     joined with ErrPolicySealLookupFailed).
//   - The key comes from the discovered config (loadDiscovered).
//   - Unsealed, the policy is that config's own section.
//   - Sealed, the policy verified is the one the seal covers: the
//     configDir xkey.yaml, never the home or system file. Without an SO PIN
//     it is nil (not verified); with one that does not verify it is an
//     ErrPolicyUnverifiable error.
func LoadTCPTransportInputs(cfgFile string, home *xhome.Home, configDir, soPIN string) (*TCPTransportInputs, error) {
	if _, err := PolicySealed(configDir); err != nil {
		return nil, errors.Join(ErrPolicyUnverifiable, err)
	}
	cfg, err := loadDiscovered(cfgFile, home, configDir)
	if err != nil {
		return nil, err
	}
	return TCPTransportInputsFor(cfg, configDir, soPIN)
}

// TCPTransportInputsFor is LoadTCPTransportInputs for a config already
// loaded for the identity configDir belongs to (the CLI's own, loaded by
// LoadResolved with the same discovery).
func TCPTransportInputsFor(cfg *Config, configDir, soPIN string) (*TCPTransportInputs, error) {
	if cfg == nil {
		return nil, errors.Join(ErrConfigInvalid, errors.New("config is nil"))
	}
	sealed, err := PolicySealed(configDir)
	if err != nil {
		return nil, errors.Join(ErrPolicyUnverifiable, err)
	}
	in := &TCPTransportInputs{KeyEnabled: cfg.Phone.TCPTransportEnabled}
	if !sealed {
		in.Policy = &VerifiedPolicy{Policy: cfg.Policy, State: PolicyUnsealed}
		return in, nil
	}
	if soPIN == "" {
		return in, nil
	}
	// The section verified is the one the seal covers: configDir's
	// xkey.yaml when it exists. Without it, cfg's own section is checked;
	// either way only a section that matches the SO PIN's HMAC verifies.
	policyCfg := cfg
	sealedPath := filepath.Join(configDir, configFileName)
	if _, statErr := os.Stat(sealedPath); statErr == nil {
		if policyCfg, err = LoadFromPath(sealedPath); err != nil {
			return nil, errors.Join(ErrPolicyUnverifiable, err)
		}
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return nil, errors.Join(ErrPolicyUnverifiable, statErr)
	}
	policy, err := LoadVerifiedPolicy(policyCfg, configDir, soPIN)
	if err != nil {
		return nil, err
	}
	in.Policy = policy
	return in, nil
}

// PolicyForUnattended is the enterprise policy a command that takes no SO
// PIN sees: the unsealed policy section when configDir is not sealed, and
// nil -- not verified -- when it is. A seal lookup that fails for any
// reason but "does not exist" is an error, never personal mode.
// ResolveTCPTransport refuses an enable against a nil policy.
func PolicyForUnattended(cfg *Config, configDir string) (*VerifiedPolicy, error) {
	sealed, err := PolicySealed(configDir)
	if err != nil {
		return nil, errors.Join(ErrPolicyUnverifiable, err)
	}
	if sealed {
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
