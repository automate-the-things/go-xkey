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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/internal/tcpoptin"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// LoadResolved loads the configuration with the xkey CLI's precedence
// (cmd/xkey/cmd initConfig), so cmd/e2eprobe reads phone.tcp_transport_enabled
// from the file the relay reads: an explicit path wins, then the resolved
// xkey home (LoadFromHome: its config.yaml, then the system config), and
// with no home, Load (the user's xkey.yaml, then the system config).
func LoadResolved(cfgFile string, home *xhome.Home) (*Config, error) {
	switch {
	case cfgFile != "":
		return LoadFromPath(cfgFile)
	case home != nil:
		return LoadFromHome(home)
	default:
		return Load()
	}
}

// TCPTransportInputs is what a TCP enable is decided from, for one
// identity: the config key and the enterprise policy.
type TCPTransportInputs struct {
	// KeyEnabled is phone.tcp_transport_enabled.
	KeyEnabled bool
	// Policy is the enterprise policy: unsealed (the user's own file) or
	// sealed and verified under the SO PIN. It is nil when a policy seal is
	// present and no SO PIN was supplied; ResolveTCPTransport refuses an
	// enable against nil.
	Policy *VerifiedPolicy
}

// LoadTCPTransportInputs reads the TCP opt-in and the enterprise policy:
// the config LoadResolved loads (cfgFile may be empty, home may be nil),
// and the policy seals of the xkey home and configDir
// (TCPTransportInputsFor). The seal lookups come first, so a location
// whose seal cannot be checked refuses before any config is read.
func LoadTCPTransportInputs(cfgFile string, home *xhome.Home, configDir, soPIN string) (*TCPTransportInputs, error) {
	homeRoot := ""
	if home != nil {
		homeRoot = home.Root
	}
	if _, err := tcpPolicySeals(homeRoot, configDir); err != nil {
		return nil, err
	}
	cfg, err := LoadResolved(cfgFile, home)
	if err != nil {
		return nil, err
	}
	return TCPTransportInputsFor(cfg, homeRoot, configDir, soPIN)
}

// policySeal is one location that carries a policy seal: the directory and
// the config files, in order, whose policy section the seal may cover.
type policySeal struct {
	dir   string
	files []string
}

// tcpPolicySeals finds the policy seals that govern TCP for the store in
// homeRoot (the xkey home that holds devices.yaml and the barrier) and for
// configDir (the XDG config directory). A seal in either location counts:
// only a confirmed absence in both is unsealed, so moving the config
// search path (XDG_CONFIG_HOME) away from a seal does not unseal the
// store. Any lookup error refuses (ErrPolicyUnverifiable joined with
// ErrPolicySealLookupFailed).
//
// The home's seal covers the home's config.yaml, or an xkey.yaml beside it
// (the system /etc/xkey layout); configDir's seal covers its xkey.yaml, the
// file SO provisioning saves next to it.
func tcpPolicySeals(homeRoot, configDir string) ([]policySeal, error) {
	var seals []policySeal
	seen := map[string]bool{}
	for _, site := range []policySeal{
		{dir: homeRoot, files: []string{(&xhome.Home{Root: homeRoot}).ConfigPath(), filepath.Join(homeRoot, configFileName)}},
		{dir: configDir, files: []string{filepath.Join(configDir, configFileName)}},
	} {
		if site.dir == "" {
			continue
		}
		key := filepath.Clean(site.dir)
		if seen[key] {
			continue
		}
		seen[key] = true
		sealed, err := PolicySealed(site.dir)
		if err != nil {
			return nil, errors.Join(ErrPolicyUnverifiable, err)
		}
		if sealed {
			seals = append(seals, site)
		}
	}
	return seals, nil
}

// TCPTransportInputsFor takes the key from cfg and the enterprise policy
// from the policy seals of homeRoot (the xkey home whose store the caller
// uses; empty when there is none) and configDir (the XDG config
// directory):
//
//   - Only a confirmed missing seal in both is personal mode, and the
//     policy is cfg's own section. Any other seal lookup error refuses
//     (ErrPolicyUnverifiable joined with ErrPolicySealLookupFailed).
//   - Sealed without an SO PIN, the policy is nil (not verified), which
//     refuses an enable.
//   - Sealed with an SO PIN, every seal present must verify the section of
//     the file it covers (tcpPolicySeals), never a file it does not cover;
//     one that cannot be read or does not match is ErrPolicyUnverifiable.
//     The home's policy governs; if the other seal verifies a locked
//     denial, that denial governs instead, so two seals never widen TCP.
func TCPTransportInputsFor(cfg *Config, homeRoot, configDir, soPIN string) (*TCPTransportInputs, error) {
	if cfg == nil {
		return nil, errors.Join(ErrConfigInvalid, errors.New("config is nil"))
	}
	seals, err := tcpPolicySeals(homeRoot, configDir)
	if err != nil {
		return nil, err
	}
	in := &TCPTransportInputs{KeyEnabled: cfg.Phone.TCPTransportEnabled}
	if len(seals) == 0 {
		in.Policy = &VerifiedPolicy{Policy: cfg.Policy, State: PolicyUnsealed}
		return in, nil
	}
	if soPIN == "" {
		return in, nil
	}
	var governing *VerifiedPolicy
	for _, seal := range seals {
		policy, err := verifySealedSection(seal, soPIN)
		if err != nil {
			return nil, err
		}
		if governing == nil || lockedTCPDenial(policy) {
			governing = policy
		}
	}
	in.Policy = governing
	return in, nil
}

// verifySealedSection verifies, under soPIN, the policy section of the
// first of seal's files that exists against the seal in seal.dir.
func verifySealedSection(seal policySeal, soPIN string) (*VerifiedPolicy, error) {
	var lastErr error
	for _, file := range seal.files {
		sealedCfg, err := LoadFromPath(file)
		if errors.Is(err, ErrConfigNotFound) {
			lastErr = err
			continue
		}
		if err != nil {
			return nil, errors.Join(ErrPolicyUnverifiable, err)
		}
		return LoadVerifiedPolicy(sealedCfg, seal.dir, soPIN)
	}
	return nil, errors.Join(ErrPolicyUnverifiable, lastErr)
}

// lockedTCPDenial reports whether a verified policy locks TCP off.
func lockedTCPDenial(p *VerifiedPolicy) bool {
	return p != nil && p.State == PolicySealedVerified &&
		p.Policy.LockPhoneTransportPolicy && !p.Policy.PhoneAllowTCPTransport
}

// CheckTCPIdentity refuses a TCP enable from a process running under sudo
// as another account (SUDO_USER or SUDO_UID set, and SUDO_UID not this
// process's effective uid): the devices file, the barrier and the policy
// that governs them are the invoking account's or root's, and that is not
// this process's to pick. It does not refuse a home or config directory
// owned by another account (the read-only /etc/xkey fallback is supported):
// the policy is resolved for the store actually used
// (TCPTransportInputsFor).
//
// The refusal is a *pairing.TCPTransportDisabledError with reason
// TCPIdentityMismatch, whose message names the config key and the flag.
func CheckTCPIdentity() error {
	euid := os.Geteuid()
	sudoUser, sudoUID := os.Getenv("SUDO_USER"), os.Getenv("SUDO_UID")
	if (sudoUser != "" || sudoUID != "") && sudoUID != strconv.Itoa(euid) {
		return tcpIdentityMismatch(fmt.Errorf("running under sudo as uid %d for user %q (SUDO_UID %q)", euid, sudoUser, sudoUID))
	}
	return nil
}

func tcpIdentityMismatch(cause error) error {
	return &pairing.TCPTransportDisabledError{Reason: pairing.TCPIdentityMismatch, Cause: cause}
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
// It is opaque, and this resolver is the only producer of one outside
// pkg/: a caller cannot fabricate a source, policy state or lock decision.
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
	return tcpoptin.New(command, source, policy.State.String(), locked, allows, auditLogger), nil
}
