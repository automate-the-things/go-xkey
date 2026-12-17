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
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strconv"

	"github.com/automate-the-things/go-xkey/pkg/audit"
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
	// sealed and verified under the SO PIN. It is nil when configDir is
	// sealed and no SO PIN was supplied; ResolveTCPTransport refuses an
	// enable against nil.
	Policy *VerifiedPolicy
}

// LoadTCPTransportInputs reads the TCP opt-in and the enterprise policy:
// the config LoadResolved loads (cfgFile may be empty, home may be nil),
// and the policy seal in configDir (TCPTransportInputsFor). The seal lookup
// comes first, so a config directory whose seal cannot be checked refuses
// before any config is read.
func LoadTCPTransportInputs(cfgFile string, home *xhome.Home, configDir, soPIN string) (*TCPTransportInputs, error) {
	if _, err := PolicySealed(configDir); err != nil {
		return nil, errors.Join(ErrPolicyUnverifiable, err)
	}
	cfg, err := LoadResolved(cfgFile, home)
	if err != nil {
		return nil, err
	}
	return TCPTransportInputsFor(cfg, configDir, soPIN)
}

// TCPTransportInputsFor takes the key from cfg and the enterprise policy
// from configDir, the directory that holds the policy seal:
//
//   - Only a confirmed missing seal is personal mode, and the policy is
//     cfg's own section. Any other seal lookup error refuses
//     (ErrPolicyUnverifiable joined with ErrPolicySealLookupFailed).
//   - Sealed without an SO PIN, the policy is nil (not verified), which
//     refuses an enable.
//   - Sealed with an SO PIN, the section verified is the one the seal
//     covers: configDir's xkey.yaml, the file SO provisioning saved next to
//     it, never a home or system file. If that file cannot be read, or its
//     section does not match the seal, it is an ErrPolicyUnverifiable error.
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
	sealedCfg, err := LoadFromPath(filepath.Join(configDir, configFileName))
	if err != nil {
		return nil, errors.Join(ErrPolicyUnverifiable, err)
	}
	policy, err := LoadVerifiedPolicy(sealedCfg, configDir, soPIN)
	if err != nil {
		return nil, err
	}
	in.Policy = policy
	return in, nil
}

// CheckTCPIdentity refuses a TCP enable from a process that does not run
// as the account owning the config and the store it would use. Under sudo
// (SUDO_USER or SUDO_UID set, and SUDO_UID not this process's effective
// uid) it refuses outright: the policy that governs is the invoking
// account's or root's, and that is not this process's to pick. Each path
// that exists (the config directory, the xkey home) must be owned by the
// effective uid where the platform reports an owner; one that cannot be
// checked refuses. A path that does not exist is skipped.
//
// The refusal is a *pairing.TCPTransportDisabledError with reason
// TCPIdentityMismatch, whose message names the config key and the flag.
func CheckTCPIdentity(paths ...string) error {
	euid := os.Geteuid()
	sudoUser, sudoUID := os.Getenv("SUDO_USER"), os.Getenv("SUDO_UID")
	if (sudoUser != "" || sudoUID != "") && sudoUID != strconv.Itoa(euid) {
		return tcpIdentityMismatch(fmt.Errorf("running under sudo as uid %d for user %q (SUDO_UID %q)", euid, sudoUser, sudoUID))
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return tcpIdentityMismatch(fmt.Errorf("cannot check the owner of %s: %w", path, err))
		}
		if owner, ok := fileOwnerUID(info); ok && euid >= 0 && owner != euid {
			return tcpIdentityMismatch(fmt.Errorf("%s is owned by uid %d, but this process runs as uid %d", path, owner, euid))
		}
	}
	return nil
}

func tcpIdentityMismatch(cause error) error {
	return &pairing.TCPTransportDisabledError{Reason: pairing.TCPIdentityMismatch, Cause: cause}
}

// fileOwnerUID returns the owner uid info's platform data carries (the Uid
// field of a Unix stat), and false on a platform with none.
func fileOwnerUID(info fs.FileInfo) (int, bool) {
	v := reflect.ValueOf(info.Sys())
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}
	uid := v.FieldByName("Uid")
	switch uid.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int(uid.Uint()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return int(uid.Int()), true
	default:
		return 0, false
	}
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
