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

package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// errHomeChangedDuringLoad reports that the active home's state changed
// between the lock check and the configuration load: its config.yaml was
// missing when read, yet it is there now, or cannot be looked up.
var errHomeChangedDuringLoad = errors.New("xkey home changed while its configuration was read")

// Test hooks: the resolution of the home, the lookup of its LUKS container,
// its mount state, and the configuration load, so a test can drive a locked
// home, a failed lookup and a controlled system configuration, and count
// resolutions and loads.
var (
	resolveProbeHome   = xhome.ResolvePlanned
	probeVolumeLookup  = (*luks.Volume).Lookup
	probeVolumeMounted = (*luks.Volume).IsMounted
	loadProbeConfig    = xkeyconfig.LoadFromHomeGuarded
)

// probeHome resolves the active xKey home as the relay does (xhome.Resolve:
// XKEY_HOME, portable mode, ~/.xkey, /etc/xkey, in that order), but creates
// nothing: checking the TCP opt-in must not leave state behind, least of
// all when TCP is refused. A home that does not exist yet is the directory
// xhome.Resolve would create; it holds no config.yaml, so the load falls
// through to the system configuration, then to the defaults and the
// environment, as on a first run.
func probeHome() (*xhome.Home, error) {
	return resolveProbeHome()
}

// requireHomeUnlocked refuses a home whose LUKS volume exists but is not
// mounted, as the relay does before it loads configuration. Locked, the
// home's config.yaml is hidden and the loader would fall back to the system
// configuration, whose opt-in is not the active home's. Only a confirmed
// missing container counts as "no volume": a lookup that fails for any
// other reason leaves the lock state unknown, and is returned.
func requireHomeUnlocked(home *xhome.Home) error {
	vol := luks.NewVolumeFromHome(home)
	exists, err := probeVolumeLookup(vol)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	mounted, err := probeVolumeMounted(vol)
	if err != nil {
		return err
	}
	if !mounted {
		return xkmssdk.ErrLUKSVolumeLocked
	}
	return nil
}

// homeUnchangedBeforeFallback is the guard the configuration load runs when
// the home's config.yaml is missing, before it falls back to the system
// configuration. The home must still pass requireHomeUnlocked, and its
// config.yaml must still be missing: a home locked after the check hides
// its config.yaml, and its opt-in must not be replaced by the system's.
func homeUnchangedBeforeFallback(home *xhome.Home) func() error {
	return func() error {
		if err := requireHomeUnlocked(home); err != nil {
			return err
		}
		if _, err := os.Lstat(home.ConfigPath()); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(errHomeChangedDuringLoad, err)
		}
		return nil
	}
}

// activeConfig loads the active xKey home's configuration, as the relay does:
// it holds the TCP opt-in key and the enterprise policy. Any failure is
// returned: the probe cannot tell whether TCP is permitted, and --enable-tcp
// does not override that.
func activeConfig() (*xkeyconfig.Config, error) {
	home, err := probeHome()
	if err != nil {
		return nil, &SetupError{Step: "resolve xkey home", Err: err}
	}
	if err := requireHomeUnlocked(home); err != nil {
		return nil, &SetupError{Step: "check xkey home", Err: err}
	}
	cfg, err := loadProbeConfig(home, homeUnchangedBeforeFallback(home))
	if err != nil {
		return nil, &SetupError{Step: "load xkey config", Err: err}
	}
	// The read can succeed while the home goes away: what it returned is
	// the active home's configuration only if the home is still unlocked.
	if err := requireHomeUnlocked(home); err != nil {
		return nil, &SetupError{Step: "check xkey home", Err: err}
	}
	return cfg, nil
}

// soPINEnvVar carries the SO PIN that verifies a sealed enterprise policy,
// the variable the xkey commands read.
const soPINEnvVar = "XKEY_SO_PIN"

// activePolicy returns cfg's enterprise policy as the relay resolves it. A
// sealed section without an SO PIN is not consulted and comes back as nil with
// no error, which ResolveTCPTransport refuses; one that was checked and failed
// is a *TCPTransportPolicyUnverifiedError with the cause.
func activePolicy(cfg *xkeyconfig.Config, logger *slog.Logger) (*xkeyconfig.VerifiedPolicy, error) {
	configDir := xkeyconfig.ConfigDir()
	soPIN := os.Getenv(soPINEnvVar)
	if soPIN == "" && xkeyconfig.IsEnterpriseMode(configDir) {
		logger.Info("sealed enterprise policy not consulted: no SO PIN supplied", "config_dir", configDir)
		return nil, nil
	}
	policy, err := xkeyconfig.LoadVerifiedPolicy(cfg, configDir, soPIN)
	if err != nil {
		return nil, &xkeyconfig.TCPTransportPolicyUnverifiedError{Cause: err}
	}
	return policy, nil
}

// tcpTransportEnabled decides whether this run may use TCP, by the same rule
// as the relay (xkeyconfig.ResolveTCPTransport). A run that nobody opted in to
// reads no policy: a policy can only refuse an opt-in, and the transport
// constructor refuses that run with the two ways to opt in.
func tcpTransportEnabled(cfg *xkeyconfig.Config, flagEnabled bool, logger *slog.Logger) (bool, error) {
	keyEnabled := cfg.Phone.TCPTransportEnabled
	if !keyEnabled && !flagEnabled {
		return false, nil
	}
	policy, err := activePolicy(cfg, logger)
	if err != nil {
		return false, &SetupError{Step: "verify enterprise policy", Err: err}
	}
	source, err := xkeyconfig.ResolveTCPTransport(keyEnabled, flagEnabled, policy, logger)
	if err != nil {
		return false, &SetupError{Step: "enterprise policy", Err: err}
	}
	return source.Enabled(), nil
}
