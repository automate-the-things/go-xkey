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
	"os"
	"path/filepath"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// userHomeDirName is the per-user xKey home under $HOME, the directory
// xhome.Resolve creates on first use.
const userHomeDirName = ".xkey"

// Test hooks: the mount state of the home's LUKS volume, and the
// configuration load, so a test can drive a locked home and count loads.
var (
	probeVolumeMounted = (*luks.Volume).IsMounted
	loadProbeConfig    = xkeyconfig.LoadFromHome
)

// probeHome resolves the active xKey home the way xhome.Resolve does, but
// creates nothing: checking the TCP opt-in must not leave state behind,
// least of all when TCP is refused. A home that does not exist yet is the
// directory xhome.Resolve would create (XKEY_HOME, else ~/.xkey); it holds
// no config.yaml, so the load falls through to the system configuration,
// then to the defaults and the environment, as on a first run.
func probeHome() (*xhome.Home, error) {
	home, err := xhome.ResolveExisting()
	if err == nil || !errors.Is(err, xhome.ErrHomeNotResolved) {
		return home, err
	}
	if env := os.Getenv(xhome.EnvHome); env != "" {
		abs, absErr := filepath.Abs(env)
		if absErr != nil {
			return nil, errors.Join(err, absErr)
		}
		return &xhome.Home{Root: abs}, nil
	}
	userHome, homeErr := os.UserHomeDir()
	if homeErr != nil {
		return nil, errors.Join(err, homeErr)
	}
	return &xhome.Home{Root: filepath.Join(userHome, userHomeDirName)}, nil
}

// requireHomeUnlocked refuses a home whose LUKS volume exists but is not
// mounted, as the relay does before it loads configuration. Locked, the
// home's config.yaml is hidden and the loader would fall back to the system
// configuration, whose opt-in is not the active home's.
func requireHomeUnlocked(home *xhome.Home) error {
	vol := luks.NewVolumeFromHome(home)
	if !vol.Exists() {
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

// activeTCPOptIn reads phone.tcp_transport_enabled from the active xKey
// home's configuration, as the relay does. Any failure is returned: the
// probe cannot tell whether TCP is permitted, and --enable-tcp does not
// override that.
func activeTCPOptIn() (bool, error) {
	home, err := probeHome()
	if err != nil {
		return false, &SetupError{Step: "resolve xkey home", Err: err}
	}
	if err := requireHomeUnlocked(home); err != nil {
		return false, &SetupError{Step: "check xkey home", Err: err}
	}
	cfg, err := loadProbeConfig(home)
	if err != nil {
		return false, &SetupError{Step: "load xkey config", Err: err}
	}
	return cfg.Phone.TCPTransportEnabled, nil
}
