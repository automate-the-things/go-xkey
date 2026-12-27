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
	cfg, err := loadProbeConfig(home, homeUnchangedBeforeFallback(home))
	if err != nil {
		return false, &SetupError{Step: "load xkey config", Err: err}
	}
	// The read can succeed while the home goes away: what it returned is
	// the active home's configuration only if the home is still unlocked.
	if err := requireHomeUnlocked(home); err != nil {
		return false, &SetupError{Step: "check xkey home", Err: err}
	}
	return cfg.Phone.TCPTransportEnabled, nil
}
