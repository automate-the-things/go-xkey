// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package gui

import (
	"log/slog"
	"strings"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/internal/tpmparams"
	"github.com/automate-the-things/go-xkey/pkg/config"
)

// The TPM configuration loaders carry no Wails dependency, so the CLI-only
// (nogui) build, which leaves app.go out, links them too.

// tcpTPMDevicePrefix marks a TPM device reached over TCP (a swtpm command port).
const tcpTPMDevicePrefix = "tcp://"

// TPMDeviceAddress returns the host:port of a TPM device written as
// tcp://host:port, and whether device is one. Everything else is a path: a
// device node, or a software TPM's Unix socket. A tcp:// without an address
// is a path too, one that does not exist, so it never selects a default TPM.
func TPMDeviceAddress(device string) (string, bool) {
	address, overTCP := strings.CutPrefix(device, tcpTPMDevicePrefix)
	if !overTCP || address == "" {
		return "", false
	}
	return address, true
}

// SetTPMDevice makes cfg open device: a tcp://host:port address goes to
// CommandAddress and a path to Device, and the other field is cleared.
func SetTPMDevice(cfg *xkmssdk.TPMConfig, device string) {
	cfg.Device, cfg.CommandAddress = device, ""
	if address, overTCP := TPMDeviceAddress(device); overTCP {
		cfg.Device, cfg.CommandAddress = "", address
	}
}

// NameTPMAddress names the address in Device once the TPM of cfg is open.
// NewTPM2 fills an empty Device with the default device path, and the open
// TPM reports, and derives its host files from, that Device: without the
// name a TPM at an address passes for the host's own.
func NameTPMAddress(cfg *xkmssdk.TPMConfig) {
	if cfg.CommandAddress != "" {
		cfg.Device = tcpTPMDevicePrefix + cfg.CommandAddress
	}
}

// loadTPMConfig loads TPM configuration from the xKey config file.
// It reads the SAME unified config (config.ConfigPath() -> ~/.config/xkey/
// xkey.yaml) that config.Load() uses for backends, so the global/platform TPM
// and the tpm2 backend share one source of truth. Previously this read the
// legacy xhome config.yaml, which diverged from the unified xkey.yaml and
// silently fell back to the /dev/tpmrm0 default even when a `tpm:` section was
// configured. Falls back to DefaultConfig if no config file is found; a file
// that cannot be read or parsed is refused with ErrConfigLoad.
func loadTPMConfig(logger *slog.Logger) (xkmssdk.TPMConfig, error) {
	return loadTPMConfigFrom(logger, config.ConfigPath(), xkmssdk.DefaultTPMConfig)
}

// loadTPMConfigFrom merges the "tpm" section of the config file at
// configPath over base; a missing file yields base.
func loadTPMConfigFrom(logger *slog.Logger, configPath string, base xkmssdk.TPMConfig) (xkmssdk.TPMConfig, error) {
	// No setting selects the in-memory simulator (SPEC
	// tpm-simulator-tests-only): the loaded config always opens a device.
	base.UseSimulator = false

	cfg, err := tpmparams.Build(tpmparams.Inputs{Base: &base, ConfigPath: configPath, Logger: logger})
	if err != nil {
		return base, &SentinelCauseError{Sentinel: ErrConfigLoad, Cause: err}
	}
	return *cfg, nil
}

// LoadTPMConfig is the TPM configuration the GUI opens the TPM with:
// xkmssdk.DefaultTPMConfig merged with the "tpm" section of the unified
// config file. The CLI reads it so both use the same device identity.
func LoadTPMConfig(logger *slog.Logger) (xkmssdk.TPMConfig, error) {
	return loadTPMConfig(logger)
}

// LoadTPMConfigFrom merges the "tpm" section of an explicit config file over
// base, so a front end that resolved --config or a portable home reads the
// same file and keeps its own defaults for settings the file leaves out.
func LoadTPMConfigFrom(logger *slog.Logger, configPath string, base xkmssdk.TPMConfig) (xkmssdk.TPMConfig, error) {
	return loadTPMConfigFrom(logger, configPath, base)
}

// mergeTPMConfig merges the file's TPM settings over defaults.
func mergeTPMConfig(defaults, file xkmssdk.TPMConfig) xkmssdk.TPMConfig {
	return tpmparams.Merge(defaults, file)
}
