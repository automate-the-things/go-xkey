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
	"os"
	"strings"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"gopkg.in/yaml.v3"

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
	cfg := base

	// No setting selects the in-memory simulator (SPEC
	// tpm-simulator-tests-only): the loaded config always opens a device.
	cfg.UseSimulator = false

	if _, err := os.Stat(configPath); err != nil {
		logger.Debug("no config file found, using TPM defaults", "path", configPath)
		return cfg, nil
	}

	data, err := os.ReadFile(configPath) // #nosec G304 -- operator-selected config file
	if err != nil {
		return cfg, &SentinelCauseError{Sentinel: ErrConfigLoad, Cause: err}
	}

	// Parse the full config file to extract the "tpm" section. Decoding
	// refuses an invalid tpm.platform-pcrs (tpm2.PCRSet.Validate), and a
	// refused set must never be replaced by the default.
	var fileConfig struct {
		TPM xkmssdk.TPMConfig `yaml:"tpm"`
	}
	if err := yaml.Unmarshal(data, &fileConfig); err != nil {
		return cfg, &SentinelCauseError{Sentinel: ErrConfigLoad, Cause: err}
	}

	var rawTPM struct {
		TPM map[string]interface{} `yaml:"tpm"`
	}
	if yaml.Unmarshal(data, &rawTPM) == nil {
		if _, has := rawTPM.TPM["simulator"]; has {
			logger.Warn("config key tpm.simulator is ignored: xKey never selects the TPM simulator", "key", "tpm.simulator", "path", configPath)
		}
	}

	merged := mergeTPMConfig(cfg, fileConfig.TPM)
	logger.Info("loaded TPM config from file", "path", configPath)
	return merged, nil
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
	cfg := defaults

	if file.Device != "" {
		cfg.Device = file.Device
	}
	if file.Hash != "" {
		cfg.Hash = file.Hash
	}
	cfg.UseEntropy = file.UseEntropy

	if file.PlatformPCRBank != "" {
		cfg.PlatformPCRBank = file.PlatformPCRBank
	}
	if file.PlatformPCRs != nil {
		cfg.PlatformPCRs = file.PlatformPCRs
	}
	if len(file.GoldenPCRs) > 0 {
		cfg.GoldenPCRs = file.GoldenPCRs
	}

	// Sub-configs: merge field-by-field so partial YAML entries don't zero
	// out critical defaults like CertHandle.
	if file.EK != nil {
		if cfg.EK == nil {
			cfg.EK = file.EK
		} else {
			// Copy before writing: defaults is usually the package-level
			// xkmssdk.DefaultTPMConfig, and its EK pointer is shared.
			ek := *cfg.EK
			cfg.EK = &ek
			if file.EK.Handle != 0 {
				cfg.EK.Handle = file.EK.Handle
			}
			if file.EK.CertHandle != 0 {
				cfg.EK.CertHandle = file.EK.CertHandle
			}
			if file.EK.KeyAlgorithm != "" {
				cfg.EK.KeyAlgorithm = file.EK.KeyAlgorithm
			}
			if file.EK.HierarchyAuth != nil && file.EK.HierarchyAuth.Raw != "" {
				cfg.EK.HierarchyAuth = file.EK.HierarchyAuth
			}
			if file.EK.RSAConfig != nil {
				cfg.EK.RSAConfig = file.EK.RSAConfig
			}
			if file.EK.ECCConfig != nil {
				cfg.EK.ECCConfig = file.EK.ECCConfig
			}
			cfg.EK.Debug = file.EK.Debug
		}
	}
	if file.SSRK != nil {
		cfg.SSRK = file.SSRK
	}
	if file.PlatformSRK != nil {
		cfg.PlatformSRK = file.PlatformSRK
	}
	if file.IAK != nil {
		cfg.IAK = file.IAK
	}
	if file.IDevID != nil {
		cfg.IDevID = file.IDevID
	}

	return cfg
}
