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
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/viper"
)

// KeyBackendConfigs returns the per-backend configuration xKey's local key
// store starts its xkms backends with (xkms AutoConfig.BackendConfigs, keyed
// by backend type): each configured local TPM 2.0 and PKCS#11 backend, and
// the shared TPM device when no local TPM 2.0 backend names one. The GUI and
// the CLI both build their local key store from it, so the two open the
// same backends.
func (c *Config) KeyBackendConfigs() map[string]map[string]interface{} {
	configs := make(map[string]map[string]interface{})
	for _, lb := range c.Backends.Local {
		switch lb.Category {
		case "tpm2":
			if lb.TPM2 != nil {
				cfg := make(map[string]interface{})
				if lb.TPM2.Device != "" {
					cfg["device"] = lb.TPM2.Device
				}
				configs["tpm2"] = cfg
			}
		case "pkcs11":
			if lb.PKCS11 != nil {
				cfg := make(map[string]interface{})
				if lb.PKCS11.LibraryPath != "" {
					cfg["library"] = lb.PKCS11.LibraryPath
				}
				if lb.PKCS11.SlotID != 0 {
					cfg["slot"] = lb.PKCS11.SlotID
				}
				configs["pkcs11"] = cfg
			}
		}
	}
	if _, hasTPM2 := configs["tpm2"]; !hasTPM2 && c.TPM.Device != "" {
		configs["tpm2"] = map[string]interface{}{"device": c.TPM.Device}
	}
	return configs
}

// ignoredSimulatorEnv is the variable that used to reach backend.tpm2.simulator.
const ignoredSimulatorEnv = envPrefix + "_BACKEND_TPM2_SIMULATOR"

// warnIgnoredSimulatorKeys logs one warning for each TPM simulator setting
// the loaded file (or the environment) still carries. No setting selects the
// in-memory TPM simulator (SPEC tpm-simulator-tests-only): the keys
// backend.tpm2.simulator and backends.local[i].tpm2.simulator are no longer
// fields, so the file loads as before and the key has no effect.
func warnIgnoredSimulatorKeys(v *viper.Viper) {
	warn := func(key string) {
		slog.Warn(fmt.Sprintf("config key %s is ignored: xKey never selects the TPM simulator", key), "key", key)
	}
	if v.InConfig("backend.tpm2.simulator") {
		warn("backend.tpm2.simulator")
	}
	if _, ok := os.LookupEnv(ignoredSimulatorEnv); ok {
		warn(ignoredSimulatorEnv)
	}
	if !v.InConfig("backends.local") {
		return
	}
	locals, _ := v.Get("backends.local").([]interface{})
	for i, entry := range locals {
		if tpm2, ok := mapValue(entry, "tpm2"); ok {
			if _, has := mapValue(tpm2, "simulator"); has {
				warn(fmt.Sprintf("backends.local[%d].tpm2.simulator", i))
			}
		}
	}
}

// mapValue returns the value of key in m, a decoded YAML map, matching the
// key without regard to case.
func mapValue(m interface{}, key string) (interface{}, bool) {
	switch typed := m.(type) {
	case map[string]interface{}:
		for k, val := range typed {
			if strings.EqualFold(k, key) {
				return val, true
			}
		}
	case map[interface{}]interface{}:
		for k, val := range typed {
			if ks, ok := k.(string); ok && strings.EqualFold(ks, key) {
				return val, true
			}
		}
	}
	return nil, false
}
