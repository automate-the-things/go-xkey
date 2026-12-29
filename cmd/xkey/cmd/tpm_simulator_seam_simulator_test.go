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

//go:build tpm_simulator

package cmd

import (
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// useTPMSimulator points every TPM open of xkey at the in-memory TPM
// simulator for the rest of the test: it replaces newTPM2,
// openLocalTPMDevice and openLocalTPMHost with wrappers that copy the
// parameters, set UseSimulator and call the SDK, and restores them on
// cleanup. No flag or setting of xkey selects the simulator; this seam is
// the only way in, and it exists only in test builds with the tpm_simulator
// tag.
func useTPMSimulator(t *testing.T) {
	t.Helper()
	savedNewTPM2, savedDevice, savedHost := newTPM2, openLocalTPMDevice, openLocalTPMHost
	t.Cleanup(func() {
		newTPM2, openLocalTPMDevice, openLocalTPMHost = savedNewTPM2, savedDevice, savedHost
	})

	newTPM2 = func(params *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
		p := *params
		if p.Config != nil {
			config := *p.Config
			config.UseSimulator = true
			p.Config = &config
		}
		return xkms.NewTPM2(&p)
	}
	openLocalTPMDevice = func(params localtpm.DeviceParams) (*localtpm.Device, error) {
		params.UseSimulator = true
		return localtpm.OpenDevice(params)
	}
	openLocalTPMHost = func(params localtpm.DeviceParams, openStore func(string) (xkms.StorageBackend, error)) (*localtpm.Host, error) {
		params.UseSimulator = true
		return localtpm.OpenHost(params, openStore)
	}
}
