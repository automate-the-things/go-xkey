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

// Package tpmparams builds the parameters xkey opens a host TPM with when a
// phone can reach it through the bridge: the enrollment TPM pkg/pairing
// opens, and the attestation TPM "xkey device listen" and "xkey device
// relay" open and share with the bridge for TCG device enrollment.
//
// It is internal so the SDK's parameter type does not become part of any
// public package's API.
package tpmparams

import (
	"log/slog"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// Host returns the parameters a host TPM at device is opened with.
//
// Everything except the device, the hash and, when pcrBank is not empty,
// the platform PCR bank comes from the pkg/tpm2 defaults, so the TPM agrees
// with the rest of xkey on the EK handle, the IAK and IDevID profiles and
// the platform PCR bank. A bare Config would zero PlatformPCRBank and every
// EK read would fail computing the platform policy digest, before the EK
// certificate's NV index is ever looked up. UseSimulator defaults to true
// and is cleared so the device path is taken at all.
//
// No certificate store is injected: the EK certificate is read from the
// TPM's NV RAM, as the manufacturer provisioned it, and a TPM without one is
// refused with ErrEKCertificateMissing.
func Host(device, hash, pcrBank string, logger *slog.Logger) *xkms.TPMParams {
	tpmConfig := xkms.DefaultTPMConfig
	tpmConfig.Device = device
	tpmConfig.Hash = hash
	tpmConfig.UseSimulator = false
	if pcrBank != "" {
		tpmConfig.PlatformPCRBank = pcrBank
	}
	return &xkms.TPMParams{
		Config: &tpmConfig,
		Logger: logger,
	}
}
