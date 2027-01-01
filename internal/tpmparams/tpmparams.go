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
	"errors"
	"fmt"
	"io"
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
// No certificate store is injected here: OpenStored adds the host's
// persistent one. The EK certificate is read from the TPM's NV RAM first, as
// the manufacturer provisioned it, and a TPM with none in NV RAM or the store
// is refused with ErrEKCertificateMissing.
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

// ErrStoreOpen marks an OpenStored failure to open the persistent TPM store
// itself, before the TPM was opened at all. A caller that can use the TPM
// without the store (attestation) tells it apart from a TPM that would not
// open.
var ErrStoreOpen = errors.New("tpmparams: open the persistent TPM store")

// OpenStored opens the TPM params describes with open, over the host's
// persistent TPM store under storeDir (<dataDir>/tpm, the store the GUI and
// "xkey acme enroll" open the same TPM over): its key backend and the
// certificate store built on it. A certificate whose profile names no NV
// handle, as the IAK and IDevID certificates of the pkg/tpm2 defaults do, can
// only be kept there, so a TPM opened without it cannot store the
// certificates TCG device enrollment issues.
//
// An empty storeDir opens the TPM without a store. Otherwise the returned
// TPM's Close also closes the store; when open fails and returns no TPM, the
// store is closed here.
func OpenStored(
	params *xkms.TPMParams,
	storeDir string,
	open func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error),
) (xkms.TrustedPlatformModule, error) {
	if storeDir == "" {
		return open(params)
	}
	logger := params.Logger
	if logger == nil {
		logger = slog.Default()
	}
	factory, err := xkms.NewTPMStorageFactory(logger, storeDir)
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrStoreOpen, storeDir, err)
	}
	keys := factory.KeyBackend()
	params.Backend = keys
	params.CertStore = xkms.NewTPMBlobCertStore(logger, keys)
	tpm, err := open(params)
	if tpm == nil {
		return nil, errors.Join(err, factory.Close())
	}
	return &storedTPM{TrustedPlatformModule: tpm, store: factory}, err
}

// storedTPM is a TPM that owns the persistent store it was opened over.
type storedTPM struct {
	xkms.TrustedPlatformModule
	store io.Closer
}

// Close closes the TPM, then its store.
func (t *storedTPM) Close() error {
	return errors.Join(t.TrustedPlatformModule.Close(), t.store.Close())
}
