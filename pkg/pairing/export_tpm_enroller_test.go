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

package pairing

import (
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// SetNewEnrollerTPM points OpenTPMEnroller's TPM constructor at open for the
// rest of the test, so the external interop tests drive the production
// OpenTPMEnroller against the TPM simulator.
func SetNewEnrollerTPM(t testing.TB, open func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error)) {
	t.Helper()
	original := newEnrollerTPM
	newEnrollerTPM = open
	t.Cleanup(func() { newEnrollerTPM = original })
}

// TPMEnrollerParams exposes OpenTPMEnroller's TPM parameters to the
// external interop tests, which open a simulator exactly as the relay opens
// the host TPM.
var TPMEnrollerParams = tpmEnrollerParams
