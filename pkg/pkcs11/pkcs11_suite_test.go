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

package pkcs11

import (
	"crypto/fips140"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// TestPKCS11V3Suite runs the shared PKCS#11 v3.0 conformance suite
// against a module backed by the CryptoMockClient which provides real
// cryptographic operations using Go stdlib crypto.
//
// Under GODEBUG=fips140=only the key-management section runs in a
// fips140=off child: its C_WrapKey and C_UnwrapKey cases wrap with
// CKM_AES_GCM and a caller-supplied IV, which the FIPS 140-3 module refuses
// (the mock maps that to CKR_MECHANISM_PARAM_INVALID), and go-xkms v0.67's
// suite does not split those two cases on FIPS the way its other
// non-approved cases do. Every other section runs under FIPS as usual. Keep
// the list in step with pkcs11test.Suite.RunAll.
func TestPKCS11V3Suite(t *testing.T) {
	suite := xkmstest.NewPKCS11Suite(xkmstest.NewPKCS11ModuleFactory)
	if !fips140.Enforced() {
		suite.RunAll(t)
		return
	}
	t.Run("Section5.4_General", suite.RunGeneralTests)
	t.Run("Section5.5_Slot", suite.RunSlotTests)
	t.Run("Section5.6_Session", suite.RunSessionTests)
	t.Run("Section5.7_Object", suite.RunObjectTests)
	t.Run("Section5.8_Encryption", suite.RunEncryptionTests)
	t.Run("Section5.9_Decryption", suite.RunDecryptionTests)
	t.Run("Section5.10_Digest", suite.RunDigestTests)
	t.Run("Section5.11_Signing", suite.RunSigningTests)
	t.Run("Section5.12_Verification", suite.RunVerificationTests)
	t.Run("Section5.13_DualFunction", suite.RunDualFunctionTests)
	t.Run("Section5.14_KeyManagement", func(t *testing.T) {
		if fipstest.OutsideFIPS(t) {
			t.Fatal("OutsideFIPS reported true inside FIPS 140-only mode")
		}
	})
	t.Run("Section5.15_Random", suite.RunRandomTests)
	t.Run("Section5.16_Parallel", suite.RunParallelFunctionTests)
	t.Run("Section5.17_Message", suite.RunMessageTests)
}
