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

//go:build tpm_simulator

package pairing

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/tpm2"
)

// The TCG enrollment interop test runs the desktop's paired-device path
// (pkg/phone's PhoneKeyBackend with pkg/attestation's live attestor), and
// both of those import this package. The test is therefore an external
// pairing_test file, and these are the package's test helpers it needs.

// EnrollmentTPM is enrollmentTPM for the external test package.
func EnrollmentTPM(t *testing.T) tpm2.TrustedPlatformModule { return enrollmentTPM(t) }

// NoiseOutsideFIPS is noiseOutsideFIPS for the external test package.
func NoiseOutsideFIPS(t *testing.T) bool { return noiseOutsideFIPS(t) }

// NewTestBridge builds a bridge over the package's mock xkms client, which
// only matters for methods the enrollment test never sends.
func NewTestBridge(cfg *BridgeConfig) (*Bridge, error) {
	return NewBridge(&mockTransportClient{}, cfg)
}

// TCPFrameHeaderSize is the TCP transport's length prefix, in bytes.
const TCPFrameHeaderSize = tcpFrameHeaderSize
