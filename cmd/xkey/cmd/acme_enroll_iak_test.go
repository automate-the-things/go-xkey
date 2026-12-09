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

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestACMEEnrollTPMConfig_UsesTheProvisioningIAKHandle checks that the
// enrollment opener reads the IAK where `xkey tpm provision` creates it.
func TestACMEEnrollTPMConfig_UsesTheProvisioningIAKHandle(t *testing.T) {
	provisioning, err := newTPMConfig("/dev/tpmrm0", false, ekCertHandleRSA)
	require.NoError(t, err)
	require.Equal(t, uint32(0x81010002), uint32(provisioning.IAK.Handle))

	enroll, err := acmeEnrollTPMConfig("/dev/tpmrm0", false)
	require.NoError(t, err)
	require.NotNil(t, enroll.IAK)
	assert.Equal(t, provisioning.IAK.Handle, enroll.IAK.Handle)
	assert.Equal(t, provisioning.EK.Handle, enroll.EK.Handle)
	assert.Equal(t, provisioning.SSRK.Handle, enroll.SSRK.Handle)
	assert.Equal(t, "/dev/tpmrm0", enroll.Device)
}

// TestACMEEnrollTPMConfig_TCPDevice checks that a tcp:// device is reached
// through its command address.
func TestACMEEnrollTPMConfig_TCPDevice(t *testing.T) {
	enroll, err := acmeEnrollTPMConfig("tcp://127.0.0.1:2321", false)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:2321", enroll.CommandAddress)
	assert.Empty(t, enroll.Device)
}
