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

// TestNewTPMConfig_Device verifies that a tcp://host:port device is opened by
// its address and anything else by its path, never both, and never through
// the simulator.
func TestNewTPMConfig_Device(t *testing.T) {
	tests := []struct {
		name, device, wantDevice, wantAddress string
	}{
		{"address", "tcp://127.0.0.1:2321", "", "127.0.0.1:2321"},
		{"device path", "/dev/tpmrm0", "/dev/tpmrm0", ""},
		{"socket path", "/run/swtpm/swtpm.sock", "/run/swtpm/swtpm.sock", ""},
		{"address without tcp://", "127.0.0.1:2321", "127.0.0.1:2321", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := newTPMConfig(tt.device, ekCertHandleRSA)
			require.NoError(t, err)
			assert.Equal(t, tt.wantDevice, config.Device)
			assert.Equal(t, tt.wantAddress, config.CommandAddress)
			assert.False(t, config.UseSimulator)
		})
	}
}
