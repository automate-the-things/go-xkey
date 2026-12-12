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
	"os"
	"path/filepath"
	"testing"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useACMEConfigDir points the xkey config at a fresh directory holding the
// given xkey.yaml content (none when empty).
func useACMEConfigDir(t *testing.T, yaml string) {
	t.Helper()
	dir := t.TempDir()
	if yaml != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "xkey.yaml"), []byte(yaml), 0o600))
	}
	xkeyconfig.SetConfigDir(dir)
	t.Cleanup(xkeyconfig.ResetConfigDir)
}

// TestACMEEnrollTPMConfig_KeepsTheConfiguredIDevID checks that the CLI
// reopens the TPM with the device identity the GUI loads from xkey.yaml, so
// both look up the same IAK/EK certificate names.
func TestACMEEnrollTPMConfig_KeepsTheConfiguredIDevID(t *testing.T) {
	useACMEConfigDir(t, "tpm:\n  idevid:\n    model: edge-gw\n    serial: SN-42\n")
	enroll, err := acmeEnrollTPMConfig("/dev/tpmrm0", false)
	require.NoError(t, err)
	require.NotNil(t, enroll.IDevID)
	assert.Equal(t, "edge-gw", enroll.IDevID.Model)
	assert.Equal(t, "SN-42", enroll.IDevID.Serial)
}

// TestACMEEnrollTPMConfig_DefaultIDevIDWithoutConfig checks that, with no
// xkey.yaml, the CLI uses the GUI's default device identity.
func TestACMEEnrollTPMConfig_DefaultIDevIDWithoutConfig(t *testing.T) {
	useACMEConfigDir(t, "")
	enroll, err := acmeEnrollTPMConfig("/dev/tpmrm0", false)
	require.NoError(t, err)
	require.NotNil(t, enroll.IDevID)
	assert.Equal(t, xkms.DefaultTPMConfig.IDevID.Model, enroll.IDevID.Model)
	assert.Equal(t, xkms.DefaultTPMConfig.IDevID.Serial, enroll.IDevID.Serial)
}
