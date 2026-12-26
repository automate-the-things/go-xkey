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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const xkmsdBridgeYAML = `xkmsd:
  enabled: true
  connect_timeout: 3s
  request_timeout: 45s
  sharing:
    allowed_backends: [tpm2, software]
    denied_backends: [vault]
  tpm:
    enrollment: true
    device: /dev/tpmrm9
    pcr_bank: sha384
`

func writeXKMSDConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func assertXKMSDBridgeSettings(t *testing.T, got XKMSDConfig) {
	t.Helper()
	assert.True(t, got.Enabled)
	assert.Equal(t, 3*time.Second, got.ConnectTimeout)
	assert.Equal(t, 45*time.Second, got.RequestTimeout)
	assert.Equal(t, []string{"tpm2", "software"}, got.Sharing.AllowedBackends)
	assert.Equal(t, []string{"vault"}, got.Sharing.DeniedBackends)
	assert.True(t, got.TPM.Enrollment)
	assert.Equal(t, "/dev/tpmrm9", got.TPM.Device)
	assert.Equal(t, "sha384", got.TPM.PCRBank)
}

func TestLoad_XKMSDBridgeSettingsFromFile(t *testing.T) {
	cfg, err := LoadFromPath(writeXKMSDConfig(t, xkmsdBridgeYAML))
	require.NoError(t, err)
	assertXKMSDBridgeSettings(t, cfg.XKMSD)
	assert.False(t, cfg.Phone.TPMEnrollment, "phone.tpm_enrollment is another setting")
}

func TestLoad_XKMSDBridgeSettingsFromEnvironment(t *testing.T) {
	t.Setenv("XKEY_XKMSD_ENABLED", "true")
	t.Setenv("XKEY_XKMSD_CONNECT_TIMEOUT", "3s")
	t.Setenv("XKEY_XKMSD_REQUEST_TIMEOUT", "45s")
	t.Setenv("XKEY_XKMSD_SHARING_ALLOWED_BACKENDS", "tpm2,software")
	t.Setenv("XKEY_XKMSD_SHARING_DENIED_BACKENDS", "vault")
	t.Setenv("XKEY_XKMSD_TPM_ENROLLMENT", "true")
	t.Setenv("XKEY_XKMSD_TPM_DEVICE", "/dev/tpmrm9")
	t.Setenv("XKEY_XKMSD_TPM_PCR_BANK", "sha384")

	cfg, err := LoadFromPath(writeXKMSDConfig(t, "log:\n  level: info\n"))
	require.NoError(t, err)
	assertXKMSDBridgeSettings(t, cfg.XKMSD)
}

func TestLoad_XKMSDBridgeIsOffByDefault(t *testing.T) {
	cfg, err := LoadFromPath(writeXKMSDConfig(t, "xkmsd:\n  address: kms.example.com:8443\n"))
	require.NoError(t, err)
	assert.Equal(t, XKMSDConfig{Address: "kms.example.com:8443"}, cfg.XKMSD)
}

func TestLoad_XKMSDBridgeSettingOfTheWrongTypeFails(t *testing.T) {
	for _, content := range []string{
		"xkmsd:\n  enabled: perhaps\n",
		"xkmsd:\n  request_timeout: soon\n",
	} {
		_, err := LoadFromPath(writeXKMSDConfig(t, content))
		require.ErrorIs(t, err, ErrConfigLoadFailed, content)
	}
}

func TestSave_KeepsXKMSDBridgeSettings(t *testing.T) {
	cfg, err := LoadFromPath(writeXKMSDConfig(t, xkmsdBridgeYAML))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "saved.yaml")
	require.NoError(t, SaveToPath(cfg, path))

	saved, err := LoadFromPath(path)
	require.NoError(t, err)
	assertXKMSDBridgeSettings(t, saved.XKMSD)
}
