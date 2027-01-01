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

package gui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestResolveBrowsersDir_Success verifies the happy path resolves to
// $HOME/.xkey/browsers.
func TestResolveBrowsersDir_Success(t *testing.T) {
	t.Setenv("HOME", "/home/test-user")

	dir, err := resolveBrowsersDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("/home/test-user", ".xkey", "browsers"), dir)
}

// TestResolveBrowsersDir_NoHomeDirectory verifies that a user home
// directory that cannot be resolved is reported as an error instead of
// silently producing a browsers directory rooted at an empty path (which
// NewApp previously did via `home, _ := os.UserHomeDir()`).
func TestResolveBrowsersDir_NoHomeDirectory(t *testing.T) {
	t.Setenv("HOME", "")

	_, err := resolveBrowsersDir()
	assert.Error(t, err)
}

// TestDataDir_Success verifies the happy path: with XKEY_HOME pointed at a
// writable temp directory, dataDir() resolves and creates <home>/data.
func TestDataDir_Success(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", "")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "data"), dir)
	require.DirExists(t, dir)
}

// TestDataDir_PropagatesEnsureDataDirError verifies that a data path
// occupied by a regular file (so EnsureDataDir's MkdirAll cannot create the
// directory) is reported as an error, not silently ignored.
func TestDataDir_PropagatesEnsureDataDirError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", "")
	require.NoError(t, os.WriteFile(filepath.Join(home, "data"), []byte("x"), 0600))

	_, err := dataDir()
	assert.Error(t, err)
}

// TestApp_AutoFillPolicy_SurvivesRestart changes each field of the autofill
// policy and builds the app again from the configuration that was saved.
func TestApp_AutoFillPolicy_SurvivesRestart(t *testing.T) {
	tests := []struct {
		name   string
		change func(p *xkmssdk.AutoFillPolicy)
	}{
		{"fill mode", func(p *xkmssdk.AutoFillPolicy) { p.FillMode = xkmssdk.FillModeAutoFill }},
		{"totp policy", func(p *xkmssdk.AutoFillPolicy) { p.TOTPPolicy = "auto" }},
		{"session timeout", func(p *xkmssdk.AutoFillPolicy) { p.SessionTimeoutSec += 60 }},
		{"authentication", func(p *xkmssdk.AutoFillPolicy) { p.RequireAuthentication = !p.RequireAuthentication }},
		{"allowed sites", func(p *xkmssdk.AutoFillPolicy) { p.AllowedDomains = []string{"one.example"} }},
		{"blocked sites", func(p *xkmssdk.AutoFillPolicy) { p.BlockedDomains = []string{"two.example"} }},
		{"fill limit", func(p *xkmssdk.AutoFillPolicy) { p.MaxFillsPerMinute += 7 }},
		{"audit", func(p *xkmssdk.AutoFillPolicy) { p.AuditEnabled = !p.AuditEnabled }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newWiredApp(t)
			policy := *app.autofillService.GetPolicy()
			tt.change(&policy)
			require.NotEqual(t, *app.autofillService.GetPolicy(), policy, "precondition: the field changes")

			require.NoError(t, app.autofillService.SetPolicy(&policy))

			restarted := NewApp(persistedConfig(t))
			assert.Equal(t, policy, *restarted.autofillService.GetPolicy())
		})
	}
}

// TestApp_AutoFillPolicy_SaveFails verifies that a policy that could not be
// saved is neither in effect nor in the configuration the next save writes.
func TestApp_AutoFillPolicy_SaveFails(t *testing.T) {
	app := newWiredApp(t)
	inEffect, configured := app.autofillService.GetPolicy(), app.config.AutoFillPolicy
	cfgPath, err := guiConfigPath()
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(cfgPath))
	require.NoError(t, os.MkdirAll(cfgPath, 0700), "a directory in place of the file makes the save fail")
	policy := *inEffect
	policy.MaxFillsPerMinute += 7

	require.ErrorIs(t, app.autofillService.SetPolicy(&policy), ErrConfigSave)

	assert.Same(t, inEffect, app.autofillService.GetPolicy())
	assert.Equal(t, configured, app.config.AutoFillPolicy)
}

// TestInitializeDataDir_LoadsIgnoredSites verifies that a site marked "never"
// is ignored again once the data directory of the next session opens.
func TestInitializeDataDir_LoadsIgnoredSites(t *testing.T) {
	app := newMinimalApp(t)
	dir := t.TempDir()
	app.dataDir = dir
	previous := services.NewAutoFillService(nil, nil, nil, nil, nil)
	require.NoError(t, previous.SetEnabled(true))
	require.NoError(t, services.OpenIgnoredDomains(previous,
		filepath.Join(dir, "extension", "autofill", "ignored.json")))
	_, err := previous.IgnoreDomain("one.example")
	require.NoError(t, err)

	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)

	assert.True(t, app.autofillService.IsIgnoredDomain("one.example"))
}

// TestInitializeDataDir_UnreadableIgnoredSites verifies that an ignored-sites
// file that cannot be read does not keep the stores from opening, and that the
// file is left as it is.
func TestInitializeDataDir_UnreadableIgnoredSites(t *testing.T) {
	app := newMinimalApp(t)
	app.dataDir = t.TempDir()
	path := filepath.Join(app.dataDir, "extension", "autofill", "ignored.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	damaged := []byte(`{"domains": ["one.exa`)
	require.NoError(t, os.WriteFile(path, damaged, 0600))

	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)

	assert.True(t, app.dataDirInit)
	_, err := app.staticPWService.AddPassword(services.AddPasswordParams{Name: "mail", Password: "secret"})
	require.NoError(t, err, "the password store is open")
	entries, err := app.staticPWService.ListPasswords()
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	kept, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, damaged, kept)
}

func TestParseFirmwareVersion_ValidSemver(t *testing.T) {
	result := ParseFirmwareVersion("1.2.3")
	assert.Equal(t, uint32(10203), result)
}

func TestParseFirmwareVersion_ZeroVersion(t *testing.T) {
	result := ParseFirmwareVersion("0.0.0")
	assert.Equal(t, uint32(0), result)
}

func TestParseFirmwareVersion_DevVersion(t *testing.T) {
	result := ParseFirmwareVersion("dev")
	assert.Equal(t, uint32(0), result)
}

func TestParseFirmwareVersion_PartialVersion(t *testing.T) {
	result := ParseFirmwareVersion("1.2")
	assert.Equal(t, uint32(0), result)
}
