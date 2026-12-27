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

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	guiapp "github.com/automate-the-things/go-xkey/pkg/gui"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

func TestRootCmd_Help(t *testing.T) {
	resetCommandFlagsForTest(t, RootCmd)
	buf := new(bytes.Buffer)
	RootCmd.SetOut(buf)
	RootCmd.SetErr(buf)
	RootCmd.SetArgs([]string{"--help"})

	err := RootCmd.Execute()
	if err != nil {
		t.Fatalf("Execute() failed: %v", err)
	}

	output := buf.String()
	expectedStrings := []string{
		"xKey",
		"FIDO2/WebAuthn",
		"OATH TOTP/HOTP",
		"PIV",
		"xkey [command]",
	}

	for _, expected := range expectedStrings {
		if !strings.Contains(output, expected) {
			t.Errorf("Help output missing %q", expected)
		}
	}
}

func TestRootCmd_SubcommandRegistration(t *testing.T) {
	// Verify subcommands are registered
	subcommands := map[string]bool{
		"fido2":   false,
		"oath":    false,
		"config":  false,
		"version": false,
	}

	for _, cmd := range RootCmd.Commands() {
		if _, ok := subcommands[cmd.Name()]; ok {
			subcommands[cmd.Name()] = true
		}
	}

	for name, found := range subcommands {
		if !found {
			t.Errorf("Subcommand %q not registered with root command", name)
		}
	}
}

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"debug", "DEBUG"},
		{"DEBUG", "DEBUG"},
		{"info", "INFO"},
		{"INFO", "INFO"},
		{"warn", "WARN"},
		{"warning", "WARN"},
		{"error", "ERROR"},
		{"ERROR", "ERROR"},
		{"invalid", "INFO"}, // Default to INFO
		{"", "INFO"},        // Empty defaults to INFO
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			level := parseLogLevel(tt.input)
			if level.String() != tt.expected {
				t.Errorf("parseLogLevel(%q) = %v, want %v", tt.input, level.String(), tt.expected)
			}
		})
	}
}

func TestConfigError(t *testing.T) {
	tests := []struct {
		name     string
		err      *ConfigError
		wantPart string
	}{
		{
			name: "with path",
			err: &ConfigError{
				Operation: "read",
				Path:      "/etc/xkey/config.yaml",
				Err:       nil,
			},
			wantPart: "/etc/xkey/config.yaml",
		},
		{
			name: "without path",
			err: &ConfigError{
				Operation: "init",
				Path:      "",
				Err:       nil,
			},
			wantPart: "init",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errStr := tt.err.Error()
			if !strings.Contains(errStr, tt.wantPart) {
				t.Errorf("ConfigError.Error() = %q, want to contain %q", errStr, tt.wantPart)
			}
		})
	}
}

// TestTPMProvision_DanglingHomeConfigStopsBeforeTheTPM runs the real command
// without --config on a home whose config.yaml is a symbolic link to a missing
// file: it stops with the load error. The device does not exist, so a run that
// reached the TPM would report device-not-found instead.
func TestTPMProvision_DanglingHomeConfigStopsBeforeTheTPM(t *testing.T) {
	home := isolateProvisionEnv(t)
	t.Setenv(xhome.EnvHome, home)
	link := filepath.Join(home, "config.yaml")
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing.yaml"), link))

	isolateConfigFlags(t)
	resetCommandFlagsForTest(t, RootCmd)
	savedHome, savedExplicit := resolvedHome, logLevelExplicit
	t.Cleanup(func() {
		resolvedHome, logLevelExplicit = savedHome, savedExplicit
		RootCmd.SetArgs(nil)
	})
	pipeStdin(t, "")

	RootCmd.SetArgs([]string{"tpm", "provision", "--confirm", "--device", "/nonexistent/xkey-test-tpm0"})
	err := RootCmd.Execute()

	require.ErrorIs(t, err, xkeyconfig.ErrConfigLoadFailed)
	assert.ErrorIs(t, err, guiapp.ErrConfigLoad)
	assert.ErrorContains(t, err, link, "the error names the link")
	assert.NotErrorIs(t, err, ErrTPMDeviceNotFound, "the TPM must not be touched")
}

func TestGetConfig_ReturnsNilBeforeInit(t *testing.T) {
	// Before initConfig runs, GetConfig should return whatever loadedConfig is.
	// Save and restore to avoid test pollution.
	saved := loadedConfig
	defer func() { loadedConfig = saved }()

	loadedConfig = nil
	cfg := GetConfig()
	if cfg != nil {
		t.Error("GetConfig() should return nil before initConfig()")
	}
}
