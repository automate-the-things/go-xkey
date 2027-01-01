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

//go:build tpm_simulator

package cmd

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// guiTPMConfig is the configuration the desktop GUI opens and provisions the
// TPM with when no config file overrides it.
func guiTPMConfig() *xkms.TPMConfig {
	cfg := xkms.DefaultTPMConfig
	cfg.UseSimulator = true
	return &cfg
}

// cliEnrollTPMConfig is the configuration `xkey acme enroll` opens the TPM
// with, over the in-memory simulator these tests open it with directly.
func cliEnrollTPMConfig(t *testing.T) *xkms.TPMConfig {
	t.Helper()
	cfg, err := acmeEnrollTPMConfig("")
	require.NoError(t, err)
	cfg.UseSimulator = true
	return cfg
}

// provisionedSimTPM opens the simulator with config and provisions it.
func provisionedSimTPM(t *testing.T, config *xkms.TPMConfig) xkms.TrustedPlatformModule {
	t.Helper()
	tpm, err := xkms.NewTPM2(&xkms.TPMParams{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config: config,
	})
	if err != nil && !errors.Is(err, xkms.ErrTPMNotInitialized) {
		require.NoError(t, err)
	}
	require.NotNil(t, tpm)
	t.Cleanup(func() { assert.NoError(t, tpm.Close()) })
	require.NoError(t, tpm.Provision(nil))
	return tpm
}

// TestACMEEnrollTPMConfig_ResolvesTheIAKTheGUIProvisioned checks that a TPM
// the GUI provisioned is enrolled by the CLI with the GUI's IAK handle.
func TestACMEEnrollTPMConfig_ResolvesTheIAKTheGUIProvisioned(t *testing.T) {
	gui := guiTPMConfig()
	tpm := provisionedSimTPM(t, gui)

	cli := cliEnrollTPMConfig(t)
	_, err := xkms.ResolveIAKHandle(tpm, cli)
	require.NoError(t, err)

	assert.Equal(t, gui.IAK.Handle, cli.IAK.Handle)
	assert.Equal(t, gui.EK.Handle, cli.EK.Handle)
	assert.Equal(t, gui.SSRK.Handle, cli.SSRK.Handle)
}

// TestGUITPMConfig_ResolvesTheIAKTheCLIProvisioned checks that a TPM the CLI
// provisioned is opened by the GUI with the CLI's IAK handle, and that the
// package default is left unchanged.
func TestGUITPMConfig_ResolvesTheIAKTheCLIProvisioned(t *testing.T) {
	defaultIAK := xkms.DefaultTPMConfig.IAK.Handle
	cli := cliEnrollTPMConfig(t)
	tpm := provisionedSimTPM(t, cli)

	gui := guiTPMConfig()
	_, err := xkms.ResolveIAKHandle(tpm, gui)
	require.NoError(t, err)

	assert.Equal(t, cli.IAK.Handle, gui.IAK.Handle)
	assert.Equal(t, cli.EK.Handle, gui.EK.Handle)
	assert.Equal(t, cli.SSRK.Handle, gui.SSRK.Handle)
	assert.Equal(t, defaultIAK, xkms.DefaultTPMConfig.IAK.Handle)
}

// TestResolveIAKHandle_UnprovisionedKeepsTheConfiguredHandle checks that a TPM
// with no IAK leaves the configured handle in place.
func TestResolveIAKHandle_UnprovisionedKeepsTheConfiguredHandle(t *testing.T) {
	cli := cliEnrollTPMConfig(t)
	tpm, err := xkms.NewTPM2(&xkms.TPMParams{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Config: cli,
	})
	if err != nil && !errors.Is(err, xkms.ErrTPMNotInitialized) {
		require.NoError(t, err)
	}
	require.NotNil(t, tpm)
	t.Cleanup(func() { assert.NoError(t, tpm.Close()) })

	want := cli.IAK.Handle
	_, err = xkms.ResolveIAKHandle(tpm, cli)
	require.NoError(t, err)
	assert.Equal(t, want, cli.IAK.Handle)
}
