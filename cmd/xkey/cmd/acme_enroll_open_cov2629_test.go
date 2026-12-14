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

//go:build tpm_simulator

package cmd

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A local TPM device path that does not exist is refused before any TPM
// storage is created under the data directory.
func TestOpenACMETPMModule_MissingDeviceIsRefused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	missing := filepath.Join(dir, "no-such-tpm")

	tpm, release, err := openACMETPMModule(logger, dir, missing, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "tpm device "+missing+" not found")
	assert.Nil(t, tpm)
	assert.Nil(t, release)
	assert.NoDirExists(t, filepath.Join(dir, "tpm"))
}

// The simulator needs no device path, so the open reaches the TPM itself: a
// fresh simulator has no EK, which the ACME client needs, so the open is
// refused with the TPM's error and hands back no module and no release.
func TestOpenACMETPMModule_SimulatorWithoutEKIsRefused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()

	tpm, release, err := openACMETPMModule(logger, dir, "", true)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "acme: open tpm")
	assert.Contains(t, err.Error(), "EK attributes")
	assert.Nil(t, tpm)
	assert.Nil(t, release)
	assert.DirExists(t, filepath.Join(dir, "tpm"))
}
