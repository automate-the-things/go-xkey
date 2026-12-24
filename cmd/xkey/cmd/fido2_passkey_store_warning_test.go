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

// go-qrdb's seal barrier is the ONE at-rest encryption the daemon relies on
// for the FIDO2 passkey store; xkey adds no per-credential wrap of its own.
// `--storage-type file` has no barrier under it, so the daemon must warn once
// per store open that private keys land on disk in plaintext, and point at
// the remedy. `--storage-type memory` never touches disk, so it must not
// carry the same warning (#181).

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestCreateFIDO2Storage_FileWarnsUnencrypted(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := &FIDO2Config{
		StorageType: FIDO2StorageTypeFile,
		StoragePath: t.TempDir(),
	}

	storage, err := createFIDO2Storage(cfg, logger)
	require.NoError(t, err)
	defer func() { _ = storage.Close() }()

	got := buf.String()
	assert.Contains(t, got, "passkey store is unencrypted at rest",
		"a plain file store must warn that private keys are plaintext")
	assert.Contains(t, got, "xkey barrier init",
		"the warning must point the operator at the remedy")
}

func TestCreateFIDO2Storage_MemoryDoesNotWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := &FIDO2Config{StorageType: FIDO2StorageTypeMemory}

	storage, err := createFIDO2Storage(cfg, logger)
	require.NoError(t, err)
	defer func() { _ = storage.Close() }()

	assert.Empty(t, buf.String(),
		"in-memory storage never touches disk and must not carry the plaintext warning")
}

// TestNewFIDO2Device_FileStorageWarnsUnencrypted proves the warning reaches
// the operator through the daemon's real construction path, not merely
// through the storage factory in isolation.
func TestNewFIDO2Device_FileStorageWarnsUnencrypted(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := seedPINConfig(t, FIDO2StorageTypeFile, t.TempDir(), "")

	device, err := newFIDO2Device(t.Context(), cfg, logger)
	require.NoError(t, err)
	defer func() { _ = device.Close() }()

	assert.Contains(t, buf.String(), "passkey store is unencrypted at rest")
}

// TestNewFIDO2Device_MemoryStorageDoesNotWarn is the counterpart: the CLI
// default (memory) must stay silent about at-rest encryption since nothing
// is written to disk.
func TestNewFIDO2Device_MemoryStorageDoesNotWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := seedPINConfig(t, FIDO2StorageTypeMemory, t.TempDir(), "")

	device, err := newFIDO2Device(t.Context(), cfg, logger)
	require.NoError(t, err)
	defer func() { _ = device.Close() }()

	assert.NotContains(t, buf.String(), "passkey store is unencrypted at rest")
}

const sessionOnlyWarning = "passkeys last for this session only"

// Every valid combination of key backend and storage either keeps passkeys
// after the daemon stops, or warns that it does not and names the option
// that does.
func TestWarnFIDO2SessionOnlyPasskeys(t *testing.T) {
	tests := []struct {
		backend string
		storage FIDO2StorageType
		lasts   bool
	}{
		{"software", FIDO2StorageTypeMemory, false},
		{"software", FIDO2StorageTypeFile, false},
		{"software", FIDO2StorageTypeBarrier, true},
		{"tpm2", FIDO2StorageTypeMemory, false},
		{"tpm2", FIDO2StorageTypeFile, false},
		{"tpm2", FIDO2StorageTypeBarrier, true},
		{"phone", FIDO2StorageTypeMemory, false},
		{"phone", FIDO2StorageTypeFile, true},
		{"phone", FIDO2StorageTypeBarrier, true},
	}
	for _, tt := range tests {
		t.Run(tt.backend+"/"+string(tt.storage), func(t *testing.T) {
			assert.Equal(t, tt.lasts, fido2PasskeysOutlastProcess(tt.backend, tt.storage))

			var buf bytes.Buffer
			warnFIDO2SessionOnlyPasskeys(&FIDO2Config{Backend: tt.backend, StorageType: tt.storage},
				slog.New(slog.NewTextHandler(&buf, nil)))

			got := buf.String()
			if tt.lasts {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, 1, strings.Count(got, sessionOnlyWarning))
			assert.Contains(t, got, "--storage barrier")
			assert.Equal(t, tt.backend == "phone", strings.Contains(got, "--storage file"),
				"file storage keeps passkeys only for the phone backend")
		})
	}
}

// The daemon gives the session-only warning once per start, and not at all
// when the passkeys last.
func TestNewFIDO2Device_SessionOnlyWarning(t *testing.T) {
	for storageType, want := range map[FIDO2StorageType]int{
		FIDO2StorageTypeMemory:  1,
		FIDO2StorageTypeFile:    1,
		FIDO2StorageTypeBarrier: 0,
	} {
		t.Run(string(storageType), func(t *testing.T) {
			initFIDO2TestBarrier(t)
			t.Cleanup(xkms.Reset)
			var buf bytes.Buffer
			cfg := seedPINConfig(t, storageType, t.TempDir(), "")
			cfg.BarrierPassword = fido2TestBarrierPassword

			device, err := newFIDO2Device(t.Context(), cfg, slog.New(slog.NewTextHandler(&buf, nil)))
			require.NoError(t, err)
			defer func() { assert.NoError(t, device.Close()) }()

			assert.Equal(t, want, strings.Count(buf.String(), sessionOnlyWarning))
		})
	}
}
