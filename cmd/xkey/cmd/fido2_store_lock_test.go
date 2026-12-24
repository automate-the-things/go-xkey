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

//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One daemon owns a store: a second one on the same directory is refused, the
// first keeps working, and the store is free again when the first ends.
func TestNewFIDO2Device_SecondDaemonOnOneStoreIsRefused(t *testing.T) {
	tests := []struct {
		name   string
		config func(t *testing.T) func() *FIDO2Config
	}{
		{"file", func(t *testing.T) func() *FIDO2Config {
			dir := t.TempDir()
			return func() *FIDO2Config { return seedPINConfig(t, FIDO2StorageTypeFile, dir, "") }
		}},
		{"barrier", func(t *testing.T) func() *FIDO2Config {
			initFIDO2TestBarrier(t)
			return func() *FIDO2Config { return barrierDeviceConfig(t, "software") }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			config := tt.config(t)
			first, err := newFIDO2Device(t.Context(), config(), discardLogger())
			require.NoError(t, err)
			passkey := registerTestPasskey(t, first.auth)

			cfg := config()
			dir := cfg.StoragePath
			if cfg.StorageType == FIDO2StorageTypeBarrier {
				dir, err = fido2BarrierDataDir()
				require.NoError(t, err)
			}
			unseals := countFIDO2BarrierUnseals(t)
			second, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.ErrorIs(t, err, ErrFIDO2StoreInUse)
			require.Nil(t, second)
			assert.Contains(t, err.Error(), dir, "the error names the store")
			assert.Zero(t, *unseals, "opening a barrier writes to it")
			requireTestPasskeySigns(t, first.auth, passkey)

			require.NoError(t, first.Close())
			xkms.Reset()
			third, err := newFIDO2Device(t.Context(), config(), discardLogger())
			require.NoError(t, err, "a stopped daemon gives the store free")
			require.NoError(t, third.Close())
		})
	}
}

// Memory storage belongs to its process: any number of daemons can use it.
func TestLockConfiguredFIDO2Store_MemoryNeedsNoLock(t *testing.T) {
	lock, err := lockConfiguredFIDO2Store(&FIDO2Config{StorageType: FIDO2StorageTypeMemory}, true)
	require.NoError(t, err)
	assert.Nil(t, lock)
	assert.NoError(t, lock.release())
}

func TestLockFIDO2Store_Errors(t *testing.T) {
	missing := &FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: filepath.Join(t.TempDir(), "missing")}
	_, err := lockConfiguredFIDO2Store(missing, true)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NotErrorIs(t, err, ErrFIDO2StoreInUse)

	file, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	locked, err := tryLockFile(file)
	require.Error(t, err, "a failed lock is not a store in use")
	assert.False(t, locked)
}

// Two daemons that start at the same time on a store that has no lock file yet
// both pass the first check; the second check lets only one of them on.
func TestLockConfiguredFIDO2Store_NewStore(t *testing.T) {
	cfg := &FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: t.TempDir()}
	early, err := lockConfiguredFIDO2Store(cfg, false)
	require.NoError(t, err)
	require.Nil(t, early)
	entries, err := os.ReadDir(cfg.StoragePath)
	require.NoError(t, err)
	assert.Empty(t, entries, "the storage engine refuses a new directory with a file in it")

	winner, err := lockConfiguredFIDO2Store(cfg, true)
	require.NoError(t, err)
	_, err = lockConfiguredFIDO2Store(cfg, true)
	require.ErrorIs(t, err, ErrFIDO2StoreInUse)
	require.NoError(t, winner.release())
}
