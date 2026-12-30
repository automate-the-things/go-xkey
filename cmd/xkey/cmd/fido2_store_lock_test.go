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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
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
	lock, err := lockConfiguredFIDO2Store(&FIDO2Config{StorageType: FIDO2StorageTypeMemory})
	require.NoError(t, err)
	assert.Nil(t, lock)
	assert.NoError(t, lock.release())
}

func TestLockFIDO2Store_Errors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err := lockFIDO2Store(filepath.Join(file, "store"))
	require.ErrorIs(t, err, syscall.ENOTDIR)
	assert.NotErrorIs(t, err, ErrFIDO2StoreInUse)

	taken := filepath.Join(t.TempDir(), "taken")
	require.NoError(t, os.Mkdir(taken+fido2StoreLockSuffix, 0o700))
	_, err = lockFIDO2Store(taken)
	require.ErrorIs(t, err, syscall.EISDIR)
	assert.NotErrorIs(t, err, ErrFIDO2StoreInUse)
}

// A directory that is removed has no path to put the lock beside, and no lock
// file is made in another place.
func TestLockFIDO2Store_RemovedDirectory(t *testing.T) {
	removed := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "removed")
		require.NoError(t, os.Mkdir(dir, 0o700))
		return dir
	}

	t.Run("working directory", func(t *testing.T) {
		dir := removed(t)
		t.Chdir(dir)
		require.NoError(t, os.Remove(dir))

		_, err := lockFIDO2Store(".")

		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.NotContains(t, err.Error(), fido2StoreLockSuffix)
	})

	t.Run("open directory", func(t *testing.T) {
		dir := removed(t)
		open, err := os.Open(dir) // #nosec G304 -- the test's own directory
		require.NoError(t, err)
		defer func() { assert.NoError(t, open.Close()) }()
		require.NoError(t, os.Remove(dir))
		path := fmt.Sprintf("/proc/self/fd/%d", open.Fd())
		if _, err := os.Stat(path); err != nil {
			t.Skip("this system has no path to a removed directory")
		}
		base := t.TempDir()
		t.Chdir(base)

		_, err = lockFIDO2Store(path)

		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.NoFileExists(t, base+fido2StoreLockSuffix)
	})
}

// A daemon that finds no data directory for its barrier does not start.
func TestFIDO2BarrierStore_NoDataDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, "data"), nil, 0o600))

	for name, xkeyHome := range map[string]string{
		"no home":                      filepath.Join(file, "home"),
		"a file at the data directory": home,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XKEY_HOME", xkeyHome)
			cfg := barrierDeviceConfig(t, "software")

			lock, err := lockConfiguredFIDO2Store(cfg)
			require.ErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
			require.ErrorIs(t, err, syscall.ENOTDIR)
			assert.Nil(t, lock)

			unseals := countFIDO2BarrierUnseals(t)
			backend, err := openFIDO2Barrier(cfg)
			require.ErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
			assert.Nil(t, backend)
			assert.Zero(t, *unseals)
		})
	}
}

// A daemon that cannot give the store free says so when it stops.
func TestFIDO2Device_CloseReportsTheStoreLock(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	device, err := newFIDO2Device(t.Context(),
		seedPINConfig(t, FIDO2StorageTypeFile, t.TempDir(), ""), discardLogger())
	require.NoError(t, err)
	require.NoError(t, device.storeLock.file.Close())

	require.ErrorIs(t, device.Close(), os.ErrClosed)
}

// storeTree returns the content of every file under dir.
func storeTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		tree[path] = string(data)
		return err
	}))
	return tree
}

// Two daemons start for the first time on one barrier, and the second one comes
// while the first opens it. The second stops before it opens the barrier or
// reads its password, which can be good for one read only.
func TestNewFIDO2Device_SecondFirstStartWhileTheBarrierOpens(t *testing.T) {
	initFIDO2TestBarrier(t)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	dir, err := fido2BarrierDataDir()
	require.NoError(t, err)
	password := readOncePasswordFile(t, fido2TestBarrierPassword)

	saved := openFIDO2BarrierBackend
	t.Cleanup(func() { openFIDO2BarrierBackend = saved })
	opens := 0
	openFIDO2BarrierBackend = func(pw barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
		opens++
		if opens > 1 {
			return saved(pw, dataDir, tpmDevice)
		}
		before := storeTree(t, dir)
		cfg := barrierDeviceConfig(t, "software")
		cfg.BarrierPassword = ""
		cfg.BarrierPasswordFile = password
		second, err := newFIDO2Device(t.Context(), cfg, discardLogger())
		assert.ErrorIs(t, err, ErrFIDO2StoreInUse)
		assert.Nil(t, second)
		assert.Equal(t, 1, opens, "the second daemon opened the barrier")
		assert.Equal(t, before, storeTree(t, dir), "the second daemon changed the store")
		return saved(pw, dataDir, tpmDevice)
	}

	first, err := newFIDO2Device(t.Context(), barrierDeviceConfig(t, "software"), discardLogger())
	require.NoError(t, err)
	requireTestPasskeySigns(t, first.auth, registerTestPasskey(t, first.auth))
	require.NoError(t, first.Close())
	left, err := os.ReadFile(password)
	require.NoError(t, err)
	assert.Equal(t, fido2TestBarrierPassword+"\n", string(left), "the second daemon used up the password")
}

// The lock of a file store that is new comes before the store is opened: the
// directory stays empty for the storage engine, and the second of two daemons
// finds nothing it could change.
func TestLockConfiguredFIDO2Store_NewStore(t *testing.T) {
	cfg := &FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: filepath.Join(t.TempDir(), "new", "store")}
	winner, err := lockConfiguredFIDO2Store(cfg)
	require.NoError(t, err)
	assert.Empty(t, storeTree(t, cfg.StoragePath), "the storage engine refuses a new directory with a file in it")

	_, err = lockConfiguredFIDO2Store(cfg)
	require.ErrorIs(t, err, ErrFIDO2StoreInUse)
	backend, err := xkms.NewFileStorageBackend(cfg.StoragePath)
	require.NoError(t, err, "the owner opens the new store")
	require.NoError(t, backend.Close())
	_, err = lockConfiguredFIDO2Store(cfg)
	require.ErrorIs(t, err, ErrFIDO2StoreInUse)

	require.NoError(t, winner.release())
	next, err := lockConfiguredFIDO2Store(cfg)
	require.NoError(t, err)
	require.NoError(t, next.release())
}

// Every path to one store leads to one lock.
func TestLockFIDO2Store_OneLockForEveryPath(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	store := filepath.Join(base, "store")
	lock, err := lockFIDO2Store(store)
	require.NoError(t, err)
	defer func() { assert.NoError(t, lock.release()) }()
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(store, link))

	for _, path := range []string{link, "store", store + "/", store + "/../store"} {
		_, err := lockFIDO2Store(path)
		assert.ErrorIs(t, err, ErrFIDO2StoreInUse, path)
	}
}

// A store at a mount point can lie in a directory the daemon cannot write to.
// The lock is in the store then, once the storage engine has made it.
func TestLockFIDO2Store_ParentIsReadOnly(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	parent := t.TempDir()
	store := filepath.Join(parent, "store")
	require.NoError(t, os.Mkdir(store, 0o700))
	require.NoError(t, os.Chmod(parent, 0o500))                      // #nosec G302 -- a directory needs the execute bit
	t.Cleanup(func() { assert.NoError(t, os.Chmod(parent, 0o700)) }) // #nosec G302 -- as above

	_, err := lockFIDO2Store(store)
	require.ErrorIs(t, err, os.ErrPermission)
	assert.Contains(t, err.Error(), store+fido2StoreLockSuffix, "the error names the file")
	assert.Empty(t, storeTree(t, store))

	backend, err := xkms.NewFileStorageBackend(store)
	require.NoError(t, err)
	require.NoError(t, backend.Close())
	lock, err := lockFIDO2Store(store)
	require.NoError(t, err)
	_, err = lockFIDO2Store(store)
	require.ErrorIs(t, err, ErrFIDO2StoreInUse)
	require.NoError(t, lock.release())
}
