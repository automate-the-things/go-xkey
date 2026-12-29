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
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/testutil/vaulttest/vaultservice"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/sdk/go/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"
)

func TestDataDir_EnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	want := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", want+"/sub/..//")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, want, dir, "the directory of the variable, cleaned")
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm())
	assert.NoDirExists(t, filepath.Join(home, "data"), "the directory in the home is left alone")
}

// A relative variable is made absolute before any service gets the directory.
func TestInitializeDataDir_RelativeEnvironmentVariable(t *testing.T) {
	app := newMinimalApp(t)
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	require.NoError(t, err)
	t.Setenv("XKEY_DATA_DIR", "moved/data")
	want := filepath.Join(cwd, "moved", "data")

	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)

	assert.Equal(t, want, app.dataDir)
	assert.Equal(t, filepath.Join(want, "sealed"), app.sealService.StorageDir())
	assert.DirExists(t, want)
}

func TestDataDir_RelativeEnvironmentVariableWithoutWorkingDirectory(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	require.NoError(t, os.Mkdir(gone, 0700))
	t.Chdir(gone)
	require.NoError(t, os.Remove(gone))
	t.Setenv("XKEY_HOME", t.TempDir())
	t.Setenv("XKEY_DATA_DIR", "data")

	_, err := dataDir()
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestDataDir_WithoutEnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", "")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "data"), dir)
	assert.DirExists(t, dir)
}

func TestDataDir_EnvironmentVariableNamesAFile(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	file := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	t.Setenv("XKEY_DATA_DIR", file)

	_, err := dataDir()
	var pathErr *os.PathError
	assert.ErrorAs(t, err, &pathErr)
}

// With an encrypted home the directory of the variable must lie on the volume,
// also when a symlink leads there. A refusal leaves nothing on disk.
func TestDataDir_EncryptedHome(t *testing.T) {
	for name, tc := range map[string]struct {
		link, variable string // relative to the parent of the home
		plain, mounted bool
		refused        bool
	}{
		"outside":                             {variable: "other/data", refused: true},
		"name of the home as a prefix":        {variable: "home2/data", refused: true},
		"symlink in the home leads outside":   {link: "other", variable: "home/link/new/data", refused: true},
		"symlink in the home has no target":   {link: "missing", variable: "home/link", refused: true},
		"mounted volume hides its container":  {mounted: true, variable: "other/data", refused: true},
		"inside":                              {variable: "home/moved/data"},
		"symlink in the home stays inside":    {link: "home", variable: "home/link/moved"},
		"inside a mounted volume":             {mounted: true, variable: "home/moved"},
		"outside with plain storage":          {plain: true, variable: "other/data"},
		"symlink outside, with plain storage": {plain: true, link: "other", variable: "home/link/data"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			home, other := filepath.Join(root, "home"), filepath.Join(root, "other")
			require.NoError(t, os.Mkdir(home, 0700))
			require.NoError(t, os.Mkdir(other, 0700))
			if tc.link != "" {
				require.NoError(t, os.Symlink(filepath.Join(root, tc.link), filepath.Join(home, "link")))
			}
			if tc.mounted {
				fakeMountedHome(t, true, nil)
			} else if !tc.plain {
				require.NoError(t, writeFakeLUKSContainer(filepath.Join(home, "xkey.luks")))
			}
			t.Setenv("XKEY_HOME", home)
			want := filepath.Join(root, tc.variable)
			t.Setenv("XKEY_DATA_DIR", want)

			dir, err := dataDir()
			if tc.refused {
				require.ErrorIs(t, err, errDataDirOffVolume)
				assert.NoDirExists(t, want)
				left, err := os.ReadDir(other)
				require.NoError(t, err)
				assert.Empty(t, left, "nothing is made outside the volume")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, want, dir)
			assert.DirExists(t, want)
		})
	}
}

// writeLUKSHeader makes a container file that is recognised as a LUKS volume.
func writeLUKSHeader(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, append([]byte("LUKS\xba\xbe\x00\x02"), make([]byte, 4096)...), 0600))
}

// fakeMountedHome stands in for an open encrypted volume whose mount check
// gives the results passed.
func fakeMountedHome(t *testing.T, mounted bool, err error) {
	t.Helper()
	open, check := volumeOpen, volumeMounted
	t.Cleanup(func() { volumeOpen, volumeMounted = open, check })
	volumeOpen = func(string) bool { return true }
	volumeMounted = func(string) (bool, error) { return mounted, err }
}

// Without a home there is no volume; when the home or the state of its volume
// cannot be found out, no directory is accepted.
func TestRequireDataDirOnVolume_HomeStates(t *testing.T) {
	dir := t.TempDir()

	t.Run("no home", func(t *testing.T) {
		t.Setenv("XKEY_HOME", "")
		t.Setenv("HOME", "")
		assert.NoError(t, requireDataDirOnVolume(dir))
	})
	t.Run("home cannot be looked up", func(t *testing.T) {
		t.Setenv("XKEY_HOME", "")
		t.Setenv("HOME", t.TempDir())
		home := filepath.Join(os.Getenv("HOME"), ".xkey")
		require.NoError(t, os.Symlink(home, home))
		err := requireDataDirOnVolume(dir)
		require.ErrorIs(t, err, xhome.ErrHomeNotResolved)
		assert.ErrorIs(t, err, syscall.ELOOP)
		t.Setenv("XKEY_DATA_DIR", dir)
		_, err = dataDir()
		assert.ErrorIs(t, err, syscall.ELOOP, "the override is not accepted")
	})
	t.Run("home cannot be resolved", func(t *testing.T) {
		gone := filepath.Join(t.TempDir(), "gone")
		require.NoError(t, os.Mkdir(gone, 0700))
		t.Chdir(gone)
		require.NoError(t, os.Remove(gone))
		t.Setenv("XKEY_HOME", "relative")
		var resolveErr *xhome.ResolveError
		assert.ErrorAs(t, requireDataDirOnVolume(dir), &resolveErr)
	})
	t.Run("mount state unknown", func(t *testing.T) {
		t.Setenv("XKEY_HOME", t.TempDir())
		fakeMountedHome(t, false, os.ErrPermission)
		assert.ErrorIs(t, requireDataDirOnVolume(dir), os.ErrPermission)
	})
	t.Run("home is a symlink without a target", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing"), home))
		t.Setenv("XKEY_HOME", home)
		fakeMountedHome(t, true, nil)
		assert.ErrorIs(t, requireDataDirOnVolume(dir), os.ErrNotExist)
	})
}

// fakeDevice puts dir and all below it on a file system of its own.
func fakeDevice(t *testing.T, dir string) {
	t.Helper()
	original := deviceOf
	t.Cleanup(func() { deviceOf = original })
	deviceOf = func(path string) (uint64, error) {
		if path == dir || strings.HasPrefix(path, dir+string(filepath.Separator)) {
			return 2, nil
		}
		return 1, nil
	}
}

// Another file system mounted below the xKey home is not the volume, also when
// the data directory below it does not exist yet.
func TestDataDir_OtherFileSystemBelowTheVolume(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Setenv("XKEY_HOME", home)
	fakeMountedHome(t, true, nil)
	mounted := filepath.Join(home, "stick")
	require.NoError(t, os.Mkdir(mounted, 0700))
	fakeDevice(t, mounted)

	moved := filepath.Join(mounted, "new", "data")
	t.Setenv("XKEY_DATA_DIR", moved)
	_, err = dataDir()
	require.ErrorIs(t, err, errDataDirOffVolume)
	assert.NoDirExists(t, filepath.Dir(moved))

	same := filepath.Join(home, "new", "data")
	t.Setenv("XKEY_DATA_DIR", same)
	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, same, dir)
}

// A file system that cannot be read is no proof that the directory lies in the
// volume.
func TestRequireDataDirBelow_UnreadableFileSystem(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XKEY_HOME", root)
	home, err := xhome.ResolvePlanned()
	require.NoError(t, err)
	original := deviceOf
	t.Cleanup(func() { deviceOf = original })
	for failing := 1; failing <= 2; failing++ {
		calls := 0
		deviceOf = func(string) (uint64, error) {
			if calls++; calls == failing {
				return 0, os.ErrPermission
			}
			return 1, nil
		}
		assert.ErrorIs(t, requireDataDirBelow(home, filepath.Join(root, "data")), os.ErrPermission)
	}
	_, err = fileDevice(filepath.Join(root, "missing"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// A migration moves only the home, so it is refused before any change to the
// storage while the data directory in use lies elsewhere.
func TestApp_EncryptedStorage_RefusedForDataOutsideTheHome(t *testing.T) {
	isolateAppEnv(t)
	root := t.TempDir()
	home, other := filepath.Join(root, "home"), filepath.Join(root, "other")
	require.NoError(t, os.Mkdir(home, 0700))
	require.NoError(t, os.Mkdir(other, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "kept"), nil, 0600))
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", other)
	app := offWails(t, NewApp(nil))
	elevator := &countingElevator{}
	app.storageService.SetElevator(elevator)

	const passphrase = "a long enough passphrase"
	assert.ErrorIs(t, app.storageService.MigrateToEncrypted(1, passphrase, true), errDataDirOffVolume)
	assert.ErrorIs(t, app.storageService.CreateVolume(services.CreateVolumeParams{SizeGB: 1, Passphrase: passphrase}), errDataDirOffVolume)
	assert.Zero(t, elevator.calls)
	assert.FileExists(t, filepath.Join(home, "kept"))

	t.Setenv("XKEY_DATA_DIR", filepath.Join(home, "data"))
	assert.NoError(t, requireMigratableDataDir(), "data below the home moves with it")
}

// The wizard stops at the refusal: it makes no barrier in the directory
// outside the home and does not count as done.
func TestApp_SetupWizard_StopsWhenTheVolumeIsRefused(t *testing.T) {
	isolateAppEnv(t)
	root := t.TempDir()
	home, other := filepath.Join(root, "home"), filepath.Join(root, "other")
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", other)
	app := offWails(t, NewApp(nil))
	elevator := &countingElevator{}
	app.storageService.SetElevator(elevator)

	result, err := app.setupWizardService.ApplySetup(&services.SetupChoices{
		Mode:          "standalone",
		SOPin:         "87654321",
		UserPin:       "12345678",
		StorageType:   "luks",
		EnableStorage: true,
		StorageSizeGB: 1,
		StoragePass:   "a long enough passphrase",
		SealerBackend: "passphrase",
	})
	assert.ErrorIs(t, err, errDataDirOffVolume)
	assert.Nil(t, result)
	assert.False(t, app.config.SetupComplete)
	assert.NoDirExists(t, other)
	assert.False(t, app.barrierService.IsInitialized())
	assert.Zero(t, elevator.calls)
}

// countingElevator counts the commands it is asked to run and runs none.
type countingElevator struct{ calls int }

func (e *countingElevator) Run([]string, []byte) ([]byte, error) {
	e.calls++
	return nil, nil
}

func (e *countingElevator) IsAvailable() bool { return true }

// The refusal stops the start of the data directory services and reaches the
// window as an error, also when the directory was resolved before the volume
// existed.
func TestApp_StartDataDirServices_RefusesDirectoryOutsideTheVolume(t *testing.T) {
	for name, resolvedBefore := range map[string]bool{"resolved now": false, "resolved before": true} {
		t.Run(name, func(t *testing.T) {
			app, window, _ := windowedApp(t)
			moved := filepath.Join(t.TempDir(), "data")
			t.Setenv("XKEY_DATA_DIR", moved)
			if resolvedBefore {
				app.dataDir = moved
			}
			fakeMountedHome(t, true, nil)

			assert.ErrorIs(t, app.initializeDataDir(), errDataDirOffVolume)
			assert.ErrorIs(t, app.initializeDataDir(), ErrDataDirInit)
			assert.False(t, app.startDataDirServices())
			assert.False(t, app.dataReady.Load(), "nothing starts without the stores")
			assert.Contains(t, window.Events(), string(events.EventError))
			assert.Nil(t, app.staticpwStore)
			assert.NoDirExists(t, moved)
		})
	}
}

// A volume that is locked again before the services start stops them: no store
// is open.
func TestApp_StartDataDirServices_StopsOnALockedVolume(t *testing.T) {
	app, window, _ := windowedApp(t)
	home := os.Getenv("XKEY_HOME")
	require.NoError(t, os.MkdirAll(home, 0700))
	writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))

	assert.False(t, app.startDataDirServices())
	assert.False(t, app.dataReady.Load())
	assert.Contains(t, window.Events(), string(events.EventError))
	assert.NoDirExists(t, filepath.Join(home, "data"))
}

// A start that stopped at the data directory shows and deletes no sealed data,
// also not what lies in the config directory.
func TestApp_Startup_NoSealedDataWithoutTheDataDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		t.Setenv("XKEY_DATA_DIR", file)
		cfg.SetupComplete = true
		cfg.StorageType = "software"
		cfg.AppLockOnScreenLock = false
	})
	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	record := filepath.Join(app.sealService.StorageDir(), "kept.sealed.json")
	require.NoError(t, os.WriteFile(record, []byte("{}"), 0600))

	_, err := app.sealService.ListBlobs()
	assert.ErrorIs(t, err, services.ErrSealStorageNotReady)
	assert.ErrorIs(t, app.sealService.DeleteBlob("kept"), services.ErrSealStorageNotReady)
	assert.FileExists(t, record)

	require.NoError(t, os.Remove(file))
	require.True(t, app.startDataDirServices())
	_, err = app.sealService.ListBlobs()
	assert.NoError(t, err)
}

// While the state of the barrier is unknown a pairing is refused before the
// radio is used: its private key could only be kept in plain text.
func TestApp_Startup_NoPairingWhileTheBarrierIsUnknown(t *testing.T) {
	for name, locked := range map[string]bool{"directory outside the volume": false, "locked volume": true} {
		t.Run(name, func(t *testing.T) {
			moved := filepath.Join(t.TempDir(), "data")
			app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
				if locked {
					home := os.Getenv("XKEY_HOME")
					require.NoError(t, os.MkdirAll(home, 0700))
					writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
				} else {
					t.Setenv("XKEY_DATA_DIR", moved)
					fakeMountedHome(t, true, nil)
				}
				cfg.SetupComplete = true
				cfg.StorageType = "luks"
				cfg.AppLockOnScreenLock = false
			})
			app.startup(app.ctx)
			t.Cleanup(func() { app.shutdown(context.Background()) })
			require.False(t, app.dataReady.Load())

			_, err := app.phoneService.Pair("00:00:00:00:00:00")
			assert.ErrorIs(t, err, services.ErrPhoneBarrierRequired)
		})
	}
}

// A directory that exists and cannot be written is refused before a service
// starts, and works once it is writable. The check itself writes nothing.
func TestApp_Startup_DataDirectoryWithoutWritePermission(t *testing.T) {
	const password = "test-password"
	dir := t.TempDir()
	app, window := windowedAppWith(t, func(cfg *GUIConfig) {
		t.Setenv("XKEY_DATA_DIR", dir)
		cfg.SetupComplete = true
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = string(xkmssdk.StrategyPassphrase)
		cfg.AppLockOnScreenLock = false
	})
	writable := dirWritable
	t.Cleanup(func() { dirWritable = writable })
	dirWritable = func(path string) error {
		assert.Equal(t, dir, path)
		return os.ErrPermission
	}

	app.startup(app.ctx)

	assert.Contains(t, window.Events(), string(events.EventError))
	assert.False(t, app.dataReady.Load())
	assert.True(t, app.config.BarrierInitialized)
	assert.ErrorIs(t, app.barrierService.Initialize(password, "passphrase"), os.ErrPermission)
	assert.ErrorIs(t, app.initializeDataDir(), ErrDataDirInit)
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left)

	dirWritable = writable
	require.NoError(t, app.barrierService.Initialize(password, "passphrase"))
	t.Cleanup(func() { app.shutdown(context.Background()) })
	assert.True(t, app.dataDirInit)
}

func TestRequireWritable(t *testing.T) {
	dir := t.TempDir()
	assert.NoError(t, requireWritable(dir))
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left)
	assert.ErrorIs(t, requireWritable(filepath.Join(dir, "missing")), os.ErrNotExist)
}

// A variable that names a file stops the start with an error in the window.
// The barrier does not fall back to its default directory, the settings of a
// returning user stay, and the barrier works once the directory is usable.
func TestApp_Startup_UnusableDataDirectory(t *testing.T) {
	const password = "test-password"
	for name, tc := range map[string]struct {
		returning bool
		storage   string
	}{
		"first run":                {},
		"returning user, barrier":  {returning: true, storage: "barrier"},
		"returning user, software": {returning: true, storage: "software"},
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "data")
			require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
			app, window := windowedAppWith(t, func(cfg *GUIConfig) {
				t.Setenv("XKEY_DATA_DIR", file)
				cfg.SetupComplete = tc.returning
				cfg.StorageType = tc.storage
				cfg.BarrierInitialized = true
				cfg.BarrierStrategy = string(xkmssdk.StrategyPassphrase)
				cfg.AppLockOnScreenLock = false
			})
			logs := captureLog(app)

			app.startup(app.ctx)

			assert.Contains(t, window.Events(), string(events.EventError))
			assert.True(t, logs.Contains("data directory unavailable"))
			assert.Contains(t, app.GetStatus().StartupError, file, "a window that mounts later reads the error")
			assert.Equal(t, tc.storage == "barrier", slices.Contains(window.Events(), string(events.EventBarrierLocked)))
			assert.True(t, app.config.BarrierInitialized, "the settings are not repaired from a directory that was not read")
			assert.False(t, app.dataReady.Load())
			var pathErr *os.PathError
			assert.ErrorAs(t, app.barrierService.Unseal(password, "passphrase"), &pathErr)
			assert.ErrorAs(t, app.barrierService.Initialize(password, "passphrase"), &pathErr)
			assert.False(t, app.barrierService.IsUnsealed())

			require.NoError(t, os.Remove(file))
			require.NoError(t, app.barrierService.Initialize(password, "passphrase"))
			t.Cleanup(func() { app.shutdown(context.Background()) })
			assert.Equal(t, file, app.barrierService.GetSealInfo().DataDir)
			assert.Equal(t, tc.returning, app.dataDirInit, "the unlock starts the services of a returning user")
			assert.Equal(t, tc.returning, app.GetStatus().StartupError == "", "the error is gone when the services run")
			var sent []string
			for _, e := range window.Emissions() {
				if e.name == string(events.EventError) {
					sent = append(sent, e.data[0].(events.Event).Payload.(map[string]string)["error"])
				}
			}
			assert.Equal(t, app.GetStatus().StartupError, sent[len(sent)-1], "the window is told")
		})
	}
}

// Start-up warns once, naming both directories, when the variable leaves the
// data in the home behind, and stays quiet otherwise.
func TestApp_Startup_WarnsOfDataLeftInTheHome(t *testing.T) {
	const message = `level=WARN msg="data directory is empty`
	for name, tc := range map[string]struct {
		oldData, newData, noVariable bool
		want                         int
	}{
		"old holds data, new is empty": {oldData: true, want: 1},
		"both hold data":               {oldData: true, newData: true},
		"both are empty":               {},
		"variable is not set":          {oldData: true, noVariable: true},
	} {
		t.Run(name, func(t *testing.T) {
			home, moved := t.TempDir(), t.TempDir()
			app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
				t.Setenv("XKEY_HOME", home)
				t.Setenv("XKEY_DATA_DIR", moved)
				if tc.noVariable {
					t.Setenv("XKEY_DATA_DIR", "")
				}
				cfg.SetupComplete = false
				cfg.AppLockOnScreenLock = false
			})
			logs := captureLog(app)
			old := filepath.Join(home, "data")
			require.NoError(t, os.MkdirAll(old, 0700))
			if tc.oldData {
				require.NoError(t, os.WriteFile(filepath.Join(old, "kept"), []byte("x"), 0600))
			}
			if tc.newData {
				require.NoError(t, os.WriteFile(filepath.Join(moved, "present"), []byte("x"), 0600))
			}

			app.startup(app.ctx)

			logs.mu.Lock()
			text := logs.buf.String()
			logs.mu.Unlock()
			require.Equal(t, tc.want, strings.Count(text, message))
			if tc.want > 0 {
				assert.Contains(t, text, " data_dir="+moved)
				assert.Contains(t, text, " home_data_dir="+old)
				assert.FileExists(t, filepath.Join(old, "kept"), "nothing is moved")
				assert.NoFileExists(t, filepath.Join(moved, "kept"), "nothing is copied")
			}
		})
	}
}

// The data in a locked home cannot be seen at start-up: the warning comes with
// the manual unlock, before the stores put files in the new directory, and
// only once.
func TestApp_ManualUnlock_WarnsOfDataLeftInTheHome(t *testing.T) {
	const message = `level=WARN msg="data directory is empty`
	var home, moved string
	app, window := windowedAppWith(t, func(cfg *GUIConfig) {
		home = os.Getenv("XKEY_HOME")
		moved = filepath.Join(home, "moved")
		t.Setenv("XKEY_DATA_DIR", moved)
		cfg.SetupComplete = true
		cfg.StorageType = "luks"
		cfg.AppLockOnScreenLock = false
	})
	logs := captureLog(app)
	count := func() int {
		logs.mu.Lock()
		defer logs.mu.Unlock()
		return strings.Count(logs.buf.String(), message)
	}
	container := filepath.Join(home, "xkey.luks")
	require.NoError(t, os.MkdirAll(home, 0700))
	writeLUKSHeader(t, container)

	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	require.Contains(t, window.Events(), string(events.EventStorageLUKSLocked))
	require.Zero(t, count(), "nothing is known about a locked home")

	// The mounted volume hides the container and shows the old data.
	require.NoError(t, os.Remove(container))
	old := filepath.Join(home, "data")
	require.NoError(t, os.MkdirAll(old, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(old, "kept"), []byte("x"), 0600))
	fakeMountedHome(t, true, nil)
	require.NoError(t, app.PostUnlockInitialize())
	assert.Equal(t, 1, count())

	app.dataDirInit = false
	require.NoError(t, os.RemoveAll(moved))
	app.warnDataLeftInHome(moved)
	assert.Equal(t, 1, count(), "the warning is given once per run")
}

// A vault key factor enrolled in the app opens the vault from the key store
// `xkey password unlock --key` reads, with only XKEY_DATA_DIR set. The CLI
// command cannot be called here (its package imports this one), so the unlock
// takes the steps of its openLocalKeyBackends and keyUnlockSource: the barrier
// of the variable's directory, the key store in it, and vaulttoken.Find.
func TestApp_VaultKeyFactor_OpensFromTheKeyStoreOfTheCLI(t *testing.T) {
	const password = "test-password"
	home, moved := t.TempDir(), t.TempDir()
	t.Setenv("XKMS_DENY_HARDWARE_TPM", "1")
	earlier := services.NewBarrierService(t.TempDir(), lifecycleTestLogger())
	earlier.SetDataDir(moved)
	require.NoError(t, earlier.Initialize(password, string(xkmssdk.StrategyPassphrase)))
	require.NoError(t, earlier.Seal())
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		t.Setenv("HOME", home)
		t.Setenv("XKEY_HOME", "")
		t.Setenv("XKEY_DATA_DIR", moved)
		cfg.SetupComplete = false
		cfg.AppLockOnScreenLock = false
	})
	t.Cleanup(xkmssdk.Reset)

	app.startup(app.ctx)
	require.NoError(t, app.barrierService.Unseal(password, string(xkmssdk.StrategyPassphrase)))
	require.NoError(t, app.initializeDataDir())
	appKeys, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	_, err = appKeys.GenerateECDSA(t.Context(), &types.KeyAttributes{
		CN: "vault", KeyType: types.KeyTypeEncryption, StoreType: appKeys.Type(),
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)

	server, err := embedded.New(vaultservice.New(t).Service)
	require.NoError(t, err)
	alice := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: vaultservice.Tenant})
	app.staticPWService.SetContext(alice)
	app.staticPWService.SetClient(server)
	_, err = app.staticPWService.EnrollKeyFactor(vaulttoken.FactorTPM, "software", "vault", "", "laptop")
	require.NoError(t, err)
	require.NoError(t, server.PasswordStoreLock(alice))

	// The app is gone; a CLI process starts with the same environment.
	app.shutdown(context.Background())
	xkmssdk.Reset()
	barrier := services.NewBarrierService(t.TempDir(), lifecycleTestLogger())
	barrier.SetDataDir(moved)
	require.NoError(t, barrier.Unseal(password, string(xkmssdk.StrategyPassphrase)))
	keys, err := xkmssdk.NewStoragePrefixBackend(barrier.GetBackend(), "keys/")
	require.NoError(t, err)
	require.NoError(t, xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{Datastore: keys, DefaultBackend: "software"}))

	status, err := server.PasswordVaultStatus(alice)
	require.NoError(t, err)
	require.False(t, status.Unlocked)
	cred, err := vaulttoken.Find(alice, xkmssdk.GetBackend, status.Factors)
	require.NoError(t, err, "the CLI finds the key of the factor")
	require.NoError(t, server.PasswordStoreUnlock(alice, &transport.PasswordStoreUnlockRequest{PasswordVaultCredential: cred}))
	status, err = server.PasswordVaultStatus(alice)
	require.NoError(t, err)
	assert.True(t, status.Unlocked)
	assert.NoDirExists(t, filepath.Join(home, ".xkey", "data"), "nothing is opened in the home")
}
