package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// danglingUnifiedConfig makes the unified config a symbolic link to a missing
// file, which config.Load refuses. The caller has isolated the config
// directory. It returns a function that replaces the link with body.
func danglingUnifiedConfig(t *testing.T) (repair func(body string)) {
	t.Helper()
	path := config.ConfigPath()
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing.yaml"), path))
	return func(body string) {
		t.Helper()
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
}

// engineConfig is a config for the given engine. It names a TPM device that
// does not exist, because the data directory starts the TPM backend and must
// never open the device of the host.
func engineConfig(t *testing.T, engine string) string {
	t.Helper()
	return "state:\n  storage_engine: " + engine +
		"\ntpm:\n  device: " + filepath.Join(t.TempDir(), "tpmrm0") + "\n"
}

// assertPebbleStore checks that a pebble store was opened in dir.
func assertPebbleStore(t *testing.T, dir string) {
	t.Helper()
	manifests, err := filepath.Glob(filepath.Join(dir, "MANIFEST-*"))
	require.NoError(t, err)
	assert.NotEmpty(t, manifests, "the configured engine must back %s", dir)
}

// A config that cannot be loaded opens no store and is not remembered: after
// the repair the same App opens the configured engine.
func TestApp_OpenStore_ConfigErrorThenRepair(t *testing.T) {
	isolateUnifiedConfig(t)
	repair := danglingUnifiedConfig(t)
	app := newMinimalApp(t)
	dir := filepath.Join(t.TempDir(), "store")

	store, err := app.openStore(dir)
	require.ErrorIs(t, err, ErrConfigLoad)
	assert.ErrorIs(t, err, config.ErrConfigLoadFailed)
	assert.Nil(t, store)
	assert.NoDirExists(t, dir)

	repair(engineConfig(t, "pebble"))
	store, err = app.openStore(dir)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	assertPebbleStore(t, dir)
}

// Every way into the data directory returns the config error and creates
// nothing; the next call after the repair uses the configured engine.
func TestApp_DataDir_ConfigErrorOpensNoStore(t *testing.T) {
	for name, open := range map[string]func(*App) error{
		"InitializeDataDir":    (*App).InitializeDataDir,
		"PostUnlockInitialize": (*App).PostUnlockInitialize,
		"setup wizard":         func(app *App) error { return app.setupWizardService.SkipSetup() },
	} {
		t.Run(name, func(t *testing.T) {
			app := newWiredApp(t)
			repair := danglingUnifiedConfig(t)
			t.Cleanup(xkms.Reset)
			dir, err := dataDir()
			require.NoError(t, err)

			require.ErrorIs(t, open(app), ErrConfigLoad)
			assert.False(t, app.dataDirInit)
			assert.NoDirExists(t, filepath.Join(dir, "passwords"))
			assert.NoDirExists(t, filepath.Join(dir, "fido2"))

			repair(engineConfig(t, "pebble"))
			require.NoError(t, open(app))
			t.Cleanup(func() { app.shutdown(context.Background()) })
			assert.True(t, app.dataDirInit)
			assertPebbleStore(t, filepath.Join(dir, "passwords"))
		})
	}
}

// Password imports are bound to the data directory when its stores open. With a
// config that cannot be loaded there is no store to import to; after the repair
// an import works, and only in the directory the stores were opened in.
func TestApp_DataDir_ConfigRepairBindsImports(t *testing.T) {
	app := newWiredApp(t)
	repair := danglingUnifiedConfig(t)
	t.Cleanup(xkms.Reset)
	dir := filepath.Join(t.TempDir(), "data")
	app.dataDir = dir

	require.ErrorIs(t, app.InitializeDataDir(), ErrConfigLoad)
	_, err := app.staticPWService.ImportPasswords(oneAccountImport(t))
	require.ErrorIs(t, err, services.ErrStaticPWStoreNotSet)
	assert.NoDirExists(t, dir)

	repair(engineConfig(t, "file"))
	require.NoError(t, app.InitializeDataDir())
	t.Cleanup(func() { app.shutdown(context.Background()) })
	result, err := app.staticPWService.ImportPasswords(oneAccountImport(t))
	require.NoError(t, err)
	assert.Equal(t, 1, result.Imported)
	assert.Equal(t, 1, result.TOTPImported)

	require.NoError(t, errors.Join(os.Rename(dir, dir+"-volume"), os.Mkdir(dir, 0o700)))
	_, err = app.staticPWService.ImportPasswords(oneAccountImport(t))
	require.ErrorIs(t, err, services.ErrStaticPWImportsLocked)
}

// Startup on a config that cannot be loaded must not take the barrier for one
// without a root key: it leaves the saved settings alone and opens nothing.
// An unseal after the repair then starts the data directory.
func TestApp_StartupReturningUser_ConfigErrorKeepsBarrierSettings(t *testing.T) {
	first := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
		cfg.SealerBackend = "tpm2"
		cfg.LocalAppAccessEnabled = false
	})
	sealBarrierOnDisk(t, first)
	require.NoError(t, SaveGUIConfig(first.config))

	app := offWails(t, NewApp(persistedConfig(t)))
	app.barrierService.SetBaseBackendFactory(app.openStore)
	repair := danglingUnifiedConfig(t)
	logs := captureLog(app)

	app.startupReturningUser(context.Background())

	assert.True(t, logs.Contains("storage engine unknown: startup stopped"))
	assert.False(t, app.dataDirInit)
	assert.True(t, app.appLockService.IsLocked())
	saved := persistedConfig(t)
	assert.True(t, saved.BarrierInitialized)
	assert.Equal(t, "passphrase", saved.BarrierStrategy)
	require.Error(t, app.barrierService.Unseal("test-password", "passphrase"))
	assert.False(t, app.dataDirInit)

	repair(engineConfig(t, "file"))
	t.Cleanup(xkms.Reset)
	require.NoError(t, app.barrierService.Unseal("test-password", "passphrase"))
	t.Cleanup(func() { app.shutdown(context.Background()) })
	assert.True(t, app.dataDirInit)
}

// unlockAfterConfigRepair makes and starts an App while the config cannot be
// loaded, repairs the config, whose PKCS#11 module is lib, and unlocks the
// App. It checks that no backend is registered once the services started.
func unlockAfterConfigRepair(t *testing.T, lib string) (*App, *logBuffer) {
	t.Helper()
	first := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
		cfg.LocalAppAccessEnabled = false
	})
	sealBarrierOnDisk(t, first)
	repair := danglingUnifiedConfig(t)

	app := offWails(t, NewApp(first.config))
	logs := captureLog(app)
	t.Cleanup(func() { assert.NoError(t, app.pkcs11Service.Close()) })
	app.startupReturningUser(context.Background())
	require.Len(t, app.BackendRegistry().List(), 1, "only the software backend stands in")
	var early, late int
	app.BackendRegistry().Subscribe(func(evt backendregistry.Event) {
		if evt.Type != backendregistry.EventRegistered {
			return
		}
		if app.dataDirInit || app.dataReady.Load() {
			late++
			return
		}
		early++
	})

	repair(engineConfig(t, "file") + fmt.Sprintf(`
backends:
  local:
    - id: software
      category: software
      name: "My Software"
    - id: token1
      category: pkcs11
      name: "Token"
      pkcs11:
        library_path: %s
  remote:
    - id: remote1
      name: "Remote KMS"
      address: kms.example.com:9443
      protocol: grpc
  defaults:
    signing: remote1
`, lib))
	t.Cleanup(xkms.Reset)
	require.NoError(t, app.appLockService.Unlock("test-password"))
	t.Cleanup(func() { app.shutdown(context.Background()) })
	require.True(t, app.dataReady.Load())
	assert.GreaterOrEqual(t, early, 3)
	assert.Zero(t, late, "no backend may be registered after the services started")
	return app, logs
}

// An App made while the config could not be loaded knows only the software
// backend. The unlock after the repair registers the configured backends and
// their defaults, and tries the PKCS#11 modules, before the services start.
func TestApp_Unlock_ConfigRepairRestoresBackends(t *testing.T) {
	app, logs := unlockAfterConfigRepair(t, filepath.Join(t.TempDir(), "absent.so"))

	software, err := app.BackendRegistry().Get("software")
	require.NoError(t, err)
	assert.Equal(t, "My Software", software.DisplayName, "the configured backend replaces the stand-in")
	for _, id := range []string{"token1", "remote1"} {
		_, err := app.BackendRegistry().Get(id)
		assert.NoError(t, err, id)
	}
	signing, err := app.BackendRegistry().GetDefault(backendregistry.CapSigning)
	require.NoError(t, err)
	assert.Equal(t, "remote1", signing.ID)
	assert.True(t, logs.Contains("failed to restore PKCS#11 module from config"), "the configured module was tried")
}

// The storage engine may be known while the backends are not: a config that
// breaks again before the data directory opens keeps it closed.
func TestApp_OpenDataDir_BackendsStayUnknown(t *testing.T) {
	isolateAppEnv(t)
	repair := danglingUnifiedConfig(t)
	app := offWails(t, NewApp(DefaultGUIConfig()))
	app.storageEngine = "file"

	err := app.openDataDir()
	require.ErrorIs(t, err, ErrConfigLoad)
	require.ErrorIs(t, err, config.ErrConfigLoadFailed)
	assert.False(t, app.dataDirInit)

	repair(engineConfig(t, "file"))
	require.NoError(t, app.backendRegistry.Close())
	logs := captureLog(app)
	require.NoError(t, app.recoverBackends())
	assert.True(t, logs.Contains("failed to unregister the stand-in software backend"))
}

// A used-up unlock budget on disk still holds after a start on a config that
// could not be loaded: once the config is repaired, not even the right
// password opens the app until the budget is reset.
func TestApp_Unlock_StoredBudgetHoldsAfterConfigRepair(t *testing.T) {
	for name, start := range map[string]func(*testing.T, *App){
		"startup": func(_ *testing.T, app *App) {
			app.startupReturningUser(context.Background())
		},
		"data directory": func(t *testing.T, app *App) {
			app.appLockService.LockForStartup()
			app.barrierService.SetPostUnsealHook(app.PostBarrierUnseal)
			require.ErrorIs(t, app.PostUnlockInitialize(), ErrConfigLoad)
		},
	} {
		t.Run(name, func(t *testing.T) {
			first := newReturningUserApp(t, func(cfg *GUIConfig) {
				cfg.StorageType = "barrier"
				cfg.BarrierInitialized = true
				cfg.BarrierStrategy = "passphrase"
				cfg.LocalAppAccessEnabled = false
			})
			sealBarrierOnDisk(t, first)
			dir, err := dataDir()
			require.NoError(t, err)
			pinDir := filepath.Join(dir, "pin")
			pinStore, err := first.openStore(pinDir)
			require.NoError(t, err)
			require.NoError(t, pinStore.Close())
			require.NoError(t, os.WriteFile(filepath.Join(pinDir, "unlock_attempts"), []byte(`{"remaining":0}`), 0o600))

			app := offWails(t, NewApp(first.config))
			app.barrierService.SetBaseBackendFactory(app.openStore)
			repair := danglingUnifiedConfig(t)
			start(t, app)
			repair(engineConfig(t, "file"))
			t.Cleanup(xkms.Reset)

			require.ErrorIs(t, app.appLockService.Unlock("test-password"), services.ErrAppLockPINBlocked)
			assert.True(t, app.appLockService.IsLocked())
			assert.False(t, app.barrierService.IsUnsealed())
			assert.False(t, app.dataDirInit)

			require.NoError(t, services.ResetAppLockAttempts(dir))
			require.NoError(t, app.appLockService.Unlock("test-password"))
			t.Cleanup(func() { app.shutdown(context.Background()) })
			assert.False(t, app.appLockService.IsLocked())
			assert.True(t, app.dataDirInit)
		})
	}
}

// writeUnlockBudget stores the number of unlock attempts that are left.
func writeUnlockBudget(t *testing.T, remaining string) {
	t.Helper()
	dir, err := dataDir()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "pin"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pin", "unlock_attempts"),
		[]byte(`{"remaining":`+remaining+`}`), 0o600))
}

// A startup that could not find the data directory leaves no budget in memory
// to unlock against: the unlock is refused while the directory is gone, and
// the used-up budget on disk holds as soon as it is back.
func TestApp_Unlock_StoredBudgetHoldsAfterDataDirReturns(t *testing.T) {
	first := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
		cfg.SealerBackend = "passphrase"
		cfg.LocalAppAccessEnabled = false
	})
	require.NoError(t, os.WriteFile(config.ConfigPath(), []byte(engineConfig(t, "file")), 0o600))
	t.Cleanup(xkms.Reset)
	sealBarrierOnDisk(t, first)
	writeUnlockBudget(t, "0")
	dir, err := dataDir()
	require.NoError(t, err)

	home := os.Getenv("XKEY_HOME")
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("XKEY_HOME", filepath.Join(file, "home"))
	app := offWails(t, NewApp(first.config))
	app.startupReturningUser(context.Background())

	err = app.appLockService.Unlock("test-password")
	require.ErrorIs(t, err, services.ErrAppLockAttemptsUnavailable)
	require.ErrorIs(t, err, ErrDataDirInit)

	t.Setenv("XKEY_HOME", home)
	require.ErrorIs(t, app.appLockService.Unlock("test-password"), services.ErrAppLockPINBlocked)
	assert.True(t, app.appLockService.IsLocked())
	assert.False(t, app.barrierService.IsUnsealed())
	assert.False(t, app.dataDirInit)

	require.NoError(t, services.ResetAppLockAttempts(dir))
	require.NoError(t, app.appLockService.Unlock("test-password"))
	t.Cleanup(func() { app.shutdown(context.Background()) })
	assert.False(t, app.appLockService.IsLocked())
	assert.True(t, app.dataDirInit)
}

// While the config cannot be loaded, an unlock returns that error and charges
// no attempt, however often it is tried. After the repair the PIN is checked
// against the store it was saved in, with and without a barrier on disk.
func TestApp_Unlock_ConfigErrorChargesNoAttempt(t *testing.T) {
	for name, withBarrier := range map[string]bool{"sealed barrier": true, "barrier never created": false} {
		t.Run(name, func(t *testing.T) {
			first := newReturningUserApp(t, func(cfg *GUIConfig) {
				cfg.StorageType = "barrier"
				cfg.BarrierInitialized = withBarrier
				cfg.BarrierStrategy = "passphrase"
				cfg.LocalAppAccessEnabled = false
			})
			path := config.ConfigPath()
			require.NoError(t, os.WriteFile(path, []byte(engineConfig(t, "file")), 0o600))
			t.Cleanup(xkms.Reset)
			// As in a real start, the barrier is looked up before the PIN
			// service puts files in the data directory.
			if withBarrier {
				sealBarrierOnDisk(t, first)
			} else {
				require.NoError(t, first.barrierService.GetSealInfo().ProbeErr)
			}
			require.NoError(t, first.resolveDataDir())
			first.initPINService()
			require.NoError(t, first.pinService.SetSOPIN("", "87654321"))
			require.NoError(t, first.pinService.SetUserPIN("87654321", "test-password"))
			writeUnlockBudget(t, "2")

			require.NoError(t, os.Remove(path))
			repair := danglingUnifiedConfig(t)
			app := offWails(t, NewApp(first.config))
			app.startupReturningUser(context.Background())
			for range 3 {
				err := app.appLockService.Unlock("wrong-password")
				require.ErrorIs(t, err, ErrConfigLoad)
				require.ErrorIs(t, err, config.ErrConfigLoadFailed)
			}
			assert.True(t, app.appLockService.IsLocked())

			repair(engineConfig(t, "file"))
			var attempts *services.AppLockAttemptsError
			require.ErrorAs(t, app.appLockService.Unlock("wrong-password"), &attempts)
			assert.Equal(t, 1, attempts.Remaining, "only the PIN that was checked counts")
			require.NoError(t, app.appLockService.Unlock("test-password"))
			t.Cleanup(func() { app.shutdown(context.Background()) })
			assert.False(t, app.appLockService.IsLocked())
			assert.True(t, app.dataDirInit)
		})
	}
}

// The storage of the barrier is the data directory, and its engine refuses one
// that holds only files of others. The first unlock after a stopped startup
// must not put the PIN store there before the engine has marked it.
func TestApp_Unlock_ConfigRepairKeepsTheDataDirForTheBarrier(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierStrategy = "passphrase"
		cfg.LocalAppAccessEnabled = false
	})
	repair := danglingUnifiedConfig(t)
	t.Cleanup(xkms.Reset)
	app.barrierService.SetBaseBackendFactory(app.openStore)
	app.startupReturningUser(context.Background())
	repair(engineConfig(t, "file"))

	require.Error(t, app.appLockService.Unlock("test-password"), "no PIN is set")
	require.DirExists(t, filepath.Join(app.dataDir, "pin"))

	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))
	t.Cleanup(func() { app.shutdown(context.Background()) })
	assert.True(t, app.dataDirInit)
}

// Without a data directory there is no stored budget to connect: startup says
// so and the app stays locked.
func TestApp_StartupReturningUser_NoDataDirStaysLocked(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) { cfg.StorageType = "barrier" })
	danglingUnifiedConfig(t)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("XKEY_HOME", filepath.Join(file, "home"))
	logs := captureLog(app)

	app.startupReturningUser(context.Background())

	assert.True(t, logs.Contains("data directory unavailable: startup stopped"))
	assert.True(t, app.appLockService.IsLocked())
	assert.ErrorIs(t, app.openDataDir(), ErrDataDirInit)
}

// Startup stops on a data directory that cannot be used, on a config that
// cannot be loaded, and on both. It says so once, naming the directory first,
// and changes no setting. An unlock names what is still wrong, and starts the
// services once nothing is.
func TestApp_StartupReturningUser_DataDirAndConfigErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		badDir, badConfig, configFirst bool
		reported                       string
		stops                          []error // of each unlock until all is repaired
	}{
		"data directory":              {badDir: true, reported: ErrDataDirInit.Error(), stops: []error{ErrDataDirInit}},
		"config":                      {badConfig: true, reported: "storage engine unknown", stops: []error{ErrConfigLoad}},
		"both, directory fixed first": {badDir: true, badConfig: true, reported: ErrDataDirInit.Error(), stops: []error{ErrDataDirInit, ErrConfigLoad}},
		"both, config fixed first":    {badDir: true, badConfig: true, configFirst: true, reported: ErrDataDirInit.Error(), stops: []error{ErrDataDirInit, ErrDataDirInit}},
	} {
		t.Run(name, func(t *testing.T) {
			first := newReturningUserApp(t, func(cfg *GUIConfig) {
				cfg.StorageType = "barrier"
				cfg.BarrierInitialized = true
				cfg.BarrierStrategy = "passphrase"
				cfg.SealerBackend = "tpm2"
				cfg.LocalAppAccessEnabled = false
			})
			t.Cleanup(xkms.Reset)
			sealBarrierOnDisk(t, first)
			require.NoError(t, SaveGUIConfig(first.config))
			saved := persistedConfig(t)

			var repairs []func()
			if tc.badDir {
				writable := dirWritable
				restore := func() { dirWritable = writable }
				t.Cleanup(restore)
				dirWritable = func(string) error { return os.ErrPermission }
				repairs = append(repairs, restore)
			}
			if tc.badConfig {
				repair := danglingUnifiedConfig(t)
				repairs = append(repairs, func() { repair(engineConfig(t, "file")) })
			} else {
				require.NoError(t, os.WriteFile(config.ConfigPath(), []byte(engineConfig(t, "file")), 0o600))
			}
			if tc.configFirst {
				slices.Reverse(repairs)
			}
			app, window, _ := onRecordingWindow(t, NewApp(persistedConfig(t)))
			app.barrierService.SetBaseBackendFactory(app.openStore)

			app.startupReturningUser(app.ctx)
			t.Cleanup(func() { app.shutdown(context.Background()) })

			reports := 0
			for _, name := range window.Events() {
				if name == string(events.EventError) {
					reports++
				}
			}
			assert.Equal(t, 1, reports, "one stop, one report")
			assert.Contains(t, app.GetStatus().StartupError, tc.reported)
			assert.Equal(t, tc.badDir, slices.Contains(window.Events(), string(events.EventBarrierLocked)))

			require.Len(t, repairs, len(tc.stops))
			for i, stop := range tc.stops {
				require.ErrorIs(t, app.appLockService.Unlock("test-password"), stop)
				assert.True(t, app.appLockService.IsLocked())
				assert.False(t, app.barrierService.IsUnsealed())
				assert.False(t, app.dataDirInit, "no store is open")
				assert.Equal(t, saved, persistedConfig(t), "no setting is repaired")
				repairs[i]()
			}

			require.NoError(t, app.appLockService.Unlock("test-password"))
			assert.False(t, app.appLockService.IsLocked())
			assert.True(t, app.dataReady.Load())
			assert.Empty(t, app.GetStatus().StartupError, "the fault is gone")
		})
	}
}

// A provisioned installation started on a config that cannot be loaded opens
// no PIN service and says why. Onboarding then names the config, not the SO
// PIN, and finishes in the same App once the config is repaired.
func TestApp_Startup_UnfinishedOnboardingConfigError(t *testing.T) {
	isolateAppEnv(t)
	path := config.ConfigPath()
	require.NoError(t, os.WriteFile(path, []byte(engineConfig(t, "file")), 0o600))
	first, stop := startApp(t)
	provisioned, err := provision(first)
	require.NoError(t, err)
	require.True(t, provisioned.Success, "errors: %v", provisioned.Errors)
	stop()
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	repair := danglingUnifiedConfig(t)

	app, _ := startApp(t)
	assert.Empty(t, app.pinService.Strategy(), "no PIN service without its storage engine")
	window, ok := app.ui.(*recordingWindow)
	require.True(t, ok)
	assert.Contains(t, window.Events(), string(events.EventError))
	res, err := onboard(app)
	require.ErrorIs(t, err, ErrConfigLoad)
	require.ErrorIs(t, err, config.ErrConfigLoadFailed)
	assert.Nil(t, res)

	repair(string(body))
	res, err = onboard(app)
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.True(t, app.dataReady.Load())
}

// Without a data directory the PIN service stays closed, and the log says so.
// This guards old behaviour and passes with and without the config handling.
func TestApp_OpenPINServiceEarly_NoDataDir(t *testing.T) {
	isolateAppEnv(t)
	app := offWails(t, NewApp(DefaultGUIConfig()))
	withoutTPM(t, app)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("XKEY_HOME", filepath.Join(file, "home"))
	logs := captureLog(app)

	app.openPINServiceEarly()

	assert.True(t, logs.Contains("failed to resolve data dir for pre-unseal PIN service"))
	assert.Empty(t, app.pinService.Strategy())
}
