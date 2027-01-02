package gui

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// newReturningUserApp builds a headless App for a returning user whose
// storage is the barrier, off the Wails runtime and with the window context
// unset.
func newReturningUserApp(t *testing.T, mutate func(cfg *GUIConfig)) *App {
	t.Helper()
	isolateAppEnv(t)

	cfg := DefaultGUIConfig()
	cfg.AutoTray = false
	cfg.AutoUnsealEnabled = false
	cfg.BarrierAutoUnsealEnabled = false
	cfg.FIDO2AuthenticatorEnabled = false
	mutate(cfg)

	app := offWails(t, NewApp(cfg))
	require.Nil(t, app.ctx)
	return app
}

// sealBarrierOnDisk creates the barrier root key with a passphrase and seals
// it again, as a previous session would have left it.
func sealBarrierOnDisk(t *testing.T, app *App) {
	t.Helper()
	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))
	require.NoError(t, app.barrierService.Seal())
	require.True(t, app.barrierService.IsSealed(), "precondition: the barrier must be sealed")
}

// persistedConfig reads back the GUI config that startup saved.
func persistedConfig(t *testing.T) *GUIConfig {
	t.Helper()
	cfg, err := LoadGUIConfig()
	require.NoError(t, err)
	return cfg
}

func TestApp_StartupReturningUser_MissingRootKeyPrefersSealerBackend(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
		cfg.SealerBackend = "tpm2"
	})

	app.startupReturningUser(context.Background())

	assert.False(t, app.config.BarrierInitialized,
		"a barrier whose root key is missing must be re-initialized on first unlock")
	assert.Equal(t, "tpm2", app.config.BarrierStrategy,
		"the stale strategy must give way to the user's sealer backend")
	assert.False(t, app.dataDirInit, "data dir stores must remain unopened while the barrier is missing")

	saved := persistedConfig(t)
	assert.False(t, saved.BarrierInitialized)
	assert.Equal(t, "tpm2", saved.BarrierStrategy)
}

func TestApp_StartupReturningUser_RootKeyOnDiskRepairsConfig(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = false
		cfg.BarrierStrategy = ""
	})
	sealBarrierOnDisk(t, app)

	app.startupReturningUser(context.Background())

	assert.True(t, app.config.BarrierInitialized, "the config must reflect the root key found on disk")
	assert.Equal(t, "passphrase", app.config.BarrierStrategy, "the strategy must be read from disk")
	assert.False(t, app.dataDirInit, "a sealed barrier defers data dir initialization until unseal")

	saved := persistedConfig(t)
	assert.True(t, saved.BarrierInitialized)
	assert.Equal(t, "passphrase", saved.BarrierStrategy)
}

func TestApp_StartupReturningUser_NoStorageTypeWithRootKeyEnablesBarrier(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = ""
	})
	sealBarrierOnDisk(t, app)

	app.startupReturningUser(context.Background())

	assert.Equal(t, "barrier", app.config.StorageType)
	assert.True(t, app.config.BarrierInitialized)
	assert.Equal(t, "passphrase", app.config.BarrierStrategy)
	assert.False(t, app.dataDirInit)

	saved := persistedConfig(t)
	assert.Equal(t, "barrier", saved.StorageType)
	assert.True(t, saved.BarrierInitialized)
}

// A root key that cannot be looked up can exist: start-up reports the error,
// changes no setting, and the barrier opens once its storage is readable.
func TestApp_StartupReturningUser_UnreadableRootKeyLeavesTheConfig(t *testing.T) {
	for name, storage := range map[string]string{"barrier": "barrier", "no storage type": ""} {
		t.Run(name, func(t *testing.T) {
			app, window := windowedAppWith(t, func(cfg *GUIConfig) {
				cfg.StorageType = storage
				cfg.BarrierInitialized = true
				cfg.BarrierStrategy = "passphrase"
				cfg.SealerBackend = "tpm2"
			})
			require.NoError(t, SaveGUIConfig(app.config))
			sealBarrierOnDisk(t, app)
			app.barrierService = services.NewBarrierService(app.configDirPath, app.log, app.loginTokens.resolve)
			fault := errors.New("storage fault")
			app.barrierService.SetBaseBackendFactory(func(string) (xkmssdk.StorageBackend, error) { return nil, fault })

			app.startupReturningUser(context.Background())
			t.Cleanup(func() { app.shutdown(context.Background()) })

			assert.True(t, app.config.BarrierInitialized)
			assert.Equal(t, "passphrase", app.config.BarrierStrategy)
			saved := persistedConfig(t)
			assert.True(t, saved.BarrierInitialized)
			assert.Equal(t, storage, saved.StorageType)
			assert.Contains(t, window.Events(), string(events.EventError))
			assert.Contains(t, window.Events(), string(events.EventBarrierLocked))
			assert.False(t, app.dataReady.Load(), "no service starts next to a barrier that is not open")
			assert.ErrorIs(t, app.barrierService.Unseal("test-password", "passphrase"), fault)

			app.barrierService.SetBaseBackendFactory(app.openStore)
			require.NoError(t, app.barrierService.Unseal("test-password", "passphrase"))
			assert.True(t, app.dataDirInit, "the unlock starts the services")
		})
	}
}

// With a storage type that has no barrier the same failed look-up stops the
// start too, there and where the stores are opened: they would open their file
// fallback next to a root key that can exist.
func TestApp_StartupReturningUser_UnreadableRootKeyStopsEveryStorageType(t *testing.T) {
	for _, storage := range []string{"luks", "software"} {
		t.Run(storage, func(t *testing.T) {
			app, window := windowedAppWith(t, func(cfg *GUIConfig) { cfg.StorageType = storage })
			require.NoError(t, SaveGUIConfig(app.config))
			fault := errors.New("storage fault")
			probes := 0
			app.barrierService.SetBaseBackendFactory(func(string) (xkmssdk.StorageBackend, error) {
				probes++
				return nil, fault
			})

			app.startupReturningUser(context.Background())
			t.Cleanup(func() { app.shutdown(context.Background()) })

			assert.Equal(t, 1, probes, "the start stops at the first look-up")
			assert.Contains(t, window.Events(), string(events.EventError))
			assert.NotContains(t, window.Events(), string(events.EventBarrierLocked))
			assert.Equal(t, storage, app.config.StorageType)
			assert.Equal(t, storage, persistedConfig(t).StorageType)
			assert.False(t, app.dataReady.Load())

			for _, open := range []func() error{app.initializeDataDir, app.InitializeDataDir, app.PostUnlockInitialize} {
				err := open()
				assert.ErrorIs(t, err, ErrDataDirInit)
				assert.ErrorIs(t, err, fault)
			}
			assert.False(t, app.dataDirInit)
			assert.False(t, app.dataReady.Load())
			assert.Nil(t, app.staticpwStore, "no store is open")

			app.barrierService.SetBaseBackendFactory(app.openStore)
			require.NoError(t, app.PostUnlockInitialize())
			assert.True(t, app.dataReady.Load(), "the services start once the storage can be read")
		})
	}
}

func TestApp_StartupReturningUser_NoStorageTypeDefaultsToSealerBackend(t *testing.T) {
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.StorageType = ""
		cfg.BarrierStrategy = ""
		cfg.SealerBackend = "tpm2"
	})

	app.startupReturningUser(context.Background())

	assert.Equal(t, "barrier", app.config.StorageType, "data must never be stored in plain text")
	assert.False(t, app.config.BarrierInitialized)
	assert.Equal(t, "tpm2", app.config.BarrierStrategy)

	saved := persistedConfig(t)
	assert.Equal(t, "barrier", saved.StorageType)
	assert.Equal(t, "tpm2", saved.BarrierStrategy)
}
