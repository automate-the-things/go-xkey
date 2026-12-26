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

package services

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every write of the setup wizard to the unified config waits for a writer that
// loaded the file before, and gives the lock back.
func TestSetupWizard_UnifiedSavesHoldTheConfigurationLock(t *testing.T) {
	for name, save := range map[string]func() error{
		"policy":     func() error { return saveUnifiedPolicy(config.DefaultPolicy()) },
		"onboarding": func() error { return saveUnifiedOnboarding(true, true, "passphrase") },
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			done := make(chan error, 1)

			backendConfigMu.Lock()
			go func() { done <- save() }()
			select {
			case <-done:
				backendConfigMu.Unlock()
				t.Fatal("the save did not wait for the configuration lock")
			case <-time.After(100 * time.Millisecond):
			}
			backendConfigMu.Unlock()

			require.NoError(t, <-done)
			require.True(t, backendConfigMu.TryLock(), "the save must release the configuration lock")
			backendConfigMu.Unlock()
		})
	}
}

// mockModuleInfo is a small helper for building a xkms.PKCS11ModuleInfo with
// the slots these tests exercise.
func mockModuleInfo(moduleID string, slots ...xkms.PKCS11SlotInfo) *xkms.PKCS11ModuleInfo {
	return &xkms.PKCS11ModuleInfo{
		ID:          moduleID,
		DisplayName: "Mock Module",
		LibraryPath: "/mock/libpkcs11.so",
		State:       xkms.PKCS11ModuleStateLoaded,
		Slots:       slots,
	}
}

// TestPKCS11Service_RegisterModule_SyncsSlotBackends verifies that a
// successful RegisterModule auto-registers a backend for every slot that
// has a token present, carrying its label, manufacturer, model, and
// serial -- and skips slots with no token present.
func TestPKCS11Service_RegisterModule_SyncsSlotBackends(t *testing.T) {
	mod := mockModuleInfo("mod-1",
		xkms.PKCS11SlotInfo{
			SlotID: 0, TokenPresent: true, Initialized: true,
			Label: "Token A", Manufacturer: "Acme HSM", Model: "A100", Serial: "SN-A",
		},
		xkms.PKCS11SlotInfo{
			SlotID: 1, TokenPresent: false,
		},
	)

	mock := &pkcs11MockManager{
		available: true,
		registerFn: func(libraryPath, displayName string) (string, error) {
			return "mod-1", nil
		},
		getModuleFn: func(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
			require.Equal(t, "mod-1", moduleID)
			return mod, nil
		},
	}

	svc := newPKCS11ServiceWithMock(mock)
	registry := backendregistry.NewMemoryRegistry()
	svc.SetRegistry(registry)

	moduleID, err := svc.RegisterModule("/mock/libpkcs11.so", "Mock Module")
	require.NoError(t, err)
	require.Equal(t, "mod-1", moduleID)

	rb, err := registry.Get(slotBackendID("mod-1", 0))
	require.NoError(t, err, "the slot with a token present must be registered")
	assert.Equal(t, "Token A", rb.DisplayName)
	assert.Equal(t, "Acme HSM", rb.Metadata["token_manufacturer"])
	assert.Equal(t, "A100", rb.Metadata["token_model"])
	assert.Equal(t, "SN-A", rb.Metadata["token_serial"])
	assert.Equal(t, "/mock/libpkcs11.so", rb.Metadata["library_path"])

	_, err = registry.Get(slotBackendID("mod-1", 1))
	assert.ErrorIs(t, err, backendregistry.ErrBackendNotFound,
		"a slot with no token present must not get a backend")
}

// TestPKCS11Service_SyncSlotBackends_OneSlotFailsToRegister verifies that a
// single slot failing to register in the backend registry -- the moral
// equivalent of a slot that fails to open, surfaced through the same
// registry.Register error path -- does not abort registration of the
// module's other slots, and does not fail the overall RegisterModule call.
// A registry failure is logged and slot registration continues.
func TestPKCS11Service_SyncSlotBackends_OneSlotFailsToRegister(t *testing.T) {
	mod := mockModuleInfo("mod-1",
		xkms.PKCS11SlotInfo{SlotID: 0, TokenPresent: true, Label: "Good Slot"},
		xkms.PKCS11SlotInfo{SlotID: 1, TokenPresent: true, Label: "Colliding Slot"},
	)

	mock := &pkcs11MockManager{
		available: true,
		registerFn: func(libraryPath, displayName string) (string, error) {
			return "mod-1", nil
		},
		getModuleFn: func(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
			return mod, nil
		},
		connectFn: func(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) {
			return nil, nil
		},
	}

	svc := newPKCS11ServiceWithMock(mock)
	registry := backendregistry.NewMemoryRegistry()
	svc.SetRegistry(registry)

	// Pre-populate the registry with a backend under the exact ID that slot
	// 1 would use, but in a category syncSlotBackends does not clear before
	// re-registering, so Register() collides for that slot only.
	collidingID := slotBackendID("mod-1", 1)
	const unrelatedState = backendregistry.StateError
	unrelated := &backendregistry.RegisteredBackend{
		ID:          collidingID,
		Location:    backendregistry.LocationLocal,
		Category:    backendregistry.CategoryXKMS,
		DisplayName: "Pre-existing unrelated backend",
	}
	unrelated.SetState(unrelatedState)
	require.NoError(t, registry.Register(unrelated))

	moduleID, err := svc.RegisterModule("/mock/libpkcs11.so", "Mock Module")
	require.NoError(t, err, "one slot failing to register must not fail RegisterModule")
	require.Equal(t, "mod-1", moduleID)

	rb, err := registry.Get(slotBackendID("mod-1", 0))
	require.NoError(t, err, "the non-colliding slot must still be registered")
	assert.Equal(t, "Good Slot", rb.DisplayName)

	mod.Slots[1].Initialized = true
	require.NoError(t, svc.Connect("mod-1", 1, "1234", ""))

	// The pre-existing entry must be untouched -- still its original category,
	// and not ready because the slot is connected.
	rb, err = registry.Get(collidingID)
	require.NoError(t, err)
	assert.Equal(t, unrelatedState, rb.State())
	assert.Equal(t, backendregistry.CategoryXKMS, rb.Category)
	assert.Equal(t, "Pre-existing unrelated backend", rb.DisplayName)
}

// TestPKCS11Service_UnregisterModule_RemovesSlotBackends verifies the
// "token removed" direction end-to-end through the service: unregistering a
// module removes every slot backend it owns from the registry.
func TestPKCS11Service_UnregisterModule_RemovesSlotBackends(t *testing.T) {
	mod := mockModuleInfo("mod-1",
		xkms.PKCS11SlotInfo{SlotID: 0, TokenPresent: true, Label: "Token A"},
	)

	var unregisterCalled bool
	mock := &pkcs11MockManager{
		available: true,
		registerFn: func(libraryPath, displayName string) (string, error) {
			return "mod-1", nil
		},
		getModuleFn: func(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
			return mod, nil
		},
		unregisterFn: func(moduleID string) error {
			unregisterCalled = true
			return nil
		},
	}

	svc := newPKCS11ServiceWithMock(mock)
	registry := backendregistry.NewMemoryRegistry()
	svc.SetRegistry(registry)

	moduleID, err := svc.RegisterModule("/mock/libpkcs11.so", "Mock Module")
	require.NoError(t, err)

	_, err = registry.Get(slotBackendID(moduleID, 0))
	require.NoError(t, err)

	require.NoError(t, svc.UnregisterModule(moduleID))
	assert.True(t, unregisterCalled)

	_, err = registry.Get(slotBackendID(moduleID, 0))
	assert.ErrorIs(t, err, backendregistry.ErrBackendNotFound)
}

// TestPKCS11Service_SyncSlotBackends_NilRegistryIsNoOp verifies that when no
// registry has been configured, RegisterModule still succeeds and neither
// registers nor panics attempting to reach a nil registry.
func TestPKCS11Service_SyncSlotBackends_NilRegistryIsNoOp(t *testing.T) {
	mod := mockModuleInfo("mod-1",
		xkms.PKCS11SlotInfo{SlotID: 0, TokenPresent: true, Label: "Token A"},
	)

	mock := &pkcs11MockManager{
		available: true,
		registerFn: func(libraryPath, displayName string) (string, error) {
			return "mod-1", nil
		},
		getModuleFn: func(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
			return mod, nil
		},
	}

	svc := newPKCS11ServiceWithMock(mock)
	require.Nil(t, svc.registry)

	moduleID, err := svc.RegisterModule("/mock/libpkcs11.so", "Mock Module")
	require.NoError(t, err)
	assert.Equal(t, "mod-1", moduleID)

	require.NoError(t, svc.UnregisterModule(moduleID))
}

const mockLibraryPath = "/mock/libpkcs11.so"

// mockToken returns a slot that holds an initialized token.
func mockToken(slotID uint, label string) xkms.PKCS11SlotInfo {
	return xkms.PKCS11SlotInfo{SlotID: slotID, TokenPresent: true, Initialized: true, Label: label}
}

// newStatefulModuleService returns a service whose mock manager holds the
// module "mod-1" and keeps track of its connections. The slots of the
// returned module are what the next refresh reports.
func newStatefulModuleService(t *testing.T, slots ...xkms.PKCS11SlotInfo) (*PKCS11Service, *backendregistry.MemoryRegistry, *xkms.PKCS11ModuleInfo) {
	t.Helper()
	isolateHome(t)

	mod := mockModuleInfo("mod-1", slots...)
	loaded := false
	mock := &pkcs11MockManager{available: true}
	setLoaded := func(v bool) {
		loaded = v
		mock.listModulesResult = nil
		if v {
			mock.listModulesResult = []xkms.PKCS11ModuleInfo{*mod}
		}
	}
	mock.registerFn = func(string, string) (string, error) {
		setLoaded(true)
		return mod.ID, nil
	}
	mock.getModuleFn = func(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
		if !loaded || moduleID != mod.ID {
			return nil, errors.New(moduleNotFoundText)
		}
		return mod, nil
	}
	mock.unregisterFn = func(moduleID string) error {
		if !loaded || moduleID != mod.ID {
			return errors.New(moduleNotFoundText)
		}
		setLoaded(false)
		return nil
	}
	mock.refreshSlotsFn = func(string) ([]xkms.PKCS11SlotInfo, error) { return mod.Slots, nil }
	mock.connectFn = func(moduleID string, slotID uint, _, _ string) (xkms.PKCS11ManagerBackend, error) {
		conn := &xkms.PKCS11Connection{ModuleID: moduleID, SlotID: slotID}
		mock.listConnectionResult = append(mock.listConnectionResult, conn)
		return nil, nil
	}
	mock.disconnectFn = func(moduleID string, slotID uint) error {
		mock.listConnectionResult = slices.DeleteFunc(mock.listConnectionResult, func(c *xkms.PKCS11Connection) bool {
			return c.ModuleID == moduleID && c.SlotID == slotID
		})
		return nil
	}

	svc := newPKCS11ServiceWithMock(mock)
	registry := backendregistry.NewMemoryRegistry()
	svc.SetRegistry(registry)
	return svc, registry, mod
}

// registryStates maps every registry entry to its state.
func registryStates(registry backendregistry.Registry) map[string]backendregistry.BackendState {
	states := make(map[string]backendregistry.BackendState)
	for _, rb := range registry.List() {
		states[rb.ID] = rb.State()
	}
	return states
}

// configureModule stores a pkcs11 backend under an ID of its own and
// registers its module-level entry, as App.populateBackendRegistry does.
func configureModule(t *testing.T, registry backendregistry.Registry, id, libraryPath string) {
	t.Helper()
	ucfg, err := config.Load()
	require.NoError(t, err)
	ucfg.Backends.Local = append(ucfg.Backends.Local, config.LocalBackendConfig{
		ID: id, Category: "pkcs11", Name: id,
		PKCS11: &config.PKCS11BackendConfig{LibraryPath: libraryPath},
	})
	require.NoError(t, config.Save(ucfg))

	rb := &backendregistry.RegisteredBackend{
		ID: id, Location: backendregistry.LocationLocal, Category: backendregistry.CategoryPKCS11,
		DisplayName: id, Metadata: map[string]string{},
	}
	rb.SetState(backendregistry.StateOffline)
	require.NoError(t, registry.Register(rb))
}

// setDefaults adds entries to backends.defaults.
func setDefaults(t *testing.T, defaults map[string]string) {
	t.Helper()
	ucfg, err := config.Load()
	require.NoError(t, err)
	if ucfg.Backends.Defaults == nil {
		ucfg.Backends.Defaults = make(map[string]string)
	}
	for k, v := range defaults {
		ucfg.Backends.Defaults[k] = v
	}
	require.NoError(t, config.Save(ucfg))
}

// countRemovalSaves counts the saves UnregisterModule makes.
func countRemovalSaves(t *testing.T) *int {
	t.Helper()
	saves := 0
	saveModuleRemoval = func(cfg *config.Config) error {
		saves++
		return config.Save(cfg)
	}
	t.Cleanup(func() { saveModuleRemoval = config.Save })
	return &saves
}

// localBackendIDs lists the configured pkcs11 backends.
func localBackendIDs(t *testing.T) []string {
	t.Helper()
	ucfg, err := config.Load()
	require.NoError(t, err)
	ids := []string{}
	for _, lb := range ucfg.Backends.Local {
		if lb.Category == "pkcs11" {
			ids = append(ids, lb.ID)
		}
	}
	return ids
}

// TestPKCS11Service_UnregisterModule_RemovesEveryTrace removes a module that
// is configured twice, under the manager's ID and under an ID of its own, by
// either ID.
func TestPKCS11Service_UnregisterModule_RemovesEveryTrace(t *testing.T) {
	for _, removeID := range []string{"mod-1", "my-token"} {
		t.Run(removeID, func(t *testing.T) {
			svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"))
			configureModule(t, registry, "my-token", mockLibraryPath)
			configureModule(t, registry, "other", "/mock/other.so")
			_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
			require.NoError(t, err)
			setDefaults(t, map[string]string{
				"signing": "mod-1", "piv": "my-token", "sealing": "other",
			})
			require.ElementsMatch(t, []string{"mod-1", "my-token", "other"}, localBackendIDs(t))
			svc.testedModules = map[string]string{mockLibraryPath: "mod-1"}
			saves := countRemovalSaves(t)

			require.NoError(t, svc.UnregisterModule(removeID))

			assert.Equal(t, 1, *saves)
			assert.Equal(t, []string{"other"}, localBackendIDs(t))
			ucfg, err := config.Load()
			require.NoError(t, err)
			assert.Equal(t, "other", ucfg.Backends.Defaults["sealing"])
			for _, purpose := range []string{"signing", "piv"} {
				assert.NotContains(t, ucfg.Backends.Defaults, purpose)
			}
			assert.Equal(t, map[string]backendregistry.BackendState{
				"other": backendregistry.StateOffline,
			}, registryStates(registry))
			assert.Empty(t, svc.ListModules())
			assert.Empty(t, svc.testedModules)
		})
	}
}

func TestPKCS11Service_UnregisterModule_ClearsRegistryDefaults(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(3, "B"))
	add := func() {
		t.Helper()
		configureModule(t, registry, "my-token", mockLibraryPath)
		_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
		require.NoError(t, err)
	}
	add()
	require.NoError(t, registry.Register(&backendregistry.RegisteredBackend{
		ID: "software", Location: backendregistry.LocationLocal, Category: backendregistry.CategorySoftware,
	}))
	require.NoError(t, registry.SetDefault(backendregistry.CapSigning, "my-token"))
	require.NoError(t, registry.SetDefault(backendregistry.CapPIV, "mod-1-slot-3"))
	require.NoError(t, registry.SetDefault(backendregistry.CapSealing, "software"))

	// A refresh replaces the slot entries and keeps the defaults.
	_, err := svc.RefreshSlots("mod-1")
	require.NoError(t, err)
	rb, err := registry.GetDefault(backendregistry.CapPIV)
	require.NoError(t, err)
	assert.Equal(t, "mod-1-slot-3", rb.ID)

	require.NoError(t, svc.UnregisterModule("my-token"))
	add()

	for _, capability := range []backendregistry.Capability{backendregistry.CapSigning, backendregistry.CapPIV} {
		_, err = registry.GetDefault(capability)
		assert.ErrorIs(t, err, backendregistry.ErrNoDefaultSet, "default of %s", capability)
	}
	rb, err = registry.GetDefault(backendregistry.CapSealing)
	require.NoError(t, err)
	assert.Equal(t, "software", rb.ID)
}

// TestPKCS11Service_UnregisterModule_LibraryNotLoaded removes a configured
// module that the manager never loaded.
func TestPKCS11Service_UnregisterModule_LibraryNotLoaded(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t)
	configureModule(t, registry, "broken", "/mock/missing.so")
	saves := countRemovalSaves(t)

	require.NoError(t, svc.UnregisterModule("broken"))

	assert.Equal(t, 1, *saves)
	assert.Empty(t, localBackendIDs(t))
	assert.Empty(t, registry.List())

	assert.ErrorContains(t, svc.UnregisterModule("broken"), moduleNotFoundText,
		"a module nothing knows is still an error")
	assert.Equal(t, 1, *saves)
}

// TestPKCS11Service_UnregisterModule_ManagerErrorKeepsModule verifies that
// only "module not found" is passed over, and only when the manager really
// does not list the module.
func TestPKCS11Service_UnregisterModule_ManagerErrorKeepsModule(t *testing.T) {
	for _, managerErr := range []error{errors.New("module is busy"), errors.New(moduleNotFoundText)} {
		t.Run(managerErr.Error(), func(t *testing.T) {
			svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"))
			_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
			require.NoError(t, err)
			svc.manager.(*pkcs11MockManager).unregisterFn = func(string) error { return managerErr }
			before := registryStates(registry)
			saves := countRemovalSaves(t)

			require.ErrorIs(t, svc.UnregisterModule("mod-1"), managerErr)

			assert.Zero(t, *saves)
			assert.Equal(t, []string{"mod-1"}, localBackendIDs(t))
			assert.Equal(t, before, registryStates(registry))
		})
	}
}

// TestPKCS11Service_UnregisterModule_SaveFails verifies that a failed save is
// returned and that the removal can be repeated.
func TestPKCS11Service_UnregisterModule_SaveFails(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(2, "A"))
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	require.NoError(t, svc.Connect("mod-1", 2, "1234", ""))

	saveErr := errors.New("disk full")
	saveModuleRemoval = func(*config.Config) error { return saveErr }
	t.Cleanup(func() { saveModuleRemoval = config.Save })

	err = svc.UnregisterModule("mod-1")
	require.ErrorIs(t, err, ErrPKCS11ConfigPersistFailed)
	require.ErrorIs(t, err, saveErr)
	assert.Equal(t, map[string]backendregistry.BackendState{
		"mod-1-slot-2": backendregistry.StateOffline,
	}, registryStates(registry))

	saveModuleRemoval = config.Save
	require.NoError(t, svc.UnregisterModule("mod-1"))
	assert.Empty(t, localBackendIDs(t))
	assert.Empty(t, registry.List())
}

// TestPKCS11Service_UnregisterModule_ConfigUnreadable verifies that nothing
// is removed when the configuration cannot be read.
func TestPKCS11Service_UnregisterModule_ConfigUnreadable(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"))
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "xkey.yaml"), []byte("not: [valid yaml"), 0o600))
	config.SetConfigDir(dir)

	require.ErrorIs(t, svc.UnregisterModule("mod-1"), ErrPKCS11ConfigPersistFailed)
	assert.Len(t, svc.ListModules(), 1)
	assert.Len(t, registry.List(), 1)
}

// backendConfigWrites are the changes that save the backends of the unified
// config. Each works on a file that has the pkcs11 backend "mod-1".
var backendConfigWrites = []struct {
	name    string
	write   func(*AdminService, *PKCS11Service) error
	loadErr error
	saved   func(*config.Config) bool
}{
	{
		name:    "rename a backend",
		write:   func(admin *AdminService, _ *PKCS11Service) error { return admin.RenameBackend("mod-1", "Renamed") },
		loadErr: ErrAdminConfigLoadFailed,
		saved: func(cfg *config.Config) bool {
			backend := findLocalBackend(cfg, "mod-1")
			return backend != nil && backend.Name == "Renamed"
		},
	},
	{
		name: "configure a backend",
		write: func(admin *AdminService, _ *PKCS11Service) error {
			return admin.ConfigureBackend("tpm2", map[string]string{"id": "tpm-1", "name": "TPM One", "device": "/dev/mock-tpm"})
		},
		loadErr: ErrAdminConfigLoadFailed,
		saved:   func(cfg *config.Config) bool { return findLocalBackend(cfg, "tpm-1") != nil },
	},
	{
		name: "persist a module",
		write: func(_ *AdminService, pkcs11 *PKCS11Service) error {
			return pkcs11.persistModule("mod-2", "/mock/other.so", "Other")
		},
		loadErr: ErrPKCS11ConfigPersistFailed,
		saved:   func(cfg *config.Config) bool { return findLocalBackend(cfg, "mod-2") != nil },
	},
	{
		name:    "remove a module",
		write:   func(_ *AdminService, pkcs11 *PKCS11Service) error { return pkcs11.UnregisterModule("mod-1") },
		loadErr: ErrPKCS11ConfigPersistFailed,
		saved:   func(cfg *config.Config) bool { return findLocalBackend(cfg, "mod-1") == nil },
	},
}

// newBackendConfigWriters returns the services that backendConfigWrites use,
// over a config file seeded by seedConfigUnderEnvironment.
func newBackendConfigWriters(t *testing.T) (*AdminService, *PKCS11Service) {
	t.Helper()
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"))
	configureModule(t, registry, "mod-1", mockLibraryPath)
	seedConfigUnderEnvironment(t)
	cfg, err := config.LoadForEdit()
	require.NoError(t, err)
	cfg.Backends.Local = append(cfg.Backends.Local, config.LocalBackendConfig{
		ID: "mod-1", Category: "pkcs11", Name: "mod-1",
		PKCS11: &config.PKCS11BackendConfig{LibraryPath: mockLibraryPath},
	})
	require.NoError(t, config.Save(cfg))

	admin := NewAdminService()
	admin.SetBackendRegistry(registry)
	return admin, svc
}

// TestBackendConfig_DoesNotSaveEnvironment verifies that a value the
// environment sets for one run does not get into the config file when a change
// of the backends saves it, and that a value of the file stays as it is.
func TestBackendConfig_DoesNotSaveEnvironment(t *testing.T) {
	for _, tt := range backendConfigWrites {
		t.Run(tt.name, func(t *testing.T) {
			admin, pkcs11 := newBackendConfigWriters(t)

			require.NoError(t, tt.write(admin, pkcs11))

			cfg, err := config.LoadForEdit()
			require.NoError(t, err)
			require.True(t, tt.saved(cfg), "the change must have been saved")
			saved := readSavedConfigValues(t)
			assert.False(t, saved.Phone.TCPTransportEnabled,
				"the opt-in of the environment must not be saved")
			assert.Equal(t, "warn", saved.Log.Level, "the file keeps its own value")
		})
	}
}

// TestBackendConfig_UnreadableFileStays verifies that a change of the backends
// returns the load error, and leaves the file alone, when the config cannot be
// loaded.
func TestBackendConfig_UnreadableFileStays(t *testing.T) {
	broken := []byte("not: [valid yaml")
	for _, tt := range backendConfigWrites {
		t.Run(tt.name, func(t *testing.T) {
			admin, pkcs11 := newBackendConfigWriters(t)
			require.NoError(t, os.WriteFile(config.ConfigPath(), broken, 0o600))

			err := tt.write(admin, pkcs11)

			require.ErrorIs(t, err, tt.loadErr)
			require.ErrorIs(t, err, config.ErrConfigLoadFailed)
			after, readErr := os.ReadFile(config.ConfigPath())
			require.NoError(t, readErr)
			assert.Equal(t, broken, after)
		})
	}
}

// TestPKCS11Service_UnregisterModule_EmptyID checks that an empty ID is
// refused before it can match entries that record no module ID.
func TestPKCS11Service_UnregisterModule_EmptyID(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"))
	configureModule(t, registry, "other", "/mock/other.so")
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	saves := countRemovalSaves(t)
	before := registryStates(registry)

	require.ErrorIs(t, svc.UnregisterModule(""), ErrPKCS11ModuleIDRequired)

	assert.Zero(t, *saves)
	assert.Equal(t, before, registryStates(registry))
	assert.ElementsMatch(t, []string{"mod-1", "other"}, localBackendIDs(t))
	assert.Len(t, svc.ListModules(), 1)
}

// TestPKCS11Service_UnregisterModule_IDNamesTwoLibraries checks that nothing
// changes when an ID of the module also names another library.
func TestPKCS11Service_UnregisterModule_IDNamesTwoLibraries(t *testing.T) {
	tests := []struct {
		name       string
		configured map[string]string
		removeID   string
	}{
		{
			name:       "the configured ID of one is the manager ID of the other",
			configured: map[string]string{"mod-1": "/mock/other.so"},
			removeID:   "mod-1",
		},
		{
			name:       "removal by the second configured ID",
			configured: map[string]string{"mod-1": "/mock/other.so", "my-token": mockLibraryPath},
			removeID:   "my-token",
		},
		{
			name:       "removal of the library that is not loaded",
			configured: map[string]string{"mod-1": "/mock/other.so", "spare": "/mock/other.so"},
			removeID:   "spare",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, registry, _ := newStatefulModuleService(t, mockToken(3, "B"))
			for id, path := range tt.configured {
				configureModule(t, registry, id, path)
			}
			_, err := svc.RegisterModuleFromConfig("", mockLibraryPath, "Mock Module")
			require.NoError(t, err)
			saves := countRemovalSaves(t)
			configured, before := localBackendIDs(t), registryStates(registry)

			require.ErrorIs(t, svc.UnregisterModule(tt.removeID), ErrPKCS11ModuleIDConflict)

			assert.Zero(t, *saves)
			assert.Equal(t, configured, localBackendIDs(t))
			assert.Equal(t, before, registryStates(registry))
			assert.Len(t, svc.ListModules(), 1)
		})
	}
}

// TestPKCS11Service_UnregisterModule_LinkedLibrary checks that a module
// configured through a symbolic link is not taken for another library.
func TestPKCS11Service_UnregisterModule_LinkedLibrary(t *testing.T) {
	svc, registry, mod := newStatefulModuleService(t, mockToken(0, "A"))
	dir := t.TempDir()
	mod.LibraryPath = filepath.Join(dir, "libreal.so")
	link := filepath.Join(dir, "liblink.so")
	require.NoError(t, os.WriteFile(mod.LibraryPath, nil, 0o600))
	require.NoError(t, os.Symlink(mod.LibraryPath, link))
	configureModule(t, registry, "mod-1", link)
	_, err := svc.RegisterModuleFromConfig("", link, "Mock Module")
	require.NoError(t, err)

	require.NoError(t, svc.UnregisterModule("mod-1"))

	assert.Empty(t, localBackendIDs(t))
	assert.Empty(t, registry.List())
}

// The disconnect hook takes down what the app built on a connection, so it has
// to run for each connection that a removal closes, also when the removal
// reports an error after the connections are gone.
func TestPKCS11Service_UnregisterModule_ReportsClosedConnections(t *testing.T) {
	errFinalize := errors.New("failed to finalize PKCS#11 module")
	tests := []struct {
		name        string
		closes      bool  // the manager closes the connections of the module
		managerErr  error // what the manager returns
		saveFails   bool
		wantErr     error
		wantClosed  []uint
		wantBackend backendregistry.BackendState // state of the module entry that is left
	}{
		{name: "removed", closes: true, wantClosed: []uint{0, 1}},
		{name: "finalize fails", closes: true, managerErr: errFinalize, wantErr: errFinalize,
			wantClosed: []uint{0, 1}, wantBackend: backendregistry.StateOffline},
		{name: "save fails", closes: true, saveFails: true, wantErr: ErrPKCS11ConfigPersistFailed,
			wantClosed: []uint{0, 1}, wantBackend: backendregistry.StateOffline},
		{name: "manager refuses", managerErr: errFinalize, wantErr: errFinalize,
			wantBackend: backendregistry.StateReady},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, registry, mod := newStatefulModuleService(t, mockToken(0, "A"), mockToken(1, "B"))
			_, err := svc.RegisterModule(mod.LibraryPath, "Mock Module")
			require.NoError(t, err)
			require.NoError(t, svc.Connect(mod.ID, 0, "123456", ""))
			require.NoError(t, svc.Connect(mod.ID, 1, "123456", ""))

			mock := svc.manager.(*pkcs11MockManager)
			other := &xkms.PKCS11Connection{ModuleID: "mod-2", SlotID: 0}
			mock.listConnectionResult = append(mock.listConnectionResult, other)
			unload := mock.unregisterFn
			mock.unregisterFn = func(moduleID string) error {
				if tt.closes {
					mock.listConnectionResult = []*xkms.PKCS11Connection{other}
				}
				if tt.managerErr != nil {
					return tt.managerErr
				}
				return unload(moduleID)
			}
			if tt.saveFails {
				save := saveModuleRemoval
				saveModuleRemoval = func(*config.Config) error { return errFinalize }
				t.Cleanup(func() { saveModuleRemoval = save })
			}
			var closed []uint
			svc.SetDisconnectHook(func(moduleID string, slotID uint) {
				assert.Equal(t, mod.ID, moduleID)
				assert.True(t, backendConfigMu.TryLock(), "the hook must run without the configuration lock")
				backendConfigMu.Unlock()
				closed = append(closed, slotID)
			})

			assert.ErrorIs(t, svc.UnregisterModule(mod.ID), tt.wantErr)

			assert.Equal(t, tt.wantClosed, closed)
			for id, state := range registryStates(registry) {
				assert.Equal(t, tt.wantBackend, state, id)
			}
			assert.Equal(t, tt.wantErr == nil, len(registry.List()) == 0)
		})
	}
}

// TestPKCS11Service_CheckModuleIdentity_UnknownLibrary checks a module whose
// own library is not recorded.
func TestPKCS11Service_CheckModuleIdentity_UnknownLibrary(t *testing.T) {
	svc, _, _ := newStatefulModuleService(t)
	ref := moduleRef{managerID: "x", ids: map[string]struct{}{"x": {}}}
	ucfg := &config.Config{}
	add := func(path string) {
		ucfg.Backends.Local = append(ucfg.Backends.Local, config.LocalBackendConfig{
			ID: "x", Category: "pkcs11", PKCS11: &config.PKCS11BackendConfig{LibraryPath: path},
		})
	}
	ucfg.Backends.Local = append(ucfg.Backends.Local, config.LocalBackendConfig{ID: "x", Category: "pkcs11"})
	add("")
	add("/mock/a.so")
	require.NoError(t, svc.checkModuleIdentity(ref, ucfg))
	add("/mock/b.so")
	require.ErrorIs(t, svc.checkModuleIdentity(ref, ucfg), ErrPKCS11ModuleIDConflict)
}

// TestBackendConfig_OverlappingWriters starts another writer of the config
// while the removal of a module is about to save. Both changes must be in the
// file afterwards, and a restart must not load the removed module.
func TestBackendConfig_OverlappingWriters(t *testing.T) {
	const otherPath = "/mock/other.so"
	load := func(t *testing.T) *config.Config {
		ucfg, err := config.Load()
		require.NoError(t, err)
		return ucfg
	}
	tests := []struct {
		name   string
		write  func(t *testing.T, svc *PKCS11Service, admin *AdminService) error
		verify func(t *testing.T)
		// restored are the libraries that a restart loads.
		restored []string
	}{
		{
			name: "removal of another module",
			write: func(_ *testing.T, svc *PKCS11Service, _ *AdminService) error {
				return svc.UnregisterModule("other")
			},
		},
		{
			name: "registration of another module",
			write: func(_ *testing.T, svc *PKCS11Service, _ *AdminService) error {
				return svc.persistModule("new", "/mock/new.so", "New")
			},
			restored: []string{otherPath, "/mock/new.so"},
		},
		{
			name: "configuration of another module",
			write: func(_ *testing.T, _ *PKCS11Service, admin *AdminService) error {
				return admin.ConfigureBackend("pkcs11", map[string]string{
					"id": "new", "name": "New", "library_path": "/mock/new.so",
				})
			},
			restored: []string{otherPath, "/mock/new.so"},
		},
		{
			name: "rename of another module",
			write: func(_ *testing.T, _ *PKCS11Service, admin *AdminService) error {
				return admin.RenameBackend("other", "Renamed")
			},
			verify: func(t *testing.T) {
				assert.True(t, slices.ContainsFunc(load(t).Backends.Local, func(lb config.LocalBackendConfig) bool {
					return lb.ID == "other" && lb.Name == "Renamed"
				}))
			},
			restored: []string{otherPath},
		},
		{
			name: "provisioning by the security officer",
			write: func(t *testing.T, _ *PKCS11Service, _ *AdminService) error {
				tw := newTestSetupWizard(&GUIConfigData{})
				tw.svc.SetConfigDir(t.TempDir())
				tw.svc.SetPINService(NewPINService())
				tw.svc.SetInitDataDirFunc(func() error { return nil })
				_, err := tw.svc.ApplySOProvisioning(&SetupChoices{
					Mode: "standalone", SOPin: testSOPin, OrganizationName: "Overlap Org", AllowExtension: true,
				})
				return err
			},
			verify:   func(t *testing.T) { assert.True(t, load(t).Policy.ExtensionEnabled) },
			restored: []string{otherPath},
		},
		{
			name: "onboarding of the user",
			write: func(t *testing.T, _ *PKCS11Service, _ *AdminService) error {
				dir := t.TempDir()
				if err := os.WriteFile(config.PolicyHMACPath(dir), []byte("fake-hmac"), 0o600); err != nil {
					return err
				}
				tw := newTestSetupWizard(&GUIConfigData{})
				tw.svc.SetConfigDir(dir)
				tw.svc.SetPINService(newWizardPINService(&wizardMockPINBackend{
					strategy: qrdbsdk.PINStrategySoftware, soPIN: testSOPin, soPINSet: true,
				}))
				_, err := tw.svc.ApplyUserOnboarding(&UserOnboardingChoices{SOPIN: testSOPin, UserPIN: testUserPin})
				return err
			},
			verify:   func(t *testing.T) { assert.True(t, load(t).State.SetupComplete) },
			restored: []string{otherPath},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"))
			configureModule(t, registry, "other", otherPath)
			_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
			require.NoError(t, err)
			admin := NewAdminService()
			admin.SetBackendRegistry(registry)

			overlapSave(t, func() error { return tt.write(t, svc, admin) }, func() {
				require.NoError(t, svc.UnregisterModule("mod-1"))
			})

			if tt.verify != nil {
				tt.verify(t)
			}
			assert.ElementsMatch(t, tt.restored, restartedLibraries(t))
		})
	}
}

// overlapSave runs remove, and starts write when remove is about to save. The
// save goes on when write is done, or after a short time when write waits for
// the removal to end.
func overlapSave(t *testing.T, write func() error, remove func()) {
	t.Helper()
	var started atomic.Bool
	written := make(chan error, 1)
	saveModuleRemoval = func(cfg *config.Config) error {
		if !started.CompareAndSwap(false, true) {
			return config.Save(cfg)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			written <- write()
		}()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
		return config.Save(cfg)
	}
	t.Cleanup(func() { saveModuleRemoval = config.Save })

	remove()

	require.True(t, started.Load())
	require.NoError(t, <-written)
}

// restartedLibraries restores the configured modules in a new service, as the
// app does when it starts, and returns the libraries it loaded.
func restartedLibraries(t *testing.T) []string {
	t.Helper()
	libraries := []string{}
	mock := &pkcs11MockManager{available: true}
	mock.registerFn = func(libraryPath, _ string) (string, error) {
		libraries = append(libraries, libraryPath)
		return libraryPath, nil
	}
	svc := newPKCS11ServiceWithMock(mock)
	ucfg, err := config.Load()
	require.NoError(t, err)
	for _, lb := range ucfg.Backends.Local {
		if isPKCS11Config(lb) {
			_, err := svc.RegisterModuleFromConfig(lb.ID, lb.PKCS11.LibraryPath, lb.Name)
			require.NoError(t, err)
		}
	}
	return libraries
}

// TestPKCS11Service_SlotState_FollowsConnection connects two slots of one
// module, refreshes, and disconnects them one by one.
func TestPKCS11Service_SlotState_FollowsConnection(t *testing.T) {
	const ready, offline = backendregistry.StateReady, backendregistry.StateOffline
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"), mockToken(7, "C"))
	configureModule(t, registry, "my-token", mockLibraryPath)
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)

	expect := func(step string, module, slot0, slot3, slot7 backendregistry.BackendState) {
		t.Helper()
		assert.Equal(t, map[string]backendregistry.BackendState{
			"my-token": module, "mod-1-slot-0": slot0, "mod-1-slot-3": slot3, "mod-1-slot-7": slot7,
		}, registryStates(registry), step)
	}

	expect("registered", offline, offline, offline, offline)
	require.NoError(t, svc.Connect("mod-1", 3, "1234", ""))
	expect("slot 3 connected", ready, offline, ready, offline)
	require.NoError(t, svc.Connect("mod-1", 7, "1234", ""))
	expect("slot 7 connected", ready, offline, ready, ready)
	_, err = svc.RefreshSlots("mod-1")
	require.NoError(t, err)
	expect("refreshed", ready, offline, ready, ready)
	require.NoError(t, svc.Disconnect("mod-1", 3))
	expect("slot 3 disconnected", ready, offline, offline, ready)
	require.NoError(t, svc.Disconnect("mod-1", 7))
	expect("slot 7 disconnected", offline, offline, offline, offline)
}

func TestPKCS11Service_Disconnect_CardNamesConnectedSlot(t *testing.T) {
	svc, registry, mod := newStatefulModuleService(t, mockToken(3, "B"), mockToken(7, "C"), mockToken(9, "D"))
	configureModule(t, registry, "my-token", mockLibraryPath)
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	expect := func(slot, label string) {
		t.Helper()
		card, getErr := registry.Get("my-token")
		require.NoError(t, getErr)
		assert.Equal(t, slot, card.MetadataSnapshot()["connected_slot"])
		assert.Equal(t, label, card.MetadataSnapshot()["token_label"])
	}

	for _, slotID := range []uint{9, 3, 7} {
		require.NoError(t, svc.Connect("mod-1", slotID, "1234", ""))
	}
	expect("7", "C")
	require.NoError(t, svc.Disconnect("mod-1", 7))
	expect("3", "B")
	require.NoError(t, svc.Disconnect("mod-1", 9))
	expect("3", "B")

	// The module no longer lists the slot of the connection that remains.
	require.NoError(t, svc.Connect("mod-1", 7, "1234", ""))
	mod.Slots = []xkms.PKCS11SlotInfo{mockToken(7, "C")}
	require.NoError(t, svc.Disconnect("mod-1", 7))
	expect("3", "")
}

// The card of a configured backend has an ID the manager does not know.
func TestPKCS11Service_ConfiguredID_NamesModule(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(3, "B"))
	configureModule(t, registry, "my-token", mockLibraryPath)
	_, err := svc.RegisterModuleFromConfig("my-token", mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	var hooks []string
	svc.SetConnectHook(func(moduleID, _ string, _ uint, _, _, _ string) { hooks = append(hooks, "connect "+moduleID) })
	svc.SetDisconnectHook(func(moduleID string, _ uint) { hooks = append(hooks, "disconnect "+moduleID) })

	slots, err := svc.RefreshSlots("my-token")
	require.NoError(t, err)
	assert.Len(t, slots, 1)
	module, err := svc.GetModule("my-token")
	require.NoError(t, err)
	assert.Equal(t, "mod-1", module.ID)
	require.NoError(t, svc.Connect("my-token", 3, "1234", ""))
	assert.Equal(t, backendregistry.StateReady, registryStates(registry)["my-token"])
	require.NoError(t, svc.Disconnect("my-token", 3))

	assert.Empty(t, svc.ListConnections())
	assert.Equal(t, map[string]backendregistry.BackendState{
		"my-token": backendregistry.StateOffline, "mod-1-slot-3": backendregistry.StateOffline,
	}, registryStates(registry))
	assert.Equal(t, []string{"connect mod-1", "disconnect mod-1"}, hooks)
}

// A refresh reads the open connections, then registers the slots. A Disconnect
// that ends in between must not be overwritten.
func TestPKCS11Service_RefreshSlots_AgainstDisconnect(t *testing.T) {
	calls := map[string]func(*PKCS11Service) error{
		"RefreshSlots": func(svc *PKCS11Service) error {
			_, err := svc.RefreshSlots("mod-1")
			return err
		},
		"InitializeToken": func(svc *PKCS11Service) error {
			return svc.InitializeToken("mod-1", 0, "A", "12345678", "1234")
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) { refreshAgainstDisconnect(t, call) })
	}
}

// pausingManager calls afterList between reading the connections and returning
// them.
type pausingManager struct {
	*pkcs11MockManager
	afterList func()
}

func (m *pausingManager) ListConnections() []*xkms.PKCS11Connection {
	conns := slices.Clone(m.pkcs11MockManager.ListConnections())
	m.afterList()
	return conns
}

func refreshAgainstDisconnect(t *testing.T, refresh func(*PKCS11Service) error) {
	t.Helper()
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"))
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	require.NoError(t, svc.Connect("mod-1", 3, "1234", ""))

	// The refresh registers the slots with the connections it read here: start
	// the Disconnect in between and give it time to finish.
	disconnected := make(chan error, 1)
	var started atomic.Bool
	svc.manager = &pausingManager{
		pkcs11MockManager: svc.manager.(*pkcs11MockManager),
		afterList: func() {
			if started.CompareAndSwap(false, true) {
				go func() { disconnected <- svc.Disconnect("mod-1", 3) }()
				time.Sleep(100 * time.Millisecond)
			}
		},
	}
	require.NoError(t, refresh(svc))
	require.True(t, started.Load())
	require.NoError(t, <-disconnected)

	assert.Equal(t, backendregistry.StateOffline, registryStates(registry)["mod-1-slot-3"])
}

// Run with the race detector: the card is read while slots connect.
func TestPKCS11Service_Connect_WhileBackendsAreRead(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"))
	configureModule(t, registry, "my-token", mockLibraryPath)
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	admin := NewAdminService()
	admin.SetBackendRegistry(registry)

	stop, started := make(chan struct{}), make(chan struct{})
	var reader sync.WaitGroup
	reader.Go(func() {
		for first := true; ; first = false {
			backends, listErr := admin.ListBackends()
			assert.NoError(t, listErr)
			assert.NotEmpty(t, backends)
			if first {
				close(started)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	})
	<-started
	for range 20 {
		for _, slotID := range []uint{0, 3} {
			assert.NoError(t, svc.Connect("mod-1", slotID, "1234", ""))
			assert.NoError(t, svc.Disconnect("mod-1", slotID))
		}
	}
	close(stop)
	reader.Wait()

	card, err := registry.Get("my-token")
	require.NoError(t, err)
	assert.Equal(t, "3", card.MetadataSnapshot()["connected_slot"])
}

// A module added since the start has slot entries only: AdminService makes its
// card from the list of the manager.
func TestPKCS11Service_AddedModule_CardNamesConnectedSlot(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"))
	admin := NewAdminService()
	admin.SetBackendRegistry(registry)
	admin.SetPKCS11Tester(svc)
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	card := func() map[string]string {
		t.Helper()
		backends, listErr := admin.ListBackends()
		require.NoError(t, listErr)
		i := slices.IndexFunc(backends, func(b BackendInfo) bool { return b.ID == "mod-1" })
		require.GreaterOrEqual(t, i, 0)
		return backends[i].Metadata
	}

	assert.NotContains(t, card(), "connected_slot")
	require.NoError(t, svc.Connect("mod-1", 3, "1234", ""))
	assert.Equal(t, map[string]string{
		"source": "local", "library_path": mockLibraryPath, "slot_count": "2", "connected_slot": "3",
	}, card())
}

// TestPKCS11Service_SlotState_FailedCallsKeepState verifies that a failed
// connect or disconnect does not change what the registry shows.
func TestPKCS11Service_SlotState_FailedCallsKeepState(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(3, "B"))
	mock := svc.manager.(*pkcs11MockManager)
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	require.NoError(t, svc.Connect("mod-1", 3, "1234", ""))
	before := registryStates(registry)

	mock.connectFn = func(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) {
		return nil, errors.New("wrong PIN")
	}
	mock.disconnectFn = func(string, uint) error { return errors.New("token busy") }

	require.Error(t, svc.Connect("mod-1", 0, "0000", ""))
	require.Error(t, svc.Disconnect("mod-1", 3))
	assert.Equal(t, before, registryStates(registry))
}

// TestPKCS11Service_RefreshSlots_ChangedTokens verifies that a refresh adds
// an inserted token and drops a removed one, without a reconnect.
func TestPKCS11Service_RefreshSlots_ChangedTokens(t *testing.T) {
	svc, registry, mod := newStatefulModuleService(t, mockToken(0, "A"), mockToken(1, "B"))
	configureModule(t, registry, "other", "/mock/other.so")
	_, err := svc.RegisterModule(mockLibraryPath, "Mock Module")
	require.NoError(t, err)
	require.NoError(t, svc.Connect("mod-1", 1, "1234", ""))

	mod.Slots = []xkms.PKCS11SlotInfo{{SlotID: 0}, mockToken(1, "B"), mockToken(2, "C")}
	_, err = svc.RefreshSlots("mod-1")
	require.NoError(t, err)

	assert.Equal(t, map[string]backendregistry.BackendState{
		"other":        backendregistry.StateOffline,
		"mod-1-slot-1": backendregistry.StateReady,
		"mod-1-slot-2": backendregistry.StateOffline,
	}, registryStates(registry))
}

// TestPKCS11Service_RegisterModuleFromConfig_RegistryEntries verifies the
// entries a restored module gets next to its configured one.
func TestPKCS11Service_RegisterModuleFromConfig_RegistryEntries(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), xkms.PKCS11SlotInfo{SlotID: 1}, mockToken(4, "B"))
	configureModule(t, registry, "my-token", mockLibraryPath)

	id, err := svc.RegisterModuleFromConfig("my-token", mockLibraryPath, "My Token")
	require.NoError(t, err)
	assert.Equal(t, "mod-1", id)

	assert.Equal(t, map[string]backendregistry.BackendState{
		"my-token":     backendregistry.StateOffline,
		"mod-1-slot-0": backendregistry.StateOffline,
		"mod-1-slot-4": backendregistry.StateOffline,
	}, registryStates(registry))
	assert.Equal(t, []string{"my-token"}, localBackendIDs(t), "a restore must not write the configuration")
}

// TestPKCS11Service_Close_RegistryEntries verifies that closing the service
// drops the slot entries and keeps the configured ones.
// A token goes away only when no request uses one, and no request starts before
// the hook has taken down what was built on it.
func TestPKCS11Service_TokenGone_WaitsForRequests(t *testing.T) {
	calls := map[string]func(*PKCS11Service) error{
		"Disconnect":       func(svc *PKCS11Service) error { return svc.Disconnect("mod-1", 0) },
		"UnregisterModule": func(svc *PKCS11Service) error { return svc.UnregisterModule("mod-1") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			svc, _, mod := newStatefulModuleService(t, mockToken(0, "A"))
			_, err := svc.RegisterModule(mod.LibraryPath, "Mock Module")
			require.NoError(t, err)
			require.NoError(t, svc.Connect(mod.ID, 0, "123456", ""))

			var gone atomic.Bool
			mock := svc.manager.(*pkcs11MockManager)
			disconnect, unload := mock.disconnectFn, mock.unregisterFn
			mock.disconnectFn = func(moduleID string, slotID uint) error {
				gone.Store(true)
				return disconnect(moduleID, slotID)
			}
			mock.unregisterFn = func(moduleID string) error {
				gone.Store(true)
				mock.listConnectionResult = nil
				return unload(moduleID)
			}
			hooks := 0
			svc.SetDisconnectHook(func(string, uint) {
				hooks++
				if !assert.False(t, svc.inUse.TryRLock(), "a request started before the hook ended") {
					svc.inUse.RUnlock()
				}
			})

			svc.inUse.RLock()
			done := make(chan error, 1)
			go func() { done <- call(svc) }()
			time.Sleep(50 * time.Millisecond)
			assert.False(t, gone.Load(), "the token went away while a request used it")
			svc.inUse.RUnlock()

			require.NoError(t, <-done)
			assert.True(t, gone.Load())
			assert.Equal(t, 1, hooks)
		})
	}
}

// Close must not hold back the call that has the lock of a module and still
// needs inUse, or neither ends.
func TestPKCS11Service_Close_LocksModulesFirst(t *testing.T) {
	svc, _, mod := newStatefulModuleService(t, mockToken(0, "A"))
	_, err := svc.RegisterModule(mod.LibraryPath, "Mock Module")
	require.NoError(t, err)

	unlock := svc.lockManagerID(mod.ID)
	done := make(chan error, 1)
	go func() { done <- svc.Close() }()
	time.Sleep(50 * time.Millisecond)
	if assert.True(t, svc.inUse.TryLock(), "Close holds inUse while it waits for a module") {
		svc.inUse.Unlock()
	}
	unlock()

	require.NoError(t, <-done)
}

// A reader of the registry sees every entry of a module or none.
func TestPKCS11Service_UnregisterModule_EntriesGoInOneStep(t *testing.T) {
	svc, registry, mod := newStatefulModuleService(t, mockToken(0, "A"), mockToken(1, "B"))
	configureModule(t, registry, "my-token", mod.LibraryPath)
	_, err := svc.RegisterModule(mod.LibraryPath, "Mock Module")
	require.NoError(t, err)
	require.Len(t, registry.List(), 3)

	var left []int
	registry.Subscribe(func(e backendregistry.Event) {
		if e.Type == backendregistry.EventUnregistered {
			left = append(left, len(registry.List()))
		}
	})
	require.NoError(t, svc.UnregisterModule(mod.ID))

	assert.Equal(t, []int{0, 0, 0}, left)
}

// A registry that is closed does not keep a module from being removed.
func TestPKCS11Service_UnregisterModule_RegistryClosed(t *testing.T) {
	svc, registry, mod := newStatefulModuleService(t, mockToken(0, "A"))
	_, err := svc.RegisterModule(mod.LibraryPath, "Mock Module")
	require.NoError(t, err)
	svc.SetRegistry(&closingRegistry{MemoryRegistry: registry})

	require.NoError(t, svc.UnregisterModule(mod.ID))
	assert.Empty(t, svc.manager.ListModules())
}

// closingRegistry is a registry that closes after its entries were read.
type closingRegistry struct {
	*backendregistry.MemoryRegistry
}

func (*closingRegistry) Replace(func(*backendregistry.RegisteredBackend) bool, []*backendregistry.RegisteredBackend) error {
	return backendregistry.ErrRegistryClosed
}

func TestPKCS11Service_Close_RegistryEntries(t *testing.T) {
	svc, registry, _ := newStatefulModuleService(t, mockToken(0, "A"), mockToken(4, "B"))
	configureModule(t, registry, "my-token", mockLibraryPath)
	_, err := svc.RegisterModuleFromConfig("my-token", mockLibraryPath, "My Token")
	require.NoError(t, err)
	require.Len(t, registry.List(), 3)

	require.NoError(t, svc.Close())

	assert.Equal(t, map[string]backendregistry.BackendState{
		"my-token": backendregistry.StateOffline,
	}, registryStates(registry))
}
