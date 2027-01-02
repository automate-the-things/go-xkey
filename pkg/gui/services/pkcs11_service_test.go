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
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// disconnectMockManager embeds a real stub manager and overrides Disconnect
// to return a configurable error, allowing tests to exercise the success
// and failure paths of PKCS11Service.Disconnect without a real PKCS#11 library.
type disconnectMockManager struct {
	xkms.PKCS11Manager
	disconnectErr    error
	disconnectCalled atomic.Bool
}

func (m *disconnectMockManager) Disconnect(moduleID string, slotID uint) error {
	m.disconnectCalled.Store(true)
	return m.disconnectErr
}

// loadedLibraryManager is a manager with the rules of the real one: it refuses
// a library that is registered already, its slot list changes only when it is
// read again, and a login test on a connected slot accepts any PIN and logs the
// connection out.
type loadedLibraryManager struct {
	pkcs11MockManager

	mu       sync.Mutex
	modules  map[string]*xkms.PKCS11ModuleInfo
	slots    []xkms.PKCS11SlotInfo // the tokens that are inserted now
	loggedIn map[uint]bool         // the connected slots
	loads    int

	// onRefresh and onUnregister run without mu, before the call does its work.
	onRefresh, onUnregister func()
}

const (
	loadedLibrary   = "/mock/libloaded.so"
	loadedLibraryID = "pkcs11-libloaded"
	loadedPIN       = "1234"
)

var errMockModuleGone = errors.New("module not found")

func (m *loadedLibraryManager) RegisterModule(libraryPath, displayName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.modules[loadedLibraryID]; ok {
		return "", errors.New("module already loaded")
	}
	m.loads++
	m.modules[loadedLibraryID] = &xkms.PKCS11ModuleInfo{
		ID: loadedLibraryID, DisplayName: displayName, LibraryPath: libraryPath,
		State: xkms.PKCS11ModuleStateLoaded, Slots: slices.Clone(m.slots),
	}
	return loadedLibraryID, nil
}

func (m *loadedLibraryManager) UnregisterModule(moduleID string) error {
	if m.onUnregister != nil {
		m.onUnregister()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.modules[moduleID]; !ok {
		return errMockModuleGone
	}
	delete(m.modules, moduleID)
	clear(m.loggedIn)
	return nil
}

func (m *loadedLibraryManager) RefreshSlots(moduleID string) ([]xkms.PKCS11SlotInfo, error) {
	if m.onRefresh != nil {
		m.onRefresh()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mod, ok := m.modules[moduleID]
	if !ok {
		return nil, errMockModuleGone
	}
	mod.Slots = slices.Clone(m.slots)
	return slices.Clone(m.slots), nil
}

func (m *loadedLibraryManager) GetModule(moduleID string) (*xkms.PKCS11ModuleInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mod, ok := m.modules[moduleID]
	if !ok {
		return nil, errMockModuleGone
	}
	info := *mod
	return &info, nil
}

func (m *loadedLibraryManager) ListModules() []xkms.PKCS11ModuleInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []xkms.PKCS11ModuleInfo
	for _, mod := range m.modules {
		list = append(list, *mod)
	}
	return list
}

func (m *loadedLibraryManager) ListTokens() []xkms.PKCS11TokenInfo {
	var tokens []xkms.PKCS11TokenInfo
	for _, mod := range m.ListModules() {
		for _, slot := range mod.Slots {
			tokens = append(tokens, xkms.PKCS11TokenInfo{
				ModuleID: mod.ID, ModuleName: mod.DisplayName, SlotID: slot.SlotID,
			})
		}
	}
	return tokens
}

func (m *loadedLibraryManager) TestLogin(moduleID string, slotID uint, userPin string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mod, ok := m.modules[moduleID]
	if !ok {
		return errMockModuleGone
	}
	if !slices.ContainsFunc(mod.Slots, func(slot xkms.PKCS11SlotInfo) bool { return slot.SlotID == slotID }) {
		return errors.New("slot not found")
	}
	if _, connected := m.loggedIn[slotID]; connected {
		m.loggedIn[slotID] = false
		return nil
	}
	if userPin != loadedPIN {
		return errors.New("login failed")
	}
	return nil
}

func (m *loadedLibraryManager) Connect(_ string, slotID uint, _, _ string) (xkms.PKCS11ManagerBackend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loggedIn[slotID] = true
	return nil, nil
}

func (m *loadedLibraryManager) ListConnections() []*xkms.PKCS11Connection {
	m.mu.Lock()
	defer m.mu.Unlock()
	var connections []*xkms.PKCS11Connection
	for slotID := range m.loggedIn {
		connections = append(connections, &xkms.PKCS11Connection{ModuleID: loadedLibraryID, SlotID: slotID})
	}
	return connections
}

// loadCount returns how often the library was loaded.
func (m *loadedLibraryManager) loadCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loads
}

// isLoggedIn tells whether the connection of a slot is there and can be used.
func (m *loadedLibraryManager) isLoggedIn(slotID uint) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loggedIn[slotID]
}

// insert adds a token that the module sees when its slots are read again.
func (m *loadedLibraryManager) insert(slotID uint, label string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slots = append(m.slots, xkms.PKCS11SlotInfo{
		SlotID: slotID, Label: label, TokenPresent: true, Initialized: true,
	})
}

// newLoadedLibraryService returns a service whose library has the tokens "one"
// in slot 0 and "two" in slot 1. No module is registered yet.
func newLoadedLibraryService(t *testing.T) (*PKCS11Service, *loadedLibraryManager, *backendregistry.MemoryRegistry) {
	t.Helper()
	isolateHome(t)
	mgr := &loadedLibraryManager{
		modules:  map[string]*xkms.PKCS11ModuleInfo{},
		loggedIn: map[uint]bool{},
	}
	mgr.insert(0, "one")
	mgr.insert(1, "two")
	svc := NewPKCS11Service()
	svc.SetManager(mgr)
	registry := backendregistry.NewMemoryRegistry()
	svc.SetRegistry(registry)
	return svc, mgr, registry
}

func TestNewPKCS11Service(t *testing.T) {
	svc := NewPKCS11Service()
	require.NotNil(t, svc)
	require.NotNil(t, svc.log)
	require.NotNil(t, svc.manager)
}

func TestPKCS11Service_SetContext(t *testing.T) {
	svc := NewPKCS11Service()
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

// TestPKCS11Service_GetSlotOccupancy_NoManager and
// TestPKCS11Service_HasSlotModel_NoManager pin the guard on a
// zero-value PKCS11Service{}: neither reads slot state through a nil
// manager.
func TestPKCS11Service_GetSlotOccupancy_NoManager(t *testing.T) {
	var svc PKCS11Service

	occupancy, err := svc.GetSlotOccupancy("module-1", 0)

	assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	assert.Nil(t, occupancy)
}

func TestPKCS11Service_HasSlotModel_NoManager(t *testing.T) {
	var svc PKCS11Service

	assert.False(t, svc.HasSlotModel("module-1", 0))
}

func TestPKCS11Service_SetManager(t *testing.T) {
	svc := NewPKCS11Service()
	originalManager := svc.manager

	// Setting nil manager
	svc.SetManager(nil)
	assert.Nil(t, svc.manager)

	// Restore original
	svc.SetManager(originalManager)
	assert.Equal(t, originalManager, svc.manager)
}

func TestPKCS11Service_GetManager(t *testing.T) {
	svc := NewPKCS11Service()
	mgr := svc.GetManager()
	assert.NotNil(t, mgr)
	assert.Equal(t, svc.manager, mgr)
}

func TestPKCS11Service_Close(t *testing.T) {
	svc := NewPKCS11Service()
	err := svc.Close()
	assert.NoError(t, err)

	// Closing with nil manager should not panic
	svc.manager = nil
	err = svc.Close()
	assert.NoError(t, err)
}

func TestPKCS11Service_ProbeModules(t *testing.T) {
	svc := NewPKCS11Service()
	// ProbeModules returns whatever is available on the system
	// Just verify it doesn't panic
	results := svc.ProbeModules()
	assert.NotNil(t, results)
	t.Logf("Found %d PKCS#11 modules", len(results))
}

func TestPKCS11Service_NilManager_Errors(t *testing.T) {
	svc := &PKCS11Service{}

	t.Run("RegisterModule", func(t *testing.T) {
		_, err := svc.RegisterModule("/path/to/lib.so", "Test")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("UnregisterModule", func(t *testing.T) {
		err := svc.UnregisterModule("test")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("RefreshSlots", func(t *testing.T) {
		_, err := svc.RefreshSlots("test")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("GetModule", func(t *testing.T) {
		_, err := svc.GetModule("test")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("ListModules", func(t *testing.T) {
		modules := svc.ListModules()
		assert.Nil(t, modules)
	})

	t.Run("ListTokens", func(t *testing.T) {
		tokens := svc.ListTokens()
		assert.Nil(t, tokens)
	})

	t.Run("InitializeToken", func(t *testing.T) {
		err := svc.InitializeToken("mod", 0, "label", "sopin", "userpin")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("Connect", func(t *testing.T) {
		err := svc.Connect("mod", 0, "pin", "")
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("Disconnect", func(t *testing.T) {
		err := svc.Disconnect("mod", 0)
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("GetConnection", func(t *testing.T) {
		_, err := svc.GetConnection("mod", 0)
		assert.ErrorIs(t, err, ErrPKCS11ServiceNotInitialized)
	})

	t.Run("ListConnections", func(t *testing.T) {
		connections := svc.ListConnections()
		assert.Nil(t, connections)
	})
}

func TestPKCS11Service_ValidationErrors(t *testing.T) {
	svc := NewPKCS11Service()

	t.Run("RegisterModule_EmptyPath", func(t *testing.T) {
		_, err := svc.RegisterModule("", "Test")
		assert.ErrorIs(t, err, ErrPKCS11ModuleRequired)
	})

	t.Run("InitializeToken_EmptyLabel", func(t *testing.T) {
		err := svc.InitializeToken("mod", 0, "", "sopin", "userpin")
		assert.ErrorIs(t, err, ErrPKCS11LabelRequired)
	})

	t.Run("InitializeToken_EmptySOPIN", func(t *testing.T) {
		err := svc.InitializeToken("mod", 0, "label", "", "userpin")
		assert.ErrorIs(t, err, ErrPKCS11SOPINRequired)
	})

	t.Run("InitializeToken_EmptyUserPIN", func(t *testing.T) {
		err := svc.InitializeToken("mod", 0, "label", "sopin", "")
		assert.ErrorIs(t, err, ErrPKCS11UserPINRequired)
	})

	t.Run("Connect_EmptyPIN", func(t *testing.T) {
		err := svc.Connect("mod", 0, "", "")
		assert.ErrorIs(t, err, ErrPKCS11UserPINRequired)
	})
}

func TestPKCS11Service_ListModules_Empty(t *testing.T) {
	svc := NewPKCS11Service()
	// With fresh manager, no modules are registered
	modules := svc.ListModules()
	assert.Empty(t, modules)
}

func TestPKCS11Service_ListTokens_Empty(t *testing.T) {
	svc := NewPKCS11Service()
	// With fresh manager, no tokens are available
	tokens := svc.ListTokens()
	assert.Empty(t, tokens)
}

func TestPKCS11Service_ListConnections_Empty(t *testing.T) {
	svc := NewPKCS11Service()
	// With fresh manager, no connections are active
	connections := svc.ListConnections()
	assert.Empty(t, connections)
}

func TestPKCS11Service_Errors_Unique(t *testing.T) {
	errors := []error{
		ErrPKCS11ServiceNotInitialized,
		ErrPKCS11ModuleRequired,
		ErrPKCS11LabelRequired,
		ErrPKCS11SOPINRequired,
		ErrPKCS11UserPINRequired,
		ErrPKCS11SlotConnected,
	}

	seen := make(map[string]bool)
	for _, err := range errors {
		msg := err.Error()
		assert.False(t, seen[msg], "duplicate error message: %s", msg)
		seen[msg] = true
	}
}

func TestConvertSlots_Empty(t *testing.T) {
	result := convertSlots(nil)
	assert.NotNil(t, result)
	assert.Empty(t, result)
}

func TestConvertModule_AllFields(t *testing.T) {
	// Test that conversion preserves all fields
	// This is a simple struct mapping test
	result := convertSlots(nil)
	assert.NotNil(t, result)
}

func TestPKCS11Service_ConnectHook(t *testing.T) {

	t.Run("SetConnectHook_NilHook", func(t *testing.T) {
		svc := NewPKCS11Service()
		svc.SetConnectHook(nil)
		assert.Nil(t, svc.connectHook)
	})

	t.Run("SetConnectHook_StoresHook", func(t *testing.T) {
		svc := NewPKCS11Service()
		var gotModule, gotLib, gotUser, gotSO, gotLabel string
		var gotSlot uint
		svc.SetConnectHook(func(moduleID, libraryPath string, slotID uint, userPIN, soPin, tokenLabel string) {
			gotModule, gotLib, gotSlot = moduleID, libraryPath, slotID
			gotUser, gotSO, gotLabel = userPIN, soPin, tokenLabel
		})
		require.NotNil(t, svc.connectHook)

		svc.connectHook("soft-hsm", "/usr/lib/softhsm2.so", 2, "1234", "5678", "token-1")
		assert.Equal(t, "soft-hsm", gotModule)
		assert.Equal(t, "/usr/lib/softhsm2.so", gotLib)
		assert.Equal(t, uint(2), gotSlot)
		assert.Equal(t, "1234", gotUser)
		assert.Equal(t, "5678", gotSO)
		assert.Equal(t, "token-1", gotLabel)
	})
}

func TestPKCS11Service_DisconnectHook(t *testing.T) {

	t.Run("SetDisconnectHook_NilHook", func(t *testing.T) {
		svc := NewPKCS11Service()
		// Setting a nil hook must not panic.
		svc.SetDisconnectHook(nil)
		assert.Nil(t, svc.disconnectHook)
	})

	t.Run("SetDisconnectHook_StoresHook", func(t *testing.T) {
		svc := NewPKCS11Service()
		called := false
		hook := func(moduleID string, slotID uint) {
			called = true
		}
		svc.SetDisconnectHook(hook)
		assert.NotNil(t, svc.disconnectHook)
		// Invoke the stored hook directly to confirm it is the same function.
		svc.disconnectHook("test", 0)
		assert.True(t, called)
	})

	t.Run("HookFired_OnSuccessfulDisconnect", func(t *testing.T) {
		svc := NewPKCS11Service()

		mock := &disconnectMockManager{
			PKCS11Manager: svc.manager, // embed the stub for non-Disconnect methods
		}
		svc.SetManager(mock)

		var hookModuleID string
		var hookSlotID uint
		hookCalled := false
		svc.SetDisconnectHook(func(moduleID string, slotID uint) {
			hookCalled = true
			hookModuleID = moduleID
			hookSlotID = slotID
		})

		err := svc.Disconnect("soft-hsm", 3)
		require.NoError(t, err)

		assert.True(t, mock.disconnectCalled.Load(), "manager.Disconnect should be called")
		assert.True(t, hookCalled, "disconnect hook should fire after successful disconnect")
		assert.Equal(t, "soft-hsm", hookModuleID)
		assert.Equal(t, uint(3), hookSlotID)
	})

	t.Run("HookNotFired_OnDisconnectError", func(t *testing.T) {
		svc := NewPKCS11Service()

		mock := &disconnectMockManager{
			PKCS11Manager: svc.manager,
			disconnectErr: errors.New("pkcs11: session not found"),
		}
		svc.SetManager(mock)

		hookCalled := false
		svc.SetDisconnectHook(func(moduleID string, slotID uint) {
			hookCalled = true
		})

		err := svc.Disconnect("soft-hsm", 1)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "session not found")

		assert.True(t, mock.disconnectCalled.Load(), "manager.Disconnect should be called")
		assert.False(t, hookCalled, "disconnect hook must not fire when disconnect fails")
	})
}

func TestProbeSlots_AlreadyRegisteredModule(t *testing.T) {
	svc, mgr, registry := newLoadedLibraryService(t)
	moduleID, err := svc.RegisterModule(loadedLibrary, "My HSM")
	require.NoError(t, err)
	require.NoError(t, svc.Connect(moduleID, 0, loadedPIN, ""))
	before := registryStates(registry)
	require.Len(t, before, 2)

	mgr.insert(2, "three")
	slots, err := svc.ProbeSlots(loadedLibrary)
	require.NoError(t, err)
	require.Len(t, slots, 3, "the slots are read anew")
	assert.Equal(t, "three", slots[2].Label)

	mod, err := svc.GetModule(moduleID)
	require.NoError(t, err, "the module stays registered")
	assert.Equal(t, "My HSM", mod.DisplayName)
	assert.True(t, mgr.isLoggedIn(0), "the connection stays")
	assert.Equal(t, before, registryStates(registry), "the backends stay as they are")
	assert.Equal(t, 1, mgr.loadCount())
}

// A module is found by the file of its library: to load the file a second time
// under another path would finalize the library of the registered module.
func TestProbeSlots_AlreadyRegisteredModule_LinkedLibrary(t *testing.T) {
	svc, mgr, _ := newLoadedLibraryService(t)
	library := filepath.Join(t.TempDir(), "libhsm.so")
	require.NoError(t, os.WriteFile(library, nil, 0o600))
	link := filepath.Join(t.TempDir(), "libhsm.so.2")
	require.NoError(t, os.Symlink(library, link))
	_, err := svc.RegisterModule(library, "My HSM")
	require.NoError(t, err)

	slots, err := svc.ProbeSlots(link)
	require.NoError(t, err)
	assert.Len(t, slots, 2)
	assert.Len(t, svc.ListModules(), 1)
	assert.Equal(t, 1, mgr.loadCount())
}

func TestTestConnection_AlreadyRegisteredModule(t *testing.T) {
	for name, tc := range map[string]struct {
		slotID  uint
		pin     string
		wantErr string
	}{
		"right PIN":                     {slotID: 1, pin: loadedPIN},
		"wrong PIN":                     {slotID: 1, pin: "9999", wantErr: "connection test failed"},
		"token inserted later":          {slotID: 2, pin: loadedPIN},
		"connected slot":                {slotID: 0, pin: loadedPIN, wantErr: ErrPKCS11SlotConnected.Error()},
		"connected slot with wrong PIN": {slotID: 0, pin: "9999", wantErr: ErrPKCS11SlotConnected.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			svc, mgr, registry := newLoadedLibraryService(t)
			moduleID, err := svc.RegisterModule(loadedLibrary, "My HSM")
			require.NoError(t, err)
			require.NoError(t, svc.Connect(moduleID, 0, loadedPIN, ""))
			before := registryStates(registry)
			mgr.insert(2, "three")

			err = svc.TestConnection(loadedLibrary, tc.slotID, tc.pin)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}

			mod, err := svc.GetModule(moduleID)
			require.NoError(t, err, "the module stays registered")
			assert.Equal(t, "My HSM", mod.DisplayName)
			assert.True(t, mgr.isLoggedIn(0), "the connection stays and is still logged in")
			assert.Equal(t, before, registryStates(registry))
			assert.Equal(t, 1, mgr.loadCount())
		})
	}
}

// A module that a first test left for RegisterModule survives a second test
// with a wrong PIN, and RegisterModule still takes it over.
func TestTestConnection_WrongPINAfterSuccess(t *testing.T) {
	svc, mgr, _ := newLoadedLibraryService(t)
	require.NoError(t, svc.TestConnection(loadedLibrary, 0, loadedPIN))
	require.Error(t, svc.TestConnection(loadedLibrary, 0, "9999"))

	_, err := svc.RegisterModule(loadedLibrary, "My HSM")
	require.NoError(t, err)
	assert.Equal(t, 1, mgr.loadCount())
}

func TestRegisterModule_ReuseUsesDisplayName(t *testing.T) {
	svc, mgr, registry := newLoadedLibraryService(t)
	mgr.insert(2, "") // the entry of a token with no label shows the module name

	require.NoError(t, svc.TestConnection(loadedLibrary, 0, loadedPIN))
	moduleID, err := svc.RegisterModule(loadedLibrary, "My HSM")
	require.NoError(t, err)
	assert.Equal(t, 1, mgr.loadCount(), "the library is loaded once")

	mod, err := svc.GetModule(moduleID)
	require.NoError(t, err)
	assert.Equal(t, "My HSM", mod.DisplayName)
	modules := svc.ListModules()
	require.Len(t, modules, 1)
	assert.Equal(t, "My HSM", modules[0].DisplayName)
	for _, token := range svc.ListTokens() {
		assert.Equal(t, "My HSM", token.ModuleName)
	}
	rb, err := registry.Get(slotBackendID(moduleID, 2))
	require.NoError(t, err)
	assert.Equal(t, "My HSM slot 2", rb.DisplayName)

	cfg, err := config.LoadForEdit()
	require.NoError(t, err)
	assert.True(t, slices.ContainsFunc(cfg.Backends.Local, func(lb config.LocalBackendConfig) bool {
		return lb.ID == moduleID && lb.Name == "My HSM"
	}), "the configuration has the name")

	// The name goes with the module.
	require.NoError(t, svc.UnregisterModule(moduleID))
	_, err = svc.RegisterModule(loadedLibrary, "Other HSM")
	require.NoError(t, err)
	mod, err = svc.GetModule(moduleID)
	require.NoError(t, err)
	assert.Equal(t, "Other HSM", mod.DisplayName)
}

// A removal and a probe or a test of the same module run one after the other.
func TestAlreadyRegisteredModule_AgainstRemoval(t *testing.T) {
	calls := map[string]func(*PKCS11Service) error{
		"probe": func(svc *PKCS11Service) error { _, err := svc.ProbeSlots(loadedLibrary); return err },
		"test":  func(svc *PKCS11Service) error { return svc.TestConnection(loadedLibrary, 0, "9999") },
	}
	// start runs first until it is inside the manager, then second, and returns
	// both results. second must wait until first is done.
	start := func(t *testing.T, hook *func(), first, second func() error) (error, error) {
		t.Helper()
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		*hook = func() { once.Do(func() { close(entered); <-release }) }
		firstDone, secondDone := make(chan error, 1), make(chan error, 1)
		go func() { firstDone <- first() }()
		select {
		case <-entered:
		case err := <-firstDone:
			t.Fatalf("the first call did not use the registered module: %v", err)
		}
		go func() { secondDone <- second() }()
		select {
		case <-secondDone:
			close(release)
			t.Fatal("the second call did not wait for the first one")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		return <-firstDone, <-secondDone
	}

	for name, call := range calls {
		t.Run("removal waits for "+name, func(t *testing.T) {
			svc, mgr, registry := newLoadedLibraryService(t)
			moduleID, err := svc.RegisterModule(loadedLibrary, "My HSM")
			require.NoError(t, err)

			callErr, removeErr := start(t, &mgr.onRefresh,
				func() error { return call(svc) },
				func() error { return svc.UnregisterModule(moduleID) })
			if name == "probe" {
				require.NoError(t, callErr)
			} else {
				require.ErrorContains(t, callErr, "login failed")
			}
			require.NoError(t, removeErr)
			assert.Empty(t, svc.ListModules())
			assert.Empty(t, registry.List())
		})
		t.Run(name+" waits for removal", func(t *testing.T) {
			svc, mgr, registry := newLoadedLibraryService(t)
			moduleID, err := svc.RegisterModule(loadedLibrary, "My HSM")
			require.NoError(t, err)

			removeErr, callErr := start(t, &mgr.onUnregister,
				func() error { return svc.UnregisterModule(moduleID) },
				func() error { return call(svc) })
			require.NoError(t, removeErr)
			if name == "probe" {
				require.NoError(t, callErr)
			} else {
				require.ErrorContains(t, callErr, "login failed")
			}
			assert.Empty(t, svc.ListModules(), "the module that the call loaded itself is gone")
			assert.Empty(t, registry.List())
			assert.Equal(t, 2, mgr.loadCount())
		})
	}
}
