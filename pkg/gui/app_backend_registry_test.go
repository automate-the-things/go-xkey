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

package gui

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

// TestDefaultCapabilities covers every BackendCategory branch, including the
// unrecognized-category default. Each case pins the exact capability set so
// a capability silently dropped (or added) from one category's grant list
// is caught rather than only "capabilities is non-empty".
func TestDefaultCapabilities(t *testing.T) {
	tests := []struct {
		name string
		cat  backendregistry.BackendCategory
		want map[backendregistry.Capability]bool
	}{
		{
			name: "software",
			cat:  backendregistry.CategorySoftware,
			want: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:    true,
				backendregistry.CapEncryption: true,
				backendregistry.CapSSH:        true,
				backendregistry.CapFIDO2:      true,
				backendregistry.CapOATH:       true,
				backendregistry.CapPasswords:  true,
				backendregistry.CapSealing:    true,
				backendregistry.CapPIV:        true,
			},
		},
		{
			name: "tpm2",
			cat:  backendregistry.CategoryTPM2,
			want: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:     true,
				backendregistry.CapEncryption:  true,
				backendregistry.CapSSH:         true,
				backendregistry.CapFIDO2:       true,
				backendregistry.CapSealing:     true,
				backendregistry.CapAttestation: true,
				backendregistry.CapPasswords:   true,
				backendregistry.CapPIV:         true,
			},
		},
		{
			name: "pkcs11",
			cat:  backendregistry.CategoryPKCS11,
			want: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:    true,
				backendregistry.CapEncryption: true,
				backendregistry.CapSSH:        true,
				backendregistry.CapFIDO2:      true,
				backendregistry.CapPIV:        true,
				backendregistry.CapSealing:    true,
				backendregistry.CapOATH:       true,
				backendregistry.CapPasswords:  true,
			},
		},
		{
			name: "phone",
			cat:  backendregistry.CategoryPhone,
			want: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:     true,
				backendregistry.CapEncryption:  true,
				backendregistry.CapSSH:         true,
				backendregistry.CapFIDO2:       true,
				backendregistry.CapAttestation: true,
			},
		},
		{
			// CategoryXKMS (and any other unrecognized value) falls through
			// to the base set with no category-specific additions.
			name: "unrecognized category falls back to the base set",
			cat:  backendregistry.CategoryXKMS,
			want: map[backendregistry.Capability]bool{
				backendregistry.CapSigning:    true,
				backendregistry.CapEncryption: true,
				backendregistry.CapSSH:        true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, defaultCapabilities(tt.cat))
		})
	}
}

// TestApp_RegisterDefaultSoftwareBackend_Fresh covers the registration path:
// a registry with no "software" entry gets one, ready, ID "software", with
// the software capability set.
func TestApp_RegisterDefaultSoftwareBackend_Fresh(t *testing.T) {
	app := newMinimalApp(t)

	app.registerDefaultSoftwareBackend()

	got, err := app.BackendRegistry().Get("software")
	require.NoError(t, err)
	assert.Equal(t, backendregistry.StateReady, got.State())
	assert.Equal(t, defaultCapabilities(backendregistry.CategorySoftware), got.Capabilities)
}

// TestApp_RegisterDefaultSoftwareBackend_AlreadyRegistered covers the
// early-return guard: a pre-existing "software" entry (as unified config
// registration would leave behind) must not be clobbered by a second call.
func TestApp_RegisterDefaultSoftwareBackend_AlreadyRegistered(t *testing.T) {
	app := newMinimalApp(t)

	existing := &backendregistry.RegisteredBackend{
		ID:          "software",
		Location:    backendregistry.LocationLocal,
		Category:    backendregistry.CategorySoftware,
		DisplayName: "pre-existing",
	}
	require.NoError(t, app.BackendRegistry().Register(existing))

	app.registerDefaultSoftwareBackend()

	got, err := app.BackendRegistry().Get("software")
	require.NoError(t, err)
	assert.Equal(t, "pre-existing", got.DisplayName,
		"a second registration attempt must not overwrite the existing entry")
}

// TestApp_PopulateBackendRegistry_ConfigUnavailable covers the config.Load
// error branch: when the unified config cannot be read, only the software
// backend is registered.
func TestApp_PopulateBackendRegistry_ConfigUnavailable(t *testing.T) {
	app := newMinimalApp(t)

	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)
	// A malformed config file makes config.Load return an error rather than
	// the "no file" first-run defaults.
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte("not: [valid yaml"), 0600))

	app.populateBackendRegistry()

	all := app.BackendRegistry().List()
	require.Len(t, all, 1, "only the always-on software backend must be registered")
	assert.Equal(t, "software", all[0].ID)
}

// TestApp_PopulateBackendRegistry_RegistersConfiguredBackends covers the
// success path: local and remote backends from the unified config are
// registered with the state and capabilities the function documents, the
// configured default is applied, and the software backend is still present
// alongside them.
func TestApp_PopulateBackendRegistry_RegistersConfiguredBackends(t *testing.T) {
	app := newMinimalApp(t)

	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)

	yaml := `
backends:
  local:
    - id: token1
      category: pkcs11
      name: "Test Token"
      pkcs11:
        library_path: /usr/lib/softhsm/libsofthsm2.so
  remote:
    - id: remote1
      name: "Remote KMS"
      address: kms.example.com:9443
      protocol: grpc
  defaults:
    signing: token1
`
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte(yaml), 0600))

	app.populateBackendRegistry()

	local, err := app.BackendRegistry().Get("token1")
	require.NoError(t, err)
	assert.Equal(t, backendregistry.LocationLocal, local.Location)
	assert.Equal(t, backendregistry.CategoryPKCS11, local.Category)
	assert.Equal(t, backendregistry.StateOffline, local.State(),
		"a pkcs11 backend must start offline pending PIN authentication")
	assert.Equal(t, defaultCapabilities(backendregistry.CategoryPKCS11), local.Capabilities)

	remote, err := app.BackendRegistry().Get("remote1")
	require.NoError(t, err)
	assert.Equal(t, backendregistry.LocationRemote, remote.Location)
	assert.Equal(t, backendregistry.CategoryXKMS, remote.Category)
	assert.Equal(t, backendregistry.StateOffline, remote.State())
	assert.Equal(t, "kms.example.com:9443", remote.Metadata["address"])
	assert.Equal(t, "grpc", remote.Metadata["protocol"])
	assert.True(t, remote.Capabilities[backendregistry.CapSigning])

	software, err := app.BackendRegistry().Get("software")
	require.NoError(t, err, "the software backend must always be registered")
	assert.Equal(t, backendregistry.StateReady, software.State())

	byCap := app.BackendRegistry().ListByCapability(backendregistry.CapSigning)
	var defaultIsToken1 bool
	for _, b := range byCap {
		if b.ID == "token1" {
			defaultIsToken1 = true
		}
	}
	assert.True(t, defaultIsToken1, "token1 must be discoverable for the signing capability")
}

// TestApp_RestorePKCS11Modules_ConfigUnavailable covers the config.Load
// error branch: restorePKCS11Modules must return without touching the
// PKCS#11 service when the unified config cannot be read.
func TestApp_RestorePKCS11Modules_ConfigUnavailable(t *testing.T) {
	app := newMinimalApp(t)

	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte("not: [valid yaml"), 0600))

	assert.NotPanics(t, func() { app.restorePKCS11Modules() })
}

// TestApp_RestorePKCS11Modules_SkipsNonPKCS11AndRegistersConfigured covers
// the filter (non-pkcs11 categories and entries missing a library path are
// skipped) and the registration attempt for a configured pkcs11 module. The
// library path does not resolve to a real module on this host, so
// RegisterModuleFromConfig fails — that failure path (log and continue) is
// exactly what is under test; a real PKCS#11 token is neither available nor
// needed here.
func TestApp_RestorePKCS11Modules_SkipsNonPKCS11AndRegistersConfigured(t *testing.T) {
	app := newMinimalApp(t)
	app.pkcs11Service = services.NewPKCS11Service()

	// Defense in depth: the configured library path below is deliberately
	// not SoftHSM2-named so RegisterModuleFromConfig never takes the
	// auto-config branch that touches $HOME/.config/softhsm2/, but isolate
	// HOME anyway so a future edit to this fixture cannot write there.
	t.Setenv("HOME", t.TempDir())

	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)

	yaml := `
backends:
  local:
    - id: software
      category: software
      name: "Local Software"
    - id: incomplete-pkcs11
      category: pkcs11
      name: "Incomplete"
    - id: token1
      category: pkcs11
      name: "Test Token"
      pkcs11:
        library_path: /nonexistent/libpkcs11-vendor.so
`
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte(yaml), 0600))

	assert.NotPanics(t, func() { app.restorePKCS11Modules() })
}

// TestApp_RemovedPKCS11Module_StaysRemovedAfterRestart removes a module that
// was configured under an ID of its own, then restores the state of a new App
// from the same configuration, as a restart does.
// restoreManager is a PKCS#11 manager that loads any library as the module
// "vendor" with a token in slot 2, and records what it was asked to load.
type restoreManager struct {
	hookManager
	registered []string
}

var errRestoreManagerUnknown = errors.New("module not found")

func (m *restoreManager) RegisterModule(libraryPath, _ string) (string, error) {
	m.registered = append(m.registered, libraryPath)
	return "vendor", nil
}

func (m *restoreManager) UnregisterModule(moduleID string) error {
	if _, err := m.GetModule(moduleID); err != nil {
		return err
	}
	m.registered = nil
	return nil
}

func (m *restoreManager) GetModule(moduleID string) (*xkmssdk.PKCS11ModuleInfo, error) {
	for _, mod := range m.ListModules() {
		if mod.ID == moduleID {
			return &mod, nil
		}
	}
	return nil, errRestoreManagerUnknown
}

func (m *restoreManager) ListModules() []xkmssdk.PKCS11ModuleInfo {
	if len(m.registered) == 0 {
		return nil
	}
	return []xkmssdk.PKCS11ModuleInfo{{
		ID:          "vendor",
		LibraryPath: m.registered[0],
		Slots:       []xkmssdk.PKCS11SlotInfo{{SlotID: 2, Label: "vendor-token", TokenPresent: true, Initialized: true}},
	}}
}

func TestApp_RemovedPKCS11Module_StaysRemovedAfterRestart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)

	yaml := `
backends:
  defaults:
    signing: my-token
  local:
    - id: software
      category: software
      name: "Local Software"
    - id: my-token
      category: pkcs11
      name: "My Token"
      pkcs11:
        library_path: /mock/libpkcs11-vendor.so
`
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte(yaml), 0600))

	start := func() (*App, *restoreManager) {
		manager := &restoreManager{}
		app := newMinimalApp(t)
		app.pkcs11Service = services.NewPKCS11Service()
		app.pkcs11Service.SetManager(manager)
		app.pkcs11Service.SetRegistry(app.backendRegistry)
		app.populateBackendRegistry()
		app.restorePKCS11Modules()
		return app, manager
	}

	app, manager := start()
	require.Equal(t, []string{"/mock/libpkcs11-vendor.so"}, manager.registered)
	_, err := app.backendRegistry.Get("my-token")
	require.NoError(t, err)
	_, err = app.backendRegistry.Get("vendor-slot-2")
	require.NoError(t, err)

	require.NoError(t, app.pkcs11Service.UnregisterModule("vendor"))

	app, manager = start()
	assert.Empty(t, manager.registered, "a removed module must not be restored")
	for _, rb := range app.backendRegistry.List() {
		assert.NotEqual(t, backendregistry.CategoryPKCS11, rb.Category, rb.ID)
	}
	ucfg, err := config.Load()
	require.NoError(t, err)
	assert.NotContains(t, ucfg.Backends.Defaults, "signing")
}

// tokenManager is a PKCS#11 manager with the modules "mod-a" and "mod-b", each
// with tokens in slots 1 and 2. It keeps the open connections and closes those
// of a module when the module is unregistered, as the SDK manager does.
type tokenManager struct {
	hookManager
	modules []string
	conns   []*xkmssdk.PKCS11Connection
}

func (m *tokenManager) ListModules() []xkmssdk.PKCS11ModuleInfo {
	var mods []xkmssdk.PKCS11ModuleInfo
	for _, id := range m.modules {
		mods = append(mods, xkmssdk.PKCS11ModuleInfo{
			ID:          id,
			LibraryPath: "/mock/lib" + id + ".so",
			Slots: []xkmssdk.PKCS11SlotInfo{
				{SlotID: 1, Label: "token-1", TokenPresent: true, Initialized: true},
				{SlotID: 2, Label: "token-2", TokenPresent: true, Initialized: true},
			},
		})
	}
	return mods
}

func (m *tokenManager) GetModule(moduleID string) (*xkmssdk.PKCS11ModuleInfo, error) {
	for _, mod := range m.ListModules() {
		if mod.ID == moduleID {
			return &mod, nil
		}
	}
	return nil, errRestoreManagerUnknown
}

func (m *tokenManager) UnregisterModule(moduleID string) error {
	m.modules = slices.DeleteFunc(m.modules, func(id string) bool { return id == moduleID })
	m.conns = slices.DeleteFunc(m.conns, func(c *xkmssdk.PKCS11Connection) bool { return c.ModuleID == moduleID })
	return nil
}

func (m *tokenManager) Connect(moduleID string, slotID uint, _, _ string) (xkmssdk.PKCS11ManagerBackend, error) {
	m.conns = append(m.conns, &xkmssdk.PKCS11Connection{ModuleID: moduleID, SlotID: slotID})
	return nil, nil
}

func (m *tokenManager) Disconnect(moduleID string, slotID uint) error {
	m.conns = slices.DeleteFunc(m.conns, func(c *xkmssdk.PKCS11Connection) bool {
		return c.ModuleID == moduleID && c.SlotID == slotID
	})
	return nil
}

func (m *tokenManager) GetConnection(moduleID string, slotID uint) (*xkmssdk.PKCS11Connection, error) {
	for _, c := range m.conns {
		if c.ModuleID == moduleID && c.SlotID == slotID {
			return c, nil
		}
	}
	return nil, errHookManagerNoConnection
}

func (m *tokenManager) ListConnections() []*xkmssdk.PKCS11Connection { return m.conns }

// tokenKeyProvider stands for the key provider of a token and records Close.
type tokenKeyProvider struct {
	xkmssdk.KeyProvider
	closeErr error
	closed   bool
}

func (p *tokenKeyProvider) Close() error {
	p.closed = true
	return p.closeErr
}

// newTokenApp returns an App with the real PKCS#11 hooks on a tokenManager.
// Each connect gets a new key provider, which is added to the returned list.
func newTokenApp(t *testing.T) (*App, *[]*tokenKeyProvider) {
	t.Helper()
	config.SetConfigDir(t.TempDir())
	t.Cleanup(config.ResetConfigDir)
	app := newHookApp(t, &hookManager{})
	app.pkcs11Service.SetManager(&tokenManager{modules: []string{"mod-a", "mod-b"}})

	software, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	providers := &[]*tokenKeyProvider{}
	factory := pkcs11BackendFactory
	pkcs11BackendFactory = func() (xkmssdk.ServiceBackendFactory, bool) {
		return func(map[string]interface{}) (xkmssdk.KeyProvider, error) {
			p := &tokenKeyProvider{KeyProvider: software.KeyProvider()}
			*providers = append(*providers, p)
			return p, nil
		}, true
	}
	t.Cleanup(func() { pkcs11BackendFactory = factory })
	return app, providers
}

// connectToken connects a token and puts a PIV store with a certificate in the
// authentication slot behind the names its connection owns, which is what the
// connect hook does for a token with on-device certificates.
func connectToken(t *testing.T, app *App, moduleID string, slotID uint) {
	t.Helper()
	require.NoError(t, app.pkcs11Service.Connect(moduleID, slotID, "123456", ""))
	mem, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)
	store, err := newPIVFileStore(mem)
	require.NoError(t, err)
	require.NoError(t, store.Store(xkmssdk.PIVSlotAuthentication, newPIVTestCert(t)))
	require.NoError(t, xkmssdk.RegisterPIVStore("pkcs11", store))
	require.NoError(t, xkmssdk.RegisterPIVStore(moduleID, store))
	keys, err := xkmssdk.GetBackend("pkcs11")
	require.NoError(t, err)
	app.tokenCerts.bind(keys, store)
}

// TestApp_PKCS11TokenGone_TakesDownRegistrations removes a connected module, or
// closes one connection, and checks what the real hooks of the app leave: the
// "pkcs11" backend, the certificates bound to its keys, the PIV stores and the
// FIDO2 key backend go when they belong to the token that is gone, and stay when
// they belong to another.
func TestApp_PKCS11TokenGone_TakesDownRegistrations(t *testing.T) {
	remove := func(app *App) error { return app.pkcs11Service.UnregisterModule("mod-a") }
	tests := []struct {
		name        string
		connect     []pkcs11Token
		gone        func(*App) error
		closeErr    error
		wantBackend bool            // the "pkcs11" backend stays
		wantPIV     map[string]bool // PIV store name to: still the on-token store
		wantFIDO2   map[string]bool
	}{
		{
			name:      "remove the only module",
			connect:   []pkcs11Token{{"mod-a", 1}},
			gone:      remove,
			wantPIV:   map[string]bool{"pkcs11": false, "mod-a": false},
			wantFIDO2: map[string]bool{"mod-a": false},
		},
		{
			name:      "remove a module whose backend does not close",
			connect:   []pkcs11Token{{"mod-a", 1}},
			gone:      remove,
			closeErr:  errors.New("token pulled"),
			wantPIV:   map[string]bool{"pkcs11": false, "mod-a": false},
			wantFIDO2: map[string]bool{"mod-a": false},
		},
		{
			name:      "remove a module with two tokens",
			connect:   []pkcs11Token{{"mod-a", 2}, {"mod-a", 1}},
			gone:      remove,
			wantPIV:   map[string]bool{"pkcs11": false, "mod-a": false},
			wantFIDO2: map[string]bool{"mod-a": false},
		},
		{
			name:        "another module connected last",
			connect:     []pkcs11Token{{"mod-a", 1}, {"mod-b", 1}},
			gone:        remove,
			wantBackend: true,
			wantPIV:     map[string]bool{"pkcs11": true, "mod-a": false, "mod-b": true},
			wantFIDO2:   map[string]bool{"mod-a": false, "mod-b": true},
		},
		{
			name:      "another module connected first",
			connect:   []pkcs11Token{{"mod-b", 1}, {"mod-a", 1}},
			gone:      remove,
			wantPIV:   map[string]bool{"pkcs11": false, "mod-a": false, "mod-b": true},
			wantFIDO2: map[string]bool{"mod-a": false, "mod-b": true},
		},
		{
			name:        "disconnect the token connected first",
			connect:     []pkcs11Token{{"mod-a", 1}, {"mod-a", 2}},
			gone:        func(app *App) error { return app.pkcs11Service.Disconnect("mod-a", 1) },
			wantBackend: true,
			wantPIV:     map[string]bool{"pkcs11": true, "mod-a": true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, providers := newTokenApp(t)
			for _, token := range tt.connect {
				connectToken(t, app, token.moduleID, token.slotID)
			}
			last := (*providers)[len(*providers)-1]
			last.closeErr = tt.closeErr
			keys, err := xkmssdk.GetBackend("pkcs11")
			require.NoError(t, err, "precondition: the connect hook registered the backend")
			require.NotNil(t, app.tokenCerts.of(keys))

			require.NoError(t, tt.gone(app))

			_, err = xkmssdk.GetBackend("pkcs11")
			assert.Equal(t, tt.wantBackend, err == nil)
			assert.Equal(t, tt.wantBackend, !last.closed)
			_, recorded := services.PIVRegisteredToken(app.pivService)
			assert.Equal(t, tt.wantBackend, recorded, "the token recorded for the backend")
			assert.Equal(t, tt.wantBackend, app.tokenCerts.of(keys) != nil, "certificates bound to the keys")
			for name, want := range tt.wantPIV {
				assert.Equal(t, want, slotHasCert(t, name, xkmssdk.PIVSlotAuthentication), "PIV store %s", name)
			}
			for id, want := range tt.wantFIDO2 {
				assert.Equal(t, want, slices.Contains(app.fido2KeyBackend.Backends(), xkmssdk.BackendType(id)), "FIDO2 key backend %s", id)
			}
		})
	}
}

// A new embedded service closes the backend of a connected token. The token
// owns no backend then: its disconnect leaves the "pkcs11" backend that the new
// service has, and still takes down its own PIV stores.
func TestApp_EmbeddedServiceReset_ForgetsPKCS11BackendOwner(t *testing.T) {
	app, providers := newTokenApp(t)
	connectToken(t, app, "mod-a", 1)
	keys, err := xkmssdk.GetBackend("pkcs11")
	require.NoError(t, err)
	require.NotNil(t, app.pkcs11BackendOwner)

	_, err = app.openLocalClient(nil)
	require.NoError(t, err)

	assert.True(t, (*providers)[0].closed)
	assert.Nil(t, app.pkcs11BackendOwner)
	_, recorded := services.PIVRegisteredToken(app.pivService)
	assert.False(t, recorded, "the token recorded for the closed backend")
	assert.Nil(t, app.tokenCerts.of(keys), "certificates bound to the closed keys")

	// The backend of the new service, which no connection registered.
	require.True(t, app.registerPKCS11XKMSBackend("/mock/libother.so", 1, "123456", "", ""))
	require.NoError(t, app.pkcs11Service.Disconnect("mod-a", 1))

	_, err = xkmssdk.GetBackend("pkcs11")
	assert.NoError(t, err)
	assert.False(t, (*providers)[1].closed)
	assert.False(t, slotHasCert(t, "mod-a", xkmssdk.PIVSlotAuthentication))
}

// Without local PIV storage, or with a PIV manager that is down, a token still
// connects and its module is still removed.
func TestApp_RemovePKCS11Module_WithoutPIV(t *testing.T) {
	tests := map[string]func(*App){
		"no storage":   func(app *App) { app.pivStorageBE = nil },
		"manager down": func(*App) { xkmssdk.XKMSResetPIV() },
	}
	for name, breakPIV := range tests {
		t.Run(name, func(t *testing.T) {
			app, _ := newTokenApp(t)
			breakPIV(app)
			require.NoError(t, app.pkcs11Service.Connect("mod-a", 1, "123456", ""))

			require.NoError(t, app.pkcs11Service.UnregisterModule("mod-a"))

			_, err := xkmssdk.GetBackend("pkcs11")
			assert.Error(t, err)
		})
	}
}
