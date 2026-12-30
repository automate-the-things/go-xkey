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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/backend/software"
	pkgstorage "github.com/jeremyhahn/go-xkms/sdk/go/storage"
)

var (
	errFactoryRefused = errors.New("pkcs11 test factory: refused")
	errLoginRefused   = errors.New("pkcs11 test token: login refused")
)

// loginKeyProvider is a software KeyProvider that also satisfies the
// Login seam registerPKCS11XKMSBackend calls on a PKCS#11 provider.
type loginKeyProvider struct {
	xkmssdk.KeyProvider
	loginErr error
	logins   int
}

func (p *loginKeyProvider) Login() error {
	p.logins++
	return p.loginErr
}

// usePKCS11Factory replaces the PKCS#11 factory lookup for one test. It
// records the configuration the app hands the factory and returns kp, or
// factoryErr when set.
func usePKCS11Factory(t *testing.T, kp xkmssdk.KeyProvider, factoryErr error) *map[string]interface{} {
	t.Helper()
	var got map[string]interface{}
	original := pkcs11BackendFactory
	pkcs11BackendFactory = func() (xkmssdk.ServiceBackendFactory, bool) {
		return func(cfg map[string]interface{}) (xkmssdk.KeyProvider, error) {
			got = cfg
			if factoryErr != nil {
				return nil, factoryErr
			}
			return kp, nil
		}, true
	}
	t.Cleanup(func() { pkcs11BackendFactory = original })
	return &got
}

// newPKCS11FactoryApp returns an initialized app, its log, and a software
// KeyProvider the stand-in factory can hand out as the token's provider.
func newPKCS11FactoryApp(t *testing.T) (*App, *logBuffer, *loginKeyProvider) {
	t.Helper()
	app := newMinimalApp(t)
	require.NoError(t, app.initializeDataDir())
	t.Cleanup(xkmssdk.Reset)
	software, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	return app, captureLog(app), &loginKeyProvider{KeyProvider: software.KeyProvider()}
}

func TestApp_RegisterPKCS11XKMSBackend_RegistersLoggedInBackend(t *testing.T) {
	app, logs, kp := newPKCS11FactoryApp(t)
	cfg := usePKCS11Factory(t, kp, nil)

	app.registerPKCS11XKMSBackend("/usr/lib/softhsm/libsofthsm2.so", 3, "user-pin", "so-pin", "token")

	assert.Equal(t, map[string]interface{}{
		"library": "/usr/lib/softhsm/libsofthsm2.so",
		"slot":    3,
		"label":   "token",
		"pin":     "user-pin",
		"so_pin":  "so-pin",
	}, *cfg, "without a barrier the factory keeps its own session-only key storage")
	assert.Equal(t, 1, kp.logins, "the token must be logged in before it is registered")
	_, err := xkmssdk.GetBackend("pkcs11")
	require.NoError(t, err)
	assert.True(t, logs.Contains("dynamically registered PKCS#11 xkms backend"))
	assert.False(t, logs.Contains("user-pin"), "a PIN must never reach the log")
	assert.False(t, logs.Contains("so-pin"), "a PIN must never reach the log")
}

func TestApp_RegisterPKCS11XKMSBackend_BarrierRoutesKeyStorage(t *testing.T) {
	app, _, kp := newPKCS11FactoryApp(t)
	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))
	cfg := usePKCS11Factory(t, kp, nil)

	app.registerPKCS11XKMSBackend("/usr/lib/softhsm/libsofthsm2.so", 0, "", "", "")

	assert.NotNil(t, (*cfg)["key_storage"], "an active barrier must back the PKCS#11 key datastore")
	for _, key := range []string{"label", "pin", "so_pin"} {
		assert.NotContains(t, *cfg, key, "an empty %s must not reach the factory", key)
	}
	_, err := xkmssdk.GetBackend("pkcs11")
	assert.NoError(t, err)
}

func TestApp_RegisterPKCS11XKMSBackend_FactoryErrorRegistersNothing(t *testing.T) {
	app, logs, kp := newPKCS11FactoryApp(t)
	usePKCS11Factory(t, kp, errFactoryRefused)

	app.registerPKCS11XKMSBackend("/usr/lib/softhsm/libsofthsm2.so", 0, "1234", "", "token")

	assert.True(t, logs.Contains("failed to create PKCS#11 key provider"))
	assert.True(t, logs.Contains(errFactoryRefused.Error()))
	assert.Zero(t, kp.logins)
	_, err := xkmssdk.GetBackend("pkcs11")
	assert.Error(t, err)
}

func TestApp_RegisterPKCS11XKMSBackend_LoginErrorRegistersNothing(t *testing.T) {
	app, logs, kp := newPKCS11FactoryApp(t)
	kp.loginErr = errLoginRefused
	usePKCS11Factory(t, kp, nil)

	app.registerPKCS11XKMSBackend("/usr/lib/softhsm/libsofthsm2.so", 0, "1234", "", "token")

	assert.True(t, logs.Contains("failed to login to PKCS#11 token"))
	assert.True(t, logs.Contains(errLoginRefused.Error()))
	_, err := xkmssdk.GetBackend("pkcs11")
	assert.Error(t, err, "a token that refuses login must not be registered")
}

// The app knows which token the registered backend belongs to. A new token
// whose registration fails takes the old one's place with nothing.
func TestApp_RegisterPKCS11XKMSBackend_RecordsTheToken(t *testing.T) {
	for name, fail := range map[string]func(*testing.T, *loginKeyProvider){
		"factory": func(t *testing.T, kp *loginKeyProvider) { usePKCS11Factory(t, kp, errFactoryRefused) },
		"login":   func(_ *testing.T, kp *loginKeyProvider) { kp.loginErr = errLoginRefused },
	} {
		t.Run(name, func(t *testing.T) {
			app, _, kp := newPKCS11FactoryApp(t)
			usePKCS11Factory(t, kp, nil)
			_, ok := services.PIVRegisteredToken(app.pivService)
			require.False(t, ok)

			app.registerPKCS11XKMSBackend("/opt/test/liba.so", 3, "1234", "", "a")
			token, ok := services.PIVRegisteredToken(app.pivService)
			require.True(t, ok)
			require.Equal(t, services.PKCS11Token{LibraryPath: "/opt/test/liba.so", SlotID: 3}, token)

			fail(t, kp)
			app.registerPKCS11XKMSBackend("/opt/test/libb.so", 4, "1234", "", "b")
			_, ok = services.PIVRegisteredToken(app.pivService)
			assert.False(t, ok, "no token may count as registered")
			_, err := xkmssdk.GetBackend("pkcs11")
			assert.Error(t, err)
		})
	}
}

// twoTokenManager is a hookManager whose module holds the tokens A and B.
type twoTokenManager struct{ hookManager }

const slotTokenA, slotTokenB = uint(3), uint(4)

func (m *twoTokenManager) twoTokens() *xkmssdk.PKCS11ModuleInfo {
	module := m.module()
	module.Slots = []xkmssdk.PKCS11SlotInfo{
		{SlotID: slotTokenA, Label: "A", TokenPresent: true, Initialized: true},
		{SlotID: slotTokenB, Label: "B", TokenPresent: true, Initialized: true},
	}
	return module
}

func (m *twoTokenManager) GetModule(string) (*xkmssdk.PKCS11ModuleInfo, error) {
	return m.twoTokens(), nil
}

func (m *twoTokenManager) RefreshSlots(string) ([]xkmssdk.PKCS11SlotInfo, error) {
	return m.twoTokens().Slots, nil
}

func (m *twoTokenManager) ListModules() []xkmssdk.PKCS11ModuleInfo {
	return []xkmssdk.PKCS11ModuleInfo{*m.twoTokens()}
}

// signerCountingProvider counts how often a key of any token is asked for.
type signerCountingProvider struct {
	xkmssdk.KeyProvider
	signers *int
}

func (p *signerCountingProvider) Signer(ctx context.Context, attrs *xkmssdk.KeyAttributes) (crypto.Signer, error) {
	*p.signers++
	return p.KeyProvider.Signer(ctx, attrs)
}

// Close keeps the keys, as a token does when its session ends.
func (p *signerCountingProvider) Close() error { return nil }

// newTestToken returns a software token with its own key in PIV slot 9a, and
// the public key.
func newTestToken(t *testing.T) (xkmssdk.KeyProvider, crypto.PublicKey) {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: pkgstorage.New()})
	require.NoError(t, err)
	keys, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{Backend: provider, CertStorage: pkgstorage.New()})
	require.NoError(t, err)
	attrs := &xkmssdk.KeyAttributes{
		CN: "piv-9a", KeyType: xkmssdk.KeyTypeSigning, StoreType: keys.Type(),
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkmssdk.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = keys.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)
	signer, err := keys.Signer(context.Background(), attrs)
	require.NoError(t, err)
	return provider, signer.Public()
}

// With the tokens A and B of one module, a certificate request for A holds
// A's key or is refused, whichever token connected last.
func TestApp_PKCS11ConnectHook_RequestUsesTheChosenToken(t *testing.T) {
	app := newHookApp(t, &hookManager{})
	app.pkcs11Service.SetManager(&twoTokenManager{})
	providerA, publicA := newTestToken(t)
	providerB, publicB := newTestToken(t)
	require.False(t, publicA.(*ecdsa.PublicKey).Equal(publicB))
	providers := map[int]xkmssdk.KeyProvider{int(slotTokenA): providerA, int(slotTokenB): providerB}
	signers := 0
	original := pkcs11BackendFactory
	t.Cleanup(func() { pkcs11BackendFactory = original })
	pkcs11BackendFactory = func() (xkmssdk.ServiceBackendFactory, bool) {
		return func(cfg map[string]interface{}) (xkmssdk.KeyProvider, error) {
			return &signerCountingProvider{KeyProvider: providers[cfg["slot"].(int)], signers: &signers}, nil
		}, true
	}
	connect := func(slot uint) {
		require.NoError(t, app.pkcs11Service.Connect(hookModuleID, slot, "123456", "010203"))
	}
	request := func() (string, error) {
		return app.pivService.GenerateCSR("9a", &services.CSRSubject{CommonName: "test.local"})
	}

	_, err := app.pkcs11Service.RefreshSlots(hookModuleID)
	require.NoError(t, err)
	connect(slotTokenA)
	app.pivService.SetLocalEnabled(true)
	const tokenA = hookModuleID + "-slot-3"
	_, err = app.backendRegistry.Get(tokenA)
	require.NoError(t, err, "a listed token must have its own backend ID")
	app.pivService.SetBackend(tokenA)
	_, err = request()
	require.NoError(t, err)

	connect(slotTokenB)
	signers = 0
	_, err = request()
	require.ErrorIs(t, err, services.ErrPIVOtherToken)
	assert.Contains(t, err.Error(), tokenA)
	assert.Zero(t, signers, "no key of B may be used")

	connect(slotTokenA)
	csrPEM, err := request()
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(csrPEM))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.True(t, publicA.(*ecdsa.PublicKey).Equal(csr.PublicKey), "the request must hold the key of A")
}

// A chosen module without a registry entry is compared by the library that the
// admin service knows, and an ID that is unknown there has none.
func TestApp_PIVTokenLookup_ModuleWithoutRegistryEntry(t *testing.T) {
	// The PIV manager of the process keeps the store of the first app, whose
	// directory is gone when its test has ended.
	resetPIVManager(t)
	app := newHookApp(t, &hookManager{})
	app.keyService.SetContext(context.Background())
	app.pivService.SetContext(context.Background())
	app.pivService.SetLocalEnabled(true)
	_, err := app.backendRegistry.Get(hookModuleID)
	require.Error(t, err)

	app.pivService.SetBackend(hookModuleID)
	services.SetPIVRegisteredToken(app.pivService, &services.PKCS11Token{LibraryPath: "/opt/hook/libhookpkcs11.so", SlotID: 3})
	_, err = app.pivService.GetSlots()
	assert.NoError(t, err)

	services.SetPIVRegisteredToken(app.pivService, &services.PKCS11Token{LibraryPath: "/opt/test/liba.so", SlotID: 3})
	_, err = app.pivService.GetSlots()
	assert.ErrorIs(t, err, services.ErrPIVOtherToken)

	app.pivService.SetBackendTypeFn(func(string) string { return "pkcs11" })
	app.pivService.SetBackend("unknown-module")
	_, err = app.pivService.GetSlots()
	assert.ErrorIs(t, err, services.ErrPIVOtherToken)
}

// A configured token that the start of the key store registers is recorded,
// and a new start forgets the token of the old one.
func TestApp_InitLocalKeyStore_RecordsTheConfiguredToken(t *testing.T) {
	app, _, _ := newPKCS11FactoryApp(t)
	cfg := map[string]interface{}{"library": "/opt/test/liba.so", "slot": 3}

	app.recordConfiguredToken(cfg)
	_, ok := services.PIVRegisteredToken(app.pivService)
	require.False(t, ok, "without a registered backend there is no token")

	keys, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	require.NoError(t, xkmssdk.RegisterServiceBackend("pkcs11", keys))
	app.recordConfiguredToken(cfg)
	token, ok := services.PIVRegisteredToken(app.pivService)
	require.True(t, ok)
	require.Equal(t, services.PKCS11Token{LibraryPath: "/opt/test/liba.so", SlotID: 3}, token)

	app.initLocalKeyStore(nil)
	_, ok = services.PIVRegisteredToken(app.pivService)
	assert.False(t, ok)
}

// A negative slot number names no token. A configuration without a slot means
// slot 0, which the configuration leaves out.
func TestApp_RecordConfiguredToken_SlotNumber(t *testing.T) {
	const library = "/opt/test/liba.so"
	for name, tc := range map[string]struct {
		cfg      map[string]interface{}
		recorded bool
	}{
		"negative": {cfg: map[string]interface{}{"library": library, "slot": -1}},
		"left out": {cfg: map[string]interface{}{"library": library}, recorded: true},
	} {
		t.Run(name, func(t *testing.T) {
			app, _, _ := newPKCS11FactoryApp(t)
			keys, err := xkmssdk.GetBackend("software")
			require.NoError(t, err)
			require.NoError(t, xkmssdk.RegisterServiceBackend("pkcs11", keys))

			app.recordConfiguredToken(tc.cfg)

			token, ok := services.PIVRegisteredToken(app.pivService)
			require.Equal(t, tc.recorded, ok)
			if tc.recorded {
				assert.Equal(t, services.PKCS11Token{LibraryPath: library}, token)
			}
		})
	}
}

// The start of the key store records the token itself. The stand-in for the
// configured token is registered while the app reads its configuration.
func TestApp_InitLocalKeyStore_ConfiguredTokenIsRecordedAtStart(t *testing.T) {
	app, logs, _ := newPKCS11FactoryApp(t)
	xkmsBackendConfigsForTest = func(configs map[xkmssdk.ServiceBackendType]map[string]interface{}) {
		require.NoError(t, xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{DefaultBackend: "software"}))
		keys, err := xkmssdk.GetBackend("software")
		require.NoError(t, err)
		require.NoError(t, xkmssdk.RegisterServiceBackend("pkcs11", keys))
		configs[xkmssdk.BackendPKCS11] = map[string]interface{}{"library": "/opt/test/liba.so", "slot": 3}
	}
	t.Cleanup(func() { xkmsBackendConfigsForTest = nil })

	app.initLocalKeyStore(nil)

	token, ok := services.PIVRegisteredToken(app.pivService)
	if _, built := xkmssdk.GetBackendFactory(xkmssdk.BackendPKCS11); !built {
		assert.True(t, logs.Contains("failed to initialize local key store"))
		assert.False(t, ok, "a key store that does not start has no token")
		return
	}
	require.True(t, ok)
	assert.Equal(t, services.PKCS11Token{LibraryPath: "/opt/test/liba.so", SlotID: 3}, token)
}

// The key store that the auto-unseal opens for its attempt records the
// configured token too, and leaves none behind when it is closed.
func TestApp_AutoUnsealVolume_LeavesNoConfiguredToken(t *testing.T) {
	app, _, _ := newPKCS11FactoryApp(t)
	app.autoUnsealService = services.NewAutoUnsealService(app.sealService, app.storageService)
	// The stand-in for the configured token is registered at each start. It has
	// no configuration entry, which a build without PKCS#11 would refuse.
	starts := 0
	xkmsBackendConfigsForTest = func(map[xkmssdk.ServiceBackendType]map[string]interface{}) {
		starts++
		require.NoError(t, xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{DefaultBackend: "software"}))
		keys, err := xkmssdk.GetBackend("software")
		require.NoError(t, err)
		require.NoError(t, xkmssdk.RegisterServiceBackend("pkcs11", keys))
	}
	t.Cleanup(func() { xkmsBackendConfigsForTest = nil })

	_, err := app.openLocalClient(nil)
	require.NoError(t, err)
	_, ok := services.PIVRegisteredToken(app.pivService)
	require.True(t, ok, "the start records the token")

	writeLUKSHeader(t, filepath.Join(os.Getenv("XKEY_HOME"), "xkey.luks"))
	require.True(t, app.volumeLocked())
	app.autoUnsealVolume()

	assert.Equal(t, 2, starts, "the attempt starts its own key store")
	assert.False(t, xkmssdk.IsInitialized())
	_, ok = services.PIVRegisteredToken(app.pivService)
	assert.False(t, ok, "the token went with the key store of the attempt")
}

// A configured PKCS#11 backend states its library, and its slot if it has
// one, so that it can be compared with the connected token.
func TestApp_PopulateBackendRegistry_ConfiguredTokenStatesLibraryAndSlot(t *testing.T) {
	app := newMinimalApp(t)
	cfgDir := t.TempDir()
	config.SetConfigDir(cfgDir)
	t.Cleanup(config.ResetConfigDir)
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "xkey.yaml"), []byte(`
backends:
  local:
    - id: module
      category: pkcs11
      name: "Module"
      pkcs11:
        library_path: /opt/test/liba.so
    - id: token
      category: pkcs11
      name: "Token"
      pkcs11:
        library_path: /opt/test/liba.so
        slot_id: 3
`), 0o600))

	app.populateBackendRegistry()

	module, err := app.backendRegistry.Get("module")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"library_path": "/opt/test/liba.so"}, module.Metadata)
	token, err := app.backendRegistry.Get("token")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"library_path": "/opt/test/liba.so", "slot_id": "3"}, token.Metadata)
}
