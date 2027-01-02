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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// isolateUnifiedConfig points the unified xkey config at an empty temporary
// directory and returns the path of its xkey.yaml (not yet written).
func isolateUnifiedConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	config.SetConfigDir(dir)
	t.Cleanup(config.ResetConfigDir)
	return filepath.Join(dir, "xkey.yaml")
}

// newAuthenticatorApp returns a lifecycle App with in-memory FIDO2 storage,
// the one precondition initializeAuthenticator has.
func newAuthenticatorApp(t *testing.T) *App {
	t.Helper()
	app := newLifecycleApp(t)
	app.fido2Storage = newMemoryFIDO2Storage(t, xkms.NewStorageMemory())
	return app
}

// newMemoryFIDO2Storage returns FIDO2 credential storage over backend under
// the prefix xkey uses.
func newMemoryFIDO2Storage(t *testing.T, backend xkms.StorageBackend) authenticator.StatefulCredentialStorage {
	t.Helper()
	storage, err := authenticator.NewBackendStorage(backend, "xkey/")
	require.NoError(t, err)
	return storage
}

const appPasskeyRPID = "example.com"

// appPasskey is a passkey a test registered: its credential ID and the
// public key its relying party would have stored.
type appPasskey struct {
	id        []byte
	publicKey *ecdsa.PublicKey
}

// registerAppPasskey registers a resident ES256 passkey with auth, granting
// every touch.
func registerAppPasskey(t *testing.T, auth *authenticator.Authenticator) appPasskey {
	t.Helper()
	auth.SetUserPresenceHandler(authenticator.NewAutoGrantHandler())
	hash := sha256.Sum256([]byte("registration client data"))
	resp, err := auth.MakeCredential(hash[:],
		authenticator.RelyingParty{ID: appPasskeyRPID, Name: "Example"},
		authenticator.User{ID: []byte("user-1"), Name: "user@example.com", DisplayName: "Test User"},
		[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: authenticator.COSEAlgES256}},
		&authenticator.MakeCredentialOptions{Options: map[string]bool{"rk": true}})
	require.NoError(t, err)

	// rpIdHash(32) flags(1) signCount(4) aaguid(16) idLen(2) id coseKey
	const idLenAt = 32 + 1 + 4 + 16
	data := resp.AuthData
	require.Greater(t, len(data), idLenAt+2)
	idEnd := idLenAt + 2 + int(binary.BigEndian.Uint16(data[idLenAt:]))
	require.Greater(t, len(data), idEnd)
	var key struct {
		X []byte `cbor:"-2,keyasint"`
		Y []byte `cbor:"-3,keyasint"`
	}
	_, err = cbor.UnmarshalFirst(data[idEnd:], &key)
	require.NoError(t, err)
	point := make([]byte, 1+32+32)
	point[0] = 0x04
	new(big.Int).SetBytes(key.X).FillBytes(point[1:33])
	new(big.Int).SetBytes(key.Y).FillBytes(point[33:])
	publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	require.NoError(t, err)
	return appPasskey{
		id:        append([]byte(nil), data[idLenAt+2:idEnd]...),
		publicKey: publicKey,
	}
}

// requireAppPasskeySigns signs in with passkey and verifies the signature
// with the public key from its registration.
func requireAppPasskeySigns(t *testing.T, auth *authenticator.Authenticator, passkey appPasskey) {
	t.Helper()
	auth.SetUserPresenceHandler(authenticator.NewAutoGrantHandler())
	hash := sha256.Sum256([]byte("sign-in client data"))
	resp, err := auth.GetAssertion(hash[:], appPasskeyRPID,
		[]authenticator.CredentialDescriptor{{Type: "public-key", ID: passkey.id}}, nil)
	require.NoError(t, err)
	signed := sha256.Sum256(append(append([]byte(nil), resp.AuthData...), hash[:]...))
	require.True(t, ecdsa.VerifyASN1(passkey.publicKey, signed[:], resp.Signature),
		"the signature must verify with the registered key")
}

// startKeyStoreApp returns an App that ran the key store and authenticator
// steps of a start over store, the unsealed barrier's backend.
func startKeyStoreApp(t *testing.T, store xkms.StorageBackend) *App {
	t.Helper()
	app := newLifecycleApp(t)
	app.initLocalKeyStore(store)
	t.Cleanup(xkms.Reset)
	app.fido2Storage = newMemoryFIDO2Storage(t, store)
	app.initializeAuthenticator()
	require.NotNil(t, app.authenticatorInstance)
	return app
}

// The key store's service lets its keys be used: go-xkms refuses each key use
// of a service that has no key-use audit sink.
func TestApp_InitLocalKeyStore_LetsKeysBeUsed(t *testing.T) {
	isolateUnifiedConfig(t)
	resetPIVManager(t)
	t.Cleanup(xkms.Reset)
	newLifecycleApp(t).initLocalKeyStore(xkms.NewStorageMemory())
	service, err := xkms.Get()
	require.NoError(t, err)
	_, err = service.GenerateKey(t.Context(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "audited", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)

	_, err = service.Sign(t.Context(), &transport.SignRequest{
		Backend: "software", KeyID: "audited", Data: []byte("data"),
	})

	require.NoError(t, err)
}

// A software passkey registered while the barrier backs the key store still
// signs after the app starts again.
func TestApp_SoftwarePasskeySurvivesRestartWithBarrier(t *testing.T) {
	isolateUnifiedConfig(t)
	resetPIVManager(t)
	barrier := xkms.NewStorageMemory()

	first := startKeyStoreApp(t, barrier)
	passkey := registerAppPasskey(t, first.authenticatorInstance)

	second := startKeyStoreApp(t, barrier)
	require.NotSame(t, first.fido2KeyBackend, second.fido2KeyBackend)
	requireAppPasskeySigns(t, second.authenticatorInstance, passkey)
}

// The app log says that passkeys end with the session while no barrier backs
// the key store, and does not say it once one does.
func TestApp_InitLocalKeyStore_PasskeyNoticeFollowsTheBarrier(t *testing.T) {
	isolateUnifiedConfig(t)
	resetPIVManager(t)
	app := newLifecycleApp(t)
	logs := captureLog(app)
	t.Cleanup(xkms.Reset)

	app.initLocalKeyStore(nil)

	assert.True(t, logs.Contains(sessionOnlyPasskeyNotice), "the app log carries the statement")
	assert.False(t, logs.Contains(memoryEnginePasskeyNotice))

	logs = captureLog(app)
	app.initLocalKeyStore(xkms.NewStorageMemory())

	assert.False(t, logs.Contains(sessionOnlyPasskeyNotice))
	assert.False(t, logs.Contains(memoryEnginePasskeyNotice))
}

// With state.storage_engine set to memory the barrier's data is in memory
// too, so the app log says that passkeys end with the session whether the
// barrier is unsealed or not. The statement covers the passkeys whose key is
// outside this computer, and says that their record is lost, not that key.
func TestApp_InitLocalKeyStore_PasskeyNoticeWithMemoryEngine(t *testing.T) {
	isolateUnifiedConfig(t)
	resetPIVManager(t)
	cfg, err := config.Load()
	require.NoError(t, err)
	cfg.State.StorageEngine = string(memoryStorageEngine)
	require.NoError(t, config.Save(cfg))
	t.Cleanup(xkms.Reset)

	base, err := newLifecycleApp(t).openStore(t.TempDir())
	require.NoError(t, err)
	for name, store := range map[string]xkms.StorageBackend{"unsealed": base, "sealed": nil} {
		t.Run(name, func(t *testing.T) {
			app := newLifecycleApp(t)
			logs := captureLog(app)

			app.initLocalKeyStore(store)

			assert.True(t, logs.Contains(memoryEnginePasskeyNotice))
			assert.False(t, logs.Contains(sessionOnlyPasskeyNotice),
				"the barrier alone does not keep these passkeys")
			for _, statement := range []string{
				"All passkeys made here last for this session only",
				"their records are lost when xKey closes",
				"A key in a cloud KMS or on a PKCS#11 token stays there",
			} {
				assert.True(t, logs.Contains(statement), "missing: %s", statement)
			}
		})
	}
}

// While the config cannot be loaded the storage engine is unknown: the app log
// says so, with the cause, and makes no statement about the engine. The keys
// of a store without a barrier are in memory with any engine, so that notice
// stays. Once the config is repaired the notice follows its engine.
func TestApp_ReportPasskeyLifetime_ConfigError(t *testing.T) {
	const unknown = "storage engine unknown: cannot tell whether passkeys outlast xKey"
	for name, behindBarrier := range map[string]bool{"barrier": true, "no barrier": false} {
		t.Run(name, func(t *testing.T) {
			isolateUnifiedConfig(t)
			repair := danglingUnifiedConfig(t)
			app := newMinimalApp(t)
			logs := captureLog(app)

			app.reportPasskeyLifetime(behindBarrier)

			assert.True(t, logs.Contains(unknown))
			assert.True(t, logs.Contains(ErrConfigLoad.Error()), "the log names the cause")
			assert.False(t, logs.Contains(memoryEnginePasskeyNotice))
			assert.Equal(t, !behindBarrier, logs.Contains(sessionOnlyPasskeyNotice))

			repair(engineConfig(t, string(memoryStorageEngine)))
			logs = captureLog(app)
			app.reportPasskeyLifetime(behindBarrier)

			assert.False(t, logs.Contains(unknown))
			assert.True(t, logs.Contains(memoryEnginePasskeyNotice))
			assert.False(t, logs.Contains(sessionOnlyPasskeyNotice))
		})
	}
}

// The FIDO2 device status carries what the app logs about the lifetime of
// passkeys. Each case starts with another notice, which must not stay.
func TestReportPasskeyLifetime_SetsTheNotice(t *testing.T) {
	const unknown = "storage engine unknown: cannot tell whether passkeys outlast xKey"
	for _, tc := range []struct {
		name          string
		engine        string // empty: the config cannot be loaded
		behindBarrier bool
		want          string
	}{
		{"no barrier", "file", false, sessionOnlyPasskeyNotice},
		{"memory engine", string(memoryStorageEngine), true, memoryEnginePasskeyNotice},
		{"memory engine, no barrier", string(memoryStorageEngine), false, memoryEnginePasskeyNotice},
		{"unreadable engine", "", true, unknown},
		{"unreadable engine, no barrier", "", false, unknown + ". " + sessionOnlyPasskeyNotice},
		{"lasting store", "file", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateUnifiedConfig(t)
			repair := danglingUnifiedConfig(t)
			if tc.engine != "" {
				repair(engineConfig(t, tc.engine))
			}
			app := newMinimalApp(t)
			services.SetFIDO2PasskeyNotice(app.fido2DeviceService, "an earlier notice")

			app.reportPasskeyLifetime(tc.behindBarrier)

			assert.Equal(t, tc.want, app.fido2DeviceService.GetStatus().PasskeyNotice)
		})
	}
}

func TestApp_InitializeAuthenticator_NoStorageBuildsNothing(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newLifecycleApp(t)
	require.Nil(t, app.fido2Storage)

	app.initializeAuthenticator()

	assert.Nil(t, app.authenticatorInstance, "no authenticator may exist without credential storage")
	assert.Nil(t, app.fido2KeyBackend)
}

// The GUI must honour fido2.attestation from the unified config; it once
// pinned every registration to "none" regardless of configuration.
func TestApp_InitializeAuthenticator_AttestationFromUnifiedConfig(t *testing.T) {
	tests := []struct {
		name string
		yaml string // empty: no config file
		want string
	}{
		{name: "no file uses the config default", want: config.DefaultConfig().FIDO2.Attestation},
		{name: "file selects none", yaml: "fido2:\n  attestation: none\n", want: authenticator.AttestationFormatNone},
		{name: "unreadable file falls back to none", yaml: "fido2: [unterminated\n", want: authenticator.AttestationFormatNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := isolateUnifiedConfig(t)
			if tt.yaml != "" {
				require.NoError(t, os.WriteFile(path, []byte(tt.yaml), 0600))
			}
			app := newAuthenticatorApp(t)

			app.initializeAuthenticator()

			require.NotNil(t, app.authenticatorInstance)
			assert.Equal(t, tt.want, app.authenticatorInstance.Config().AttestationFormat)
		})
	}
}

func TestApp_InitializeAuthenticator_PresenceSettingsFromGUIConfig(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newAuthenticatorApp(t)
	app.config.FIDO2RequireUserPresence = false
	app.config.FIDO2UserIntentCheck = true

	app.initializeAuthenticator()

	require.NotNil(t, app.authenticatorInstance)
	cfg := app.authenticatorInstance.Config()
	assert.False(t, cfg.RequireUserPresence)
	assert.True(t, cfg.EnableUserIntentCheck)
	assert.Same(t, app.fido2KeyBackend, cfg.KeyBackend, "the composite backend is the authenticator's key backend")
}

func TestApp_InitializeAuthenticator_AuditsToTheAppAuditStore(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newAuthenticatorApp(t)

	app.initializeAuthenticator()

	require.NotNil(t, app.authenticatorInstance)
	require.NoError(t, app.authenticatorInstance.SetInitialPIN([]byte("246813")))
	seeded := mustQuery(t, app.auditStore, audit.QueryFilter{Operation: audit.OpPINSeeded})
	assert.Len(t, seeded, 1, "establishing the FIDO2 PIN is recorded in the GUI's audit store")
}

func TestApp_InitializeAuthenticator_CreatesPrivateAutofillDir(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newAuthenticatorApp(t)
	app.dataDir = t.TempDir()

	app.initializeAuthenticator()

	info, err := os.Stat(filepath.Join(app.dataDir, "extension", "autofill"))
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm(), "autofill registrations are private to the user")
}

// TestApp_InitializeAuthenticator_UnusableDataDirStillServes verifies an
// autofill registration directory that cannot be created does not stop the
// authenticator being built.
func TestApp_InitializeAuthenticator_UnusableDataDirStillServes(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newAuthenticatorApp(t)
	notADir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))
	app.dataDir = notADir

	app.initializeAuthenticator()

	assert.NotNil(t, app.authenticatorInstance)
}

// TestApp_InitializeAuthenticator_CorruptStateServesNoAuthenticator verifies
// persisted authenticator state that cannot be decoded is not replaced with
// a fresh one: a fresh state would reset the PIN retry counter.
func TestApp_InitializeAuthenticator_CorruptStateServesNoAuthenticator(t *testing.T) {
	isolateUnifiedConfig(t)
	app := newLifecycleApp(t)
	backend := xkms.NewStorageMemory()
	require.NoError(t, backend.Put(context.Background(), "xkey/state", []byte("not json")))
	app.fido2Storage = newMemoryFIDO2Storage(t, backend)

	app.initializeAuthenticator()

	assert.Nil(t, app.authenticatorInstance)
}

// TestApp_InitializeAuthenticator_SealedPolicyKeepsSecureDefaults verifies a
// sealed enterprise policy imposes its secure defaults before SO login, over
// a GUI setting that turned user presence off.
func TestApp_InitializeAuthenticator_SealedPolicyKeepsSecureDefaults(t *testing.T) {
	dir := useRelaxedConfigDir(t)
	sealRelaxedPolicy(t, dir, "so-pin-12345")
	app := newAuthenticatorApp(t)
	app.config.FIDO2RequireUserPresence = false
	app.configDirPath = dir

	app.initializeAuthenticator()

	require.NotNil(t, app.authenticatorInstance)
	assert.True(t, app.authenticatorInstance.Config().RequireUserPresence)
}

// The GUI login must bind the callback the unified config names, the same
// host and port the CLI uses.
func TestApp_InitializeDataDir_OIDCCallbackFromUnifiedConfig(t *testing.T) {
	path := isolateUnifiedConfig(t)
	require.NoError(t, os.WriteFile(path,
		[]byte("oidc:\n  callback_host: 127.0.0.1\n  callback_port: 18765\n"), 0600))
	app := newLifecycleApp(t)

	require.NoError(t, app.InitializeDataDir())

	cb := app.oidcService.Callback()
	assert.Equal(t, "127.0.0.1", cb.Host)
	assert.Equal(t, 18765, cb.Port)
}
