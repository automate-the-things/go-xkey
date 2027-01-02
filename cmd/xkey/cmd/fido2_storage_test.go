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

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
)

const fido2TestBarrierPassword = "fido2-barrier-password"

// initFIDO2TestBarrier isolates the xkey home and initialises a sealed passphrase
// barrier in the xkey data directory, as `xkey barrier init` would.
func initFIDO2TestBarrier(t *testing.T) {
	t.Helper()
	home := isolatedBackupHome(t)
	t.Setenv("XKEY_HOME", "") // a set one wins over HOME
	initTestOATHBarrier(t, home, fido2TestBarrierPassword)
}

func TestCreateFIDO2Storage_BarrierRoundTripsCredential(t *testing.T) {
	initFIDO2TestBarrier(t)

	storage, err := createFIDO2Storage(&FIDO2Config{
		StorageType:     FIDO2StorageTypeBarrier,
		BarrierPassword: fido2TestBarrierPassword,
	}, discardLogger())
	require.NoError(t, err)

	cred := &authenticator.StoredCredential{
		CredentialID: []byte("barrier-cred"),
		RPID:         "example.com",
		Algorithm:    keybackend.COSEAlgES256,
	}
	require.NoError(t, storage.Store(cred))

	loaded, err := storage.Load([]byte("barrier-cred"))
	require.NoError(t, err)
	assert.Equal(t, "example.com", loaded.RPID)
}

func TestCreateBarrierStorage_PasswordFileUsesFirstLine(t *testing.T) {
	initFIDO2TestBarrier(t)
	pwFile := filepath.Join(t.TempDir(), "barrier.pw")
	require.NoError(t, os.WriteFile(pwFile, []byte(fido2TestBarrierPassword+"\nnot-the-password\n"), 0o600))

	storage, err := createBarrierStorage(&FIDO2Config{BarrierPasswordFile: pwFile})
	require.NoError(t, err)
	require.NotNil(t, storage)
}

func TestCreateBarrierStorage_MissingPasswordFile(t *testing.T) {
	initFIDO2TestBarrier(t)

	_, err := createBarrierStorage(&FIDO2Config{
		BarrierPasswordFile: filepath.Join(t.TempDir(), "absent.pw"),
	})
	require.ErrorIs(t, err, ErrFIDO2BarrierPasswordRequired)
}

func TestCreateBarrierStorage_WrongPassword(t *testing.T) {
	initFIDO2TestBarrier(t)

	_, err := createBarrierStorage(&FIDO2Config{BarrierPassword: "wrong-password"})
	require.ErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
}

func TestCreateFIDO2XKMSSoftwareKeyBackend_MissingPasswordFile(t *testing.T) {
	initFIDO2TestBarrier(t)

	_, err := createFIDO2XKMSSoftwareKeyBackend(&FIDO2Config{
		BarrierPasswordFile: filepath.Join(t.TempDir(), "absent.pw"),
	}, discardLogger())
	require.ErrorIs(t, err, ErrFIDO2BarrierPasswordRequired)
}

func TestCreateFIDO2XKMSSoftwareKeyBackend_WrongPassword(t *testing.T) {
	initFIDO2TestBarrier(t)

	_, err := createFIDO2XKMSSoftwareKeyBackend(&FIDO2Config{BarrierPassword: "wrong-password"}, discardLogger())
	require.ErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
}

// A tpm2 backend whose barrier does not open refuses to start with the
// software path's error. It opens no TPM and never falls back to memory.
func TestCreateFIDO2TPM2KeyBackend_BarrierThatDoesNotOpen(t *testing.T) {
	tests := []struct {
		name string
		cfg  FIDO2Config
		want error
	}{
		{name: "wrong password", cfg: FIDO2Config{BarrierPassword: "wrong-password"}, want: ErrFIDO2BarrierUnsealFailed},
		{name: "missing password file", cfg: FIDO2Config{BarrierPasswordFile: "absent.pw"}, want: ErrFIDO2BarrierPasswordRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initFIDO2TestBarrier(t)
			opens := 0
			saved := openTPMForDevice
			t.Cleanup(func() { openTPMForDevice = saved })
			openTPMForDevice = func(string) (xkms.TrustedPlatformModule, error) {
				opens++
				return nil, os.ErrNotExist
			}
			cfg := tt.cfg
			cfg.StorageType = FIDO2StorageTypeBarrier
			cfg.Backend = "tpm2"
			if cfg.BarrierPasswordFile != "" {
				cfg.BarrierPasswordFile = filepath.Join(t.TempDir(), cfg.BarrierPasswordFile)
			}

			backend, err := createFIDO2KeyBackend(&cfg, discardLogger())

			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, backend)
			assert.Zero(t, opens, "the TPM must not be opened")
		})
	}
}

// The TPM blob store needs guarded writes, which the prefixed barrier has
// only if the barrier's own backend does.
func TestOpenFIDO2TPMKeyStorage_BarrierHasGuardedWrites(t *testing.T) {
	initFIDO2TestBarrier(t)

	storage, err := openFIDO2TPMKeyStorage(&FIDO2Config{
		StorageType:     FIDO2StorageTypeBarrier,
		BarrierPassword: fido2TestBarrierPassword,
	})
	require.NoError(t, err)

	swapper, ok := storage.(interface {
		CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error)
	})
	require.True(t, ok)
	require.NoError(t, storage.Put(t.Context(), "probe", []byte("old")))
	swapped, _, err := swapper.CompareAndSwap(t.Context(), "probe", []byte("old"), []byte("new"))
	require.NoError(t, err)
	assert.True(t, swapped)
	swapped, _, err = swapper.CompareAndSwap(t.Context(), "probe", []byte("old"), []byte("newer"))
	require.NoError(t, err)
	assert.False(t, swapped, "a stale write must be refused")
}

// testPasskey is a registered passkey as the relying party knows it.
type testPasskey struct {
	id        []byte
	publicKey *ecdsa.PublicKey
}

const testPasskeyRPID = "example.com"

// registerTestPasskey registers a discoverable ES256 passkey and returns its
// ID and public key from the registration response.
func registerTestPasskey(t *testing.T, auth *authenticator.Authenticator) testPasskey {
	t.Helper()
	auth.SetUserPresenceHandler(authenticator.NewAutoGrantHandler())
	hash := sha256.Sum256([]byte("registration client data"))
	resp, err := auth.MakeCredential(hash[:],
		authenticator.RelyingParty{ID: testPasskeyRPID, Name: "Example"},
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
	require.Len(t, key.X, 32)
	require.Len(t, key.Y, 32)
	point := append(append([]byte{0x04}, key.X...), key.Y...)
	publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	require.NoError(t, err)
	return testPasskey{
		id:        append([]byte(nil), data[idLenAt+2:idEnd]...),
		publicKey: publicKey,
	}
}

// requireTestPasskeySigns signs in with passkey, once with an allow list and
// once without, and verifies both signatures with the registered public key.
func requireTestPasskeySigns(t *testing.T, auth *authenticator.Authenticator, passkey testPasskey) {
	t.Helper()
	auth.SetUserPresenceHandler(authenticator.NewAutoGrantHandler())
	for name, allow := range map[string][]authenticator.CredentialDescriptor{
		"with an allow list":    {{Type: "public-key", ID: passkey.id}},
		"without an allow list": nil,
	} {
		hash := sha256.Sum256([]byte("sign-in client data " + name))
		resp, err := auth.GetAssertion(hash[:], testPasskeyRPID, allow, nil)
		require.NoError(t, err, name)
		require.NotNil(t, resp.Credential, name)
		assert.Equal(t, passkey.id, resp.Credential.ID, name)
		signed := sha256.Sum256(append(append([]byte(nil), resp.AuthData...), hash[:]...))
		assert.True(t, ecdsa.VerifyASN1(passkey.publicKey, signed[:], resp.Signature),
			"%s: the signature must verify with the registered key", name)
	}
}

// ctapNoCredentials is CTAP2_ERR_NO_CREDENTIALS on the wire.
const ctapNoCredentials byte = 0x2E

// countingPresence grants every request and counts how often the user was asked.
type countingPresence struct {
	authenticator.UserPresenceHandler
	prompts atomic.Int32
}

func (p *countingPresence) RequestUserPresence(ctx context.Context, req *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	p.prompts.Add(1)
	return p.UserPresenceHandler.RequestUserPresence(ctx, req)
}

func (p *countingPresence) RequestUserVerification(ctx context.Context, req *authenticator.UserVerificationRequest) (*authenticator.UserVerificationResult, error) {
	p.prompts.Add(1)
	return p.UserPresenceHandler.RequestUserVerification(ctx, req)
}

// newTouchCountingAuthenticator builds the authenticator from xKey's own file
// store, software key backend and configuration, with touch required. It holds
// one passkey, for testPasskeyRPID, and the returned handler has counted nothing.
func newTouchCountingAuthenticator(t *testing.T) (*authenticator.Authenticator, *countingPresence, testPasskey) {
	t.Helper()
	cfg := seedPINConfig(t, FIDO2StorageTypeFile, t.TempDir(), "")
	cfg.EnablePIN = false
	cfg.RequireTouch = true
	storage, err := createFIDO2Storage(cfg, discardLogger())
	require.NoError(t, err)
	keyBackend, err := createFIDO2KeyBackend(cfg, discardLogger())
	require.NoError(t, err)

	presence := &countingPresence{UserPresenceHandler: authenticator.NewAutoGrantHandler()}
	auth, err := authenticator.NewAuthenticator(
		newFIDO2AuthenticatorConfig(cfg, storage, presence, keyBackend, discardLogger()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, auth.Close()) })

	passkey := registerTestPasskey(t, auth)
	auth.SetUserPresenceHandler(presence)
	return auth, presence, passkey
}

// sendGetAssertion sends authenticatorGetAssertion as a platform would and
// returns the CTAP status byte of the answer.
func sendGetAssertion(t *testing.T, auth *authenticator.Authenticator, rpID string, allowIDs ...[]byte) (byte, error) {
	t.Helper()
	hash := sha256.Sum256([]byte("sign-in client data"))
	request := map[int]any{1: rpID, 2: hash[:]}
	if len(allowIDs) > 0 {
		allow := make([]map[string]any, 0, len(allowIDs))
		for _, id := range allowIDs {
			allow = append(allow, map[string]any{"type": "public-key", "id": id})
		}
		request[3] = allow
	}
	data, err := cbor.Marshal(request)
	require.NoError(t, err)
	resp, err := auth.ProcessCBOR(authenticator.CmdGetAssertion, data)
	require.NotEmpty(t, resp, "every CTAP answer starts with a status byte")
	return resp[0], err
}

// TestGetAssertion_UnknownSiteHasNoCredentials signs in, without an allow list,
// to a site that has no passkey here while another site has one.
func TestGetAssertion_UnknownSiteHasNoCredentials(t *testing.T) {
	auth, presence, _ := newTouchCountingAuthenticator(t)

	status, err := sendGetAssertion(t, auth, "no-passkey.example.org")
	require.Error(t, err)
	assert.Equal(t, ctapNoCredentials, status)
	assert.Zero(t, presence.prompts.Load(), "a site without a passkey must not ask for a touch")

	// The same request for the site that has a passkey succeeds and asks once.
	status, err = sendGetAssertion(t, auth, testPasskeyRPID)
	require.NoError(t, err)
	assert.Zero(t, status)
	assert.Equal(t, int32(1), presence.prompts.Load())
}

// TestGetAssertion_AllowListOfUnknownCredentialHasNoCredentials names, in the
// allow list, a credential this authenticator does not have, both for a site
// without a passkey and for the site that has another one.
func TestGetAssertion_AllowListOfUnknownCredentialHasNoCredentials(t *testing.T) {
	auth, presence, passkey := newTouchCountingAuthenticator(t)
	// As long as a real one, so that only its value tells them apart.
	unknownID := sha256.Sum256(passkey.id)
	unknown := append(unknownID[:], passkey.id...)[:len(passkey.id)]
	require.NotEqual(t, passkey.id, unknown)

	for _, rpID := range []string{"no-passkey.example.org", testPasskeyRPID} {
		status, err := sendGetAssertion(t, auth, rpID, unknown)
		require.Error(t, err, rpID)
		assert.Equal(t, ctapNoCredentials, status, rpID)
		assert.Zero(t, presence.prompts.Load(), "%s: an unknown credential must not ask for a touch", rpID)
	}

	// The same request with the credential it has succeeds and asks once.
	status, err := sendGetAssertion(t, auth, testPasskeyRPID, unknown, passkey.id)
	require.NoError(t, err)
	assert.Zero(t, status)
	assert.Equal(t, int32(1), presence.prompts.Load())
}

// barrierDeviceConfig is the daemon's configuration with barrier storage.
func barrierDeviceConfig(t *testing.T, backend string) *FIDO2Config {
	t.Helper()
	cfg := seedPINConfig(t, FIDO2StorageTypeBarrier, "", "")
	cfg.Backend = backend
	cfg.BarrierPassword = fido2TestBarrierPassword
	return cfg
}

// A passkey made with the software backend and barrier storage signs after
// the daemon is stopped and started again over the same data directory.
func TestNewFIDO2Device_SoftwarePasskeySurvivesRestartWithBarrier(t *testing.T) {
	initFIDO2TestBarrier(t)
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	first, err := newFIDO2Device(t.Context(), barrierDeviceConfig(t, "software"), discardLogger())
	require.NoError(t, err)
	passkey := registerTestPasskey(t, first.auth)
	require.NoError(t, first.Close())
	xkms.Reset()

	second, err := newFIDO2Device(t.Context(), barrierDeviceConfig(t, "software"), discardLogger())
	require.NoError(t, err)
	defer func() { assert.NoError(t, second.Close()) }()
	requireTestPasskeySigns(t, second.auth, passkey)
}

// countFIDO2BarrierUnseals counts how often the daemon unseals the barrier.
func countFIDO2BarrierUnseals(t *testing.T) *int {
	t.Helper()
	count := 0
	saved := openFIDO2BarrierBackend
	t.Cleanup(func() { openFIDO2BarrierBackend = saved })
	openFIDO2BarrierBackend = func(password barrierPassword, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
		count++
		return saved(password, dataDir, tpmDevice)
	}
	return &count
}

// readOncePasswordFile returns the path of a pipe that holds password, as a
// shell's <(...) gives: a second read finds it empty.
func readOncePasswordFile(t *testing.T, password string) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, r.Close()) })
	_, err = w.WriteString(password + "\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return fmt.Sprintf("/dev/fd/%d", r.Fd())
}

// The daemon starts, and its passkeys work, with a password file that can be
// read only once: the records and the key store share one open barrier.
func TestNewFIDO2Device_BarrierPasswordFileReadOnce(t *testing.T) {
	initFIDO2TestBarrier(t)
	t.Cleanup(xkms.Reset)
	unseals := countFIDO2BarrierUnseals(t)
	cfg := barrierDeviceConfig(t, "software")
	cfg.BarrierPassword = ""
	cfg.BarrierPasswordFile = readOncePasswordFile(t, fido2TestBarrierPassword)

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())
	require.NoError(t, err)
	assert.Equal(t, 1, *unseals)
	assert.Nil(t, cfg.barrier, "the configuration must not keep the open barrier")
	requireTestPasskeySigns(t, device.auth, registerTestPasskey(t, device.auth))
	require.NoError(t, device.Close())
}

// A daemon whose barrier does not open refuses to start.
func TestNewFIDO2Device_BarrierThatDoesNotOpen(t *testing.T) {
	initFIDO2TestBarrier(t)
	unseals := countFIDO2BarrierUnseals(t)
	cfg := barrierDeviceConfig(t, "software")
	cfg.BarrierPassword = "wrong-password"

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

	require.ErrorIs(t, err, ErrFIDO2StorageCreationFailed)
	require.ErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
	assert.Nil(t, device)
	assert.Equal(t, 1, *unseals, "a wrong password is tried once")
}

// The software key backend's keys are exportable, so a credential stored
// without an inline private key is still synced to CDP through the backend,
// while a credential the backend never generated is skipped.
func TestSyncCredentialsToCDP_ExportsKeysFromSoftwareBackend(t *testing.T) {
	initFIDO2TestBarrier(t)
	t.Cleanup(xkms.Reset)
	pwFile := filepath.Join(t.TempDir(), "barrier.pw")
	require.NoError(t, os.WriteFile(pwFile, []byte(fido2TestBarrierPassword+"\n"), 0o600))

	backend, err := createFIDO2XKMSSoftwareKeyBackend(&FIDO2Config{BarrierPasswordFile: pwFile}, discardLogger())
	require.NoError(t, err)
	assert.Equal(t, xkms.BackendTypeSoftware, backend.Type())

	generatedID := []byte("backend-generated")
	_, _, err = backend.GenerateCredentialKey(keybackend.COSEAlgES256, generatedID)
	require.NoError(t, err)

	storage := authenticator.NewMemoryStorage()
	for _, id := range [][]byte{generatedID, []byte("never-generated")} {
		require.NoError(t, storage.Store(&authenticator.StoredCredential{
			CredentialID: id,
			RPID:         "example.com",
			Algorithm:    keybackend.COSEAlgES256,
		}))
	}

	d := testCDPDevice(storage)
	d.keyBackend = backend
	rec := &recordingBridge{}
	d.syncCredentialsToCDPVia(context.Background(), rec)

	require.Len(t, rec.creds, 1)
	assert.Equal(t, base64.StdEncoding.EncodeToString(generatedID), rec.creds[0].CredentialID)
	assert.NotEmpty(t, privateKeyText(&rec.creds[0]))
}

func TestSyncCredentialsToCDP_SkipsWithoutKeySource(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	require.NoError(t, storage.Store(&authenticator.StoredCredential{
		CredentialID: []byte("no-key"),
		RPID:         "example.com",
		Algorithm:    keybackend.COSEAlgES256,
	}))

	rec := &recordingBridge{}
	testCDPDevice(storage).syncCredentialsToCDPVia(context.Background(), rec)
	assert.Empty(t, rec.creds, "a credential with no inline key and no key backend cannot be synced")

	testCDPDevice(nil).syncCredentialsToCDPVia(context.Background(), rec)
	assert.Empty(t, rec.creds, "a device without storage has nothing to sync")
}
