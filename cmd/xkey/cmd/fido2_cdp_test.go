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

package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/cdp"
	"github.com/gorilla/websocket"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestPKCS8EC generates a P-256 PKCS#8 private key for capture tests.
func newTestPKCS8EC(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	return der
}

// recordingBridge captures the credentials passed to SyncCredentials: lent as
// they came, creds with a key of their own.
type recordingBridge struct {
	creds, lent []cdp.StoredCredential
	err         error
}

func (r *recordingBridge) SyncCredentials(_ context.Context, creds []cdp.StoredCredential) error {
	for _, cred := range creds {
		r.lent = append(r.lent, cred)
		key, err := cred.PrivateKey()
		if err != nil {
			return err
		}
		own := cdp.StoredCredential{
			CredentialID:         cred.CredentialID,
			IsResidentCredential: cred.IsResidentCredential,
			RpID:                 cred.RpID,
			UserHandle:           cred.UserHandle,
			SignCount:            cred.SignCount,
		}
		if err := own.SetPrivateKey(key); err != nil {
			return err
		}
		r.creds = append(r.creds, own)
	}
	return r.err
}

func testCDPDevice(storage authenticator.StatefulCredentialStorage) *fido2Device {
	return &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		storage: storage,
	}
}

// --- DURABILITY: credentialAdded -> storage ---

// TestPersistCapturedCredential_RoundTrip asserts a captured CDP credential is
// decoded and persisted into the storage backend with its PKCS#8 key intact.
func TestPersistCapturedCredential_RoundTrip(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.Default(),
		storage: storage,
	}

	pkcs8 := newTestPKCS8EC(t)
	credIDRaw := []byte("cred-cdp-1")
	userRaw := []byte("user-1")

	captured := cdp.StoredCredential{
		CredentialID:         base64.StdEncoding.EncodeToString(credIDRaw),
		IsResidentCredential: true,
		RpID:                 "example.com",
		UserHandle:           base64.StdEncoding.EncodeToString(userRaw),
		SignCount:            0,
	}
	require.NoError(t, captured.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString(pkcs8))))

	require.NoError(t, d.persistCapturedCredential(captured))

	loaded, err := storage.Load(credIDRaw)
	require.NoError(t, err)
	assert.Equal(t, "example.com", loaded.RPID)
	assert.Equal(t, userRaw, loaded.UserID)
	assert.Equal(t, pkcs8, loaded.PrivateKeyBytes(), "PKCS#8 key must be persisted verbatim")
	assert.True(t, loaded.Discoverable)
	assert.Equal(t, keybackend.COSEAlgES256, loaded.Algorithm)
	assert.NotEmpty(t, loaded.PublicKeyCOSE, "COSE public key must be derived")
}

// TestPersistCapturedCredential_NoStorage asserts the typed error when storage
// is absent.
func TestPersistCapturedCredential_NoStorage(t *testing.T) {
	d := &fido2Device{cfg: &FIDO2Config{CDPEnabled: true}, logger: slog.Default()}
	cred := cdp.StoredCredential{CredentialID: "x"}
	require.NoError(t, cred.SetPrivateKey([]byte("y")))
	err := d.persistCapturedCredential(cred)
	require.ErrorIs(t, err, ErrFIDO2CDPCaptureNoStorage)
}

// TestPersistCapturedCredential_BadBase64 asserts decode failures are typed.
func TestPersistCapturedCredential_BadBase64(t *testing.T) {
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.Default(),
		storage: authenticator.NewMemoryStorage(),
	}
	cred := cdp.StoredCredential{CredentialID: "!!!not-base64!!!"}
	require.NoError(t, cred.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString(newTestPKCS8EC(t)))))
	err := d.persistCapturedCredential(cred)
	require.ErrorIs(t, err, ErrFIDO2CDPCaptureDecodeFailed)
}

// TestPersistCapturedCredential_BadKey asserts an unparseable PKCS#8 key yields
// the typed decode error.
func TestPersistCapturedCredential_BadKey(t *testing.T) {
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.Default(),
		storage: authenticator.NewMemoryStorage(),
	}
	cred := cdp.StoredCredential{CredentialID: base64.StdEncoding.EncodeToString([]byte("id"))}
	require.NoError(t, cred.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString([]byte("not-a-key")))))
	err := d.persistCapturedCredential(cred)
	require.ErrorIs(t, err, ErrFIDO2CDPCaptureDecodeFailed)
}

// TestPersistCapturedCredential_ExistingIsNoop asserts that re-reporting an
// already-stored credential (e.g. on re-sync) is treated as success.
func TestPersistCapturedCredential_ExistingIsNoop(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.Default(),
		storage: storage,
	}

	captured := cdp.StoredCredential{
		CredentialID: base64.StdEncoding.EncodeToString([]byte("dup")),
		RpID:         "example.com",
	}
	require.NoError(t, captured.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString(newTestPKCS8EC(t)))))
	require.NoError(t, d.persistCapturedCredential(captured))
	require.NoError(t, d.persistCapturedCredential(captured), "duplicate capture must be a no-op")
}

// capturedCredential is a credential as Chrome reports it, with its key and
// signature counter.
func capturedCredential(t *testing.T, id string, pkcs8 []byte, signCount int64) cdp.StoredCredential {
	t.Helper()
	cred := cdp.StoredCredential{
		CredentialID:         base64.StdEncoding.EncodeToString([]byte(id)),
		IsResidentCredential: true,
		RpID:                 "example.com",
		UserHandle:           base64.StdEncoding.EncodeToString([]byte("user-1")),
		SignCount:            signCount,
	}
	require.NoError(t, cred.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString(pkcs8))))
	return cred
}

// TestPersistCapturedCredential_CounterOnlyRises asserts that a credential
// reported again saves a higher signature counter, never a lower one, and
// changes nothing else of the record.
func TestPersistCapturedCredential_CounterOnlyRises(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := testCDPDevice(storage)
	pkcs8 := newTestPKCS8EC(t)
	require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "counted", pkcs8, 2)))

	for _, step := range []struct {
		reported int64
		want     uint32
	}{{5, 5}, {3, 5}, {5, 5}, {0, 5}, {6, 6}} {
		require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "counted", pkcs8, step.reported)))

		stored, err := storage.Load([]byte("counted"))
		require.NoError(t, err)
		assert.Equal(t, step.want, stored.SignCount, "after a report of %d", step.reported)
		assert.Equal(t, "example.com", stored.RPID)
		assert.Equal(t, pkcs8, stored.PrivateKeyBytes())
	}
}

// TestPersistCapturedCredential_Mismatch asserts that a report with the ID of a
// stored credential but another relying party or key leaves the record as it is,
// whatever counter it has.
func TestPersistCapturedCredential_Mismatch(t *testing.T) {
	pkcs8, otherKey := newTestPKCS8EC(t), newTestPKCS8EC(t)
	for _, tt := range []struct {
		name string
		rpID string
		key  []byte
	}{
		{"relying party", "other.example", pkcs8},
		{"no relying party", "", pkcs8},
		{"public key", "example.com", otherKey},
		{"both", "other.example", otherKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			storage := authenticator.NewMemoryStorage()
			d := testCDPDevice(storage)
			require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "stored", pkcs8, 2)))
			before, err := storage.Load([]byte("stored"))
			require.NoError(t, err)

			higher := capturedCredential(t, "stored", tt.key, 5)
			higher.RpID = tt.rpID
			require.ErrorIs(t, d.persistCapturedCredential(higher), ErrFIDO2CDPCaptureMismatch)
			lower := capturedCredential(t, "stored", tt.key, 1)
			lower.RpID = tt.rpID
			require.ErrorIs(t, d.persistCapturedCredential(lower), ErrFIDO2CDPCaptureMismatch)

			after, err := storage.Load([]byte("stored"))
			require.NoError(t, err)
			assert.Equal(t, uint32(2), after.SignCount)
			assert.Equal(t, "example.com", after.RPID)
			assert.Equal(t, before.PublicKeyCOSE, after.PublicKeyCOSE)
			assert.Equal(t, pkcs8, after.PrivateKeyBytes())
		})
	}
}

// TestPersistCapturedCredential_CounterRange asserts that a new and a stored
// credential take every counter of 32 bits and refuse the numbers next to it.
func TestPersistCapturedCredential_CounterRange(t *testing.T) {
	for _, tt := range []struct {
		reported int64
		ok       bool
	}{{-1, false}, {0, true}, {math.MaxUint32, true}, {math.MaxUint32 + 1, false}} {
		t.Run(fmt.Sprint(tt.reported), func(t *testing.T) {
			storage := authenticator.NewMemoryStorage()
			d := testCDPDevice(storage)
			pkcs8 := newTestPKCS8EC(t)

			insertErr := d.persistCapturedCredential(capturedCredential(t, "new", pkcs8, tt.reported))
			inserted, err := storage.ListAll()
			require.NoError(t, err)

			require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "stored", pkcs8, 3)))
			updateErr := d.persistCapturedCredential(capturedCredential(t, "stored", pkcs8, tt.reported))
			stored, err := storage.Load([]byte("stored"))
			require.NoError(t, err)

			if tt.ok {
				require.NoError(t, insertErr)
				require.Len(t, inserted, 1)
				require.NoError(t, updateErr)
				assert.Equal(t, uint32(max(tt.reported, 3)), stored.SignCount)
				return
			}
			require.ErrorIs(t, insertErr, ErrFIDO2CDPCaptureCounterRange)
			assert.Empty(t, inserted, "nothing must be saved")
			require.ErrorIs(t, updateErr, ErrFIDO2CDPCaptureCounterRange)
			assert.Equal(t, uint32(3), stored.SignCount, "the stored counter must stay")
		})
	}
}

// brokenStorage fails chosen operations of a memory store.
type brokenStorage struct {
	*authenticator.MemoryStorage
	loadErr, listErr, storeErr error
	stores                     int
}

func (s *brokenStorage) Load(id []byte) (*authenticator.StoredCredential, error) {
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	return s.MemoryStorage.Load(id)
}

func (s *brokenStorage) ListAll() ([][]byte, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.MemoryStorage.ListAll()
}

func (s *brokenStorage) Store(cred *authenticator.StoredCredential) error {
	s.stores++
	if s.storeErr != nil {
		return s.storeErr
	}
	return s.MemoryStorage.Store(cred)
}

// unlistableStorage is a store that cannot list its credentials.
type unlistableStorage struct {
	authenticator.StatefulCredentialStorage
}

// TestPersistCapturedCredential_StoreFails asserts that a store that cannot be
// read or written yields the typed error, and that a record that exists but
// does not load is not overwritten.
func TestPersistCapturedCredential_StoreFails(t *testing.T) {
	broken := errors.New("broken store")
	tests := []struct {
		name       string
		storage    *brokenStorage
		unlistable bool
	}{
		{name: "record does not load", storage: &brokenStorage{loadErr: broken}},
		{name: "store does not list", storage: &brokenStorage{loadErr: broken, listErr: broken}},
		{name: "store cannot list", storage: &brokenStorage{loadErr: broken}, unlistable: true},
		{name: "record is not written", storage: &brokenStorage{storeErr: broken}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.storage.MemoryStorage = authenticator.NewMemoryStorage()
			d := testCDPDevice(tt.storage.MemoryStorage)
			pkcs8 := newTestPKCS8EC(t)
			require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "kept", pkcs8, 1)))
			d.storage = tt.storage
			if tt.unlistable {
				d.storage = unlistableStorage{tt.storage}
			}

			err := d.persistCapturedCredential(capturedCredential(t, "kept", pkcs8, 2))

			require.ErrorIs(t, err, ErrFIDO2CDPCapturePersistFailed)
			require.ErrorIs(t, err, broken)
			if tt.storage.storeErr == nil {
				assert.Zero(t, tt.storage.stores, "a record that does not load must not be overwritten")
			}
			kept, err := tt.storage.MemoryStorage.Load([]byte("kept"))
			require.NoError(t, err)
			assert.Equal(t, uint32(1), kept.SignCount)
		})
	}
}

// fakeChrome answers the DevTools requests of the CDP bridge, reports
// credential events, and records the credentials the daemon adds.
type fakeChrome struct {
	srv   *httptest.Server
	mu    sync.Mutex
	conn  *websocket.Conn
	added []cdp.Credential
}

func newFakeChrome(t *testing.T) *fakeChrome {
	t.Helper()
	c := &fakeChrome{}
	mux := http.NewServeMux()
	mux.HandleFunc("/json", func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, json.NewEncoder(w).Encode([]map[string]string{{
			"type":                 "page",
			"webSocketDebuggerUrl": "ws" + strings.TrimPrefix(c.srv.URL, "http") + "/page",
		}}))
	})
	mux.HandleFunc("/page", c.servePage)
	c.srv = httptest.NewServer(mux)
	t.Cleanup(c.srv.Close)
	return c
}

func (c *fakeChrome) servePage(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	for {
		var req struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
			Params struct {
				Credential cdp.Credential `json:"credential"`
			} `json:"params"`
		}
		if err := conn.ReadJSON(&req); err != nil {
			return
		}
		c.mu.Lock()
		c.conn = conn
		if req.Method == "WebAuthn.addCredential" {
			c.added = append(c.added, req.Params.Credential)
		}
		err := conn.WriteJSON(map[string]any{
			"id": req.ID, "result": map[string]string{"authenticatorId": "chrome-1"},
		})
		c.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// report sends a credential event to the daemon.
func (c *fakeChrome) report(t *testing.T, method string, cred cdp.Credential) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.NotNil(t, c.conn)
	require.NoError(t, c.conn.WriteJSON(map[string]any{
		"method": method,
		"params": map[string]any{"authenticatorId": "chrome-1", "credential": cred},
	}))
}

// credentials returns the credentials the daemon added so far.
func (c *fakeChrome) credentials() []cdp.Credential {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]cdp.Credential(nil), c.added...)
}

// address returns the host and port of the fake DevTools endpoint.
func (c *fakeChrome) address(t *testing.T) (string, int) {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", c.srv.Listener.Addr().String())
	require.NoError(t, err)
	return addr.IP.String(), addr.Port
}

// cdpOutsideFIPS reports whether the calling test may connect the CDP bridge
// to Chrome in this process. The WebSocket handshake mandates SHA-1, so under
// GODEBUG=fips140=only the client refuses with cdp.ErrCDPFIPSUnsupported: the
// helper asserts that, re-runs the test with fips140=off and reports false, so
// the caller returns at once.
func cdpOutsideFIPS(t *testing.T) bool {
	t.Helper()
	host, port := newFakeChrome(t).address(t)
	client, err := cdp.NewClient(host, port, discardLogger())
	if !fipstest.OutsideFIPSAfterRefusal(t, err, cdp.ErrCDPFIPSUnsupported) {
		return false
	}
	require.NoError(t, err)
	require.NoError(t, client.Close())
	return true
}

// startCDPDaemon runs a --cdp daemon over the file store in dir. The returned
// function ends it as a kill does: nothing is closed and nothing is swept.
func startCDPDaemon(t *testing.T, chrome *fakeChrome, dir string) (*fido2Device, func()) {
	t.Helper()
	storage, err := createFIDO2Storage(&FIDO2Config{StorageType: FIDO2StorageTypeFile, StoragePath: dir}, discardLogger())
	require.NoError(t, err)
	d := testCDPDevice(storage)
	d.cfg.SocketPath = filepath.Join(privateTempDir(t), "xkey-test.sock")
	d.cfg.CDPHost, d.cfg.CDPPort = chrome.address(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	return d, func() {
		cancel()
		assert.ErrorIs(t, <-done, context.Canceled)
	}
}

// TestCDPDaemon_CounterSurvivesKill registers a passkey in Chrome, signs in
// with it, ends the daemon without its shutdown sweep, and starts another one
// over the same file store: Chrome gets the counter of the last sign-in.
func TestCDPDaemon_CounterSurvivesKill(t *testing.T) {
	if !cdpOutsideFIPS(t) {
		return
	}
	isolatedBackupHome(t)
	dir := privateTempDir(t)
	id := []byte("signed-in")
	cred := cdp.Credential{
		CredentialID:         base64.StdEncoding.EncodeToString(id),
		IsResidentCredential: true,
		RpID:                 "example.com",
		PrivateKey:           xkms.SecretBytes(base64.StdEncoding.EncodeToString(newTestPKCS8EC(t))),
	}

	chrome := newFakeChrome(t)
	first, kill := startCDPDaemon(t, chrome, dir)
	require.Eventually(t, func() bool {
		chrome.mu.Lock()
		defer chrome.mu.Unlock()
		return chrome.conn != nil
	}, 10*time.Second, 10*time.Millisecond)
	chrome.report(t, "WebAuthn.credentialAdded", cred)
	cred.SignCount = 7
	chrome.report(t, "WebAuthn.credentialAsserted", cred)
	assert.Eventually(t, func() bool {
		stored, err := first.storage.Load(id)
		return err == nil && stored.SignCount == 7
	}, 10*time.Second, 10*time.Millisecond, "the sign-in must be saved when it happens")
	kill()

	chrome = newFakeChrome(t)
	_, kill = startCDPDaemon(t, chrome, dir)
	defer kill()
	require.Eventually(t, func() bool { return len(chrome.credentials()) == 1 }, 10*time.Second, 10*time.Millisecond)
	restored := chrome.credentials()[0]
	assert.Equal(t, cred.CredentialID, restored.CredentialID)
	assert.Equal(t, int64(7), restored.SignCount)
}

// lendingStorage keeps every record it is handed or hands out.
type lendingStorage struct {
	*authenticator.MemoryStorage
	storeErr error
	records  []*authenticator.StoredCredential
}

func (s *lendingStorage) Load(id []byte) (*authenticator.StoredCredential, error) {
	cred, err := s.MemoryStorage.Load(id)
	if err == nil {
		s.records = append(s.records, cred)
	}
	return cred, err
}

func (s *lendingStorage) Store(cred *authenticator.StoredCredential) error {
	s.records = append(s.records, cred)
	if s.storeErr != nil {
		return s.storeErr
	}
	return s.MemoryStorage.Store(cred)
}

// TestCDPSync_ReleasesTheKeys asserts that neither a capture nor the sync to
// Chrome leaves a protected key behind, whether the write succeeds or not.
func TestCDPSync_ReleasesTheKeys(t *testing.T) {
	for name, failure := range map[string]error{"success": nil, "failure": errors.New("broken")} {
		t.Run(name, func(t *testing.T) {
			storage := &lendingStorage{MemoryStorage: authenticator.NewMemoryStorage()}
			d := testCDPDevice(storage)
			pkcs8 := newTestPKCS8EC(t)
			require.NoError(t, d.persistCapturedCredential(capturedCredential(t, "lent", pkcs8, 1)))

			storage.storeErr = failure
			require.ErrorIs(t, d.persistCapturedCredential(capturedCredential(t, "lent", pkcs8, 2)), failure)
			require.ErrorIs(t, d.persistCapturedCredential(capturedCredential(t, "new", pkcs8, 2)), failure)

			bridge := &recordingBridge{err: failure}
			d.syncCredentialsToCDPVia(t.Context(), bridge)

			require.NotEmpty(t, storage.records)
			for _, record := range storage.records {
				assert.False(t, record.HasPrivateKey(), "the key of a record must be released")
			}
			require.NotEmpty(t, bridge.lent)
			for i := range bridge.lent {
				_, err := bridge.lent[i].PrivateKey()
				assert.ErrorIs(t, err, cdp.ErrProtectedMemory, "the key sent to Chrome must be released")
			}
			loaded, err := storage.MemoryStorage.Load([]byte("lent"))
			require.NoError(t, err)
			assert.Equal(t, pkcs8, loaded.PrivateKeyBytes(), "the store keeps its own copy")
		})
	}
}

// TestDeriveCOSEFromPKCS8_ES256 asserts COSE derivation for a P-256 key.
func TestDeriveCOSEFromPKCS8_ES256(t *testing.T) {
	alg, cose, err := deriveCOSEFromPKCS8(newTestPKCS8EC(t))
	require.NoError(t, err)
	assert.Equal(t, keybackend.COSEAlgES256, alg)
	assert.NotEmpty(t, cose)
}

// TestDeriveCOSEFromPKCS8_Invalid asserts a parse error for garbage input.
func TestDeriveCOSEFromPKCS8_Invalid(t *testing.T) {
	_, _, err := deriveCOSEFromPKCS8([]byte("garbage"))
	require.ErrorIs(t, err, ErrFIDO2CDPCaptureKeyParseFailed)
}

// --- DURABILITY: startup sync sources the captured key from storage ---

// TestSyncCredentialsToCDP_UsesStoredKey asserts that a credential persisted
// with an inline PrivateKey (the CDP-capture case) is included in the startup
// re-sync to Chrome WITHOUT requiring the key backend to export it. This proves
// round-trip: a credential captured in session 1 is re-synced in session 2.
func TestSyncCredentialsToCDP_UsesStoredKey(t *testing.T) {
	storage := authenticator.NewMemoryStorage()

	pkcs8 := newTestPKCS8EC(t)
	credID := []byte("captured-cred")
	storedCred := &authenticator.StoredCredential{
		CredentialID: credID,
		RPID:         "example.com",
		Algorithm:    keybackend.COSEAlgES256,
		Discoverable: true,
	}
	require.NoError(t, storedCred.SetPrivateKey(append([]byte(nil), pkcs8...)))
	require.NoError(t, storage.Store(storedCred))

	rec := &recordingBridge{}
	d := &fido2Device{
		cfg:    &FIDO2Config{CDPEnabled: true},
		logger: slog.Default(),
		// No keyBackend: forces the sync to use the stored inline key. The
		// stored-key branch must be taken for the credential to be synced.
		storage: storage,
	}

	d.syncCredentialsToCDPVia(context.Background(), rec)

	require.Len(t, rec.creds, 1)
	assert.Equal(t, base64.StdEncoding.EncodeToString(credID), rec.creds[0].CredentialID)
	assert.Equal(t, base64.StdEncoding.EncodeToString(pkcs8), privateKeyText(&rec.creds[0]))
	assert.Equal(t, "example.com", rec.creds[0].RpID)
}

// TestPersistCapturedCredential_StandardBase64WithSlash is the regression test
// for the CDP base64 bug: a credentialAdded event whose binary fields are
// standard base64 (containing '/' and '+', with padding) must decode and
// persist. The credentialId is the real one observed live from Chrome's CDP
// virtual authenticator, which contains a '/' at byte 4.
func TestPersistCapturedCredential_StandardBase64WithSlash(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		storage: storage,
	}

	// Real credentialId from a live CDP registration; std base64, has a '/'.
	const realCredID = "T4Gj/BomswwcvyYxNjfPwegYkwc8qWQoFAnulkkI1HE="
	credIDRaw, err := base64.StdEncoding.DecodeString(realCredID)
	require.NoError(t, err)
	require.Contains(t, realCredID, "/", "fixture must exercise the std-base64 '/' byte")

	pkcs8 := newTestPKCS8EC(t)
	// A user handle that also contains both '+' and '/' once encoded.
	userRaw := []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB}
	userEnc := base64.StdEncoding.EncodeToString(userRaw)
	require.True(t, hasStdBase64Special(userEnc), "user handle fixture must contain '+' or '/'")

	captured := cdp.StoredCredential{
		CredentialID:         realCredID,
		IsResidentCredential: true,
		RpID:                 "localhost",
		UserHandle:           userEnc,
		SignCount:            0,
	}
	require.NoError(t, captured.SetPrivateKey([]byte(base64.StdEncoding.EncodeToString(pkcs8))))

	require.NoError(t, d.persistCapturedCredential(captured),
		"standard base64 credentialId containing '/' must decode and persist")

	loaded, err := storage.Load(credIDRaw)
	require.NoError(t, err)
	assert.Equal(t, credIDRaw, loaded.CredentialID)
	assert.Equal(t, "localhost", loaded.RPID)
	assert.Equal(t, userRaw, loaded.UserID)
	assert.Equal(t, pkcs8, loaded.PrivateKeyBytes(), "PKCS#8 key must be persisted verbatim")
	assert.Equal(t, keybackend.COSEAlgES256, loaded.Algorithm)
}

// hasStdBase64Special reports whether s contains a character unique to the
// standard base64 alphabet ('+' or '/'), proving the fixture would break a
// base64url decoder.
func hasStdBase64Special(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '+' || s[i] == '/' {
			return true
		}
	}
	return false
}

// TestCDPCredential_StdBase64RoundTrip proves end-to-end durability: a
// credential captured from CDP (standard base64 in) is persisted, and the
// startup re-sync emits the SAME bytes re-encoded as standard base64 that
// Chrome's WebAuthn.addCredential expects.
func TestCDPCredential_StdBase64RoundTrip(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := &fido2Device{
		cfg:     &FIDO2Config{CDPEnabled: true},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		storage: storage,
	}

	const realCredID = "T4Gj/BomswwcvyYxNjfPwegYkwc8qWQoFAnulkkI1HE="
	credIDRaw, err := base64.StdEncoding.DecodeString(realCredID)
	require.NoError(t, err)

	pkcs8 := newTestPKCS8EC(t)
	pkEnc := base64.StdEncoding.EncodeToString(pkcs8)

	// Inbound: capture exactly what CDP delivers (standard base64).
	inbound := cdp.StoredCredential{
		CredentialID:         realCredID,
		IsResidentCredential: true,
		RpID:                 "localhost",
	}
	require.NoError(t, inbound.SetPrivateKey([]byte(pkEnc)))
	require.NoError(t, d.persistCapturedCredential(inbound))

	// Outbound: re-sync to a (recording) Chrome virtual authenticator.
	rec := &recordingBridge{}
	d.syncCredentialsToCDPVia(context.Background(), rec)

	require.Len(t, rec.creds, 1)
	// The re-emitted fields must be standard base64 and byte-identical to the
	// values Chrome originally sent, so addCredential restores the credential.
	assert.Equal(t, realCredID, rec.creds[0].CredentialID,
		"sync-out credentialId must match the std-base64 CDP sent")
	assert.Equal(t, pkEnc, privateKeyText(&rec.creds[0]),
		"sync-out privateKey must be std-base64 of the verbatim PKCS#8")

	// And decoding the re-emitted value yields the original raw bytes.
	gotID, err := base64.StdEncoding.DecodeString(rec.creds[0].CredentialID)
	require.NoError(t, err)
	assert.Equal(t, credIDRaw, gotID)
}

// --- DETERMINISM: UHID suppressed in CDP mode ---

// TestRun_CDPMode_SkipsUHID asserts that in --cdp mode Run never opens a UHID
// device. The context is cancelled immediately; cdpLoop returns and uhidDevice
// remains nil (no virtual USB authenticator was created).
func TestRun_CDPMode_SkipsUHID(t *testing.T) {
	storage := authenticator.NewMemoryStorage()
	d := testCDPDevice(storage)
	// Point the IPC socket at a temp dir so the test never touches the host's
	// default socket path; CDP host/port point at a closed port so NewClient
	// fails fast and Run falls through to cdpLoop.
	d.cfg.SocketPath = privateTempDir(t) + "/xkey-test.sock"
	d.cfg.CDPHost = "127.0.0.1"
	d.cfg.CDPPort = 1 // unused/closed port: NewClient fails, logged, continues

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := d.Run(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, d.uhidDevice, "UHID device must not be created in CDP mode")
}

// TestCDPLoop_ReturnsOnCancel asserts the CDP loop exits with the context error.
func TestCDPLoop_ReturnsOnCancel(t *testing.T) {
	d := testCDPDevice(authenticator.NewMemoryStorage())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := d.cdpLoop(ctx)
	assert.True(t, errors.Is(err, context.Canceled))
}
