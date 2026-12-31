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
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/cdp"
	"github.com/gorilla/websocket"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFIDO2DeviceClose_EndsTheCDPConnection closes a device whose CDP bridge
// started. The read loop of the client reports its end in the log, and Close
// returns after that.
func TestFIDO2DeviceClose_EndsTheCDPConnection(t *testing.T) {
	isolatedBackupHome(t)
	chrome := newFakeChrome(t)
	addr, err := net.ResolveTCPAddr("tcp", chrome.srv.Listener.Addr().String())
	require.NoError(t, err)

	var logs lockedBuffer
	d := testCDPDevice(authenticator.NewMemoryStorage())
	d.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d.cfg.SocketPath = filepath.Join(privateTempDir(t), "xkey-test.sock")
	d.cfg.CDPHost, d.cfg.CDPPort = addr.IP.String(), addr.Port

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.initSupplementarySubsystems(ctx)
	require.NotNil(t, d.cdpBridge, "the bridge must have started")
	require.NotContains(t, logs.String(), "CDP read loop exiting")

	require.NoError(t, d.Close())
	assert.Contains(t, logs.String(), "CDP read loop exiting")
	assert.Nil(t, d.cdpBridge)

	require.NoError(t, d.Close(), "a second Close has nothing left to close")
}

// heldStorage is a memory store whose Store waits until release is closed. It
// records the calls that matter for the order in which a daemon closes.
type heldStorage struct {
	authenticator.StatefulCredentialStorage
	authenticator.ListableStorage
	saving  chan struct{}
	release chan struct{}

	mu    sync.Mutex
	calls []string
}

func newHeldStorage() *heldStorage {
	memory := authenticator.NewMemoryStorage()
	return &heldStorage{
		StatefulCredentialStorage: memory,
		ListableStorage:           memory,
		saving:                    make(chan struct{}, 1),
		release:                   make(chan struct{}),
	}
}

func (s *heldStorage) record(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

func (s *heldStorage) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func (s *heldStorage) Load(id []byte) (*authenticator.StoredCredential, error) {
	s.record("load")
	return s.StatefulCredentialStorage.Load(id)
}

func (s *heldStorage) Store(cred *authenticator.StoredCredential) error {
	s.record("save begins")
	s.saving <- struct{}{}
	<-s.release
	defer s.record("save ends")
	return s.StatefulCredentialStorage.Store(cred)
}

// SaveState is what the authenticator calls when it closes.
func (s *heldStorage) SaveState(state *authenticator.AuthenticatorState) error {
	s.record("state saved")
	return s.StatefulCredentialStorage.SaveState(state)
}

// newSweptChrome is a Chrome that reports cred only when it is asked for its
// credentials, as the sweep at the end does.
func newSweptChrome(t *testing.T, cred cdp.Credential) *net.TCPAddr {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/json", func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, json.NewEncoder(w).Encode([]map[string]string{{
			"type":                 "page",
			"webSocketDebuggerUrl": "ws" + strings.TrimPrefix(srv.URL, "http") + "/page",
		}}))
	})
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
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
			}
			if err := conn.ReadJSON(&req); err != nil {
				return
			}
			result := map[string]any{"authenticatorId": "chrome-1"}
			if req.Method == "WebAuthn.getCredentials" {
				result = map[string]any{"credentials": []cdp.Credential{cred}}
			}
			if err := conn.WriteJSON(map[string]any{"id": req.ID, "result": result}); err != nil {
				return
			}
		}
	})
	addr, err := net.ResolveTCPAddr("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	return addr
}

// TestFIDO2DeviceClose_WaitsForTheCredentialBeingSaved has a save that takes
// longer than the bridge waits for it. The authenticator and the store lock
// close only after that save, and a later capture does not reach the store.
func TestFIDO2DeviceClose_WaitsForTheCredentialBeingSaved(t *testing.T) {
	t.Parallel() // The limit of the bridge is ten seconds.
	pkcs8 := newTestPKCS8EC(t)
	addr := newSweptChrome(t, cdp.Credential{
		CredentialID:         base64.StdEncoding.EncodeToString([]byte("swept")),
		IsResidentCredential: true,
		RpID:                 "example.com",
		PrivateKey:           xkms.SecretBytes(base64.StdEncoding.EncodeToString(pkcs8)),
	})

	storage := newHeldStorage()
	release := sync.OnceFunc(func() { close(storage.release) })
	defer release()
	auth, err := authenticator.NewAuthenticator(&authenticator.Config{
		Storage: storage, UserPresenceHandler: authenticator.NewAutoGrantHandler(),
	})
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "store")
	lock, err := lockFIDO2Store(dir)
	require.NoError(t, err)

	var logs lockedBuffer
	d := testCDPDevice(storage)
	d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	d.auth, d.storeLock = auth, lock
	d.cdpClient, err = cdp.NewClient(addr.IP.String(), addr.Port, d.logger)
	require.NoError(t, err)
	d.cdpBridge = cdp.NewBridge(d.cdpClient, d.logger)
	d.cdpBridge.SetCredentialSink(d.persistCapturedCredential)
	require.NoError(t, d.cdpBridge.Start(context.Background()))

	closed := make(chan error, 1)
	go func() { closed <- d.Close() }()
	require.Eventually(t, func() bool {
		return len(closed) > 0 || strings.Contains(logs.String(), "waiting for the captured credential")
	}, time.Minute, time.Millisecond, "Close reaches the save")
	require.Len(t, storage.saving, 1, "the sweep saves the credential")
	require.Contains(t, logs.String(), "still being saved", "the bridge gave up on the save")
	assert.Equal(t, []string{"load", "save begins"}, storage.recorded(), "the authenticator is open")
	_, err = lockFIDO2Store(dir)
	assert.ErrorIs(t, err, ErrFIDO2StoreInUse, "the daemon keeps its store")
	require.Empty(t, closed, "Close waits for the save")

	release()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		require.FailNow(t, "Close did not return after the save")
	}
	atEnd := []string{"load", "save begins", "save ends", "state saved"}
	assert.Equal(t, atEnd, storage.recorded())
	lock, err = lockFIDO2Store(dir)
	require.NoError(t, err, "the store is free")
	require.NoError(t, lock.release())

	err = d.persistCapturedCredential(capturedCredential(t, "late", pkcs8, 1))
	require.ErrorIs(t, err, ErrFIDO2CDPCaptureClosed)
	assert.Equal(t, atEnd, storage.recorded(), "a late capture does not touch the store")
}

// awaitLockWait returns once a goroutine whose stack has caller waits for a
// mutex.
func awaitLockWait(t *testing.T, caller string) {
	t.Helper()
	require.Eventually(t, func() bool {
		stacks := make([]byte, 1<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		for _, stack := range strings.Split(string(stacks), "\n\n") {
			state, frames, _ := strings.Cut(stack, "\n")
			if strings.Contains(state, "[sync.Mutex.Lock") && strings.Contains(frames, caller) {
				return true
			}
		}
		return false
	}, time.Minute, time.Millisecond, "%s waits for the lock", caller)
}

// TestFIDO2DeviceClose_RefusesTheQueuedCapture closes a device while one
// capture is being saved and a second one waits behind it. Close waits for the
// first only: the second does not reach the store.
func TestFIDO2DeviceClose_RefusesTheQueuedCapture(t *testing.T) {
	pkcs8 := newTestPKCS8EC(t)
	storage := newHeldStorage()
	release := sync.OnceFunc(func() { close(storage.release) })
	defer release()
	d := testCDPDevice(storage)

	capture := func(id string) <-chan error {
		cred := capturedCredential(t, id, pkcs8, 1)
		done := make(chan error, 1)
		go func() { done <- d.persistCapturedCredential(cred) }()
		return done
	}
	result := func(done <-chan error, what string) error {
		select {
		case err := <-done:
			return err
		case <-time.After(time.Minute):
			require.FailNow(t, what+" did not return after the save")
			return nil
		}
	}

	first := capture("first")
	select {
	case <-storage.saving:
	case <-time.After(time.Minute):
		require.FailNow(t, "the first capture did not reach the store")
	}
	second := capture("second")
	awaitLockWait(t, "persistCapturedCredential")
	closed := make(chan error, 1)
	go func() { closed <- d.Close() }()
	awaitLockWait(t, "endCaptures")

	release()
	require.NoError(t, result(first, "the first capture"))
	assert.ErrorIs(t, result(second, "the second capture"), ErrFIDO2CDPCaptureClosed)
	require.NoError(t, result(closed, "Close"))
	assert.Equal(t, []string{"load", "save begins", "save ends"}, storage.recorded(),
		"only the first capture touches the store")

	saved, err := storage.StatefulCredentialStorage.Load([]byte("first"))
	require.NoError(t, err)
	require.NotNil(t, saved)
	assert.Equal(t, "example.com", saved.RPID)
}
