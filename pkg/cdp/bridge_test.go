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

package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newBridgeWithTestServer creates a Bridge backed by a test WebSocket server.
// The handler receives each CDP request and returns a raw JSON response.
func newBridgeWithTestServer(t *testing.T, handler func(msg []byte) []byte) (*Bridge, func()) {
	t.Helper()

	srv := newTestWSServer(t, handler)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client := connectTestClient(t, wsURL)

	bridge := NewBridge(client, testLogger())

	cleanup := func() {
		client.Close()
		srv.Close()
	}

	return bridge, cleanup
}

// successHandler returns a handler that responds with empty success for all
// requests, except addVirtualAuthenticator which returns a fixed authenticator ID.
func successHandler() func(msg []byte) []byte {
	return func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}

		if req.Method == "WebAuthn.addVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"result":{"authenticatorId":"test-auth-001"}}`, req.ID))
		}
		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}
}

// --- NewBridge tests ---

func TestNewBridge(t *testing.T) {
	bridge := NewBridge(nil, testLogger())
	require.NotNil(t, bridge)
	assert.False(t, bridge.started.Load())
	assert.Empty(t, bridge.AuthenticatorID())
}

func TestNewBridge_NilClientPreventsStart(t *testing.T) {
	bridge := NewBridge(nil, testLogger())
	err := bridge.Start(context.Background())
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBridgeNilClient))
}

// --- Start tests ---

func TestBridge_Start(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	err := bridge.Start(context.Background())
	require.NoError(t, err)

	assert.True(t, bridge.started.Load())
	assert.Equal(t, "test-auth-001", bridge.AuthenticatorID())
}

func TestBridge_Start_AlreadyStarted(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	err := bridge.Start(context.Background())
	require.NoError(t, err)

	err = bridge.Start(context.Background())
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBridgeAlreadyStarted))
}

func TestBridge_Start_EnableFails(t *testing.T) {
	handler := func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}
		if req.Method == "WebAuthn.enable" {
			return []byte(fmt.Sprintf(`{"id":%d,"error":{"code":-32000,"message":"enable failed"}}`, req.ID))
		}
		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}

	bridge, cleanup := newBridgeWithTestServer(t, handler)
	defer cleanup()

	err := bridge.Start(context.Background())
	require.Error(t, err)
	assert.False(t, bridge.started.Load())
}

func TestBridge_Start_AddAuthenticatorFails(t *testing.T) {
	callCount := 0
	handler := func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}
		if req.Method == "WebAuthn.addVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"error":{"code":-32000,"message":"add failed"}}`, req.ID))
		}
		if req.Method == "WebAuthn.disable" {
			callCount++
		}
		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}

	bridge, cleanup := newBridgeWithTestServer(t, handler)
	defer cleanup()

	err := bridge.Start(context.Background())
	require.Error(t, err)
	assert.False(t, bridge.started.Load())
	assert.Empty(t, bridge.AuthenticatorID())
}

// --- SyncCredentials tests ---

func TestBridge_SyncCredentials(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))

	creds := []StoredCredential{
		withPrivateKey(StoredCredential{
			CredentialID:         "Y3JlZC0x",
			IsResidentCredential: true,
			RpID:                 "example.com",
			UserHandle:           "dXNlci0x",
			SignCount:            0,
		}, "cHJpdmF0ZS1rZXk"),
		withPrivateKey(StoredCredential{
			CredentialID:         "Y3JlZC0y",
			IsResidentCredential: true,
			RpID:                 "example.com",
			UserHandle:           "dXNlci0y",
			SignCount:            5,
		}, "cHJpdmF0ZS1rZXky"),
	}

	err := bridge.SyncCredentials(context.Background(), creds)
	assert.NoError(t, err)
}

func TestBridge_SyncCredentials_NotStarted(t *testing.T) {
	bridge := NewBridge(nil, testLogger())

	err := bridge.SyncCredentials(context.Background(), []StoredCredential{
		withPrivateKey(StoredCredential{CredentialID: "x", RpID: "y"}, "z"),
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrBridgeNotStarted))
}

func TestBridge_SyncCredentials_Empty(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))

	err := bridge.SyncCredentials(context.Background(), nil)
	assert.NoError(t, err)
}

func TestBridge_SyncCredentials_PartialFailure(t *testing.T) {
	callIdx := 0
	handler := func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}

		if req.Method == "WebAuthn.addVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"result":{"authenticatorId":"test-auth-001"}}`, req.ID))
		}

		if req.Method == "WebAuthn.addCredential" {
			callIdx++
			if callIdx == 2 {
				return []byte(fmt.Sprintf(`{"id":%d,"error":{"code":-32000,"message":"bad key"}}`, req.ID))
			}
		}

		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}

	bridge, cleanup := newBridgeWithTestServer(t, handler)
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))

	creds := []StoredCredential{
		withPrivateKey(StoredCredential{CredentialID: "ok-1", RpID: "a.com"}, "k1"),
		withPrivateKey(StoredCredential{CredentialID: "fail-2", RpID: "b.com"}, "k2"),
		withPrivateKey(StoredCredential{CredentialID: "ok-3", RpID: "c.com"}, "k3"),
	}

	err := bridge.SyncCredentials(context.Background(), creds)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrCDPCredentialFailed))
	assert.Contains(t, err.Error(), "1 of 3")

	// The original protocol-level cause must still be reachable through both
	// wrapping layers (SentinelCauseError -> WrappedError -> the per-credential
	// SentinelCauseError -> DetailError), so an operator can tell a protocol
	// refusal apart from a transport or encoding failure.
	assert.True(t, errors.Is(err, ErrCDPProtocolError),
		"the per-credential protocol error must survive SyncCredentials' wrapping")
}

// --- Close tests ---

func TestBridge_Close(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))
	assert.True(t, bridge.started.Load())

	err := bridge.Close()
	assert.NoError(t, err)
	assert.False(t, bridge.started.Load())
	assert.Empty(t, bridge.AuthenticatorID())
}

func TestBridge_Close_NotStarted(t *testing.T) {
	bridge := NewBridge(nil, testLogger())
	err := bridge.Close()
	assert.NoError(t, err, "closing an un-started bridge should be a no-op")
}

func TestBridge_Close_RemoveFails(t *testing.T) {
	handler := func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}

		if req.Method == "WebAuthn.addVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"result":{"authenticatorId":"test-auth-001"}}`, req.ID))
		}

		if req.Method == "WebAuthn.removeVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"error":{"code":-32000,"message":"remove failed"}}`, req.ID))
		}

		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}

	bridge, cleanup := newBridgeWithTestServer(t, handler)
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))

	err := bridge.Close()
	require.Error(t, err)
	// Should still be marked as stopped despite the error.
	assert.False(t, bridge.started.Load())
}

func TestBridge_Close_DisableFails(t *testing.T) {
	handler := func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}

		if req.Method == "WebAuthn.addVirtualAuthenticator" {
			return []byte(fmt.Sprintf(`{"id":%d,"result":{"authenticatorId":"test-auth-001"}}`, req.ID))
		}

		if req.Method == "WebAuthn.disable" {
			return []byte(fmt.Sprintf(`{"id":%d,"error":{"code":-32000,"message":"disable failed"}}`, req.ID))
		}

		return []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, req.ID))
	}

	bridge, cleanup := newBridgeWithTestServer(t, handler)
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))

	err := bridge.Close()
	require.Error(t, err)
	// firstErr should come from Disable since Remove succeeds.
	assert.True(t, errors.Is(err, ErrCDPDisableFailed))
	assert.False(t, bridge.started.Load())
}

// answerOnlyStart answers the two calls of Bridge.Start and nothing else, and
// reports the method of every call it leaves unanswered.
func answerOnlyStart(unanswered chan<- string) func(msg []byte) []byte {
	answer := successHandler()
	return func(msg []byte) []byte {
		var req cdpRequest
		if err := json.Unmarshal(msg, &req); err != nil {
			return nil
		}
		if req.Method == "WebAuthn.enable" || req.Method == "WebAuthn.addVirtualAuthenticator" {
			return answer(msg)
		}
		unanswered <- req.Method
		return nil
	}
}

// TestBridge_SilentServerTimesOut pins that a Chrome that never answers does
// not block the bridge: neither the start, nor a sync of many credentials, nor
// the teardown.
func TestBridge_SilentServerTimesOut(t *testing.T) {
	const limit = 50 * time.Millisecond

	t.Run("start", func(t *testing.T) {
		bridge, cleanup := newBridgeWithTestServer(t, func([]byte) []byte { return nil })
		defer cleanup()
		bridge.client.timeout = limit

		start := time.Now()
		err := bridge.Start(context.Background())

		require.ErrorIs(t, err, ErrCDPRequestTimeout)
		assert.Less(t, time.Since(start), callTimeout/2)
	})

	t.Run("sync and close", func(t *testing.T) {
		unanswered := make(chan string, 100)
		bridge, cleanup := newBridgeWithTestServer(t, answerOnlyStart(unanswered))
		defer cleanup()
		require.NoError(t, bridge.Start(context.Background()))
		bridge.client.timeout = limit

		start := time.Now()
		err := bridge.SyncCredentials(context.Background(), make([]StoredCredential, 20))
		require.ErrorIs(t, err, ErrCDPRequestTimeout)
		assert.Contains(t, err.Error(), "20 of 20 credentials failed")
		assert.Len(t, unanswered, 1, "the sync stops at the first call without an answer")

		require.ErrorIs(t, bridge.Close(), ErrCDPRequestTimeout)
		assert.False(t, bridge.started.Load())
		assert.Less(t, time.Since(start), callTimeout/2)
	})
}

// TestBridge_CloseEndsCallUnderWay pins that Close ends a call that waits for
// its answer in another goroutine, long before the call's own limit.
func TestBridge_CloseEndsCallUnderWay(t *testing.T) {
	unanswered := make(chan string, 100)
	silent := answerOnlyStart(unanswered)
	answer := successHandler()
	bridge, cleanup := newBridgeWithTestServer(t, func(msg []byte) []byte {
		if strings.Contains(string(msg), "WebAuthn.addCredential") {
			return silent(msg)
		}
		return answer(msg)
	})
	defer cleanup()
	require.NoError(t, bridge.Start(context.Background()))

	result := make(chan error, 1)
	go func() { result <- bridge.SyncCredentials(context.Background(), make([]StoredCredential, 1)) }()
	require.Equal(t, "WebAuthn.addCredential", <-unanswered)

	start := time.Now()
	require.NoError(t, bridge.Close())
	require.ErrorIs(t, <-result, context.Canceled)
	assert.Less(t, time.Since(start), callTimeout/2)

	require.NoError(t, bridge.Start(context.Background()), "a closed bridge can be started again")
	require.NoError(t, bridge.Close())
}

// closeWithin closes the bridge and returns its error. It fails the test when
// Close has not returned after the given time.
func closeWithin(t *testing.T, bridge *Bridge, within time.Duration) error {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- bridge.Close() }()
	select {
	case err := <-closed:
		return err
	case <-time.After(within):
		require.FailNow(t, "Close did not return", "after %s", within)
		return nil
	}
}

// receiveWithin returns the next value of ch, and fails the test when none
// comes in time.
func receiveWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-bridgeTestTimeout():
		require.FailNow(t, "timed out", "waiting for %s", what)
		panic("unreachable")
	}
}

// TestBridge_CloseEndsBlockedWrite has a peer that stops reading, so that the
// write of a large credential blocks. Close ends that write instead of waiting
// for the deadline of its call.
func TestBridge_CloseEndsBlockedWrite(t *testing.T) {
	stopped := make(chan struct{}, 1)
	release := make(chan struct{})
	answer := successHandler()
	ps := newPushableServer(t, func(msg []byte) []byte {
		if strings.Contains(string(msg), "WebAuthn.addCredential") {
			stopped <- struct{}{}
			<-release
			return nil
		}
		return answer(msg)
	})
	defer ps.close()
	client := ps.client(t)
	defer client.Close()
	defer close(release)
	bridge := NewBridge(client, testLogger())
	require.NoError(t, bridge.Start(context.Background()))

	// Fixed, small socket buffers, whatever the limits of the host are.
	ps.mu.Lock()
	peer, isTCP := ps.conn.NetConn().(*net.TCPConn)
	ps.mu.Unlock()
	require.True(t, isTCP)
	require.NoError(t, peer.SetReadBuffer(64<<10))
	own, isTCP := client.conn.NetConn().(*net.TCPConn)
	require.True(t, isTCP)
	require.NoError(t, own.SetWriteBuffer(64<<10))

	// The server reads nothing more once it has the first credential.
	first := make(chan error, 1)
	go func() { first <- bridge.SyncCredentials(context.Background(), make([]StoredCredential, 1)) }()
	receiveWithin(t, stopped, "the first credential")

	// More than the socket buffers of both ends can hold.
	large := []StoredCredential{{UserHandle: strings.Repeat("A", 4<<20)}}
	second := make(chan error, 1)
	go func() { second <- bridge.SyncCredentials(context.Background(), large) }()
	require.Eventually(t, func() bool {
		return len(client.writeTurn) == 1
	}, 3*callTimeout, time.Millisecond, "the large credential is being written")

	require.Error(t, closeWithin(t, bridge, callTimeout/2), "the connection is unusable")
	require.ErrorIs(t, receiveWithin(t, first, "the first sync"), context.Canceled)
	require.ErrorIs(t, receiveWithin(t, second, "the second sync"), context.Canceled)
	assert.False(t, bridge.started.Load())
}

// TestBridge_CloseLimitsTheWaitForAnOperation has a sink that does not return
// during CaptureAll, an operation that Close cannot end.
func TestBridge_CloseLimitsTheWaitForAnOperation(t *testing.T) {
	answer := successHandler()
	bridge, cleanup := newBridgeWithTestServer(t, func(msg []byte) []byte {
		if strings.Contains(string(msg), "WebAuthn.getCredentials") {
			return oneCredentialAnswer(msg)
		}
		return answer(msg)
	})
	defer cleanup()
	saving := make(chan struct{}, 1)
	release := make(chan struct{})
	bridge.SetCredentialSink(func(StoredCredential) error {
		saving <- struct{}{}
		<-release
		return nil
	})
	bridge.client.timeout = 500 * time.Millisecond
	require.NoError(t, bridge.Start(context.Background()))

	captured := make(chan error, 1)
	go func() { captured <- bridge.CaptureAll(context.Background()) }()
	receiveWithin(t, saving, "the sink")

	err := closeWithin(t, bridge, callTimeout/2)
	close(release)
	require.ErrorIs(t, err, ErrCDPRequestTimeout)
	require.NoError(t, receiveWithin(t, captured, "the capture"))
	receiveWithin(t, bridge.client.done, "the end of the connection")

	require.NoError(t, closeWithin(t, bridge, callTimeout/2), "the bridge is closed once the operation is over")
	assert.False(t, bridge.started.Load())
}

// oneCredentialAnswer answers WebAuthn.getCredentials with one credential.
func oneCredentialAnswer(msg []byte) []byte {
	var req cdpRequest
	if err := json.Unmarshal(msg, &req); err != nil {
		return nil
	}
	return fmt.Appendf(nil, `{"id":%d,"result":{"credentials":[{"credentialId":"Y3JlZA==","rpId":"example.com","privateKey":"cGtjczgta2V5"}]}}`, req.ID)
}

// --- AuthenticatorID tests ---

func TestBridge_AuthenticatorID_BeforeStart(t *testing.T) {
	bridge := NewBridge(nil, testLogger())
	assert.Empty(t, bridge.AuthenticatorID())
}

func TestBridge_AuthenticatorID_AfterStart(t *testing.T) {
	bridge, cleanup := newBridgeWithTestServer(t, successHandler())
	defer cleanup()

	require.NoError(t, bridge.Start(context.Background()))
	assert.Equal(t, "test-auth-001", bridge.AuthenticatorID())
}

// TestBridge_AuthenticatorID_DuringClose reads the ID while an operation keeps
// Close waiting until its time is up, and until the bridge counts as closed.
// The race detector watches the reads.
func TestBridge_AuthenticatorID_DuringClose(t *testing.T) {
	answer := successHandler()
	bridge, cleanup := newBridgeWithTestServer(t, func(msg []byte) []byte {
		if strings.Contains(string(msg), "WebAuthn.getCredentials") {
			return oneCredentialAnswer(msg)
		}
		return answer(msg)
	})
	defer cleanup()
	saving := make(chan struct{}, 1)
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	defer release()
	bridge.SetCredentialSink(func(StoredCredential) error {
		saving <- struct{}{}
		<-held
		return nil
	})
	bridge.client.timeout = 500 * time.Millisecond
	require.NoError(t, bridge.Start(context.Background()))

	captured := make(chan error, 1)
	go func() { captured <- bridge.CaptureAll(context.Background()) }()
	receiveWithin(t, saving, "the sink")

	require.ErrorIs(t, closeWithin(t, bridge, callTimeout/2), ErrCDPRequestTimeout)
	read := make(chan string, 1)
	go func() { read <- bridge.AuthenticatorID() }()
	assert.Equal(t, "test-auth-001", receiveWithin(t, read, "the ID behind a running operation"))

	release()
	require.Eventually(t, func() bool { return bridge.AuthenticatorID() == "" },
		callTimeout/2, time.Millisecond, "the bridge is closed once the operation is over")
	require.NoError(t, receiveWithin(t, captured, "the capture"))
}

// --- StoredCredential tests ---

func TestStoredCredential_Marshal(t *testing.T) {
	sc := withPrivateKey(StoredCredential{
		CredentialID:         "cred-1",
		IsResidentCredential: true,
		RpID:                 "example.com",
		UserHandle:           "user-handle",
		SignCount:            7,
	}, "private-key-data")

	data, err := json.Marshal(sc)
	require.NoError(t, err)

	var decoded StoredCredential
	require.NoError(t, json.Unmarshal(data, &decoded))
	assert.Equal(t, sc.CredentialID, decoded.CredentialID)
	assert.Equal(t, sc.IsResidentCredential, decoded.IsResidentCredential)
	assert.Equal(t, sc.RpID, decoded.RpID)
	assert.Equal(t, sc.UserHandle, decoded.UserHandle)
	assert.Equal(t, sc.SignCount, decoded.SignCount)
	assert.Equal(t, privateKeyText(&sc), privateKeyText(&decoded))
}

func TestStoredCredential_ZeroValue(t *testing.T) {
	var sc StoredCredential
	assert.Empty(t, sc.CredentialID)
	assert.Empty(t, sc.RpID)
	assert.False(t, sc.IsResidentCredential)
	assert.Equal(t, int64(0), sc.SignCount)
}
