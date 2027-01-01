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

package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// --- Dispatch map tests ---

func TestBridge_DispatchMap_ContainsOATHMethods(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	oathMethods := []string{
		pairingproto.MethodRemoteOATHAdd,
		pairingproto.MethodRemoteOATHGenerate,
	}

	for _, method := range oathMethods {
		_, ok := b.handlers[method]
		assert.True(t, ok, "handler not registered for OATH method %s", method)
	}
}

func TestBridge_DispatchMap_TotalHandlerCount_WithOATH(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	// 16 original + 3 sharing + 3 backup + 2 OATH + 3 PIV + 5 sync
	// + 1 enrollment-certificate store = 33 total handlers.
	assert.Len(t, b.handlers, 33)
}

// --- handleOATHAdd tests ---

// TestBridge_HandleOATHAdd_NotConfigured verifies that without an OATH store
// wired into the Bridge, remote.oathAdd reports the feature as unavailable
// rather than fabricating success.
func TestBridge_HandleOATHAdd_NotConfigured(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:      "GitHub",
			Issuer:    "GitHub",
			Secret:    mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
			Type:      "totp",
			Algorithm: "SHA256",
			Digits:    6,
			Period:    30,
		},
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeFeatureUnavailable)
}

// TestBridge_HandleOATHAdd_Success verifies the real round trip through the
// dispatch path: a credential added via remote.oathAdd is stored in the
// configured oath.Store and can be retrieved back out of it.
func TestBridge_HandleOATHAdd_Success(t *testing.T) {
	store := oath.NewMemoryStore()
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger(), OATHStore: store})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:        "GitHub",
			Issuer:      "GitHub",
			AccountName: "alice@example.com",
			Secret:      mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
			Type:        "totp",
			Algorithm:   "SHA256",
			Digits:      6,
			Period:      30,
		},
	})
	resp := b.HandleRequest(context.Background(), req)

	result := decodeResult[pairingproto.RemoteOATHAddResult](t, resp)
	assert.True(t, result.Success)
	assert.NotEmpty(t, result.CredentialID)
	assert.Equal(t, "credential stored", result.Message)

	stored, err := store.Get(result.CredentialID)
	require.NoError(t, err)
	assert.Equal(t, "GitHub", stored.Name)
	assert.Equal(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", secretText(stored))
}

// TestBridge_HandleOATHAdd_Duplicate verifies that adding the same credential
// twice through dispatch reports a key-exists error rather than silently
// overwriting it.
func TestBridge_HandleOATHAdd_Duplicate(t *testing.T) {
	store := oath.NewMemoryStore()
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger(), OATHStore: store})
	require.NoError(t, err)

	params := pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:      "GitHub",
			Issuer:    "GitHub",
			Secret:    mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
			Type:      "totp",
			Algorithm: "SHA256",
		},
	}

	first := b.HandleRequest(context.Background(), newRemoteRequest(pairingproto.MethodRemoteOATHAdd, params))
	decodeResult[pairingproto.RemoteOATHAddResult](t, first)

	second := b.HandleRequest(context.Background(), newRemoteRequest(pairingproto.MethodRemoteOATHAdd, params))
	assertErrorResponse(t, second, 1, testRequestGeneration, pairingproto.ErrorCodeKeyExists)
}

func TestBridge_HandleOATHAdd_InvalidParams(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	// Nil params
	req := newRemoteRequest(pairingproto.MethodRemoteOATHAdd, nil)
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
}

func TestBridge_HandleOATHAdd_EmptyName(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:   "",
			Secret: mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
			Type:   "totp",
		},
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
}

func TestBridge_HandleOATHAdd_EmptySecret(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
		Credential: pairingproto.OATHCredentialInfo{
			Name:   "GitHub",
			Secret: mustSecretText(""),
			Type:   "totp",
		},
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
}

// --- handleOATHGenerate tests ---

// TestBridge_HandleOATHGenerate_NotConfigured verifies that without an OATH
// store wired into the Bridge, remote.oathGenerate reports the feature as
// unavailable rather than returning an empty code as if it succeeded.
func TestBridge_HandleOATHGenerate_NotConfigured(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{
		CredentialID: "cred-001",
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeFeatureUnavailable)
}

// TestBridge_HandleOATHGenerate_NotFound verifies that a credential ID absent
// from the configured store is reported as OATH-not-found, not a silent
// empty code.
func TestBridge_HandleOATHGenerate_NotFound(t *testing.T) {
	store := oath.NewMemoryStore()
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger(), OATHStore: store})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{
		CredentialID: "cred-001",
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeOATHNotFound)
}

// TestBridge_HandleOATHGenerate_Success verifies the real round trip through
// the dispatch path: a credential added to the store produces a well-formed
// 6-digit TOTP code with a sane expiry window.
func TestBridge_HandleOATHGenerate_Success(t *testing.T) {
	store := oath.NewMemoryStore()
	cred, err := oath.NewCredentialFromManualEntry("alice@example.com", "GitHub", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	require.NoError(t, err)
	cred.Algorithm = oath.AlgorithmSHA256
	require.NoError(t, store.Add(cred))

	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger(), OATHStore: store})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{
		CredentialID: cred.ID,
	})
	resp := b.HandleRequest(context.Background(), req)

	result := decodeResult[pairingproto.RemoteOATHGenerateResult](t, resp)
	assert.Len(t, result.Code, 6)
	assert.Greater(t, result.ExpiresIn, 0)
	assert.LessOrEqual(t, result.ExpiresIn, 30)
}

func TestBridge_HandleOATHGenerate_InvalidParams(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	// Nil params
	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, nil)
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
}

func TestBridge_HandleOATHGenerate_EmptyCredentialID(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{
		CredentialID: "",
	})
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
}

// faultyOATHStore is a store whose Add fails for the account "Unsaved", and
// whose Get returns an account no code can be made for when asked for "broken".
type faultyOATHStore struct{ oath.Store }

func (s faultyOATHStore) Add(cred *oath.Credential) error {
	if cred.Name == "Unsaved" {
		return errors.New("disk full")
	}
	return s.Store.Add(cred)
}

func (s faultyOATHStore) Get(idOrName string) (*oath.Credential, error) {
	if idOrName != "broken" {
		return s.Store.Get(idOrName)
	}
	cred, err := s.Store.Get("GitHub")
	if err == nil {
		cred.Digits = 3
	}
	return cred, err
}

// TestBridge_OATHRequests_ReleaseTheirCredentials sends many requests of each
// outcome and checks that none of them keeps protected memory.
func TestBridge_OATHRequests_ReleaseTheirCredentials(t *testing.T) {
	const requests = 300
	store := oath.NewMemoryStore()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), OATHStore: faultyOATHStore{store}})
	require.NoError(t, err)

	secret := mustSecretText("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	t.Cleanup(secret.Destroy)
	add := func(name string, digits int) *pairingproto.Request {
		return newRemoteRequest(pairingproto.MethodRemoteOATHAdd, pairingproto.RemoteOATHAddParams{
			Credential: pairingproto.OATHCredentialInfo{Name: name, Secret: secret, Algorithm: "SHA256", Digits: digits},
		})
	}
	generate := func(id string) *pairingproto.Request {
		return newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{CredentialID: id})
	}
	decodeResult[pairingproto.RemoteOATHAddResult](t, b.HandleRequest(context.Background(), add("GitHub", 6)))
	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		req  *pairingproto.Request
		code int // 0 when the request succeeds
	}{
		"add":                {add("New", 6), 0},
		"add twice":          {add("GitHub", 6), pairingproto.ErrorCodeKeyExists},
		"add invalid":        {add("Invalid", 3), pairingproto.ErrorCodeOATHStore},
		"add not saved":      {add("Unsaved", 6), pairingproto.ErrorCodeOATHStore},
		"generate":           {generate("GitHub"), 0},
		"generate not found": {generate("Missing"), pairingproto.ErrorCodeOATHNotFound},
		"generate fails":     {generate("broken"), pairingproto.ErrorCodeOATHGenerate},
	} {
		t.Run(name, func(t *testing.T) {
			before := alloc.InUse()
			for range requests {
				resp := b.HandleRequest(context.Background(), tc.req)
				if tc.code != 0 {
					assertErrorResponse(t, resp, tc.req.ID, tc.req.Generation, tc.code)
					continue
				}
				require.Nil(t, resp.Error)
				if name == "add" {
					require.NoError(t, store.Delete("New"))
				}
			}
			assert.Equal(t, before, alloc.InUse(), "protected memory in use after the requests")
		})
	}
}

// --- Error mapping tests ---

func TestMapErrorToRPC_OATHCredentialNotFound(t *testing.T) {
	code, msg := mapErrorToRPC(pairingproto.ErrOATHCredentialNotFound)
	assert.Equal(t, pairingproto.ErrorCodeOATHNotFound, code)
	assert.Contains(t, msg, "OATH credential not found")
}

func TestMapErrorToRPC_OATHGenerateFailed(t *testing.T) {
	code, msg := mapErrorToRPC(pairingproto.ErrOATHGenerateFailed)
	assert.Equal(t, pairingproto.ErrorCodeOATHGenerate, code)
	assert.Contains(t, msg, "OATH code generation failed")
}

func TestMapErrorToRPC_OATHStoreFailed(t *testing.T) {
	code, msg := mapErrorToRPC(pairingproto.ErrOATHStoreFailed)
	assert.Equal(t, pairingproto.ErrorCodeOATHStore, code)
	assert.Contains(t, msg, "OATH store operation failed")
}

// --- Nil params tests for OATH handlers ---

func TestBridge_NilParams_OATHHandlers(t *testing.T) {
	client := &mockTransportClient{}
	b, err := NewBridge(client, &BridgeConfig{Logger: testLogger()})
	require.NoError(t, err)

	// Both OATH handlers require params.
	methodsRequiringParams := []string{
		pairingproto.MethodRemoteOATHAdd,
		pairingproto.MethodRemoteOATHGenerate,
	}

	for _, method := range methodsRequiringParams {
		t.Run(method, func(t *testing.T) {
			req := newRemoteRequest(method, nil)
			resp := b.HandleRequest(context.Background(), req)
			assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeInvalidParams)
		})
	}
}

// uncountedOATHStore is a store that cannot save a used counter.
type uncountedOATHStore struct{ oath.Store }

var errCounterNotSaved = errors.New("disk full")

func (uncountedOATHStore) UseCounter(*oath.Credential) error { return errCounterNotSaved }

// newHOTPStore returns a store with one HOTP account and the ID of that
// account.
func newHOTPStore(t *testing.T) (oath.Store, string) {
	t.Helper()
	store := oath.NewMemoryStore()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	cred, err := oath.NewCredentialFromManualEntry("alice@example.com", "GitHub", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	require.NoError(t, err)
	t.Cleanup(cred.Destroy)
	cred.Type = oath.TypeHOTP
	cred.Algorithm = oath.AlgorithmSHA256
	require.NoError(t, store.Add(cred))
	return store, cred.ID
}

// TestBridge_HandleOATHGenerate_HOTPCodesDiffer sends several requests in a
// row: each gets the code of the next counter.
func TestBridge_HandleOATHGenerate_HOTPCodesDiffer(t *testing.T) {
	store, id := newHOTPStore(t)
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), OATHStore: store})
	require.NoError(t, err)
	cred, err := store.Get(id)
	require.NoError(t, err)
	t.Cleanup(cred.Destroy)
	gen, err := oath.NewGenerator(cred)
	require.NoError(t, err)

	for counter := range uint64(3) {
		cred.Counter = counter
		want, err := gen.Generate()
		require.NoError(t, err)

		resp := b.HandleRequest(context.Background(), newRemoteRequest(
			pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{CredentialID: id}))

		result := decodeResult[pairingproto.RemoteOATHGenerateResult](t, resp)
		assert.Equal(t, want, result.Code, "code of counter %d", counter)
		assert.Zero(t, result.ExpiresIn)
		stored, err := store.Get(id)
		require.NoError(t, err)
		assert.Equal(t, counter+1, stored.Counter)
		stored.Destroy()
	}
}

// TestBridge_HandleOATHGenerate_CounterNotSaved checks that the phone gets no
// code when the counter of the code cannot be saved.
func TestBridge_HandleOATHGenerate_CounterNotSaved(t *testing.T) {
	store, id := newHOTPStore(t)
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), OATHStore: uncountedOATHStore{store}})
	require.NoError(t, err)
	req := newRemoteRequest(pairingproto.MethodRemoteOATHGenerate, pairingproto.RemoteOATHGenerateParams{CredentialID: id})

	resp := b.HandleRequest(context.Background(), req)

	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeOATHStore)
	assert.Empty(t, resp.Result)
	params, err := json.Marshal(req.Params)
	require.NoError(t, err)
	_, err = b.handleOATHGenerate(context.Background(), params)
	require.ErrorIs(t, err, pairingproto.ErrOATHStoreFailed)
	require.ErrorIs(t, err, errCounterNotSaved)
}
