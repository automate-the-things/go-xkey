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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/refreshkey"
)

const (
	testRefreshPhone      = "5f:3a:01"
	testRefreshCiphertext = "sealed-refresh-token"
)

// phoneOIDCSession returns a session whose refresh token is sealed to a key
// on testRefreshPhone.
func phoneOIDCSession(t *testing.T, issuer string) *OIDCStoredToken {
	t.Helper()
	token := mustOIDCStoredToken(t, issuer, issuer, "client", "access-of-the-session", "", "",
		time.Now().Add(time.Hour).UTC().Truncate(time.Second), []string{"openid"})
	token.RefreshKey = refreshkey.KindPhone
	token.RefreshSeal = &refreshkey.Seal{
		Suite:        "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM",
		KeyID:        "oidc-refresh-00",
		Device:       testRefreshPhone,
		PublicKey:    []byte("public"),
		KEMPublicKey: []byte("kem-public"),
		Enc:          []byte("enc"),
		Ciphertext:   []byte(testRefreshCiphertext),
	}
	return token
}

// putOIDCSession stores data as the session, as another version of xkey or a
// damaged store would hold it.
func putOIDCSession(t *testing.T, cmd *cobra.Command, storePath, data string) *oidcCLITokenStore {
	t.Helper()
	store, err := openOIDCTokenStore(cmd, storePath)
	require.NoError(t, err)
	require.NoError(t, store.backend.Put(context.Background(), store.key, []byte(data)))
	return store
}

// storedOIDCSession returns the bytes the store holds.
func storedOIDCSession(t *testing.T, store *oidcCLITokenStore) string {
	t.Helper()
	data, err := store.backend.Get(context.Background(), store.key)
	require.NoError(t, err)
	return string(data)
}

// requireOIDCSessionRefused requires that both readers of the store refuse
// what it holds for the reason want, and name no token in the error.
func requireOIDCSessionRefused(t *testing.T, store *oidcCLITokenStore, want any) {
	t.Helper()
	_, loadErr := store.Load()
	_, recordErr := loadOIDCSession(store)
	for _, err := range []error{loadErr, recordErr} {
		require.ErrorIs(t, err, ErrOIDCSessionRefused)
		require.ErrorAs(t, err, want)
		assert.NotContains(t, err.Error(), "clear-refresh")
		assert.NotContains(t, err.Error(), testRefreshCiphertext)
	}
}

// unusedOIDCProvider starts an identity provider that fails the test when
// anything is asked of it.
func unusedOIDCProvider(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestOIDCTokenStore_PhoneSessionRoundTrip(t *testing.T) {
	cmd, _, storePath := oidcTestCmd(t)
	saved := phoneOIDCSession(t, "https://issuer.example")
	require.NoError(t, storeToken(cmd, storePath, saved))

	loaded, err := loadToken(cmd, storePath)
	require.NoError(t, err)
	defer loaded.Destroy()
	assert.Equal(t, refreshkey.KindPhone, loaded.RefreshKey)
	assert.Equal(t, saved.RefreshSeal, loaded.RefreshSeal)
	assert.False(t, loaded.HasRefreshToken())
	assert.Equal(t, "access-of-the-session", string(loaded.AccessToken()))
	assert.True(t, saved.ExpiresAt.Equal(loaded.ExpiresAt))

	store, err := openOIDCTokenStore(cmd, storePath)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(storedOIDCSession(t, store)), &fields))
	assert.JSONEq(t, `"phone"`, string(fields["refresh_key"]))
	assert.Contains(t, fields, "refresh_seal")
	assert.NotContains(t, fields, "refresh_token")
}

func TestOIDCTokenStore_RefusesAClearTokenInAPhoneSession(t *testing.T) {
	cmd, _, storePath := oidcTestCmd(t)
	token := phoneOIDCSession(t, "https://issuer.example")
	sealed, err := json.Marshal(token)
	require.NoError(t, err)

	require.NoError(t, token.SetRefreshToken([]byte("clear-refresh")))
	err = storeToken(cmd, storePath, token)
	require.ErrorIs(t, err, ErrOIDCSessionRefused)
	require.ErrorIs(t, err, ErrOIDCClearRefreshToken)
	assert.NotContains(t, err.Error(), "clear-refresh")
	_, err = loadToken(cmd, storePath)
	require.ErrorIs(t, err, ErrOIDCNoTokensFound, "a refused session must not be stored")

	var fields map[string]any
	require.NoError(t, json.Unmarshal(sealed, &fields))
	fields["refresh_token"] = "clear-refresh"
	both, err := json.Marshal(fields)
	require.NoError(t, err)
	store := putOIDCSession(t, cmd, storePath, string(both))
	var refused *SentinelCauseError
	requireOIDCSessionRefused(t, store, &refused)
	_, err = store.Load()
	require.ErrorIs(t, err, ErrOIDCClearRefreshToken)
}

func TestOIDCTokenStore_RefusesAnIncompleteSeal(t *testing.T) {
	cmd, _, storePath := oidcTestCmd(t)
	token := phoneOIDCSession(t, "https://issuer.example")
	token.RefreshSeal.Enc = nil
	var sealErr *refreshkey.SealError
	require.ErrorAs(t, storeToken(cmd, storePath, token), &sealErr)
	assert.Equal(t, "enc", sealErr.Field)
	token.RefreshSeal = nil
	require.ErrorIs(t, storeToken(cmd, storePath, token), refreshkey.ErrFieldMissing)

	for name, member := range map[string]string{
		"no seal":    ``,
		"null seal":  `,"refresh_seal":null`,
		"empty seal": `,"refresh_seal":{}`,
		"no suite":   `,"refresh_seal":{"key_id":"k","device":"d","public_key":"YQ==","enc":"YQ==","ciphertext":"YQ=="}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := putOIDCSession(t, cmd, storePath,
				`{"issuer":"https://issuer.example","access_token":"a","refresh_key":"phone"`+member+`}`)
			requireOIDCSessionRefused(t, store, &sealErr)
			assert.Equal(t, "suite", sealErr.Field)
		})
	}
}

func TestOIDCTokenStore_UnknownKindRefused(t *testing.T) {
	cmd, out, storePath := oidcTestCmd(t)
	token := phoneOIDCSession(t, "https://issuer.example")
	token.RefreshKey = "tpm"
	var unknown *refreshkey.UnknownKindError
	require.ErrorAs(t, storeToken(cmd, storePath, token), &unknown)

	for _, kind := range []string{"tpm", "Phone", "store ", ""} {
		t.Run(fmt.Sprintf("%q", kind), func(t *testing.T) {
			store := putOIDCSession(t, cmd, storePath, fmt.Sprintf(
				`{"issuer":"https://issuer.example","access_token":"a","refresh_token":"clear-refresh","refresh_key":%q}`, kind))
			requireOIDCSessionRefused(t, store, &unknown)
			assert.Equal(t, kind, unknown.Value)

			out.Reset()
			require.ErrorAs(t, runOIDCToken(cmd, nil), &unknown)
			require.ErrorAs(t, runOIDCRefresh(cmd, nil), &unknown)
			assert.Empty(t, out.String(), "the session must not be reported as absent")
		})
	}
}

func TestOIDCTokenStore_StoreSession(t *testing.T) {
	cmd, _, storePath := oidcTestCmd(t)
	token := mustOIDCStoredToken(t, "", "https://issuer.example", "client", "a", "r", "", time.Now(), nil)
	token.RefreshKey = refreshkey.KindStore
	require.NoError(t, storeToken(cmd, storePath, token))
	store, err := openOIDCTokenStore(cmd, storePath)
	require.NoError(t, err)
	assert.NotContains(t, storedOIDCSession(t, store), "refresh_key", "a store session keeps its stored form")

	token.RefreshSeal = phoneOIDCSession(t, "https://issuer.example").RefreshSeal
	require.ErrorIs(t, storeToken(cmd, storePath, token), ErrOIDCUnusedRefreshSeal)

	store = putOIDCSession(t, cmd, storePath,
		`{"issuer":"https://issuer.example","access_token":"a","refresh_token":"r","refresh_key":"store"}`)
	loaded, err := store.Load()
	require.NoError(t, err)
	defer loaded.Destroy()
	assert.Equal(t, refreshkey.KindStore, loaded.RefreshKey)
	assert.Equal(t, "r", string(loaded.RefreshToken()))
}

// The stored session is written by hand: it is what a version of xkey without
// refresh keys left behind.
func TestRunOIDCRefresh_SessionSavedBeforeThisChangeStillRefreshes(t *testing.T) {
	var issuer string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscoveryDocument{
				Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token",
			})
		case "/token":
			assert.NoError(t, r.ParseForm())
			assert.Equal(t, "old-refresh", r.Form.Get("refresh_token"))
			_ = json.NewEncoder(w).Encode(OIDCTokenResponse{
				AccessToken:  xkms.SecretBytes("new-access"),
				RefreshToken: xkms.SecretBytes("new-refresh"),
				ExpiresIn:    3600,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	issuer = server.URL

	cmd, out, storePath := oidcTestCmd(t)
	store := putOIDCSession(t, cmd, storePath, `{"provider":"`+issuer+`","issuer":"`+issuer+`","client_id":"client",`+
		`"access_token":"old-access","refresh_token":"old-refresh","id_token":"old-id",`+
		`"expires_at":"2026-01-02T03:04:05Z","scopes":["openid"],"session_id":"login-1"}`)

	require.NoError(t, runOIDCRefresh(cmd, nil))
	assert.Contains(t, out.String(), "Token refreshed successfully!")

	token, err := store.Load()
	require.NoError(t, err)
	defer token.Destroy()
	assert.Equal(t, refreshkey.KindStore, token.RefreshKey)
	assert.Equal(t, "new-access", string(token.AccessToken()))
	assert.Equal(t, "new-refresh", string(token.RefreshToken()))
	assert.Equal(t, "login-1", token.SessionID)
}

func TestRunOIDCRefresh_PhoneSessionIsUnavailable(t *testing.T) {
	cmd, _, storePath := oidcTestCmd(t)
	require.NoError(t, storeToken(cmd, storePath, phoneOIDCSession(t, unusedOIDCProvider(t).URL)))
	store, err := openOIDCTokenStore(cmd, storePath)
	require.NoError(t, err)
	before := storedOIDCSession(t, store)

	var unavailable *refreshkey.UnavailableError
	require.ErrorAs(t, runOIDCRefresh(cmd, nil), &unavailable)
	assert.Equal(t, testRefreshPhone, unavailable.Device)
	assert.NotContains(t, unavailable.Error(), testRefreshCiphertext)
	assert.Equal(t, before, storedOIDCSession(t, store))
}

func TestRunOIDCToken_PhoneSessionPrintsNoRefreshToken(t *testing.T) {
	for _, showFull := range []string{"false", "true"} {
		t.Run("show-full="+showFull, func(t *testing.T) {
			cmd, out, storePath := oidcTestCmd(t)
			require.NoError(t, cmd.Flags().Set("show-full", showFull))
			token := phoneOIDCSession(t, "https://issuer.example")
			require.NoError(t, storeToken(cmd, storePath, token))

			require.NoError(t, runOIDCToken(cmd, nil))
			assert.Contains(t, out.String(), "Refresh Key:   phone "+testRefreshPhone)
			assert.NotContains(t, out.String(), "Refresh Token")
			encoded, err := json.Marshal(token.RefreshSeal.Ciphertext)
			require.NoError(t, err)
			assert.NotContains(t, out.String(), string(bytes.Trim(encoded, `"`)))
			assert.NotContains(t, out.String(), testRefreshCiphertext)
		})
	}
}

func TestRunAutoRefresh_PhoneSessionEndsTheLoop(t *testing.T) {
	never := func(string) bool { return false }

	t.Run("phone session", func(t *testing.T) {
		idp := unusedOIDCProvider(t)
		cmd, _, storePath := oidcTestCmd(t)
		require.NoError(t, storeToken(cmd, storePath, phoneOIDCSession(t, idp.URL)))
		store, err := openOIDCTokenStore(cmd, storePath)
		require.NoError(t, err)
		before := storedOIDCSession(t, store)

		log, err := autoRefreshUntil(t, idp.URL, store, storePath, "", never)
		var unavailable *refreshkey.UnavailableError
		require.ErrorAs(t, err, &unavailable)
		assert.Contains(t, log, unavailable.Error()+". Stopping auto-refresh.")
		assert.Contains(t, log, testRefreshPhone)
		assert.NotContains(t, log, testRefreshCiphertext)
		assert.Equal(t, before, storedOIDCSession(t, store))

		status, err := loadRefreshStatus(storePath, "corp")
		require.NoError(t, err)
		assert.Equal(t, unavailable.Error(), status.LastError)
	})

	t.Run("refused session", func(t *testing.T) {
		idp := unusedOIDCProvider(t)
		cmd, _, storePath := oidcTestCmd(t)
		store := putOIDCSession(t, cmd, storePath,
			`{"issuer":"`+idp.URL+`","access_token":"a","refresh_token":"clear-refresh","refresh_key":"tpm"}`)

		log, err := autoRefreshUntil(t, idp.URL, store, storePath, "", never)
		require.ErrorIs(t, err, ErrOIDCSessionRefused)
		assert.Contains(t, log, "Stopping auto-refresh.")
		assert.NotContains(t, log, "clear-refresh")
	})
}
