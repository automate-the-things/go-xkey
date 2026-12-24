// Copyright (C) 2026 Jeremy Hahn
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package services

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// errTokenStoreRefused is the error of a refusingTokenStore.
var errTokenStoreRefused = errors.New("the store refused the write")

// refusingTokenStore reads from the store it wraps and refuses every save.
type refusingTokenStore struct {
	oidc.TokenStore
}

func (refusingTokenStore) Save(string, *oidc.TokenResponse) error {
	return errTokenStoreRefused
}

// tokenIssuer serves discovery and a token endpoint that answers every
// request with a new access token and a rotated refresh token.
func tokenIssuer(t *testing.T) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/authorize",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/jwks",
			}))
		case "/token":
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "new-access",
				"refresh_token": "new-refresh",
				"token_type":    "Bearer",
				"expires_in":    3600,
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// markerScript returns a script that creates a file, and a function that
// reports whether the script has run.
func markerScript(t *testing.T) (script string, ran func() bool) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "ran")
	return ": > '" + marker + "'", func() bool {
		_, err := os.Stat(marker)
		return err == nil
	}
}

// answerCallback is a browser that signs in at once: it calls the redirect
// URL of the authorization request with a code and the request's state.
func answerCallback(authURL string) error {
	parsed, err := url.Parse(authURL)
	if err != nil {
		return err
	}
	query := parsed.Query()
	answer := url.Values{"code": {"auth-code"}, "state": {query.Get("state")}}
	resp, err := http.Get(query.Get("redirect_uri") + "?" + answer.Encode())
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// TestOIDCService_Login_TokenSave drives the whole login. A store that
// refuses the tokens fails it, and neither the script nor the auto-refresh
// starts; with a working store, or with none, it succeeds and both start.
func TestOIDCService_Login_TokenSave(t *testing.T) {
	tests := []struct {
		name    string
		store   func(t *testing.T) oidc.TokenStore
		refused bool
	}{
		{
			name:    "store refuses",
			store:   func(t *testing.T) oidc.TokenStore { return refusingTokenStore{newTestOIDCTokenStore(t)} },
			refused: true,
		},
		{
			name:  "store works",
			store: func(t *testing.T) oidc.TokenStore { return newTestOIDCTokenStore(t) },
		},
		{
			name:  "no store",
			store: func(*testing.T) oidc.TokenStore { return nil },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := tokenIssuer(t)
			probe, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			callback := probe.Addr().String()
			require.NoError(t, probe.Close())

			svc := NewOIDCService(nil)
			t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
			svc.SetCallback("127.0.0.1", 0)
			svc.SetBrowserOpen(answerCallback)
			svc.SetTokenStore(tt.store(t))
			script, scriptRan := markerScript(t)
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
				Name:        "p",
				Issuer:      issuer.URL,
				ClientID:    "cid",
				RedirectURL: "http://" + callback + "/callback",
				Exec:        script,
				AutoRefresh: 3600,
			}))
			refreshRuns := func() bool {
				status, statusErr := svc.GetRefreshStatus("p")
				return statusErr == nil && status.Running
			}

			result := loginResult(t, svc, "p")

			if tt.refused {
				assert.False(t, result.Success)
				assert.Nil(t, result.Token)
				assert.Contains(t, result.Error, "tokens could not be stored")
				assert.Contains(t, result.Error, errTokenStoreRefused.Error())
				assert.Never(t, func() bool { return scriptRan() || refreshRuns() },
					time.Second, 20*time.Millisecond, "the script or the auto-refresh started")
				return
			}
			require.True(t, result.Success, result.Error)
			require.NotNil(t, result.Token)
			assert.Eventually(t, func() bool { return scriptRan() && refreshRuns() },
				10*time.Second, 20*time.Millisecond, "the script and the auto-refresh did not both start")
		})
	}
}

// refusedRefreshService returns a service whose store holds a refresh token
// for provider "p" and refuses the tokens a refresh obtains.
func refusedRefreshService(t *testing.T, entry *OIDCProviderEntry) *OIDCService {
	t.Helper()
	store := newTestOIDCTokenStore(t)
	entry.Name, entry.Issuer, entry.ClientID = "p", tokenIssuer(t).URL, "cid"
	require.NoError(t, store.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))

	svc := NewOIDCService(nil)
	svc.SetTokenStore(refusingTokenStore{store})
	require.NoError(t, svc.AddProvider(entry))
	return svc
}

// TestOIDCService_RefreshToken_SaveRefused proves a refresh whose tokens were
// not stored returns no token information and an error that matches both the
// sentinel and the store's own error.
func TestOIDCService_RefreshToken_SaveRefused(t *testing.T) {
	svc := refusedRefreshService(t, &OIDCProviderEntry{})

	info, err := svc.RefreshToken("p")
	assert.Nil(t, info)
	require.ErrorIs(t, err, ErrOIDCTokenSaveFailed)
	assert.ErrorIs(t, err, errTokenStoreRefused)
}

// TestOIDCService_refreshLoop_SaveRefused proves the auto-refresh records a
// failed save as the error of its round and does not run the script. The loop
// runs the script before it publishes the round's status, so once the count
// has moved the script has either run or been passed over.
func TestOIDCService_refreshLoop_SaveRefused(t *testing.T) {
	script, scriptRan := markerScript(t)
	entry := &OIDCProviderEntry{Exec: script, AutoRefresh: 1}
	svc := refusedRefreshService(t, entry)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proc := &refreshProcess{provider: "p", cancel: cancel}
	proc.status.Store(&OIDCRefreshStatus{Provider: "p", Running: true})
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.refreshLoop(ctx, proc, entry)
	}()

	require.Eventually(t, func() bool { return proc.status.Load().RefreshCount > 0 },
		10*time.Second, 20*time.Millisecond, "the loop did not tick")
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not exit")
	}

	status := proc.status.Load()
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, ErrOIDCTokenSaveFailed.Error())
	assert.Contains(t, status.LastError, errTokenStoreRefused.Error())
	assert.False(t, scriptRan(), "the script ran for a round whose tokens were not stored")
}
