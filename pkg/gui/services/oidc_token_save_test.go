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
	"strings"
	"sync/atomic"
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

// loginOnFreePort logs in to provider "p" of the service that setup builds
// for a free callback address. The login binds the address itself, so another
// process can take the port first: a login that fails at the bind is set up
// again on another port.
func loginOnFreePort(t *testing.T, setup func(callback string) *OIDCService) (*OIDCService, *OIDCLoginResult) {
	t.Helper()
	const attempts = 5
	var result *OIDCLoginResult
	for range attempts {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		callback := probe.Addr().String()
		require.NoError(t, probe.Close())

		svc := setup(callback)
		result = loginResult(t, svc, "p")
		if !strings.HasPrefix(result.Error, "failed to start callback server") {
			return svc, result
		}
	}
	t.Fatalf("no callback port could be bound in %d attempts: %s", attempts, result.Error)
	return nil, nil
}

// TestLoginOnFreePort_Collision proves a login whose callback port was taken
// after the probe is set up again on another port.
func TestLoginOnFreePort_Collision(t *testing.T) {
	issuer := tokenIssuer(t)
	setups := 0
	_, result := loginOnFreePort(t, func(callback string) *OIDCService {
		setups++
		if setups == 1 {
			taken, err := net.Listen("tcp", callback)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, taken.Close()) })
		}
		svc := NewOIDCService(nil)
		svc.SetCallback("127.0.0.1", 0)
		svc.SetBrowserOpen(answerCallback)
		svc.SetTokenStore(newTestOIDCTokenStore(t))
		require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
			Name: "p", Issuer: issuer.URL, ClientID: "cid", RedirectURL: "http://" + callback + "/callback",
		}))
		return svc
	})
	assert.True(t, result.Success, result.Error)
	assert.GreaterOrEqual(t, setups, 2)
}

// TestOIDCService_Login_TokenSave drives the whole login. Without a store, or
// with one that refuses the tokens, it fails and neither the script nor the
// auto-refresh starts; with a working store it succeeds and both start.
// Without a store the browser does not open either. The
// "store refuses" and "store works" cases guard behaviour that was there
// before the login needed a store: they pass with that change or without it.
func TestOIDCService_Login_TokenSave(t *testing.T) {
	tests := []struct {
		name  string
		store func(t *testing.T) oidc.TokenStore
		// wantErrors are the parts of a failed login's error; empty for a
		// login that succeeds.
		wantErrors []string
		// wantBrowser reports whether the login gets as far as the browser.
		wantBrowser bool
	}{
		{
			name:        "store refuses",
			store:       func(t *testing.T) oidc.TokenStore { return refusingTokenStore{newTestOIDCTokenStore(t)} },
			wantErrors:  []string{oidcTokenSaveContext, errTokenStoreRefused.Error()},
			wantBrowser: true,
		},
		{
			name:        "store works",
			store:       func(t *testing.T) oidc.TokenStore { return newTestOIDCTokenStore(t) },
			wantBrowser: true,
		},
		{
			name:       "no store",
			store:      func(*testing.T) oidc.TokenStore { return nil },
			wantErrors: []string{ErrOIDCTokenStoreUnavailable.Error()},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := tokenIssuer(t)
			script, scriptRan := markerScript(t)
			var browserOpened atomic.Bool
			svc, result := loginOnFreePort(t, func(callback string) *OIDCService {
				svc := NewOIDCService(nil)
				t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
				svc.SetCallback("127.0.0.1", 0)
				svc.SetBrowserOpen(func(authURL string) error {
					browserOpened.Store(true)
					return answerCallback(authURL)
				})
				svc.SetTokenStore(tt.store(t))
				require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
					Name:        "p",
					Issuer:      issuer.URL,
					ClientID:    "cid",
					RedirectURL: "http://" + callback + "/callback",
					Exec:        script,
					AutoRefresh: 3600,
				}))
				return svc
			})
			refreshRuns := func() bool {
				status, statusErr := svc.GetRefreshStatus("p")
				return statusErr == nil && status.Running
			}

			assert.Equal(t, tt.wantBrowser, browserOpened.Load(), "browser opened")
			if len(tt.wantErrors) > 0 {
				assert.False(t, result.Success)
				assert.Nil(t, result.Token)
				for _, want := range tt.wantErrors {
					assert.Contains(t, result.Error, want)
				}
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

// TestOIDCService_Login_NoStoreStartsNoListener proves a login without a
// token store ends before the callback listener: the callback port is taken,
// so a login that tried to bind it would report the bind instead.
func TestOIDCService_Login_NoStoreStartsNoListener(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, taken.Close()) })

	svc := NewOIDCService(nil)
	svc.SetCallback("127.0.0.1", 0)
	svc.SetBrowserOpen(func(string) error { return nil })
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
		Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", RedirectURL: "http://" + taken.Addr().String() + "/callback",
	}))

	result := loginResult(t, svc, "p")
	assert.False(t, result.Success)
	assert.Equal(t, ErrOIDCTokenStoreUnavailable.Error(), result.Error)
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
// not stored returns no token information and an error that says so
// and matches the store's own error.
func TestOIDCService_RefreshToken_SaveRefused(t *testing.T) {
	svc := refusedRefreshService(t, &OIDCProviderEntry{})

	info, err := svc.RefreshToken("p")
	assert.Nil(t, info)
	require.ErrorContains(t, err, oidcTokenSaveContext)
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
	assert.Contains(t, status.LastError, oidcTokenSaveContext)
	assert.Contains(t, status.LastError, errTokenStoreRefused.Error())
	assert.False(t, scriptRan(), "the script ran for a round whose tokens were not stored")
}
