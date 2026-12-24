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
	"io"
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

// refusedCode is the authorization code the token endpoint of a tokenIssuer
// refuses.
const refusedCode = "refused-code"

// tokenIssuer serves discovery and a token endpoint that answers every
// request, but one with refusedCode, with a new access token and a rotated
// refresh token.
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
			if r.FormValue("code") == refusedCode {
				w.WriteHeader(http.StatusBadRequest)
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"}))
				return
			}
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
	_, err := callbackPage(authURL, "auth-code", "")
	return err
}

// callbackPage calls the redirect URL of the authorization request with code
// and the request's state, and returns the page the login answers with. A
// non-empty addr is called in place of the redirect URL's own host and port.
func callbackPage(authURL, code, addr string) (string, error) {
	parsed, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	target, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		return "", err
	}
	if addr != "" {
		target.Host = addr
	}
	target.RawQuery = url.Values{"code": {code}, "state": {query.Get("state")}}.Encode()
	resp, err := http.Get(target.String())
	if err != nil {
		return "", err
	}
	page, err := io.ReadAll(resp.Body)
	return string(page), errors.Join(err, resp.Body.Close())
}

// callbackListener returns a listener on a free loopback port. The test hands
// it, still open, to the login, so no other process can take the port before.
func callbackListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		// A login that got as far as its callback server has closed it.
		if closeErr := listener.Close(); closeErr != nil {
			assert.ErrorIs(t, closeErr, net.ErrClosed)
		}
	})
	return listener
}

// serveOn is a bindCallback that opens nothing: the login serves listener.
func serveOn(listener net.Listener) func([]string) ([]net.Listener, error) {
	return func([]string) ([]net.Listener, error) {
		return []net.Listener{listener}, nil
	}
}

// loginService returns a service with provider "p", completed from entry, whose
// login serves its callback on a listener the test binds here and never lets
// go of, so no other process can take the port before the login.
func loginService(t *testing.T, store oidc.TokenStore, browserOpen BrowserOpenFunc, entry *OIDCProviderEntry) *OIDCService {
	t.Helper()
	listener := callbackListener(t)

	svc := NewOIDCService(nil)
	t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
	svc.bindCallback = serveOn(listener)
	svc.SetCallback("127.0.0.1", 0)
	svc.SetBrowserOpen(browserOpen)
	svc.SetTokenStore(store)
	entry.Name, entry.ClientID = "p", "cid"
	entry.RedirectURL = "http://" + listener.Addr().String() + "/callback"
	require.NoError(t, svc.AddProvider(entry))
	return svc
}

// refreshRuns reports whether the auto-refresh of provider "p" is running.
func refreshRuns(svc *OIDCService) bool {
	status, err := svc.GetRefreshStatus("p")
	return err == nil && status.Running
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
			svc := loginService(t, tt.store(t), func(authURL string) error {
				browserOpened.Store(true)
				return answerCallback(authURL)
			}, &OIDCProviderEntry{Issuer: issuer.URL, Exec: script, AutoRefresh: 3600})
			result := loginResult(t, svc, "p")

			assert.Equal(t, tt.wantBrowser, browserOpened.Load(), "browser opened")
			if len(tt.wantErrors) > 0 {
				assert.False(t, result.Success)
				assert.Nil(t, result.Token)
				for _, want := range tt.wantErrors {
					assert.Contains(t, result.Error, want)
				}
				assert.Never(t, func() bool { return scriptRan() || refreshRuns(svc) },
					time.Second, 20*time.Millisecond, "the script or the auto-refresh started")
				return
			}
			require.True(t, result.Success, result.Error)
			require.NotNil(t, result.Token)
			assert.Eventually(t, func() bool { return scriptRan() && refreshRuns(svc) },
				10*time.Second, 20*time.Millisecond, "the script and the auto-refresh did not both start")
		})
	}
}

// TestOIDCService_Login_StoreRemovedDuringSignIn proves a login whose store is
// removed while the browser is open fails with the missing-store error, and
// starts neither the script nor the auto-refresh. The browser answers the
// callback only once the store is gone.
func TestOIDCService_Login_StoreRemovedDuringSignIn(t *testing.T) {
	issuer := tokenIssuer(t)
	script, scriptRan := markerScript(t)
	store := newTestOIDCTokenStore(t)
	opened, removed := make(chan struct{}), make(chan struct{})
	svc := loginService(t, store, func(authURL string) error {
		close(opened)
		<-removed
		return answerCallback(authURL)
	}, &OIDCProviderEntry{Issuer: issuer.URL, Exec: script, AutoRefresh: 3600})
	go func() {
		<-opened
		svc.SetTokenStore(nil)
		close(removed)
	}()

	result := loginResult(t, svc, "p")
	assert.False(t, result.Success)
	assert.Nil(t, result.Token)
	assert.Contains(t, result.Error, ErrOIDCTokenStoreUnavailable.Error())
	assert.Contains(t, result.Error, "removed or replaced during the sign-in")
	assert.Contains(t, result.Error, "were not stored")
	_, err := store.Load(issuer.URL)
	assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the removed store received the tokens")
	assert.Never(t, func() bool { return scriptRan() || refreshRuns(svc) },
		time.Second, 20*time.Millisecond, "the script or the auto-refresh started")
}

// TestOIDCService_Login_NoStoreStartsNoListener proves a login without a
// token store ends before the callback listener: the callback port is taken,
// so a login that tried to bind it would report the bind instead.
// saveHookStore calls onSave at the start of every save of the store it wraps.
type saveHookStore struct {
	oidc.TokenStore
	onSave func()
}

func (s saveHookStore) Save(issuer string, tokens *oidc.TokenResponse) error {
	s.onSave()
	return s.TokenStore.Save(issuer, tokens)
}

// TestOIDCService_Login_StoreChangedDuringLogin proves a login fails, and
// starts neither the script nor the auto-refresh, when its store is no longer
// the active one: removed or replaced while its save is held open, or replaced
// while the browser is. The held step goes on only once the store has changed.
func TestOIDCService_Login_StoreChangedDuringLogin(t *testing.T) {
	tests := []struct {
		name string
		// duringSave holds the save open for the change, not the browser.
		duringSave bool
		// replace puts another store in place; otherwise there is none left.
		replace   bool
		wantError string
	}{
		{name: "removed during the save", duringSave: true, wantError: "may still be in the previous store"},
		{name: "replaced during the save", duringSave: true, replace: true, wantError: "may still be in the previous store"},
		{name: "replaced while the browser is open", replace: true, wantError: "were not stored"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := tokenIssuer(t)
			script, scriptRan := markerScript(t)
			before, after := newTestOIDCTokenStore(t), newTestOIDCTokenStore(t)
			held, changed := make(chan struct{}), make(chan struct{})
			hold := func() {
				close(held)
				<-changed
			}
			store := before
			browserOpen := answerCallback
			if tt.duringSave {
				store = saveHookStore{TokenStore: before, onSave: hold}
			} else {
				browserOpen = func(authURL string) error {
					hold()
					return answerCallback(authURL)
				}
			}
			svc := loginService(t, store, browserOpen,
				&OIDCProviderEntry{Issuer: issuer.URL, Exec: script, AutoRefresh: 3600})
			go func() {
				<-held
				if tt.replace {
					svc.SetTokenStore(after)
				} else {
					svc.SetTokenStore(nil)
				}
				close(changed)
			}()

			result := loginResult(t, svc, "p")
			assert.False(t, result.Success)
			assert.Nil(t, result.Token)
			assert.Contains(t, result.Error, ErrOIDCTokenStoreUnavailable.Error())
			assert.Contains(t, result.Error, "removed or replaced during the sign-in")
			assert.Contains(t, result.Error, tt.wantError)

			_, err := after.Load(issuer.URL)
			assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the new store received the tokens")
			_, err = before.Load(issuer.URL)
			if tt.duringSave {
				assert.NoError(t, err, "the error says the previous store has the tokens")
			} else {
				assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the previous store received the tokens")
			}
			assert.Never(t, func() bool { return scriptRan() || refreshRuns(svc) },
				time.Second, 20*time.Millisecond, "the script or the auto-refresh started")
		})
	}
}

// TestOIDCService_Login_CallbackPageClaimsNoSuccess proves the page the
// browser shows at the callback claims no success: it is written before the
// token exchange, which fails here.
func TestOIDCService_Login_CallbackPageClaimsNoSuccess(t *testing.T) {
	var page string
	svc := loginService(t, newTestOIDCTokenStore(t), func(authURL string) error {
		var err error
		page, err = callbackPage(authURL, refusedCode, "")
		return err
	}, &OIDCProviderEntry{Issuer: tokenIssuer(t).URL})

	result := loginResult(t, svc, "p")
	assert.False(t, result.Success)
	assert.Contains(t, result.Error, "invalid_grant")
	assert.Contains(t, page, "Sign-in received")
	assert.NotContains(t, strings.ToLower(page), "success")
}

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

// loadHookStore calls onLoad after every load of the store it wraps.
type loadHookStore struct {
	oidc.TokenStore
	onLoad func()
}

func (s loadHookStore) Load(issuer string) (*oidc.TokenResponse, error) {
	defer s.onLoad()
	return s.TokenStore.Load(issuer)
}

// TestOIDCService_RefreshToken_StoreRemovedDuringRefresh proves a refresh
// saves to the store it loaded from when that store is removed meanwhile.
func TestOIDCService_RefreshToken_StoreRemovedDuringRefresh(t *testing.T) {
	store := newTestOIDCTokenStore(t)
	issuer := tokenIssuer(t).URL
	require.NoError(t, store.Save(issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	svc := NewOIDCService(nil)
	svc.SetTokenStore(loadHookStore{TokenStore: store, onLoad: func() { svc.SetTokenStore(nil) }})
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{Name: "p", Issuer: issuer, ClientID: "cid"}))

	_, err := svc.RefreshToken("p")
	require.NoError(t, err)
	saved, err := store.Load(issuer)
	require.NoError(t, err)
	assert.Equal(t, "new-refresh", saved.RefreshToken)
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
