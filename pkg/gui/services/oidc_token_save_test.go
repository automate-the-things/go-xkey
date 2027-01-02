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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// saveTestTokens gives svc a working store that holds tokens for the named
// provider.
func saveTestTokens(t *testing.T, svc *OIDCService, provider string) {
	t.Helper()
	entry, err := svc.GetProvider(provider)
	require.NoError(t, err)
	store := newTestOIDCTokenStore(t)
	require.NoError(t, store.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	svc.SetTokenStore(store)
}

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
	return hookedIssuer(t, nil)
}

// hookedIssuer is a tokenIssuer that first calls onRequest, unless it is nil,
// with each request.
func hookedIssuer(t *testing.T, onRequest func(r *http.Request)) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onRequest != nil {
			onRequest(r)
		}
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
		replace bool
		// refuse makes the save fail once the store has changed.
		refuse bool
		// wantErrors are the parts of the error next to the store change.
		wantErrors []string
		// wantStored reports whether the previous store has the tokens.
		wantStored bool
	}{
		{name: "removed during the save", duringSave: true, wantErrors: []string{"may still be in the previous store"}, wantStored: true},
		{name: "replaced during the save", duringSave: true, replace: true, wantErrors: []string{"may still be in the previous store"}, wantStored: true},
		{name: "removed during a save that fails", duringSave: true, refuse: true, wantErrors: []string{oidcTokenSaveContext, errTokenStoreRefused.Error()}},
		{name: "replaced while the browser is open", replace: true, wantErrors: []string{"were not stored"}},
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
			if tt.refuse {
				store = refusingTokenStore{before}
			}
			if tt.duringSave {
				store = saveHookStore{TokenStore: store, onSave: hold}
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
			for _, want := range tt.wantErrors {
				assert.Contains(t, result.Error, want)
			}

			_, err := after.Load(issuer.URL)
			assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the new store received the tokens")
			_, err = before.Load(issuer.URL)
			if tt.wantStored {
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
// whose store is removed or replaced after the load saves to the store it
// loaded from, and fails: the active store does not hold the new tokens. When
// the save fails too, the error has both causes.
func TestOIDCService_RefreshToken_StoreRemovedDuringRefresh(t *testing.T) {
	tests := []struct {
		name    string
		replace bool
		refuse  bool
	}{
		{name: "removed"},
		{name: "replaced", replace: true},
		{name: "removed and the save fails", refuse: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, after := newTestOIDCTokenStore(t), newTestOIDCTokenStore(t)
			issuer := tokenIssuer(t).URL
			require.NoError(t, before.Save(issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
			store, wantRefresh := before, "new-refresh"
			if tt.refuse {
				store, wantRefresh = refusingTokenStore{before}, "rt"
			}
			svc := NewOIDCService(nil)
			svc.SetTokenStore(loadHookStore{TokenStore: store, onLoad: func() {
				if tt.replace {
					svc.SetTokenStore(after)
				} else {
					svc.SetTokenStore(nil)
				}
			}})
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{Name: "p", Issuer: issuer, ClientID: "cid"}))

			info, err := svc.RefreshToken("p")
			assert.Nil(t, info)
			assert.ErrorIs(t, err, ErrOIDCTokenStoreUnavailable)
			assert.ErrorContains(t, err, "removed or replaced during the refresh")
			if tt.refuse {
				assert.ErrorIs(t, err, errTokenStoreRefused)
			} else {
				assert.ErrorContains(t, err, "may still be in the previous store")
			}
			saved, loadErr := before.Load(issuer)
			require.NoError(t, loadErr)
			assert.Equal(t, wantRefresh, saved.RefreshToken)
			_, loadErr = after.Load(issuer)
			assert.ErrorIs(t, loadErr, oidc.ErrTokenNotFound, "the new store received the tokens")
		})
	}
}

// refreshRound runs the refresh loop of provider "p" until a round has ended,
// stops it, and returns the status. The loop runs the script before it
// publishes the round's status, so by then the script has either run or been
// passed over.
func refreshRound(t *testing.T, svc *OIDCService, entry *OIDCProviderEntry) *OIDCRefreshStatus {
	t.Helper()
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
	return proc.status.Load()
}

// TestOIDCService_refreshLoop_SaveRefused proves the auto-refresh records a
// failed save as the error of its round and does not run the script.
func TestOIDCService_refreshLoop_SaveRefused(t *testing.T) {
	script, scriptRan := markerScript(t)
	entry := &OIDCProviderEntry{Exec: script, AutoRefresh: 1}
	svc := refusedRefreshService(t, entry)

	status := refreshRound(t, svc, entry)
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, oidcTokenSaveContext)
	assert.Contains(t, status.LastError, errTokenStoreRefused.Error())
	assert.False(t, scriptRan(), "the script ran for a round whose tokens were not stored")
}

// TestOIDCService_refreshLoop_StoreReplaced proves the auto-refresh records a
// store replaced after the load as the error of its round and does not run the
// script. The store is replaced after every load, so each round ends the same.
func TestOIDCService_refreshLoop_StoreReplaced(t *testing.T) {
	script, scriptRan := markerScript(t)
	entry := &OIDCProviderEntry{Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", Exec: script, AutoRefresh: 1}
	store := newTestOIDCTokenStore(t)
	require.NoError(t, store.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	svc := NewOIDCService(nil)
	var replace func()
	replace = func() { svc.SetTokenStore(loadHookStore{TokenStore: store, onLoad: replace}) }
	replace()
	require.NoError(t, svc.AddProvider(entry))

	status := refreshRound(t, svc, entry)
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, ErrOIDCTokenStoreUnavailable.Error())
	assert.False(t, scriptRan(), "the script ran after the store was replaced")
}

// failingReadStore refuses every load that follows a save.
type failingReadStore struct {
	oidc.TokenStore
	saved *atomic.Bool
}

func (s failingReadStore) Save(issuer string, tokens *oidc.TokenResponse) error {
	defer s.saved.Store(true)
	return s.TokenStore.Save(issuer, tokens)
}

func (s failingReadStore) Load(issuer string) (*oidc.TokenResponse, error) {
	if s.saved.Load() {
		return nil, errTokenStoreRefused
	}
	return s.TokenStore.Load(issuer)
}

// tokenScript returns a script that writes the access token it was given to a
// file, and a function that returns what is in the file.
func tokenScript(t *testing.T) (script string, token func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	return "printf %s \"$OIDC_ACCESS_TOKEN\" > '" + path + "'", func() string {
		content, err := os.ReadFile(path)
		if err != nil {
			return err.Error()
		}
		return string(content)
	}
}

// TestOIDCService_Login_ScriptGetsLoginTokens proves the script after a login
// gets the tokens of that login without another read of the store.
func TestOIDCService_Login_ScriptGetsLoginTokens(t *testing.T) {
	script, token := tokenScript(t)
	svc := loginService(t, failingReadStore{TokenStore: newTestOIDCTokenStore(t), saved: new(atomic.Bool)},
		answerCallback, &OIDCProviderEntry{Issuer: tokenIssuer(t).URL, Exec: script})

	result := loginResult(t, svc, "p")
	require.True(t, result.Success, result.Error)
	assert.Eventually(t, func() bool { return token() == "new-access" },
		10*time.Second, 20*time.Millisecond, "the script did not get the login's token")
}

// TestOIDCService_refreshLoop_ScriptGetsRefreshedTokens proves the script
// after a refresh gets the refreshed tokens without another read of the store.
func TestOIDCService_refreshLoop_ScriptGetsRefreshedTokens(t *testing.T) {
	script, token := tokenScript(t)
	entry := &OIDCProviderEntry{Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", Exec: script, AutoRefresh: 1}
	store := newTestOIDCTokenStore(t)
	require.NoError(t, store.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	svc := NewOIDCService(nil)
	svc.SetTokenStore(failingReadStore{TokenStore: store, saved: new(atomic.Bool)})
	require.NoError(t, svc.AddProvider(entry))

	refreshRound(t, svc, entry)
	assert.Equal(t, "new-access", token())
}

// completedLogin returns a service with provider "p" and a working store, and
// the tokens of a login that has just succeeded.
func completedLogin(t *testing.T) (*OIDCService, *storedTokens) {
	t.Helper()
	entry := &OIDCProviderEntry{Name: "p", Issuer: "https://issuer.example.com", ClientID: "cid", AutoRefresh: 3600}
	svc := NewOIDCService(nil)
	svc.SetTokenStore(newTestOIDCTokenStore(t))
	require.NoError(t, svc.AddProvider(entry))
	t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
	return svc, &storedTokens{use: completeLogin(t, svc, "p"), entry: entry, tokens: &oidc.TokenResponse{AccessToken: "at"}}
}

// completeLogin records a login of the named provider that succeeds.
func completeLogin(t *testing.T, svc *OIDCService, provider string) *tokenUse {
	t.Helper()
	_, use, _, err := svc.beginTokenUse(context.Background(), provider, true)
	require.NoError(t, err)
	require.NoError(t, svc.finishUse(use, "in the test"))
	return use
}

// usesOf returns the uses of the named provider that are not released, oldest
// first.
func usesOf(svc *OIDCService, provider string) []*tokenUse {
	svc.tokenStoreMu.Lock()
	defer svc.tokenStoreMu.Unlock()
	var uses []*tokenUse
	for use := range svc.uses {
		if use.provider == provider {
			uses = append(uses, use)
		}
	}
	slices.SortFunc(uses, func(a, b *tokenUse) int { return cmp.Compare(a.number, b.number) })
	return uses
}

// TestOIDCService_WorkAfterLogin proves the work that follows a login does not
// start when the login stopped counting after its last check: neither the
// script runs nor a refresh loop is registered. What happens to another
// provider does not matter; that case guards the scope of the check.
func TestOIDCService_WorkAfterLogin(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, svc *OIDCService)
		starts bool
	}{
		{name: "store replaced", change: func(t *testing.T, svc *OIDCService) { svc.SetTokenStore(newTestOIDCTokenStore(t)) }},
		{name: "logged out", change: func(t *testing.T, svc *OIDCService) { require.NoError(t, svc.Logout("p")) }},
		{name: "provider deleted", change: func(t *testing.T, svc *OIDCService) { require.NoError(t, svc.DeleteProvider("p")) }},
		{name: "provider deleted and added again", change: func(t *testing.T, svc *OIDCService) {
			entry, err := svc.GetProvider("p")
			require.NoError(t, err)
			require.NoError(t, svc.DeleteProvider("p"))
			require.NoError(t, svc.AddProvider(entry))
		}},
		{name: "provider renamed", change: func(t *testing.T, svc *OIDCService) {
			require.NoError(t, svc.UpdateProvider("p", &OIDCProviderEntry{Name: "renamed", AutoRefresh: 3600}))
		}},
		{name: "newer login completed", change: func(t *testing.T, svc *OIDCService) { completeLogin(t, svc, "p") }},
		{name: "service closed", change: func(t *testing.T, svc *OIDCService) { require.NoError(t, svc.Close()) }},
		{name: "other provider logged in and deleted", starts: true, change: func(t *testing.T, svc *OIDCService) {
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{Name: "other"}))
			completeLogin(t, svc, "other")
			require.NoError(t, svc.DeleteProvider("other"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			svc, stored := completedLogin(t)
			tt.change(t, svc)

			svc.runTokenScript(stored, script)
			assert.Equal(t, tt.starts, scriptRan(), "script")
			svc.startLoginRefresh(stored.use)
			assert.Equal(t, tt.starts, refreshRuns(svc), "refresh loop")
		})
	}
}

// putHookBackend calls onPut, which gives the result, for each save. The list
// cannot be read, so that a failed save leaves the providers as they were.
type putHookBackend struct {
	mockStorageBackend
	onPut func() error
}

func newPutHookBackend(onPut func() error) *putHookBackend {
	return &putHookBackend{
		mockStorageBackend: mockStorageBackend{getErr: errProviderUndoSave},
		onPut:              onPut,
	}
}

func (b *putHookBackend) Put(context.Context, string, []byte) error { return b.onPut() }

// providerRemovals are the ways in which the provider "p" goes away.
var providerRemovals = []struct {
	name   string
	remove func(svc *OIDCService) error
}{
	{name: "delete", remove: func(svc *OIDCService) error { return svc.DeleteProvider("p") }},
	{name: "rename", remove: func(svc *OIDCService) error {
		return svc.UpdateProvider("p", &OIDCProviderEntry{Name: "renamed"})
	}},
}

// TestOIDCService_ProviderRemovalNotSaved checks that a provider that is put
// back, because the list could not be saved, keeps its logins and its refresh
// loop.
func TestOIDCService_ProviderRemovalNotSaved(t *testing.T) {
	for _, tt := range providerRemovals {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			svc, stored := completedLogin(t)
			svc.startLoginRefresh(stored.use)
			require.True(t, refreshRuns(svc))
			svc.backend = newPutHookBackend(func() error { return errProviderUndoSave })

			require.ErrorIs(t, tt.remove(svc), errProviderUndoSave)
			_, err := svc.GetProvider("p")
			require.NoError(t, err)
			assert.True(t, refreshRuns(svc), "the refresh loop was stopped")
			svc.runTokenScript(stored, script)
			assert.True(t, scriptRan(), "the waiting script did not start")
		})
	}
}

// TestOIDCService_ProviderRemovalHoldsTokenSaves checks that tokens which are
// about to be stored while the list is saved wait for the result, and are
// stored only when the provider stays.
func TestOIDCService_ProviderRemovalHoldsTokenSaves(t *testing.T) {
	for _, tt := range providerRemovals {
		for _, putErr := range []error{nil, errProviderUndoSave} {
			t.Run(fmt.Sprintf("%s, save error %v", tt.name, putErr), func(t *testing.T) {
				svc, stored := completedLogin(t)
				store := svc.currentTokenStore()
				saved := make(chan error, 1)
				svc.backend = newPutHookBackend(func() error {
					if svc.tokenWriteMu.TryLock() {
						svc.tokenWriteMu.Unlock()
						t.Error("tokens can be stored while the provider list is saved")
					}
					go func() {
						saved <- svc.saveTokens(store, stored.use, stored.entry.Issuer, stored.tokens, "in the test")
					}()
					return putErr
				})

				require.ErrorIs(t, tt.remove(svc), putErr)
				saveErr := <-saved
				_, loadErr := store.Load(stored.entry.Issuer)
				if putErr == nil {
					require.ErrorIs(t, saveErr, errOIDCLoginEnded)
					require.ErrorIs(t, loadErr, oidc.ErrTokenNotFound)
					return
				}
				require.NoError(t, saveErr)
				require.NoError(t, loadErr)
			})
		}
	}
}

// TestOIDCService_WorkAfterLogin_AWSProviderDeleted proves the refresh loop of
// an AWS login is not registered once the provider is deleted.
func TestOIDCService_WorkAfterLogin_AWSProviderDeleted(t *testing.T) {
	svc, stored := completedLogin(t)
	stored.use.anyStore = true
	require.NoError(t, svc.DeleteProvider("p"))
	client := newFakeAWSTokenClient(t, "rt")
	assert.ErrorIs(t, svc.startAWSRefreshOf(stored.use, stored.entry, client, "rt"), errOIDCLoginEnded)
	assert.False(t, refreshRuns(svc))
}

// TestOIDCService_StartIsOneStepWithItsCheck proves the store cannot be
// replaced between the check of a login and the start that depends on it. The
// hook runs at that point: it replaces the store at once if the lock is free,
// and otherwise starts a replacement, which then has to wait for the start.
func TestOIDCService_StartIsOneStepWithItsCheck(t *testing.T) {
	tests := []struct {
		name    string
		start   func(svc *OIDCService, stored *storedTokens, script string)
		started func(svc *OIDCService, scriptRan func() bool) bool
	}{
		{
			name:    "script",
			start:   func(svc *OIDCService, stored *storedTokens, script string) { svc.runTokenScript(stored, script) },
			started: func(_ *OIDCService, scriptRan func() bool) bool { return scriptRan() },
		},
		{
			name:    "refresh loop",
			start:   func(svc *OIDCService, stored *storedTokens, _ string) { svc.startLoginRefresh(stored.use) },
			started: func(svc *OIDCService, _ func() bool) bool { return refreshRuns(svc) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			svc, stored := completedLogin(t)
			replacedFirst := false
			replaced := make(chan struct{})
			svc.beforeStart = func() {
				if svc.tokenStoreMu.TryLock() {
					svc.tokenStoreMu.Unlock()
					svc.SetTokenStore(nil)
					replacedFirst = true
					close(replaced)
					return
				}
				go func() {
					defer close(replaced)
					svc.SetTokenStore(nil)
				}()
			}

			tt.start(svc, stored, script)
			<-replaced
			assert.False(t, replacedFirst, "the store was replaced between the check and the start")
			assert.True(t, tt.started(svc, scriptRan), "nothing started")
			assert.Nil(t, svc.currentTokenStore())
		})
	}
}

// TestOIDCService_RunningScriptHoldsNoLock proves the store can be replaced
// while a script runs: the script ends only after the replacement.
func TestOIDCService_RunningScriptHoldsNoLock(t *testing.T) {
	svc, stored := completedLogin(t)
	started, proceed := filepath.Join(t.TempDir(), "started"), filepath.Join(t.TempDir(), "proceed")
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.runTokenScript(stored, ": > '"+started+"'; while [ ! -e '"+proceed+"' ]; do sleep 0.02; done")
	}()
	assert.Eventually(t, func() bool { _, err := os.Stat(started); return err == nil },
		10*time.Second, 20*time.Millisecond, "the script did not start")
	replaced := make(chan struct{})
	go func() {
		defer close(replaced)
		svc.SetTokenStore(nil)
	}()
	select {
	case <-replaced:
	case <-time.After(10 * time.Second):
		t.Error("the running script holds the lock of the store")
	}
	require.NoError(t, os.WriteFile(proceed, nil, 0o600))
	<-done
}

// TestOIDCService_Login_EndedDuringLogin proves a login fails, starts neither
// the script nor the auto-refresh, and leaves no tokens, when its provider is
// logged out or deleted while the browser is open, or logged out while the
// tokens are being saved.
func TestOIDCService_Login_EndedDuringLogin(t *testing.T) {
	logout := func(svc *OIDCService) error { return svc.Logout("p") }
	tests := []struct {
		name       string
		duringSave bool
		end        func(svc *OIDCService) error
	}{
		{name: "logged out while the browser is open", end: logout},
		{name: "deleted while the browser is open", end: func(svc *OIDCService) error { return svc.DeleteProvider("p") }},
		{name: "logged out during the save", duringSave: true, end: logout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			var svc *OIDCService
			ended := make(chan error, 1)
			// A logout during the save waits for the save, so the step goes on
			// once the logins of the provider have ended.
			end := func() {
				live := usesOf(svc, "p")[0].live
				go func() { ended <- tt.end(svc) }()
				select {
				case <-live.Done():
				case <-time.After(5 * time.Second): // Less than loginResult waits.
					t.Error("the logins of the provider were not ended")
				}
			}
			inner := newTestOIDCTokenStore(t)
			store := inner
			browser := answerCallback
			if tt.duringSave {
				store = saveHookStore{TokenStore: inner, onSave: end}
			} else {
				browser = func(authURL string) error {
					end()
					return answerCallback(authURL)
				}
			}
			issuer := tokenIssuer(t).URL
			svc = loginService(t, store, browser, &OIDCProviderEntry{Issuer: issuer, Exec: script, AutoRefresh: 3600})

			result := loginResult(t, svc, "p")
			require.NoError(t, <-ended)
			assert.False(t, result.Success)
			assert.Contains(t, result.Error, "logged out, renamed or deleted during the sign-in")
			_, err := inner.Load(issuer)
			assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the tokens are still stored")
			assert.False(t, scriptRan(), "the script ran")
			assert.False(t, refreshRuns(svc), "the auto-refresh started")
		})
	}
}

// TestOIDCService_LogoutDuringTokenUse proves an operation that has loaded the
// tokens when the provider is logged out fails: a refresh does not store new
// tokens, and no process starts with the loaded ones.
func TestOIDCService_LogoutDuringTokenUse(t *testing.T) {
	tests := []struct {
		name string
		use  func(svc *OIDCService, script, program string) error
	}{
		{name: "refresh", use: func(svc *OIDCService, _, _ string) error { _, err := svc.RefreshToken("p"); return err }},
		{name: "script", use: func(svc *OIDCService, script, _ string) error { _, err := svc.ExecuteScript("p", script); return err }},
		{name: "program", use: func(svc *OIDCService, _, program string) error {
			_, err := svc.ExecuteProgram("p", program)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			program := filepath.Join(t.TempDir(), "program")
			require.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\n"+script+"\n"), 0o700))
			issuer, store := tokenIssuer(t).URL, newTestOIDCTokenStore(t)
			require.NoError(t, store.Save(issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
			svc := NewOIDCService(nil)
			svc.SetTokenStore(loadHookStore{TokenStore: store, onLoad: func() { assert.NoError(t, svc.Logout("p")) }})
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{Name: "p", Issuer: issuer, ClientID: "cid"}))

			assert.ErrorIs(t, tt.use(svc, script, program), errOIDCLoginEnded)
			_, err := store.Load(issuer)
			assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "tokens were stored after the logout")
			assert.False(t, scriptRan(), "a process started after the logout")
		})
	}
}

// TestOIDCService_refreshLoop_StoppedDuringRefresh proves a loop that is
// stopped while it refreshes does not run the script of that round.
func TestOIDCService_refreshLoop_StoppedDuringRefresh(t *testing.T) {
	script, scriptRan := markerScript(t)
	entry := &OIDCProviderEntry{Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", Exec: script, AutoRefresh: 1}
	store := newTestOIDCTokenStore(t)
	require.NoError(t, store.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	svc := NewOIDCService(nil)
	svc.SetTokenStore(loadHookStore{TokenStore: store, onLoad: func() { assert.NoError(t, svc.StopAutoRefresh("p")) }})
	require.NoError(t, svc.AddProvider(entry))
	require.NoError(t, svc.StartAutoRefresh("p"))
	svc.refreshMu.Lock()
	proc := svc.refreshProcs["p"]
	svc.refreshMu.Unlock()

	require.Eventually(t, func() bool { return !proc.status.Load().Running },
		10*time.Second, 20*time.Millisecond, "the loop did not exit")
	assert.False(t, scriptRan(), "the script ran after the stop")
}

// loopCounts reports whether provider "p" has a refresh loop that has not been
// ended. Unlike the status, it does not wait for the loop to return.
func loopCounts(svc *OIDCService) bool {
	svc.refreshMu.Lock()
	defer svc.refreshMu.Unlock()
	return svc.refreshRunsLocked("p")
}

// deleteHookStore calls onDelete before every delete of the store it wraps.
type deleteHookStore struct {
	oidc.TokenStore
	onDelete func()
}

func (s deleteHookStore) Delete(issuer string) error {
	s.onDelete()
	return s.TokenStore.Delete(issuer)
}

// TestOIDCService_RefreshDuringLogout checks that a refresh which begins while
// a logout deletes the tokens does not bring the session back.
func TestOIDCService_RefreshDuringLogout(t *testing.T) {
	svc, stored := completedLogin(t)
	stored.entry.Issuer = tokenIssuer(t).URL
	require.NoError(t, svc.UpdateProvider("p", stored.entry))
	completeLogin(t, svc, "p")

	inner := newTestOIDCTokenStore(t)
	require.NoError(t, inner.Save(stored.entry.Issuer, &oidc.TokenResponse{AccessToken: "at", RefreshToken: "rt"}))
	loaded, refreshed := make(chan struct{}, 1), make(chan error, 1)
	svc.SetTokenStore(deleteHookStore{
		TokenStore: loadHookStore{TokenStore: inner, onLoad: func() { loaded <- struct{}{} }},
		onDelete: func() {
			go func() {
				_, err := svc.RefreshToken("p")
				refreshed <- err
			}()
			// The refresh ends at once, or has the tokens that are deleted now.
			select {
			case <-loaded:
			case err := <-refreshed:
				refreshed <- err
			}
		},
	})

	require.NoError(t, svc.Logout("p"))
	require.ErrorIs(t, <-refreshed, errOIDCLoginEnded)
	_, err := inner.Load(stored.entry.Issuer)
	assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the refresh stored tokens after the logout")
}

// TestOIDCService_AfterLogout checks that nothing uses the tokens of a
// provider between its logout and the next login that succeeds, even when the
// store holds some.
func TestOIDCService_AfterLogout(t *testing.T) {
	script, scriptRan := markerScript(t)
	program := filepath.Join(t.TempDir(), "program")
	require.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\n"+script+"\n"), 0o700))
	uses := map[string]func(svc *OIDCService) error{
		"script":  func(svc *OIDCService) error { _, err := svc.ExecuteScript("p", script); return err },
		"program": func(svc *OIDCService) error { _, err := svc.ExecuteProgram("p", program); return err },
		"refresh": func(svc *OIDCService) error { _, err := svc.RefreshToken("p"); return err },
		"loop":    func(svc *OIDCService) error { return svc.StartAutoRefresh("p") },
	}

	svc := NewOIDCService(nil)
	t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
		Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", AutoRefresh: 3600,
	}))
	saveTestTokens(t, svc, "p")
	require.NoError(t, svc.Logout("p"))
	for _, stored := range []bool{false, true} {
		if stored {
			saveTestTokens(t, svc, "p")
		}
		for name, use := range uses {
			assert.ErrorIs(t, use(svc), ErrOIDCTokenNotFound, "%s, tokens stored %t", name, stored)
		}
	}
	assert.False(t, scriptRan(), "a process started after the logout")
	assert.False(t, refreshRuns(svc), "the auto-refresh started after the logout")

	completeLogin(t, svc, "p")
	for name, use := range uses {
		assert.NoError(t, use(svc), "%s after the next login", name)
	}
}

// TestOIDCService_ScriptWithoutTokens checks that no process starts for a
// provider that was never logged in.
func TestOIDCService_ScriptWithoutTokens(t *testing.T) {
	svc, _ := completedLogin(t)
	script, scriptRan := markerScript(t)
	result, err := svc.ExecuteScript("p", script)
	require.ErrorIs(t, err, ErrOIDCTokenNotFound)
	assert.False(t, result.Success)
	result, err = svc.ExecuteProgram("p", "/bin/true")
	require.ErrorIs(t, err, ErrOIDCTokenNotFound)
	assert.False(t, result.Success)
	assert.False(t, scriptRan())
}

// TestOIDCService_LogoutEndsLoginOfItsSaveTime checks that a logout which
// waits for a save also ends a login that was completed meanwhile, because it
// deletes the tokens of that login.
func TestOIDCService_LogoutEndsLoginOfItsSaveTime(t *testing.T) {
	svc, stored := completedLogin(t)
	saveTestTokens(t, svc, "p")
	svc.tokenWriteMu.Lock()
	loggedOut := make(chan error, 1)
	go func() { loggedOut <- svc.Logout("p") }()
	select {
	case <-stored.use.live.Done():
	case <-time.After(10 * time.Second):
		svc.tokenWriteMu.Unlock()
		require.Fail(t, "a waiting logout has not ended the login")
	}
	newer := completeLogin(t, svc, "p")
	svc.tokenWriteMu.Unlock()

	require.NoError(t, <-loggedOut)
	assert.ErrorIs(t, svc.checkUse(newer, "in the test"), errOIDCLoginEnded)
	_, err := svc.RefreshToken("p")
	assert.ErrorIs(t, err, errOIDCLoginEnded)
}

// TestOIDCService_ProvidersWithOneIssuer checks that providers whose tokens
// are stored under one issuer are logged in and out together.
func TestOIDCService_ProvidersWithOneIssuer(t *testing.T) {
	script, scriptRan := markerScript(t)
	svc, stored := completedLogin(t)
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
		Name: "same", Issuer: "https://Issuer.Example.com/", ClientID: "cid", AutoRefresh: 3600,
	}))
	saveTestTokens(t, svc, "p")
	stored.use = completeLogin(t, svc, "p")
	svc.startLoginRefresh(stored.use)
	require.True(t, refreshRuns(svc))

	require.NoError(t, svc.Logout("same"))
	svc.runTokenScript(stored, script)
	assert.False(t, scriptRan(), "the waiting script started with deleted tokens")
	assert.False(t, loopCounts(svc), "the refresh loop goes on")
	_, err := svc.ExecuteScript("p", script)
	require.ErrorIs(t, err, errOIDCLoginEnded)

	saveTestTokens(t, svc, "p")
	completeLogin(t, svc, "p")
	require.NoError(t, svc.StartAutoRefresh("p"))
	_, err = svc.ExecuteScript("same", script)
	require.NoError(t, err)
	assert.True(t, scriptRan(), "the login of one provider does not count for the other")
	completeLogin(t, svc, "same")
	assert.False(t, loopCounts(svc), "the refresh loop of the older login goes on")
}

// TestOIDCService_UsesAreReleased checks that names without a provider leave
// nothing behind, and neither does an operation that is over.
func TestOIDCService_UsesAreReleased(t *testing.T) {
	svc := NewOIDCService(nil)
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
		Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", AutoRefresh: 3600,
	}))
	saveTestTokens(t, svc, "p")
	operations := map[string]func(name string) error{
		"script":  func(name string) error { _, err := svc.ExecuteScript(name, ":"); return err },
		"program": func(name string) error { _, err := svc.ExecuteProgram(name, "/bin/true"); return err },
		"refresh": func(name string) error { _, err := svc.RefreshToken(name); return err },
		"loop":    svc.StartAutoRefresh,
	}
	for name, operation := range operations {
		assert.ErrorIs(t, operation("unknown"), ErrOIDCProviderNotFound, name)
		assert.Empty(t, usesOf(svc, "unknown"), name)
	}
	result := loginResult(t, svc, "unknown")
	assert.Contains(t, result.Error, ErrOIDCProviderNotFound.Error())
	assert.Empty(t, usesOf(svc, "unknown"), "login")
	for _, name := range []string{"script", "program", "refresh"} {
		require.NoError(t, operations[name]("p"), name)
		assert.Empty(t, usesOf(svc, "p"), name)
	}
	require.NoError(t, operations["loop"]("p"))
	require.NoError(t, svc.StopAutoRefresh("p"))
	assert.Eventually(t, func() bool { return len(usesOf(svc, "p")) == 0 },
		10*time.Second, 20*time.Millisecond, "the stopped loop is not released")
}

// TestOIDCService_Login_NewerLoginWins checks that a sign-in which is still
// open when a newer one is completed stores nothing: neither its tokens nor
// its script replace those of the newer login.
func TestOIDCService_Login_NewerLoginWins(t *testing.T) {
	script, scriptRan := markerScript(t)
	var saves atomic.Int32
	store := saveHookStore{TokenStore: newTestOIDCTokenStore(t), onSave: func() { saves.Add(1) }}
	newerListener := callbackListener(t)
	var svc *OIDCService
	var newer *OIDCLoginResult
	browser := func(authURL string) error {
		// The older sign-in is open: the newer one runs from start to end.
		svc.bindCallback = serveOn(newerListener)
		svc.SetBrowserOpen(func(authURL string) error {
			_, err := callbackPage(authURL, "auth-code", newerListener.Addr().String())
			return err
		})
		var err error
		newer, err = svc.Login("p")
		return errors.Join(err, answerCallback(authURL))
	}
	svc = loginService(t, store, browser, &OIDCProviderEntry{Issuer: tokenIssuer(t).URL, Exec: script})
	// The script runs in the background and writes to a folder of this test. A
	// login is released once its script has ended, and this cleanup runs before
	// the removal of the folder, also when a check below stops the test.
	t.Cleanup(func() {
		assert.Eventually(t, func() bool { return len(usesOf(svc, "p")) == 0 },
			10*time.Second, 20*time.Millisecond, "a login or its script did not end")
	})

	older := loginResult(t, svc, "p")
	require.True(t, newer.Success, newer.Error)
	assert.False(t, older.Success)
	assert.Contains(t, older.Error, "a newer login was completed during the sign-in")
	assert.EqualValues(t, 1, saves.Load(), "saves")
	assert.Eventually(t, scriptRan, 10*time.Second, 20*time.Millisecond, "the script of the newer login did not run")
}

// TestOIDCService_SignInsInOrder guards the other order: a sign-in that began
// later is not ended by an older one that is completed first.
func TestOIDCService_SignInsInOrder(t *testing.T) {
	svc, stored := completedLogin(t)
	store, older, _, err := svc.beginTokenUse(context.Background(), "p", true)
	require.NoError(t, err)
	_, newer, _, err := svc.beginTokenUse(context.Background(), "p", true)
	require.NoError(t, err)
	for _, use := range []*tokenUse{older, newer} {
		require.NoError(t, svc.saveTokens(store, use, stored.entry.Issuer, stored.tokens, "in the test"))
	}
	assert.ErrorIs(t, svc.checkUse(older, "in the test"), errOIDCLoginEnded)
	assert.NoError(t, svc.checkUse(newer, "in the test"))
}

// waitsForTokenWrite reports whether a save of tokens waits for its lock.
func waitsForTokenWrite() bool {
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	for _, stack := range strings.Split(string(stacks), "\n\n") {
		if strings.Contains(stack, "[sync.Mutex.Lock") && strings.Contains(stack, ".saveTokens(") {
			return true
		}
	}
	return false
}

// TestOIDCService_Login_StoreReplacedBeforeSave checks that a login whose
// store is replaced while it waits to save its tokens does not write them to
// the old store.
func TestOIDCService_Login_StoreReplacedBeforeSave(t *testing.T) {
	issuer, old := tokenIssuer(t).URL, newTestOIDCTokenStore(t)
	svc := loginService(t, old, answerCallback, &OIDCProviderEntry{Issuer: issuer})
	svc.tokenWriteMu.Lock()
	go func() {
		defer svc.tokenWriteMu.Unlock()
		if assert.Eventually(t, waitsForTokenWrite, 5*time.Second, 5*time.Millisecond, "the login does not wait") {
			svc.SetTokenStore(newTestOIDCTokenStore(t))
		}
	}()

	result := loginResult(t, svc, "p")
	assert.False(t, result.Success)
	assert.Contains(t, result.Error, ErrOIDCTokenStoreUnavailable.Error())
	_, err := old.Load(issuer)
	assert.ErrorIs(t, err, oidc.ErrTokenNotFound, "the tokens were written to the old store")
}

// TestOIDCService_Login_EndedLoginStopsWaiting checks that a login which ends
// returns at once from the step it is in, gives its callback port back and
// exchanges no code that comes later.
func TestOIDCService_Login_EndedLoginStopsWaiting(t *testing.T) {
	const discovery, browser, exchange = "discovery", "browser", "exchange"
	for _, step := range []string{discovery, browser, exchange} {
		for _, endedBy := range []string{"logout", "application"} {
			t.Run(step+", "+endedBy, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var svc *OIDCService
				end := func() {
					if endedBy == "application" {
						cancel()
						return
					}
					assert.NoError(t, svc.Logout("p"))
				}
				var exchanges atomic.Int32
				issuer := hookedIssuer(t, func(r *http.Request) {
					at := discovery
					if r.URL.Path == "/token" {
						at = exchange
						exchanges.Add(1)
						assert.NoError(t, r.ParseForm()) // The server sees a disconnect only after the body.
					}
					if at != step {
						return
					}
					end()
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second): // Less than loginResult waits.
						t.Error("the login still waits for the answer")
					}
				})
				authURL := ""
				store := newTestOIDCTokenStore(t)
				svc = loginService(t, store, func(u string) error {
					authURL = u
					if step == browser {
						end()
						return nil
					}
					return answerCallback(u)
				}, &OIDCProviderEntry{Issuer: issuer.URL})
				svc.SetContext(ctx)

				result := loginResult(t, svc, "p")
				assert.False(t, result.Success)
				assert.Contains(t, result.Error, errOIDCLoginEnded.Error())
				assert.Equal(t, step == discovery, authURL == "", "the browser")
				if step == browser {
					_, err := callbackPage(authURL, "auth-code", "")
					assert.Error(t, err, "the callback port is still served")
					assert.Zero(t, exchanges.Load(), "exchanges")
				}
				_, err := store.Load(issuer.URL)
				assert.ErrorIs(t, err, oidc.ErrTokenNotFound)
			})
		}
	}
}

// reservedPort returns a loopback port for a flow that opens its own callback
// listener. The test keeps a socket bound to it that does not listen, so the
// system gives the port to nobody else, while a listener can still take it:
// both sockets have SO_REUSEADDR, as those of net.Listen do.
func reservedPort(t *testing.T) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, syscall.Close(fd)) })
	syscall.CloseOnExec(fd)
	require.NoError(t, syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	bound, err := syscall.Getsockname(fd)
	require.NoError(t, err)
	addr, ok := bound.(*syscall.SockaddrInet4)
	require.True(t, ok)
	return addr.Port
}

// runningLoop returns the registered refresh loop of provider "p".
func runningLoop(t *testing.T, svc *OIDCService) *refreshProcess {
	t.Helper()
	svc.refreshMu.Lock()
	defer svc.refreshMu.Unlock()
	proc := svc.refreshProcs["p"]
	require.NotNil(t, proc, "no refresh loop is registered")
	return proc
}

// TestOIDCService_LoopEndsWithItsLogin checks that a refresh loop does not
// outlive the login that started it: when the provider is renamed or gets
// another credential, or a newer login is completed, the loop ends, and the
// next login under the name gets a loop of its own.
func TestOIDCService_LoopEndsWithItsLogin(t *testing.T) {
	other := func() *OIDCProviderEntry {
		return &OIDCProviderEntry{Name: "p", Issuer: "https://other.example.com", ClientID: "cid", AutoRefresh: 3600}
	}
	tests := []struct {
		name   string
		change func(t *testing.T, svc *OIDCService)
	}{
		{name: "renamed, name used again", change: func(t *testing.T, svc *OIDCService) {
			require.NoError(t, svc.UpdateProvider("p", &OIDCProviderEntry{Name: "renamed", Issuer: "https://issuer.example.com"}))
			require.NoError(t, svc.AddProvider(other()))
		}},
		{name: "other issuer", change: func(t *testing.T, svc *OIDCService) { require.NoError(t, svc.UpdateProvider("p", other())) }},
		{name: "newer login", change: func(*testing.T, *OIDCService) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, stored := completedLogin(t)
			svc.startLoginRefresh(stored.use)
			loop := runningLoop(t, svc)
			require.True(t, loopCounts(svc))

			tt.change(t, svc)
			newer := completeLogin(t, svc, "p")
			require.ErrorIs(t, svc.checkUse(loop.use, "in the test"), errOIDCLoginEnded)
			require.NoError(t, svc.startAutoRefresh(newer))
			assert.NotSame(t, loop, runningLoop(t, svc))
			require.Eventually(t, func() bool { return !loop.status.Load().Running },
				10*time.Second, 5*time.Millisecond, "the old loop did not return")
			assert.True(t, loopCounts(svc), "the end of the old loop stopped the new one")
		})
	}
}

// TestOIDCService_AWSLoopUsesNewestLogin checks that a second AWS login
// replaces the refresh loop of the first, which has an older refresh token.
func TestOIDCService_AWSLoopUsesNewestLogin(t *testing.T) {
	svc := NewOIDCService(nil)
	t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
	entry := &OIDCProviderEntry{Name: "p", Type: OIDCProviderTypeAWS, AWSRegion: "us-east-1", AWSOutput: handlers.ModeNone, AutoRefresh: 1}
	require.NoError(t, svc.AddProvider(entry))
	client := newFakeAWSTokenClient(t, "second") // Refuses "first".
	require.NoError(t, svc.startAWSRefreshOf(completeLogin(t, svc, "p"), entry, client, "first"))
	first := runningLoop(t, svc)
	require.NoError(t, svc.startAWSRefreshOf(completeLogin(t, svc, "p"), entry, client, "second"))

	require.ErrorIs(t, svc.checkUse(first.use, "in the test"), errOIDCLoginEnded)
	status := waitForRefresh(t, svc, "p")
	assert.Equal(t, "success", status.LastStatus, status.LastError)
}

// TestOIDCService_RefreshScriptWaiting checks that the script of a refresh
// round, whose tokens are stored already, does not start once the loop was
// stopped, the store was removed, as by a seal, or the provider is gone.
func TestOIDCService_RefreshScriptWaiting(t *testing.T) {
	tests := []struct {
		name   string
		change func(svc *OIDCService) error
		starts bool
	}{
		{name: "nothing", change: func(*OIDCService) error { return nil }, starts: true},
		{name: "loop stopped", change: func(svc *OIDCService) error { return svc.StopAutoRefresh("p") }},
		{name: "all loops stopped", change: (*OIDCService).StopAllRefresh},
		{name: "store removed", change: func(svc *OIDCService) error { svc.SetTokenStore(nil); return nil }},
		{name: "logged out", change: func(svc *OIDCService) error { return svc.Logout("p") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, scriptRan := markerScript(t)
			svc := NewOIDCService(nil)
			t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
				Name: "p", Issuer: tokenIssuer(t).URL, ClientID: "cid", AutoRefresh: 3600,
			}))
			saveTestTokens(t, svc, "p")
			require.NoError(t, svc.StartAutoRefresh("p"))
			stored, err := svc.refreshStoredTokens(runningLoop(t, svc).use.live, "p")
			require.NoError(t, err)

			require.NoError(t, tt.change(svc))
			svc.runTokenScript(stored, script)
			assert.Equal(t, tt.starts, scriptRan())
		})
	}
}

// TestOIDCService_StopHoldsStartLock checks that a loop is stopped under the
// lock under which processes start, so a stop is before or after a start.
func TestOIDCService_StopHoldsStartLock(t *testing.T) {
	stops := map[string]func(svc *OIDCService) error{
		"one": func(svc *OIDCService) error { return svc.StopAutoRefresh("p") },
		"all": (*OIDCService).StopAllRefresh,
	}
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			svc, stored := completedLogin(t)
			svc.startLoginRefresh(stored.use)
			loop := runningLoop(t, svc)
			cancel, stopped := loop.cancel, false
			loop.cancel = func() {
				stopped = true
				if svc.tokenStoreMu.TryLock() {
					svc.tokenStoreMu.Unlock()
					t.Error("a process can start while the loop is stopped")
				}
				cancel()
			}
			require.NoError(t, stop(svc))
			assert.True(t, stopped)
		})
	}
}

// TestOIDCService_AWSHandOver checks that credentials are handed out only
// while their login or refresh counts: after a delete or a logout no file is
// written and no command starts.
func TestOIDCService_AWSHandOver(t *testing.T) {
	changes := map[string]func(svc *OIDCService) error{
		"nothing": func(*OIDCService) error { return nil },
		"delete":  func(svc *OIDCService) error { return svc.DeleteProvider("p") },
		"logout": func(svc *OIDCService) error {
			// There are no stored tokens to delete, but the login has ended.
			if err := svc.Logout("p"); !errors.Is(err, ErrOIDCTokenStoreUnavailable) {
				return fmt.Errorf("logout without a store: %w", err)
			}
			return nil
		},
	}
	for name, change := range changes {
		for _, mode := range []string{handlers.ModeAWSCredentials, handlers.ModeExec} {
			for _, isRefresh := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, refresh %t", name, mode, isRefresh), func(t *testing.T) {
					svc, use, entry := awsUse(t, isRefresh)
					out := filepath.Join(t.TempDir(), "out")
					handler, err := handlers.NewForMode(mode, "p", out, ": > '"+out+"'")
					require.NoError(t, err)
					data := awsTokenData()

					require.NoError(t, change(svc))
					err = svc.handOverAWS(use, handler, data, "in the test")
					if name == "nothing" {
						require.NoError(t, err)
						assert.FileExists(t, out)
						assert.False(t, use.signIn, "the login is not completed")
						return
					}
					require.ErrorIs(t, err, errOIDCLoginEnded, entry.Name)
					assert.ErrorContains(t, err, "the credentials were not written")
					assert.NoFileExists(t, out)
				})
			}
		}
	}
}

// TestOIDCService_AWSFileIsOneStepWithItsCheck checks that a delete cannot
// come between the check of a login and the write of its credentials file.
func TestOIDCService_AWSFileIsOneStepWithItsCheck(t *testing.T) {
	for _, isRefresh := range []bool{false, true} {
		t.Run(fmt.Sprintf("refresh %t", isRefresh), func(t *testing.T) {
			svc, use, _ := awsUse(t, isRefresh)
			checked := false
			svc.beforeStart = func() {
				checked = true
				if svc.tokenStoreMu.TryLock() {
					svc.tokenStoreMu.Unlock()
					t.Error("the login can end before the write")
				}
			}
			out := filepath.Join(t.TempDir(), "out")
			handler, err := handlers.NewForMode(handlers.ModeAWSCredentials, "p", out, "")
			require.NoError(t, err)
			require.NoError(t, svc.handOverAWS(use, handler, awsTokenData(), "in the test"))
			assert.True(t, checked, "the write did not go through the check")
			assert.FileExists(t, out)
		})
	}
}

// awsUse returns a service with the AWS provider "p" and the use of a sign-in
// that is not completed, or of a running refresh loop.
func awsUse(t *testing.T, isRefresh bool) (*OIDCService, *tokenUse, *OIDCProviderEntry) {
	t.Helper()
	svc := NewOIDCService(nil)
	t.Cleanup(func() { assert.NoError(t, svc.StopAllRefresh()) })
	entry := &OIDCProviderEntry{Name: "p", Type: OIDCProviderTypeAWS, AWSRegion: "us-east-1", AWSOutput: handlers.ModeNone, AutoRefresh: 3600}
	require.NoError(t, svc.AddProvider(entry))
	if isRefresh {
		require.NoError(t, svc.startAWSRefreshOf(completeLogin(t, svc, "p"), entry, newFakeAWSTokenClient(t, "rt"), "rt"))
		return svc, runningLoop(t, svc).use, entry
	}
	_, use, _, err := svc.beginTokenUse(context.Background(), "p", true)
	require.NoError(t, err)
	return svc, use, entry
}

// awsTokenData returns AWS credentials for an output handler.
func awsTokenData() *handlers.TokenData {
	return &handlers.TokenData{
		AWSCredentials: &handlers.AWSCredentials{
			AccessKeyID: "TESTIDTESTIDTESTID", SecretAccessKey: "test-value", SessionToken: "testsession",
		},
	}
}

// TestOIDCService_SetBackend_Again checks that setting the same backend again,
// as after an unseal, brings the token store back and leaves the providers.
func TestOIDCService_SetBackend_Again(t *testing.T) {
	backend := newMockStorageBackend()
	var logged bytes.Buffer
	svc := NewOIDCService(slog.New(slog.NewTextHandler(&logged, nil)))
	require.NoError(t, svc.SetBackend(backend, "oidc/"))
	require.NoError(t, svc.AddProvider(&OIDCProviderEntry{Name: "p", Issuer: "https://issuer.example.com"}))
	svc.SetTokenStore(nil)
	backend.getErr = errProviderUndoSave

	require.NoError(t, svc.SetBackend(backend, "oidc/"))
	assert.NotContains(t, logged.String(), "failed to load OIDC providers", "the list was read again")
	assert.NotNil(t, svc.currentTokenStore())
	_, err := svc.GetProvider("p")
	assert.NoError(t, err)
}

// TestOIDCService_Login_AWSProviderDeleted proves an AWS login fails when its
// provider is deleted meanwhile. A login that waits for the browser or for the
// credentials returns at once; the command does not start then, and a command
// that has started is ended.
func TestOIDCService_Login_AWSProviderDeleted(t *testing.T) {
	const browserOpen, exchange, commandRuns = "browser open", "exchange", "command runs"
	for _, step := range []string{browserOpen, exchange, commandRuns} {
		t.Run(step, func(t *testing.T) {
			svc := NewOIDCService(nil)
			started := filepath.Join(t.TempDir(), "started")
			hasStarted := func() bool { _, err := os.Stat(started); return err == nil }
			var removals, exchanges atomic.Int32
			remove := func() {
				if assert.NoError(t, svc.DeleteProvider("p")) {
					removals.Add(1)
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				exchanges.Add(1)
				if step == exchange {
					assert.NoError(t, r.ParseForm()) // The server sees a disconnect only after the body.
					remove()
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second): // Less than loginResult waits.
						t.Error("the login still waits for the credentials")
					}
				}
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"access_token": map[string]any{
						"access_key_id":     "test-id",
						"secret_access_key": "test-value",
						"session_token":     "test-session",
						"expiration":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
					},
					"token_type":    "DPoP",
					"expires_in":    900,
					"refresh_token": "rt",
				}))
			}))
			defer server.Close()

			// The AWS flow opens its own listener.
			svc.SetCallback("127.0.0.1", reservedPort(t))
			svc.SetAWSEndpointOverrides("", server.URL)
			signInURL := ""
			svc.SetBrowserOpen(func(authURL string) error {
				signInURL = authURL
				if step == browserOpen {
					remove()
					return nil
				}
				return answerCallback(authURL)
			})
			require.NoError(t, svc.AddProvider(&OIDCProviderEntry{
				Name: "p", Type: OIDCProviderTypeAWS, AWSRegion: "us-east-1", AWSOutput: handlers.ModeExec,
				Exec: ": > '" + started + "'; exec sleep 60", AutoRefresh: 3600,
			}))

			removed := make(chan struct{})
			go func() {
				defer close(removed)
				if step == commandRuns && assert.Eventually(t, hasStarted, 5*time.Second, 20*time.Millisecond) {
					remove()
				}
			}()
			// loginResult fails the test if the command is not ended.
			result := loginResult(t, svc, "p")
			<-removed
			assert.EqualValues(t, 1, removals.Load(), "the provider was not deleted")
			assert.False(t, result.Success)
			assert.Contains(t, result.Error, errOIDCLoginEnded.Error())
			assert.Contains(t, result.Error, errOIDCProviderEnded.Error())
			assert.Equal(t, step == commandRuns, hasStarted(), "command")
			if step == browserOpen {
				_, err := callbackPage(signInURL, "auth-code", "")
				assert.Error(t, err, "the callback port is still served")
				assert.Zero(t, exchanges.Load(), "exchanges")
			}
			assert.False(t, refreshRuns(svc), "the auto-refresh started")
		})
	}
}
