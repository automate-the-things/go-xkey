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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOIDCTokenStore_SwapsConditionally proves that both stores a session can
// live in replace a record only while it still holds the expected bytes, and
// do not bring a deleted one back.
func TestOIDCTokenStore_SwapsConditionally(t *testing.T) {
	for _, barrier := range []bool{true, false} {
		t.Run(map[bool]string{true: "barrier", false: "no barrier"}[barrier], func(t *testing.T) {
			home := isolatedBackupHome(t)
			withLoadedConfig(t, nil)
			if barrier {
				const password = "correct-horse-battery-staple"
				initTestOATHBarrier(t, home, password)
				t.Setenv("XKEY_BARRIER_PASSWORD", password)
			}
			cmd, _ := newDetachedOIDCCmd(t, oidcLoginCmd)
			store, err := openOIDCTokenStore(cmd, "")
			require.NoError(t, err)
			swapper, ok := store.backend.(storage.CompareAndSwapper)
			require.True(t, ok, "%T", store.backend)

			ctx := context.Background()
			require.NoError(t, store.backend.Put(ctx, store.key, []byte("one")))
			swapped, _, err := swapper.CompareAndSwap(ctx, store.key, []byte("other"), []byte("two"))
			require.NoError(t, err)
			assert.False(t, swapped)
			swapped, _, err = swapper.CompareAndSwap(ctx, store.key, []byte("one"), []byte("two"))
			require.NoError(t, err)
			assert.True(t, swapped)

			require.NoError(t, store.backend.Delete(ctx, store.key))
			swapped, _, err = swapper.CompareAndSwap(ctx, store.key, []byte("two"), []byte("three"))
			require.NoError(t, err)
			assert.False(t, swapped)
			_, err = store.Load()
			require.ErrorIs(t, err, ErrOIDCNoTokensFound)
		})
	}
}

// withRefreshTicks makes the refresh loops tick only when the test sends.
// A send returns once a loop has taken the tick.
// heldPutBackend holds back the first write of key: it closes arrived when
// that write is in and stores it once release is closed.
type heldPutBackend struct {
	xkms.StorageBackend
	key              string
	arrived, release chan struct{}
}

func (b *heldPutBackend) Put(ctx context.Context, key string, value []byte) error {
	if key == b.key {
		close(b.arrived)
		<-b.release
	}
	return b.StorageBackend.Put(ctx, key, value)
}

// newFileOIDCStore returns a token store without a barrier in a directory of
// its own.
func newFileOIDCStore(t *testing.T) *oidcCLITokenStore {
	t.Helper()
	backend, err := xkms.NewFileStorageBackend(t.TempDir())
	require.NoError(t, err)
	return &oidcCLITokenStore{backend: backend, key: oidcCLITokenStoreKey}
}

// refreshOnce runs the refresh loop of session on store for one tick and
// returns the loop's error, nil when it went on.
func refreshOnce(t *testing.T, idp *oidcTestIdP, session oidcSession, store *oidcCLITokenStore) error {
	t.Helper()
	ticks := withRefreshTicks(t)
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- runAutoRefresh(idp.URL+"/token", session.clientID, "", &session, store,
			filepath.Join(t.TempDir(), "tokens"), "", "corp", time.Second, &lockedBuffer{}, oidc.TokenEncodingForm, stop)
	}()
	sendTick(t, ticks, done)
	close(stop)
	return <-done
}

// TestSaveOIDCLogin_ConcurrentLoginsKeepTheirOwnID proves that a login whose
// tokens are written after a second login's keeps its own ID beside them, so
// the worker of the second never refreshes the tokens of the first.
func TestSaveOIDCLogin_ConcurrentLoginsKeepTheirOwnID(t *testing.T) {
	idp, _, _ := newHeldOIDCTestIdP(t, 0)
	store := newFileOIDCStore(t)
	login := func(access string) *OIDCStoredToken {
		token := mustOIDCStoredToken(t, "", idp.URL, "client", access, "refresh-of-"+access, "", time.Now().Add(time.Hour), nil)
		t.Cleanup(token.Destroy)
		return token
	}

	held := &heldPutBackend{StorageBackend: store.backend, key: store.key, arrived: make(chan struct{}), release: make(chan struct{})}
	var first oidcSession
	saved := make(chan error, 1)
	tokenA := login("a")
	go func() {
		var err error
		first, err = saveOIDCLogin(&oidcCLITokenStore{backend: held, key: store.key}, tokenA)
		saved <- err
	}()
	<-held.arrived
	second, err := saveOIDCLogin(store, login("b"))
	require.NoError(t, err)
	close(held.release)
	require.NoError(t, <-saved)

	record, err := loadOIDCSession(store)
	require.NoError(t, err)
	defer record.destroy()
	require.Equal(t, "refresh-of-a", string(record.token.RefreshToken()), "the first login's tokens were written last")
	assert.Equal(t, first, record.session)
	assert.NotEqual(t, second, record.session)

	require.ErrorIs(t, refreshOnce(t, idp, second, store), ErrOIDCSessionChanged)
	assert.Empty(t, idp.tokenRequests(), "the second login's worker sends nothing")
	require.NoError(t, refreshOnce(t, idp, first, store))
	require.Len(t, idp.tokenRequests(), 1)
	assert.Equal(t, "refresh-of-a", idp.tokenRequests()[0].Get("refresh_token"))
}

// TestLoadOIDCSession_OfAnOlderVersion proves that a session stored with its
// ID in a separate key, or with none, loads and refreshes under that ID, and
// that a new login leaves no separate ID that a worker of the older version
// would take for its own.
func TestLoadOIDCSession_OfAnOlderVersion(t *testing.T) {
	for _, id := range []string{"older-session", ""} {
		t.Run(fmt.Sprintf("id %q", id), func(t *testing.T) {
			ctx := context.Background()
			idp, _, _ := newHeldOIDCTestIdP(t, 0)
			store := newFileOIDCStore(t)
			require.NoError(t, store.backend.Put(ctx, store.key, []byte(fmt.Sprintf(
				`{"provider":%[1]q,"issuer":%[1]q,"client_id":"client","access_token":"access-0","refresh_token":"refresh-0","expires_at":"2026-01-02T03:04:05Z"}`,
				idp.URL))))
			if id != "" {
				require.NoError(t, store.backend.Put(ctx, "oidc/session-id", []byte(id)))
			}

			session := oidcSession{issuer: idp.URL, clientID: "client", id: id}
			for _, sent := range []string{"refresh-0", "refresh-1"} {
				record, err := loadOIDCSession(store)
				require.NoError(t, err)
				assert.Equal(t, session, record.session)
				record.destroy()

				require.NoError(t, refreshOnce(t, idp, session, store))
				requests := idp.tokenRequests()
				assert.Equal(t, sent, requests[len(requests)-1].Get("refresh_token"))
			}

			token := mustOIDCStoredToken(t, "", idp.URL, "client", "access", "refresh", "", time.Now().Add(time.Hour), nil)
			defer token.Destroy()
			_, err := saveOIDCLogin(store, token)
			require.NoError(t, err)
			_, err = store.backend.Get(ctx, "oidc/session-id")
			require.ErrorIs(t, err, xkms.ErrStorageNotFound)
			require.ErrorIs(t, refreshOnce(t, idp, session, store), ErrOIDCSessionChanged)
		})
	}
}

func withRefreshTicks(t *testing.T) chan<- time.Time {
	t.Helper()
	ticks := make(chan time.Time)
	previous := newRefreshTicker
	newRefreshTicker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	t.Cleanup(func() { newRefreshTicker = previous })
	return ticks
}

// newHeldOIDCTestIdP starts an identity provider that answers its n-th token
// request with access-n and refresh-n, and holds back the answer to request
// number held: it closes arrived when that request is in and answers once
// release is called.
func newHeldOIDCTestIdP(t *testing.T, held int) (idp *oidcTestIdP, arrived <-chan struct{}, release func()) {
	t.Helper()
	in, out := make(chan struct{}), make(chan struct{})
	var count atomic.Int64
	idp = newOIDCTestIdP(t, func(w http.ResponseWriter) {
		n := int(count.Add(1))
		if n == held {
			close(in)
			<-out
		}
		replyWithTokens(OIDCTokenResponse{
			AccessToken:  xkms.SecretBytes(fmt.Sprintf("access-%d", n)),
			RefreshToken: xkms.SecretBytes(fmt.Sprintf("refresh-%d", n)),
			ExpiresIn:    600,
		})(w)
	})
	release = sync.OnceFunc(func() { close(out) })
	t.Cleanup(release) // runs before the server's Close, which waits for the handler
	return idp, in, release
}

// loginWithWorker logs in with --background through a saved provider and
// returns the token store and the worker command the login spawned.
func loginWithWorker(t *testing.T, idp *oidcTestIdP) (store string, worker *cobra.Command) {
	t.Helper()
	got := withStandInWorker(t)
	logFile := filepath.Join(t.TempDir(), "refresh.log")
	cmd, store := oidcFlowCmd(t, map[string]string{
		"provider":     "corp",
		"auto-refresh": "1",
		"background":   "true",
		"log-file":     logFile,
	})
	addStandardProvider(t, store, map[string]string{
		"name": "corp", "issuer": idp.URL, "client-id": "client", "client-secret": testClientSecret,
		"redirect-url": "http://127.0.0.1:" + freeLoopbackPort(t) + "/callback",
	})
	require.NoError(t, completeOIDCLogin(t, cmd, idp).result(t))
	waitForWorkerExit(t, getPIDFile(store, "corp"), logFile)
	_, worker = parseWorkerArgs(t, *got)
	return store, worker
}

// loginInto completes a login of client at idp that saves to store.
func loginInto(t *testing.T, store string, idp *oidcTestIdP) {
	t.Helper()
	cmd, _ := oidcFlowCmd(t, map[string]string{
		"token-store":   store,
		"issuer":        idp.URL,
		"client-id":     "client",
		"callback-port": freeLoopbackPort(t),
	})
	require.NoError(t, completeOIDCLogin(t, cmd, idp).result(t))
}

// storedSession returns the bytes of the session in store.
func storedSession(t *testing.T, store string) string {
	t.Helper()
	cmd, _, _ := oidcTestCmd(t)
	opened, err := openOIDCTokenStore(cmd, store)
	require.NoError(t, err)
	data, err := opened.backend.Get(context.Background(), opened.key)
	require.NoError(t, err)
	return string(data)
}

// startWorker runs worker until it ends by itself or the test does.
func startWorker(t *testing.T, worker *cobra.Command) chan error {
	t.Helper()
	stop := withRefreshLoopStop(t)
	done, ended := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(ended)
		done <- runBackgroundWorker(worker, nil)
	}()
	t.Cleanup(func() {
		stop()
		<-ended
	})
	return done
}

// sendTick lets the worker behind done refresh once more.
func sendTick(t *testing.T, ticks chan<- time.Time, done <-chan error) {
	t.Helper()
	select {
	case ticks <- time.Now():
	case err := <-done:
		t.Fatalf("the worker ended early: %v", err)
	}
}

// TestBackgroundWorker_StopsWhenItsSessionIsReplaced proves that the worker
// of one login refreshes that login's session across rotations of its own
// token, and that it ends without a request once another login, or a logout,
// has taken the session's place.
func TestBackgroundWorker_StopsWhenItsSessionIsReplaced(t *testing.T) {
	tests := []struct {
		name    string
		replace func(t *testing.T, store string, first *oidcTestIdP) (requests int)
	}{
		{name: "login to another provider", replace: func(t *testing.T, store string, _ *oidcTestIdP) int {
			second, _, _ := newHeldOIDCTestIdP(t, 0)
			loginInto(t, store, second)
			return 0
		}},
		{name: "new login of the same client", replace: func(t *testing.T, store string, first *oidcTestIdP) int {
			loginInto(t, store, first)
			return 1
		}},
		{name: "logout", replace: func(t *testing.T, store string, _ *oidcTestIdP) int {
			cmd, _, _ := oidcTestCmd(t)
			setOIDCFlags(t, cmd, map[string]string{"token-store": store})
			require.NoError(t, runOIDCLogout(cmd, nil))
			return 0
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Request 1 is the login, 2 and 3 are the worker's. The third is
			// held, so the test knows the second is stored by then.
			first, arrived, release := newHeldOIDCTestIdP(t, 3)
			store, worker := loginWithWorker(t, first)
			ticks := withRefreshTicks(t)
			done := startWorker(t, worker)
			sendTick(t, ticks, done)
			sendTick(t, ticks, done)
			<-arrived
			release()
			requireUntil(t, done, "the second refresh to be recorded", func() bool {
				status, err := loadRefreshStatus(store, "corp")
				return err == nil && status.RefreshCount == 2 && status.LastStatus == "success"
			})
			requests := first.tokenRequests()
			require.Len(t, requests, 3)
			assert.Equal(t, "refresh-1", requests[1].Get("refresh_token"))
			assert.Equal(t, "refresh-2", requests[2].Get("refresh_token"))

			logins := tt.replace(t, store, first)
			sendTick(t, ticks, done)
			require.ErrorIs(t, <-done, ErrOIDCSessionChanged)
			assert.Len(t, first.tokenRequests(), 3+logins, "the worker sent nothing more")

			status, err := loadRefreshStatus(store, "corp")
			require.NoError(t, err)
			assert.Equal(t, "error", status.LastStatus)
			assert.Equal(t, ErrOIDCSessionChanged.Error(), status.LastError)
		})
	}
}

// TestBackgroundWorker_KeepsALoginMadeDuringItsRefresh proves that a login
// completed while the worker waits for its refresh keeps its record, and that
// the worker ends.
func TestBackgroundWorker_KeepsALoginMadeDuringItsRefresh(t *testing.T) {
	for _, sameClient := range []bool{false, true} {
		t.Run(fmt.Sprintf("same client %t", sameClient), func(t *testing.T) {
			first, arrived, release := newHeldOIDCTestIdP(t, 2)
			store, worker := loginWithWorker(t, first)
			second := first
			if !sameClient {
				second, _, _ = newHeldOIDCTestIdP(t, 0)
			}
			ticks := withRefreshTicks(t)
			done := startWorker(t, worker)
			sendTick(t, ticks, done)
			<-arrived

			loginInto(t, store, second)
			want := storedSession(t, store)
			release()
			require.ErrorIs(t, <-done, ErrOIDCSessionChanged)
			assert.Equal(t, want, storedSession(t, store))
		})
	}
}

// TestBackgroundWorker_GoesOnAfterAManualRefresh proves that an `oidc
// refresh` finished during the worker's own refresh keeps its tokens, and
// that the worker, whose session it still is, goes on from them.
func TestBackgroundWorker_GoesOnAfterAManualRefresh(t *testing.T) {
	idp, arrived, release := newHeldOIDCTestIdP(t, 2)
	store, worker := loginWithWorker(t, idp)
	ticks := withRefreshTicks(t)
	done := startWorker(t, worker)
	sendTick(t, ticks, done)
	<-arrived

	cmd, _, _ := oidcTestCmd(t)
	setOIDCFlags(t, cmd, map[string]string{"token-store": store, "provider": "corp"})
	require.NoError(t, runOIDCRefresh(cmd, nil))
	want := storedSession(t, store)
	release()
	requireUntil(t, done, "the worker to record that its refresh was not kept", func() bool {
		status, err := loadRefreshStatus(store, "corp")
		return err == nil && status.LastStatus == "error"
	})
	assert.Equal(t, want, storedSession(t, store))

	sendTick(t, ticks, done)
	requireUntil(t, done, "token request 4", func() bool { return len(idp.tokenRequests()) == 4 })
	assert.Equal(t, "refresh-3", idp.tokenRequests()[3].Get("refresh_token"))
}

// TestRunOIDCRefresh_KeepsALoginMadeDuringIt is the same guard for the
// command.
func TestRunOIDCRefresh_KeepsALoginMadeDuringIt(t *testing.T) {
	first, arrived, release := newHeldOIDCTestIdP(t, 1)
	second, _, _ := newHeldOIDCTestIdP(t, 0)
	cmd, _, store := oidcTestCmd(t)
	seedRefreshableToken(t, cmd, store, first.URL, "client")
	done := make(chan error, 1)
	go func() { done <- runOIDCRefresh(cmd, nil) }()
	<-arrived

	loginInto(t, store, second)
	want := storedSession(t, store)
	release()
	err := <-done
	require.ErrorIs(t, err, ErrOIDCSessionChanged)
	require.ErrorIs(t, err, ErrOIDCTokenStoreFailed)
	assert.Equal(t, want, storedSession(t, store))
}

// TestBackgroundWorker_StopsWhenItsProviderIsReplaced proves that the worker
// sends nothing when the saved provider its login selected is another
// registration by the time it reads it.
func TestBackgroundWorker_StopsWhenItsProviderIsReplaced(t *testing.T) {
	tests := []struct {
		name   string
		change func(provider *OIDCProvider, other string)
	}{
		{name: "issuer", change: func(p *OIDCProvider, other string) { p.Issuer = other }},
		{name: "client ID", change: func(p *OIDCProvider, _ string) { p.ClientID = "other-client" }},
		{name: "token endpoint", change: func(p *OIDCProvider, other string) { p.TokenEndpoint = other + "/token" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first, _, _ := newHeldOIDCTestIdP(t, 0)
			other, _, _ := newHeldOIDCTestIdP(t, 0)
			store, worker := loginWithWorker(t, first)

			config, err := loadOIDCConfig(getConfigPath(store))
			require.NoError(t, err)
			require.Len(t, config.Providers, 1)
			config.Providers[0].ClientSecret = "secret-of-the-replacement"
			tt.change(&config.Providers[0], other.URL)
			require.NoError(t, saveOIDCConfig(getConfigPath(store), *config))

			err = runBackgroundWorker(worker, nil)
			require.ErrorIs(t, err, ErrOIDCProviderChanged)
			assert.NotContains(t, err.Error(), "secret-of-the-replacement")
			assert.Len(t, first.tokenRequests(), 1, "only the login's request")
			assert.Empty(t, other.tokenRequests())
		})
	}
}

// TestBackgroundWorker_TakesARotatedSecret proves that a new secret for the
// same registration is not a replacement.
func TestBackgroundWorker_TakesARotatedSecret(t *testing.T) {
	idp, _, _ := newHeldOIDCTestIdP(t, 0)
	store, worker := loginWithWorker(t, idp)
	config, err := loadOIDCConfig(getConfigPath(store))
	require.NoError(t, err)
	require.Len(t, config.Providers, 1)
	config.Providers[0].ClientSecret = "rotated-made-up-secret"
	require.NoError(t, saveOIDCConfig(getConfigPath(store), *config))

	ticks := withRefreshTicks(t)
	done := startWorker(t, worker)
	sendTick(t, ticks, done)
	requireUntil(t, done, "token request 2", func() bool { return len(idp.tokenRequests()) == 2 })
	assert.Equal(t, "rotated-made-up-secret", idp.tokenRequests()[1].Get("client_secret"))
}

// changeSavedProviders applies change to the providers saved beside store.
func changeSavedProviders(t *testing.T, store string, change func(config *OIDCConfig)) {
	t.Helper()
	config, err := loadOIDCConfig(getConfigPath(store))
	require.NoError(t, err)
	require.Len(t, config.Providers, 1)
	change(config)
	require.NoError(t, saveOIDCConfig(getConfigPath(store), *config))
}

// waitForRefresh waits until the worker of corp has recorded refresh number
// count and returns the status it recorded. The worker may end right after that
// refresh: its result is then still in done for the test.
func waitForRefresh(t *testing.T, store string, done chan error, count int) *OIDCRefreshStatus {
	t.Helper()
	status, err := refreshWithin(waitLimitOf(t), done, count, func() (*OIDCRefreshStatus, error) {
		return loadRefreshStatus(store, "corp")
	})
	require.NoError(t, err, "the worker did not record refresh %d", count)
	return status
}

// refreshWithin is waitForRefresh with its limit and the read of the status
// given. It calls load only on other goroutines, so that a read that hangs does
// not hang the wait.
func refreshWithin(limit time.Duration, done chan error, count int, load func() (*OIDCRefreshStatus, error)) (*OIDCRefreshStatus, error) {
	start := time.Now()
	recorded := func() *OIDCRefreshStatus {
		status, err := load()
		if err != nil || status == nil || status.RefreshCount != count {
			return nil
		}
		return status
	}
	seen := make(chan *OIDCRefreshStatus, 1)
	err := waitUntilLimit(limit, done, func() bool {
		status := recorded()
		if status == nil {
			return false
		}
		seen <- status // once at most: there is no look after this one
		return true
	})
	if err == nil {
		return <-seen, nil
	}
	var ended *endedEarlyError
	if !errors.As(err, &ended) {
		return nil, err
	}

	// The worker can have recorded the refresh after the last look.
	last := make(chan *OIDCRefreshStatus, 1)
	go func() { last <- recorded() }()
	status, readErr := receiveWithin(limit-time.Since(start), last)
	if readErr != nil {
		return nil, errors.Join(err, fmt.Errorf("reading the status after that: %w", readErr))
	}
	if status == nil {
		return nil, err
	}
	done <- ended.err
	return status, nil
}

func TestRefreshWithin_ReturnsTheStatusOfTheLookThatSawIt(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	want := &OIDCRefreshStatus{RefreshCount: 2}
	reads := 0
	status, err := refreshWithin(waitWithoutDeadline, make(chan error, 1), 2, func() (*OIDCRefreshStatus, error) {
		reads++
		switch reads {
		case 1:
			return &OIDCRefreshStatus{RefreshCount: 1}, nil
		case 2:
			return want, nil
		}
		<-hang
		return nil, nil
	})
	require.NoError(t, err)
	assert.Same(t, want, status)
}

func TestRefreshWithin_AReadThatHangsEndsAtTheLimit(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	read := func() (*OIDCRefreshStatus, error) { <-hang; return nil, os.ErrClosed }

	_, err := refreshWithin(30*time.Millisecond, make(chan error, 1), 1, read)
	require.ErrorIs(t, err, errWaitLimit)

	errWorker := errors.New("made-up failure of the worker")
	done := make(chan error, 1)
	done <- errWorker
	_, err = refreshWithin(time.Second, done, 1, read)
	require.ErrorIs(t, err, errWorker)
	require.ErrorIs(t, err, errWaitLimit, "the read after the end of the worker has a limit too")
}

func TestRefreshWithin_AWorkerThatEndsAfterItsRefresh(t *testing.T) {
	errWorker := errors.New("made-up failure of the worker")
	done := make(chan error, 1)
	var ended atomic.Bool
	read := func() (*OIDCRefreshStatus, error) {
		if ended.CompareAndSwap(false, true) {
			done <- errWorker
			return nil, os.ErrNotExist
		}
		return &OIDCRefreshStatus{RefreshCount: 1}, nil
	}
	status, err := refreshWithin(waitWithoutDeadline, done, 1, read)
	require.NoError(t, err)
	assert.Equal(t, 1, status.RefreshCount)
	assert.Equal(t, errWorker, <-done, "the result of the worker is still there for the test")

	done <- errWorker
	_, err = refreshWithin(waitWithoutDeadline, done, 2, read)
	require.ErrorIs(t, err, errWorker, "a worker that ends without the refresh")
}

// TestBackgroundWorker_StopsWhenItsProviderIsReplacedWhileItRuns proves that
// a worker that has refreshed sends nothing more, and ends, once the saved
// provider is another registration or gone.
func TestBackgroundWorker_StopsWhenItsProviderIsReplacedWhileItRuns(t *testing.T) {
	tests := []struct {
		name   string
		change func(config *OIDCConfig, other string)
	}{
		{name: "issuer", change: func(c *OIDCConfig, other string) { c.Providers[0].Issuer = other }},
		{name: "client ID", change: func(c *OIDCConfig, _ string) { c.Providers[0].ClientID = "other-client" }},
		{name: "token endpoint", change: func(c *OIDCConfig, other string) { c.Providers[0].TokenEndpoint = other + "/token" }},
		{name: "removed", change: func(c *OIDCConfig, _ string) { c.Providers = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first, _, _ := newHeldOIDCTestIdP(t, 0)
			other, _, _ := newHeldOIDCTestIdP(t, 0)
			store, worker := loginWithWorker(t, first)
			ticks := withRefreshTicks(t)
			done := startWorker(t, worker)
			sendTick(t, ticks, done)
			require.Equal(t, "success", waitForRefresh(t, store, done, 1).LastStatus)
			want := storedSession(t, store)

			changeSavedProviders(t, store, func(config *OIDCConfig) {
				config.Providers[0].ClientSecret = "secret-of-the-replacement"
				tt.change(config, other.URL)
			})
			sendTick(t, ticks, done)
			status := waitForRefresh(t, store, done, 2)
			assert.Equal(t, "error", status.LastStatus)
			assert.Contains(t, status.LastError, ErrOIDCProviderChanged.Error())
			assert.Len(t, first.tokenRequests(), 2, "only the login's request and the first refresh")
			assert.Empty(t, other.tokenRequests())
			assert.Equal(t, want, storedSession(t, store))
			if !t.Failed() { // a worker that went on would never end
				require.ErrorIs(t, <-done, ErrOIDCProviderChanged)
			}
		})
	}
}

// TestBackgroundWorker_TakesASecretRotatedWhileItRuns proves that the worker
// authenticates each refresh with the secret saved at that time.
func TestBackgroundWorker_TakesASecretRotatedWhileItRuns(t *testing.T) {
	idp, _, _ := newHeldOIDCTestIdP(t, 0)
	store, worker := loginWithWorker(t, idp)
	ticks := withRefreshTicks(t)
	done := startWorker(t, worker)
	for i, secret := range []string{testClientSecret, "rotated-made-up-secret"} {
		changeSavedProviders(t, store, func(config *OIDCConfig) { config.Providers[0].ClientSecret = secret })
		sendTick(t, ticks, done)
		require.Equal(t, "success", waitForRefresh(t, store, done, i+1).LastStatus)
		requests := idp.tokenRequests()
		require.Len(t, requests, i+2)
		assert.Equal(t, secret, requests[i+1].Get("client_secret"))
	}
}

// TestBackgroundWorker_SkipsARefreshWithoutAReadableProvider proves that a
// provider file the worker cannot read costs it that refresh only: it sends
// nothing, and goes on once the file is readable.
func TestBackgroundWorker_SkipsARefreshWithoutAReadableProvider(t *testing.T) {
	idp, _, _ := newHeldOIDCTestIdP(t, 0)
	store, worker := loginWithWorker(t, idp)
	path := getConfigPath(store)
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	ticks := withRefreshTicks(t)
	done := startWorker(t, worker)
	sendTick(t, ticks, done)
	require.Equal(t, "success", waitForRefresh(t, store, done, 1).LastStatus)

	require.NoError(t, os.WriteFile(path, []byte("{"), 0600))
	sendTick(t, ticks, done)
	status := waitForRefresh(t, store, done, 2)
	assert.Equal(t, "error", status.LastStatus)
	assert.Contains(t, status.LastError, ErrOIDCConfigLoadFailed.Error())
	assert.Len(t, idp.tokenRequests(), 2)

	require.NoError(t, os.WriteFile(path, saved, 0600))
	sendTick(t, ticks, done)
	assert.Equal(t, "success", waitForRefresh(t, store, done, 3).LastStatus)
	assert.Len(t, idp.tokenRequests(), 3)
}

// countingServer starts a server that answers with tokens and counts its
// requests.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		replyWithTokens(OIDCTokenResponse{AccessToken: xkms.SecretBytes("access")})(w)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

// TestDoOIDCTokenRequest_RefusesARedirectToAnotherOrigin proves that a
// redirect that repeats the body never takes it to another origin, nor from
// https to http.
func TestDoOIDCTokenRequest_RefusesARedirectToAnotherOrigin(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, https := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d https %t", status, https), func(t *testing.T) {
				other, requests := countingServer(t)
				redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, other.URL+"/token", status)
				})
				endpoint := httptest.NewUnstartedServer(redirect)
				if https {
					endpoint.StartTLS()
					previous := oidcTokenClient
					trusting := *previous
					trusting.Transport = endpoint.Client().Transport
					oidcTokenClient = &trusting
					t.Cleanup(func() { oidcTokenClient = previous })
				} else {
					endpoint.Start()
				}
				t.Cleanup(endpoint.Close)

				_, err := refreshTokens(endpoint.URL, "client", testClientSecret, []byte("old-refresh"), oidc.TokenEncodingForm)
				require.ErrorIs(t, err, ErrOIDCTokenRedirect)
				assert.NotContains(t, err.Error(), testClientSecret)
				assert.Zero(t, requests.Load())
			})
		}
	}
}

// TestDoOIDCTokenRequest_FollowsARedirectOnItsOrigin proves that a redirect
// within the origin still works, and that a loop of them ends.
func TestDoOIDCTokenRequest_FollowsARedirectOnItsOrigin(t *testing.T) {
	var loops atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, "/token", http.StatusPermanentRedirect)
		case "/loop":
			loops.Add(1)
			http.Redirect(w, r, "/loop", http.StatusTemporaryRedirect)
		default:
			if r.PostFormValue("client_secret") != testClientSecret {
				http.Error(w, "invalid client_secret", http.StatusUnauthorized)
				return
			}
			replyWithTokens(OIDCTokenResponse{AccessToken: xkms.SecretBytes("access")})(w)
		}
	}))
	defer server.Close()

	tokens, err := refreshTokens(server.URL+"/old", "client", testClientSecret, []byte("old-refresh"), oidc.TokenEncodingForm)
	require.NoError(t, err)
	defer tokens.Wipe()
	assert.Equal(t, "access", string(tokens.AccessToken))

	_, err = refreshTokens(server.URL+"/loop", "client", testClientSecret, []byte("old-refresh"), oidc.TokenEncodingForm)
	require.ErrorContains(t, err, "stopped after 10 redirects")
	assert.EqualValues(t, oidcTokenRequestRedirects, loops.Load())
}

func TestSameOrigin(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"https://idp.example.com/a", "https://IDP.example.com:443/b", true},
		{"http://idp.example.com", "http://idp.example.com:80", true},
		{"https://idp.example.com", "http://idp.example.com", false},
		{"https://idp.example.com", "http://idp.example.com:443", false},
		{"https://idp.example.com", "https://idp.example.com:8443", false},
		{"https://idp.example.com", "https://idp.example.com.evil.test", false},
	}
	for _, tt := range tests {
		a, err := url.Parse(tt.a)
		require.NoError(t, err)
		b, err := url.Parse(tt.b)
		require.NoError(t, err)
		assert.Equal(t, tt.want, sameOrigin(a, b), "%s and %s", tt.a, tt.b)
	}
}

// TestOIDCSaveClientSecretHint_FitsTheCall proves that the recovery hint
// names the backend and the token store the command ran with.
func TestOIDCSaveClientSecretHint_FitsTheCall(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]string
		want  string
	}{
		{name: "defaults",
			want: "save the client with 'xkey oidc providers add --client-secret', then use --provider NAME"},
		{name: "local", flags: map[string]string{"local": "true"},
			want: "save the client with 'xkey oidc providers add --client-secret SECRET --local', then use --provider NAME --local"},
		{name: "token store", flags: map[string]string{"token-store": "/srv/xkey/tokens"},
			want: "save the client with 'xkey oidc providers add --client-secret SECRET --token-store /srv/xkey/tokens', then use --provider NAME --token-store /srv/xkey/tokens"},
		{name: "both, a path to quote", flags: map[string]string{"local": "true", "token-store": "/srv/my $keys/tokens"},
			want: `save the client with 'xkey oidc providers add --client-secret SECRET --local --token-store "/srv/my \$keys/tokens"', then use --provider NAME --local --token-store "/srv/my \$keys/tokens"`},
		{name: "empty token store", flags: map[string]string{"token-store": ""},
			want: `save the client with 'xkey oidc providers add --client-secret SECRET --token-store ""', then use --provider NAME --token-store ""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "refresh"}
			cmd.Flags().Bool("local", false, "")
			cmd.Flags().String("token-store", defaultOIDCTokenStorePath, "")
			setOIDCFlags(t, cmd, tt.flags)
			assert.Equal(t, tt.want, oidcSaveClientSecretHint(cmd))
		})
	}
}
