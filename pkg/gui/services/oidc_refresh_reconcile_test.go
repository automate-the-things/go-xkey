package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	oidcaws "github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reconcileBackend calls onPut, when it is set, in every Put. Once armed, it
// stores the value and returns an error all the same.
type reconcileBackend struct {
	*storeThenFailProviderBackend
	onPut func()
}

func (b *reconcileBackend) Put(ctx context.Context, key string, value []byte) error {
	if b.onPut != nil {
		b.onPut()
	}
	return b.storeThenFailProviderBackend.Put(ctx, key, value)
}

func reconcileEntry(name string) *OIDCProviderEntry {
	entry := providerUndoEntry(name)
	entry.AutoRefresh = 3600
	return entry
}

// newReconcileService returns a service that has saved the providers "alpha"
// and "beta" and refreshes both, and the backend it saves to.
func newReconcileService(t *testing.T) (*OIDCService, *reconcileBackend) {
	t.Helper()

	backend := &reconcileBackend{
		storeThenFailProviderBackend: &storeThenFailProviderBackend{mockStorageBackend: newMockStorageBackend()},
	}
	svc := NewOIDCService(nil)
	require.NoError(t, svc.SetBackend(backend, "undo/"))
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	for _, name := range []string{"alpha", "beta"} {
		require.NoError(t, svc.AddProvider(reconcileEntry(name)))
		require.NoError(t, svc.StartAutoRefresh(name))
	}
	return svc, backend
}

func reconcileProcs(svc *OIDCService) map[string]*refreshProcess {
	svc.refreshMu.Lock()
	defer svc.refreshMu.Unlock()
	procs := make(map[string]*refreshProcess, len(svc.refreshProcs))
	for name, proc := range svc.refreshProcs {
		procs[name] = proc
	}
	return procs
}

// requireReconciled checks that exactly the refreshes of the names in running
// are left, that they are the ones in before, and that the others end.
func requireReconciled(t *testing.T, svc *OIDCService, before map[string]*refreshProcess, running ...string) {
	t.Helper()

	after := reconcileProcs(svc)
	require.Len(t, after, len(running))
	for _, name := range running {
		require.NotNil(t, before[name])
		require.Same(t, before[name], after[name])
		require.True(t, before[name].status.Load().Running)
	}
	for name, proc := range before {
		if after[name] == nil {
			require.Eventually(t, func() bool { return !proc.status.Load().Running }, 5*time.Second, 5*time.Millisecond)
		}
	}
}

// reconcileChanges are the three changes of the provider list.
var reconcileChanges = []struct {
	name    string
	change  func(svc *OIDCService) error
	running []string
}{
	{
		name:    "add",
		change:  func(svc *OIDCService) error { return svc.AddProvider(reconcileEntry("gamma")) },
		running: []string{"alpha", "beta"},
	},
	{
		name:    "update",
		change:  func(svc *OIDCService) error { return svc.UpdateProvider("alpha", reconcileEntry("alpha")) },
		running: []string{"alpha", "beta"},
	},
	{
		name:    "rename",
		change:  func(svc *OIDCService) error { return svc.UpdateProvider("alpha", reconcileEntry("gamma")) },
		running: []string{"beta"},
	},
	{
		name:    "delete",
		change:  func(svc *OIDCService) error { return svc.DeleteProvider("alpha") },
		running: []string{"beta"},
	},
}

// TestOIDCRefreshReconcile_Stored covers a change that was stored, with and
// without an error of the save.
func TestOIDCRefreshReconcile_Stored(t *testing.T) {
	for _, tt := range reconcileChanges {
		for _, armed := range []bool{false, true} {
			name := tt.name
			if armed {
				name += " despite the error"
			}
			t.Run(name, func(t *testing.T) {
				svc, backend := newReconcileService(t)
				before := reconcileProcs(svc)

				backend.armed = armed
				err := tt.change(svc)
				if armed {
					require.ErrorIs(t, err, errProviderUndoSave)
				} else {
					require.NoError(t, err)
				}
				requireReconciled(t, svc, before, tt.running...)
			})
		}
	}
}

// TestOIDCRefreshReconcile_NotStored covers a change that was not stored: the
// refreshes stay.
func TestOIDCRefreshReconcile_NotStored(t *testing.T) {
	for _, tt := range reconcileChanges {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend := newReconcileService(t)
			before := reconcileProcs(svc)

			backend.putErr = errProviderUndoSave
			require.ErrorIs(t, tt.change(svc), errProviderUndoSave)
			requireReconciled(t, svc, before, "alpha", "beta")
		})
	}
}

// TestOIDCRefreshReconcile_StoredListReplaced covers a failed save after which
// the stored list, written by someone else, no longer has a provider that the
// change did not name.
func TestOIDCRefreshReconcile_StoredListReplaced(t *testing.T) {
	const key = "undo/" + oidcProvidersBackendKey
	storedList := func(entry *OIDCProviderEntry) []byte {
		data, err := json.Marshal(oidcProvidersConfig{Providers: []OIDCProviderEntry{*entry}})
		require.NoError(t, err)
		return data
	}
	tests := []struct {
		name    string
		replace func(backend *reconcileBackend)
		running []string
	}{
		{
			name:    "one provider left",
			replace: func(b *reconcileBackend) { b.data[key] = storedList(reconcileEntry("alpha")) },
			running: []string{"alpha"},
		},
		{
			name:    "one provider left with another configuration",
			replace: func(b *reconcileBackend) { b.data[key] = []byte(`{"providers":[{"name":"alpha"}]}`) },
		},
		{
			name:    "nothing stored",
			replace: func(b *reconcileBackend) { delete(b.data, key) },
		},
	}
	for _, tt := range tests {
		for _, change := range reconcileChanges {
			t.Run(tt.name+"/"+change.name, func(t *testing.T) {
				svc, backend := newReconcileService(t)
				before := reconcileProcs(svc)

				tt.replace(backend)
				backend.putErr = errProviderUndoSave
				require.ErrorIs(t, change.change(svc), errProviderUndoSave)
				requireReconciled(t, svc, before, tt.running...)
			})
		}
	}
}

// TestOIDCRefreshReconcile_LockOrder checks that a change of the provider list
// is saved while nothing can store tokens or look a provider up, so that no
// refresh starts between the change and the end of the refreshes it removes.
func TestOIDCRefreshReconcile_LockOrder(t *testing.T) {
	for _, tt := range reconcileChanges {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend := newReconcileService(t)

			saves, unlocked := 0, 0
			backend.onPut = func() {
				saves++
				if svc.tokenWriteMu.TryLock() {
					unlocked++
					svc.tokenWriteMu.Unlock()
				}
				if svc.providersMu.TryRLock() {
					unlocked++
					svc.providersMu.RUnlock()
				}
			}
			require.NoError(t, tt.change(svc))
			require.Equal(t, 1, saves)
			require.Zero(t, unlocked, "saved without the locks")
		})
	}
}

// TestOIDCRefreshReconcile_SameNameAgain covers a provider that is added and
// started, under the name of a deleted one, while the delete is still running.
// Without one lock order it fails only now and then, as the timing decides;
// TestOIDCRefreshReconcile_LockOrder fails every time.
func TestOIDCRefreshReconcile_SameNameAgain(t *testing.T) {
	svc, backend := newReconcileService(t)
	before := reconcileProcs(svc)

	again := make(chan error, 1)
	var once sync.Once
	backend.onPut = func() {
		once.Do(func() {
			go func() {
				if err := svc.AddProvider(reconcileEntry("alpha")); err != nil {
					again <- err
					return
				}
				again <- svc.StartAutoRefresh("alpha")
			}()
		})
	}
	require.NoError(t, svc.DeleteProvider("alpha"))
	require.NoError(t, <-again)

	after := reconcileProcs(svc)
	require.Len(t, after, 2)
	require.Same(t, before["beta"], after["beta"])
	require.NotSame(t, before["alpha"], after["alpha"])
	require.True(t, after["alpha"].status.Load().Running)
	require.Eventually(t, func() bool { return !before["alpha"].status.Load().Running }, 5*time.Second, 5*time.Millisecond)
}

// TestOIDCRefreshReconcile_UnlistedDelete covers the delete of a provider that
// is not listed and still has a refresh.
func TestOIDCRefreshReconcile_UnlistedDelete(t *testing.T) {
	svc, _ := newReconcileService(t)
	before := reconcileProcs(svc)
	svc.providersMu.Lock()
	delete(svc.providers, "alpha")
	svc.providersMu.Unlock()

	require.ErrorIs(t, svc.DeleteProvider("alpha"), ErrOIDCProviderNotFound)
	requireReconciled(t, svc, before, "beta")
}

// TestOIDCRefreshReconcile_Concurrent runs changes, starts and status reads at
// the same time: they all end, and no refresh is left without its provider.
func TestOIDCRefreshReconcile_Concurrent(t *testing.T) {
	svc, _ := newReconcileService(t)

	var wg sync.WaitGroup
	for _, step := range []func(){
		func() { _ = svc.AddProvider(reconcileEntry("alpha")) },
		func() { _ = svc.DeleteProvider("alpha") },
		func() { _ = svc.UpdateProvider("alpha", reconcileEntry("gamma")) },
		func() { _ = svc.DeleteProvider("gamma") },
		func() { _ = svc.StartAutoRefresh("alpha") },
		func() { _ = svc.StartAutoRefresh("gamma") },
		func() { _, _ = svc.GetProvider("alpha"); _ = svc.GetAllRefreshStatus() },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				step()
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the changes and the refreshes block each other")
	}

	for name := range reconcileProcs(svc) {
		_, err := svc.GetProvider(name)
		assert.NoError(t, err, "refresh of %q has no provider", name)
	}
}

// TestOIDCRefreshReconcile_StartAWS covers an AWS refresh that is asked for
// while its provider leaves the list.
func TestOIDCRefreshReconcile_StartAWS(t *testing.T) {
	svc := NewOIDCService(nil)
	listAWSProvider(t, svc)
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	entry := &OIDCProviderEntry{AutoRefresh: 3600, AWSOutput: handlers.ModeNone}
	client := newFakeAWSTokenClient(t, "refresh-token")
	use := useOf(t, svc, "aws", false)

	require.NoError(t, svc.DeleteProvider("aws"))
	require.ErrorIs(t, svc.startAWSRefreshOf(use, entry, client, "refresh-token"), errOIDCLoginEnded)
	require.Empty(t, reconcileProcs(svc))
}

// TestOIDCRefreshReconcile_StartAWSEnded covers a sign-out, and another provider
// of the same name, between an AWS login and the start of its refresh: the
// refresh does not start.
func TestOIDCRefreshReconcile_StartAWSEnded(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(svc *OIDCService, entry *OIDCProviderEntry) error
		want   error
	}{
		{"logout", func(svc *OIDCService, _ *OIDCProviderEntry) error { return svc.Logout("aws") }, errOIDCProviderEnded},
		{"replaced", replaceProvider, errOIDCProviderEnded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, entry, _ := newAWSSession(t)
			login := useOf(t, svc, "aws", true)
			require.NoError(t, tt.change(svc, entry))

			err := svc.startAWSRefreshOf(login, entry, newFakeAWSTokenClient(t, "refresh-token"), "refresh-token")
			requireEnded(t, err, tt.want)
			require.Empty(t, reconcileProcs(svc))
		})
	}
}

// TestOIDCRefreshReconcile_BackendFileMissing covers a storage backend whose
// read fails because a file is missing underneath it: that does not say that
// no list has been stored.
func TestOIDCRefreshReconcile_BackendFileMissing(t *testing.T) {
	for _, tt := range reconcileChanges {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend := newReconcileService(t)
			before := reconcileProcs(svc)
			saved := svc.GetProviders()

			backend.putErr = errProviderUndoSave
			backend.getErr = &fs.PathError{Op: "open", Path: "volume", Err: os.ErrNotExist}
			require.ErrorIs(t, tt.change(svc), errProviderUndoSave)
			requireProviderUndoList(t, svc, saved)
			requireReconciled(t, svc, before, "alpha", "beta")
		})
	}
}

// TestOIDCRefreshReconcile_FileNotStored covers which errors of the provider
// file say that no list has been stored.
func TestOIDCRefreshReconcile_FileNotStored(t *testing.T) {
	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()

	_, err := svc.readProviders()
	require.True(t, svc.providersNotStored(err))
	require.False(t, svc.providersNotStored(xkms.ErrStorageNotFound))
}

// TestOIDCRefreshReconcile_FirstStart checks that the backends the service can
// be given say xkms.ErrStorageNotFound before a list has been stored, which
// the first start needs.
func TestOIDCRefreshReconcile_FirstStart(t *testing.T) {
	tests := []struct {
		name string
		open func(t *testing.T) xkms.StorageBackend
	}{
		{name: "memory", open: func(*testing.T) xkms.StorageBackend { return xkms.NewStorageMemory() }},
		{name: "file", open: func(t *testing.T) xkms.StorageBackend {
			backend, err := xkms.NewFileStorageBackend(t.TempDir())
			require.NoError(t, err)
			return backend
		}},
		{name: "barrier", open: func(t *testing.T) xkms.StorageBackend {
			svc := NewBarrierService(t.TempDir(), slog.Default())
			svc.SetContext(context.Background())
			require.NoError(t, svc.Initialize("reconcile-credential", "passphrase"))
			t.Cleanup(func() { _ = svc.Seal() })
			return svc.GetBackend()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := tt.open(t)
			_, err := backend.Get(context.Background(), "oidc/"+oidcProvidersBackendKey)
			require.ErrorIs(t, err, xkms.ErrStorageNotFound)

			svc := NewOIDCService(nil)
			require.NoError(t, svc.SetBackend(backend, "oidc/"))
			require.Empty(t, svc.GetProviders())
			require.NoError(t, svc.AddProvider(providerUndoEntry("alpha")))
		})
	}
}

// TestOIDCRefreshReconcile_Configuration covers a stored change of one setting:
// the refresh stops when it would do something else than the one that runs, and
// goes on when it would do the same.
func TestOIDCRefreshReconcile_Configuration(t *testing.T) {
	both := []string{"alpha", "beta"}
	tests := []struct {
		name    string
		change  func(entry *OIDCProviderEntry)
		running []string
	}{
		{name: "type", change: func(e *OIDCProviderEntry) { e.Type = OIDCProviderTypeAWS }},
		{name: "issuer", change: func(e *OIDCProviderEntry) { e.Issuer = "https://other.example.com" }},
		{name: "client", change: func(e *OIDCProviderEntry) { e.ClientID = "other-client" }},
		{name: "client secret", change: func(e *OIDCProviderEntry) { e.ClientSecret = "other" }},
		{name: "scopes", change: func(e *OIDCProviderEntry) { e.Scopes = []string{"openid"} }},
		{name: "interval", change: func(e *OIDCProviderEntry) { e.AutoRefresh = 7200 }},
		{name: "script", change: func(e *OIDCProviderEntry) { e.Exec = "true" }},
		{name: "region", change: func(e *OIDCProviderEntry) { e.AWSRegion = "us-east-1" }},
		{name: "profile", change: func(e *OIDCProviderEntry) { e.AWSProfile = "other" }},
		{name: "credentials file", change: func(e *OIDCProviderEntry) { e.AWSCredentialsFile = "other" }},
		{name: "output", change: func(e *OIDCProviderEntry) { e.AWSOutput = handlers.ModeNone }},
		{name: "cross device", change: func(e *OIDCProviderEntry) { e.AWSCrossDevice = true }},
		{name: "nothing", change: func(*OIDCProviderEntry) {}, running: both},
		{name: "log file", change: func(e *OIDCProviderEntry) { e.LogFile = "other.log" }, running: both},
	}
	for _, tt := range tests {
		if tt.running == nil {
			tt.running = []string{"beta"}
		}
		t.Run(tt.name, func(t *testing.T) {
			svc, backend := newReconcileService(t)
			before := reconcileProcs(svc)
			entry := reconcileEntry("alpha")
			tt.change(entry)

			// Not stored: the refresh stays.
			backend.putErr = errProviderUndoSave
			require.ErrorIs(t, svc.UpdateProvider("alpha", entry), errProviderUndoSave)
			requireReconciled(t, svc, before, both...)

			// Stored, with an error all the same.
			backend.putErr, backend.armed = nil, true
			require.ErrorIs(t, svc.UpdateProvider("alpha", entry), errProviderUndoSave)
			requireReconciled(t, svc, before, tt.running...)
		})
	}
}

// requireEnded checks that err says that a use of tokens ended because of reason.
func requireEnded(t *testing.T, err, reason error) {
	t.Helper()
	require.ErrorIs(t, err, errOIDCLoginEnded)
	require.ErrorContains(t, err, reason.Error())
}

// replaceProvider deletes the provider and adds entry, under the same name.
func replaceProvider(svc *OIDCService, entry *OIDCProviderEntry) error {
	if err := svc.DeleteProvider(entry.Name); err != nil {
		return err
	}
	return svc.AddProvider(entry)
}

// heldProvider is an identity provider that holds every refresh request until
// release is closed.
type heldProvider struct {
	url     string
	entered chan string // the refresh token of each request
	release chan struct{}
	aws     bool // answer with AWS credentials
	once    sync.Once
}

func (p *heldProvider) letGo() { p.once.Do(func() { close(p.release) }) }

func newHeldProvider(t *testing.T) *heldProvider {
	t.Helper()

	p := &heldProvider{entered: make(chan string, 16), release: make(chan struct{})}
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Cleanup(p.letGo)
	p.url = server.URL

	answer := func(w http.ResponseWriter, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{
			"issuer":                 p.url,
			"authorization_endpoint": p.url + "/authorize",
			"token_endpoint":         p.url + "/token",
			"jwks_uri":               p.url + "/jwks",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		kind := "login"
		if r.FormValue("grant_type") == "refresh_token" {
			kind = "answered"
			p.entered <- r.FormValue("refresh_token")
			<-p.release
		}
		if p.aws {
			answer(w, awsAnswer())
			return
		}
		answer(w, map[string]any{
			"access_token":  kind + "-access",
			"refresh_token": kind + "-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	})
	return p
}

// waitEntered waits for a refresh request and returns its refresh token.
func (p *heldProvider) waitEntered(t *testing.T) string {
	t.Helper()
	select {
	case token := <-p.entered:
		return token
	case <-time.After(10 * time.Second):
		t.Fatal("no refresh request arrived")
		return ""
	}
}

// newHeldService returns a service that lists the entry "alpha" of p, with
// stored tokens.
func newHeldService(t *testing.T, p *heldProvider, change func(entry *OIDCProviderEntry)) (*OIDCService, func() *OIDCProviderEntry) {
	t.Helper()

	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()
	svc.SetTokenStore(newTestOIDCTokenStore(t))
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	newEntry := func() *OIDCProviderEntry {
		entry := providerUndoEntry("alpha")
		entry.Issuer = p.url
		if change != nil {
			change(entry)
		}
		return entry
	}
	require.NoError(t, svc.AddProvider(newEntry()))
	require.NoError(t, svc.tokenStore.Save(p.url, &oidc.TokenResponse{AccessToken: "first-access", RefreshToken: "first-refresh"}))
	return svc, newEntry
}

func requireStoredAccess(t *testing.T, svc *OIDCService, issuer, want string) {
	t.Helper()
	stored, err := svc.tokenStore.Load(issuer)
	require.NoError(t, err)
	require.Equal(t, want, stored.AccessToken)
}

// TestOIDCRefreshReplaced_Loop covers a provider that is deleted and added
// again while its automatic refresh waits for the token endpoint: the old
// refresh keeps the tokens of the new provider and runs no script.
func TestOIDCRefreshReplaced_Loop(t *testing.T) {
	provider := newHeldProvider(t)
	marker := filepath.Join(t.TempDir(), "marker")
	svc, newEntry := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
		entry.AutoRefresh = 1
		entry.Exec = "touch '" + marker + "'"
	})
	require.NoError(t, svc.StartAutoRefresh("alpha"))
	proc := reconcileProcs(svc)["alpha"]
	provider.waitEntered(t)

	require.NoError(t, replaceProvider(svc, newEntry()))
	require.NoError(t, svc.tokenStore.Save(provider.url, &oidc.TokenResponse{AccessToken: "second-access"}))
	provider.letGo()

	require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
	requireStoredAccess(t, svc, provider.url, "second-access")
	require.NoFileExists(t, marker)
}

// TestOIDCRefreshReplaced_LoopGoesOn covers the same refresh for a provider
// that stays: it stores the tokens and gives them to the script.
func TestOIDCRefreshReplaced_LoopGoesOn(t *testing.T) {
	provider := newHeldProvider(t)
	marker := filepath.Join(t.TempDir(), "marker")
	svc, newEntry := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
		entry.AutoRefresh = 1
		entry.Exec = "printf %s \"$OIDC_ACCESS_TOKEN\" > '" + marker + ".new' && mv '" + marker + ".new' '" + marker + "'"
	})
	require.NoError(t, svc.StartAutoRefresh("alpha"))
	provider.waitEntered(t)
	require.NoError(t, svc.UpdateProvider("alpha", newEntry()))
	provider.letGo()

	require.Eventually(t, func() bool { _, err := os.Stat(marker); return err == nil }, 10*time.Second, 5*time.Millisecond)
	data, err := os.ReadFile(marker)
	require.NoError(t, err)
	require.Equal(t, "answered-access", string(data))
	requireStoredAccess(t, svc, provider.url, "answered-access")
}

// TestOIDCRefreshReplaced_ByHand covers a refresh that the user started, with a
// change of the provider while it waits for the token endpoint.
func TestOIDCRefreshReplaced_ByHand(t *testing.T) {
	tests := []struct {
		name    string
		change  func(svc *OIDCService, entry *OIDCProviderEntry) error
		wantErr error
	}{
		{name: "replaced", change: replaceProvider, wantErr: errOIDCLoginEnded},
		{
			name:    "deleted",
			change:  func(svc *OIDCService, entry *OIDCProviderEntry) error { return svc.DeleteProvider(entry.Name) },
			wantErr: errOIDCLoginEnded,
		},
		{
			name: "same configuration",
			change: func(svc *OIDCService, entry *OIDCProviderEntry) error {
				return svc.UpdateProvider(entry.Name, entry)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newHeldProvider(t)
			svc, newEntry := newHeldService(t, provider, nil)

			type outcome struct {
				info *OIDCTokenInfo
				err  error
			}
			done := make(chan outcome, 1)
			go func() {
				info, err := svc.RefreshToken("alpha")
				done <- outcome{info, err}
			}()
			provider.waitEntered(t)
			require.NoError(t, tt.change(svc, newEntry()))
			provider.letGo()

			got := <-done
			if tt.wantErr != nil {
				require.ErrorIs(t, got.err, tt.wantErr)
				require.Nil(t, got.info)
				requireStoredAccess(t, svc, provider.url, "first-access")
				return
			}
			require.NoError(t, got.err)
			require.Equal(t, "alpha", got.info.Provider)
			requireStoredAccess(t, svc, provider.url, "answered-access")
		})
	}
}

// lockCheckHandler is an output that counts its calls, and those during which
// every lock of the service came free. Another goroutine, such as a refresh loop
// that was stopped and now ends, may hold a lock for a moment. A lock that the
// caller of Handle holds does not come free before Handle returns.
type lockCheckHandler struct {
	svc          *OIDCService
	calls, freed int
}

func (h *lockCheckHandler) Name() string { return "lock check" }

func (h *lockCheckHandler) Handle(context.Context, *handlers.TokenData) error {
	h.calls++
	deadline := time.Now().Add(5 * time.Second)
	for _, mu := range []sync.Locker{&h.svc.tokenWriteMu, &h.svc.providersMu, &h.svc.refreshMu, &h.svc.tokenStoreMu} {
		for !mu.(interface{ TryLock() bool }).TryLock() {
			if time.Now().After(deadline) {
				return errProviderUndoSave
			}
			time.Sleep(time.Millisecond)
		}
		mu.Unlock()
	}
	h.freed++
	return errProviderUndoSave
}

// TestOIDCRefreshReplaced_Output covers the time between the answer of the token
// endpoint and the output: a refresh that was stopped, or whose provider was
// replaced, writes no credentials and runs no script. Every output runs without
// a lock of the service.
func TestOIDCRefreshReplaced_Output(t *testing.T) {
	tests := []struct {
		name    string
		change  func(svc *OIDCService) error
		wantErr error
	}{
		{name: "current", change: func(*OIDCService) error { return nil }},
		{
			name:    "stopped",
			change:  func(svc *OIDCService) error { return svc.StopAutoRefresh("alpha") },
			wantErr: errOIDCRefreshStopped,
		},
		{
			name:    "replaced",
			change:  func(svc *OIDCService) error { return replaceProvider(svc, reconcileEntry("alpha")) },
			wantErr: errOIDCProviderEnded,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newReconcileService(t)
			proc := loopOf(t, svc, "alpha")
			stored := roundOf(t, svc, proc)
			require.NoError(t, tt.change(svc))

			output := &lockCheckHandler{svc: svc}
			err := svc.handOverAWS(proc.use, output, &handlers.TokenData{}, "during the refresh")
			if tt.wantErr != nil {
				requireEnded(t, err, tt.wantErr)
				require.Zero(t, output.calls)
			} else {
				require.ErrorIs(t, err, errProviderUndoSave)
				require.Equal(t, 1, output.calls)
				require.Equal(t, 1, output.freed)
			}

			marker := filepath.Join(t.TempDir(), "marker")
			svc.runTokenScript(stored, "touch '"+marker+"'")
			if tt.wantErr != nil {
				require.NoFileExists(t, marker)
				_, err = svc.runScript(context.Background(), stored, "true")
				requireEnded(t, err, tt.wantErr)
			} else {
				require.FileExists(t, marker)
			}
			require.Empty(t, svc.steps)
		})
	}
}

// TestOIDCRefreshReplaced_AWSLoop covers an AWS provider that is replaced while
// its refresh waits for the token endpoint: the refresh ends without a result.
func TestOIDCRefreshReplaced_AWSLoop(t *testing.T) {
	provider := newHeldProvider(t)
	key, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	client, err := oidcaws.NewClient(&oidcaws.ClientConfig{Region: "us-east-1", TokenEndpointOverride: provider.url + "/token"}, key)
	require.NoError(t, err)

	svc := NewOIDCService(nil)
	listAWSProvider(t, svc)
	entry, err := svc.GetProvider("aws")
	require.NoError(t, err)
	started := *entry
	started.AutoRefresh = 1
	require.NoError(t, svc.startAWSAutoRefresh("aws", &started, client, "refresh-token"))
	proc := reconcileProcs(svc)["aws"]
	provider.waitEntered(t)

	require.NoError(t, replaceProvider(svc, entry))
	provider.letGo()
	require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
	require.Zero(t, proc.status.Load().RefreshCount)
}

// TestOIDCRefreshReplaced_Login covers a provider that is deleted and added
// again while the browser sign-in runs: the login fails, keeps the tokens and
// the credentials of the new provider, and starts no script and no refresh. A
// provider that stays gets them all, with the tokens of the login.
func TestOIDCRefreshReplaced_Login(t *testing.T) {
	for _, providerType := range []OIDCProviderType{OIDCProviderTypeStandard, OIDCProviderTypeAWS} {
		for _, replaced := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/replaced=%t", providerType, replaced), func(t *testing.T) {
				port := freePort(t)
				dir := t.TempDir()
				marker, credentials := filepath.Join(dir, "marker"), filepath.Join(dir, "credentials")
				svc := NewOIDCService(nil)
				svc.dataDir = t.TempDir()
				svc.SetTokenStore(newTestOIDCTokenStore(t))
				svc.SetCallback("127.0.0.1", port)
				t.Cleanup(func() { _ = svc.StopAllRefresh() })

				entry := reconcileEntry("alpha")
				entry.Type = providerType
				entry.RedirectURL = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
				entry.AWSRegion = "us-east-1"
				entry.AWSOutput = handlers.ModeAWSCredentials
				entry.AWSCredentialsFile = credentials
				if providerType == OIDCProviderTypeAWS {
					svc.SetAWSEndpointOverrides("", newAWSLoginServer(t))
				} else {
					entry.Issuer = newHeldProvider(t).url
					entry.Exec = "printf '%s %s' \"$OIDC_ACCESS_TOKEN\" \"${OIDC_EXPIRES_AT:+expires}\" > '" + marker + ".new' && mv '" + marker + ".new' '" + marker + "'"
				}
				require.NoError(t, svc.AddProvider(entry))

				svc.SetBrowserOpen(func(authURL string) error {
					if replaced {
						again := *entry
						if err := replaceProvider(svc, &again); err != nil {
							return err
						}
						if err := svc.tokenStore.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "second-access"}); err != nil {
							return err
						}
					}
					return answerSignIn(port)(authURL)
				})
				result, err := svc.Login("alpha")
				require.NoError(t, err)

				if replaced {
					require.False(t, result.Success)
					require.Contains(t, result.Error, errOIDCLoginEnded.Error())
					require.Contains(t, result.Error, errOIDCProviderEnded.Error())
					requireStoredAccess(t, svc, entry.Issuer, "second-access")
					require.NoFileExists(t, credentials)
					require.Never(t, func() bool {
						_, err := os.Stat(marker)
						return err == nil || len(reconcileProcs(svc)) > 0
					}, 200*time.Millisecond, 10*time.Millisecond)
					return
				}
				require.True(t, result.Success, "login error: %s", result.Error)
				// The start runs after the login has returned.
				require.Eventually(t, func() bool { return len(reconcileProcs(svc)) > 0 }, 10*time.Second, 5*time.Millisecond)
				if providerType == OIDCProviderTypeAWS {
					require.FileExists(t, credentials)
					return
				}
				require.Eventually(t, func() bool { _, err := os.Stat(marker); return err == nil }, 10*time.Second, 5*time.Millisecond)
				data, err := os.ReadFile(marker)
				require.NoError(t, err)
				require.Equal(t, "login-access expires", string(data))
			})
		}
	}
}

// newLoginService returns a service whose only provider, "alpha" of that type, is
// ready to sign in, and its entry. The login calls whileOpen while the browser
// is open, and then gets its answer.
func newLoginService(t *testing.T, providerType OIDCProviderType, whileOpen func(svc *OIDCService, entry *OIDCProviderEntry) error) (*OIDCService, *OIDCProviderEntry) {
	t.Helper()
	port := freePort(t)
	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()
	svc.SetTokenStore(newTestOIDCTokenStore(t))
	svc.SetCallback("127.0.0.1", port)
	t.Cleanup(func() { _ = svc.StopAllRefresh() })

	dir := t.TempDir()
	entry := reconcileEntry("alpha")
	entry.Type = providerType
	entry.RedirectURL = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
	entry.AWSRegion = "us-east-1"
	entry.AWSOutput = handlers.ModeAWSCredentials
	entry.AWSCredentialsFile = filepath.Join(dir, "credentials")
	if providerType == OIDCProviderTypeAWS {
		svc.SetAWSEndpointOverrides("", newAWSLoginServer(t))
	} else {
		entry.Issuer = newHeldProvider(t).url
		entry.Exec = "touch '" + filepath.Join(dir, "marker") + "'"
	}
	require.NoError(t, svc.AddProvider(entry))
	svc.SetBrowserOpen(func(authURL string) error {
		if err := whileOpen(svc, entry); err != nil {
			return err
		}
		return answerSignIn(port)(authURL)
	})
	return svc, entry
}

// requireLoginDiscarded checks that a login ended with want and left nothing
// behind: no session or refresh, no credentials and no script.
func requireLoginDiscarded(t *testing.T, svc *OIDCService, entry *OIDCProviderEntry, want error) {
	t.Helper()
	result, err := svc.Login("alpha")
	require.NoError(t, err)
	require.False(t, result.Success)
	require.Contains(t, result.Error, want.Error())
	require.Nil(t, result.Token)
	require.Empty(t, reconcileProcs(svc))
	dir := filepath.Dir(entry.AWSCredentialsFile)
	require.NoFileExists(t, filepath.Join(dir, "credentials"))
	require.NoFileExists(t, filepath.Join(dir, "marker"))
}

// TestOIDCLogin_SessionEnded covers a sign-in whose user signs out, or signs in
// again, while the browser is open: the late answer changes neither.
func TestOIDCLogin_SessionEnded(t *testing.T) {
	again := func(svc *OIDCService, entry *OIDCProviderEntry) error {
		if err := svc.tokenStore.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "second-access"}); err != nil {
			return err
		}
		_, login, _, err := svc.beginTokenUse(context.Background(), "alpha", true)
		if err != nil {
			return err
		}
		defer svc.releaseUse(login)
		if err := svc.finishUse(login, "in the test"); err != nil {
			return err
		}
		svc.showSummary(login, &OIDCTokenInfo{Provider: "alpha"})
		return nil
	}
	logout := func(svc *OIDCService, _ *OIDCProviderEntry) error { return svc.Logout("alpha") }

	for _, providerType := range []OIDCProviderType{OIDCProviderTypeStandard, OIDCProviderTypeAWS} {
		t.Run(string(providerType)+"/signed out", func(t *testing.T) {
			svc, entry := newLoginService(t, providerType, logout)
			requireLoginDiscarded(t, svc, entry, errOIDCProviderEnded)
			require.Empty(t, svc.GetAllTokens())
			_, err := svc.tokenStore.Load(entry.Issuer)
			require.Error(t, err)
		})
		t.Run(string(providerType)+"/signed in again", func(t *testing.T) {
			svc, entry := newLoginService(t, providerType, again)
			requireLoginDiscarded(t, svc, entry, errOIDCNewerLogin)
			requireStoredAccess(t, svc, entry.Issuer, "second-access")
			require.Equal(t, []string{"alpha"}, shownTokens(svc))
		})
	}
}

// TestOIDCLogin_SettingsChanged covers a setting that only the sign-in uses and
// that changes while the browser is open: the sign-in fails and stores nothing,
// and a running refresh goes on.
func TestOIDCLogin_SettingsChanged(t *testing.T) {
	for name, change := range map[string]func(entry *OIDCProviderEntry){
		"dpop":     func(entry *OIDCProviderEntry) { entry.DPoP = true },
		"redirect": func(entry *OIDCProviderEntry) { entry.RedirectURL += "/changed" },
	} {
		t.Run(name, func(t *testing.T) {
			var before map[string]*refreshProcess
			svc, entry := newLoginService(t, OIDCProviderTypeStandard, func(svc *OIDCService, entry *OIDCProviderEntry) error {
				if err := svc.StartAutoRefresh("alpha"); err != nil {
					return err
				}
				before = reconcileProcs(svc)
				changed := *entry
				change(&changed)
				return svc.UpdateProvider("alpha", &changed)
			})
			result, err := svc.Login("alpha")
			require.NoError(t, err)
			require.False(t, result.Success)
			require.Contains(t, result.Error, errOIDCProviderChanged.Error())
			requireReconciled(t, svc, before, "alpha")
			_, err = svc.tokenStore.Load(entry.Issuer)
			require.Error(t, err)
			require.Empty(t, svc.GetAllTokens())
		})
	}
}

// failingStore is a token store whose Save fails after it has called onSave.
type failingStore struct {
	oidc.TokenStore
	onSave  func(issuer string, tokens *oidc.TokenResponse) error
	loadErr error
}

func (s *failingStore) Save(issuer string, tokens *oidc.TokenResponse) error {
	if err := s.onSave(issuer, tokens); err != nil {
		return err
	}
	return errProviderUndoSave
}

func (s *failingStore) Load(issuer string) (*oidc.TokenResponse, error) {
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	return s.TokenStore.Load(issuer)
}

// failedSaves are what a failed save can leave: whether the login before ends,
// the stored access token when it is not the one before, and whether the
// provider is still shown with tokens.
var failedSaves = []struct {
	name    string
	fail    func(store *failingStore)
	ends    bool
	renewed bool
	shown   bool
}{
	{
		name:  "refused",
		fail:  func(store *failingStore) { store.onSave = func(string, *oidc.TokenResponse) error { return nil } },
		shown: true,
	},
	{
		name:    "stored despite the error",
		fail:    func(store *failingStore) { store.onSave = store.TokenStore.Save },
		ends:    true,
		renewed: true,
		shown:   true,
	},
	{
		name: "lost",
		fail: func(store *failingStore) {
			store.onSave = func(issuer string, _ *oidc.TokenResponse) error { return store.Delete(issuer) }
		},
		ends: true,
	},
	{
		name: "unreadable",
		fail: func(store *failingStore) {
			store.onSave = func(string, *oidc.TokenResponse) error {
				store.loadErr = errors.New("token save test: read failed")
				return nil
			}
		},
		shown: true,
	},
}

// failSaves stores the tokens "first-access" for the issuer, shows them, and lets
// every later save fail. It returns the error of such a save.
func failSaves(t *testing.T, svc *OIDCService, issuer string, fail func(store *failingStore)) error {
	t.Helper()
	require.NoError(t, svc.tokenStore.Save(issuer, &oidc.TokenResponse{AccessToken: "first-access", RefreshToken: "first-refresh"}))
	store := &failingStore{TokenStore: svc.tokenStore}
	fail(store)
	svc.SetTokenStore(store)
	require.Equal(t, []string{"alpha"}, shownTokens(svc))
	return &WrappedError{Msg: oidcTokenSaveContext, Err: errProviderUndoSave}
}

// TestOIDCTokenSave_Login covers a login whose tokens cannot be saved: it fails,
// and what is stored then says whether the login before goes on. Nothing runs for tokens
// that are not stored.
func TestOIDCTokenSave_Login(t *testing.T) {
	for _, tt := range failedSaves {
		t.Run(tt.name, func(t *testing.T) {
			svc, entry := newLoginService(t, OIDCProviderTypeStandard, func(*OIDCService, *OIDCProviderEntry) error { return nil })
			want := failSaves(t, svc, entry.Issuer, tt.fail)
			before := useOf(t, svc, "alpha", false)

			requireLoginDiscarded(t, svc, entry, want)
			require.Equal(t, tt.ends, before.live.Err() != nil)
			svc.tokenStore.(*failingStore).loadErr = nil
			summary, shown := svc.summaries["alpha"]
			require.Equal(t, tt.shown, shown)
			if shown {
				require.Equal(t, tt.renewed, summary.info.ExpiresAt != "")
				requireStoredAccess(t, svc, entry.Issuer, map[bool]string{false: "first-access", true: "login-access"}[tt.renewed])
			}
		})
	}
	t.Run("without a store", func(t *testing.T) {
		svc, entry := newLoginService(t, OIDCProviderTypeStandard, func(*OIDCService, *OIDCProviderEntry) error { return nil })
		svc.SetTokenStore(nil)
		requireLoginDiscarded(t, svc, entry, ErrOIDCTokenStoreUnavailable)
		require.Empty(t, svc.GetAllTokens())
	})
}

// TestOIDCTokenSave_StoreReplaced covers a login whose store is replaced during
// a save that fails: the login has ended, so it ends nothing of the provider.
func TestOIDCTokenSave_StoreReplaced(t *testing.T) {
	svc, entry := newLoginService(t, OIDCProviderTypeStandard, func(*OIDCService, *OIDCProviderEntry) error { return nil })
	loop := loopOf(t, svc, "alpha")
	login := useOf(t, svc, "alpha", true)
	store := &failingStore{TokenStore: svc.tokenStore}
	store.onSave = func(issuer string, tokens *oidc.TokenResponse) error {
		svc.SetTokenStore(newTestOIDCTokenStore(t))
		return store.TokenStore.Save(issuer, tokens)
	}

	err := svc.saveTokens(store, login, entry.Issuer, &oidc.TokenResponse{AccessToken: "login-access"}, "during the login")
	require.ErrorIs(t, err, errProviderUndoSave)
	require.ErrorIs(t, err, ErrOIDCTokenStoreUnavailable)
	require.NoError(t, loop.use.live.Err())
	require.Empty(t, svc.GetAllTokens())
}

// TestOIDCTokenSave_Refresh covers a refresh whose tokens cannot be saved.
func TestOIDCTokenSave_Refresh(t *testing.T) {
	for _, tt := range failedSaves {
		t.Run(tt.name, func(t *testing.T) {
			provider := newHeldProvider(t)
			provider.letGo()
			svc, _ := newHeldService(t, provider, nil)
			want := failSaves(t, svc, provider.url, tt.fail)
			before := useOf(t, svc, "alpha", false)

			info, err := svc.RefreshToken("alpha")
			require.ErrorContains(t, err, want.Error())
			require.Nil(t, info)
			// A refresh is no new login, so only the loss of the tokens ends the
			// one before.
			require.Equal(t, tt.ends && !tt.renewed, before.live.Err() != nil)
			summary, shown := svc.summaries["alpha"]
			require.Equal(t, tt.shown, shown)
			require.Equal(t, tt.renewed, summary.info.ExpiresAt != "")
		})
	}
}

// TestOIDCTokenSave_Script covers an auto-refresh whose tokens cannot be saved:
// it shows the error and runs no script.
func TestOIDCTokenSave_Script(t *testing.T) {
	provider := newHeldProvider(t)
	provider.letGo()
	marker := filepath.Join(t.TempDir(), "marker")
	svc, _ := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
		entry.AutoRefresh = 1
		entry.Exec = "touch '" + marker + "'"
	})
	want := failSaves(t, svc, provider.url, failedSaves[0].fail)
	require.NoError(t, svc.StartAutoRefresh("alpha"))
	proc := reconcileProcs(svc)["alpha"]
	require.Eventually(t, func() bool { return proc.status.Load().RefreshCount > 0 }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, want.Error(), proc.status.Load().LastError)
	require.NoFileExists(t, marker)
}

// TestOIDCRefreshStore covers a refresh while no token store is there yet: that
// is its error, also when the store is installed meanwhile.
func TestOIDCRefreshStore(t *testing.T) {
	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()
	require.NoError(t, svc.AddProvider(reconcileEntry("alpha")))
	_, err := svc.refreshStoredTokens(context.Background(), "alpha")
	require.ErrorIs(t, err, ErrOIDCTokenStoreUnavailable)

	store := newTestOIDCTokenStore(t)
	for range 100 {
		svc.SetTokenStore(nil)
		start, installed := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(installed)
			<-start
			svc.SetTokenStore(store)
		}()
		close(start)
		_, err := svc.RefreshToken("alpha")
		if !errors.Is(err, ErrOIDCTokenStoreUnavailable) {
			require.ErrorIs(t, err, ErrOIDCTokenNotFound)
		}
		<-installed
	}
}

// newAWSLoginServer returns the URL of a token endpoint that answers an AWS
// sign-in with credentials and a refresh token.
func newAWSLoginServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awsAnswer())
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// awsAnswer is what a token endpoint of AWS answers.
func awsAnswer() map[string]any {
	return map[string]any{
		"access_token": map[string]any{
			"access_key_id":     "TESTACCESSKEYID1",
			"secret_access_key": "secret",
			"session_token":     "sessiontoken",
			"expiration":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
		"token_type":    "DPoP",
		"expires_in":    3600,
		"refresh_token": "refresh-token",
	}
}

// freePort returns a port of 127.0.0.1 that nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	return listener.Addr().(*net.TCPAddr).Port
}

// answerSignIn is a browser that answers the sign-in at once.
func answerSignIn(port int) BrowserOpenFunc {
	return func(authURL string) error {
		u, err := url.Parse(authURL)
		if err != nil {
			return err
		}
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/oauth/callback?code=test-code&state=%s",
			port, url.QueryEscape(u.Query().Get("state")))) //nolint:noctx // fixed test-local callback URL
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
}

// beforeLoadStore calls onLoad, when it is set, before every Load.
type beforeLoadStore struct {
	oidc.TokenStore
	onLoad func()
}

func (s *beforeLoadStore) Load(issuer string) (*oidc.TokenResponse, error) {
	if s.onLoad != nil {
		s.onLoad()
	}
	return s.TokenStore.Load(issuer)
}

// TestOIDCRefreshSession_ByHandLoad covers a provider that is deleted, added
// again and signed in while a refresh by hand is about to load the token: the
// old refresh does not send the refresh token of the new session.
func TestOIDCRefreshSession_ByHandLoad(t *testing.T) {
	provider := newHeldProvider(t)
	svc, newEntry := newHeldService(t, provider, nil)
	store := &beforeLoadStore{TokenStore: svc.tokenStore}
	svc.SetTokenStore(store)

	replaced := make(chan error, 1)
	var once sync.Once
	store.onLoad = func() {
		once.Do(func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				err := replaceProvider(svc, newEntry())
				if err == nil {
					err = store.Save(provider.url, &oidc.TokenResponse{AccessToken: "second-access", RefreshToken: "second-refresh"})
				}
				// The refresh in flight gets its answer after the replacement.
				provider.letGo()
				replaced <- err
			}()
			// The replacement ends here only when nothing holds it back.
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
			}
		})
	}

	_, err := svc.RefreshToken("alpha")
	require.ErrorIs(t, err, errOIDCLoginEnded)
	require.NoError(t, <-replaced)
	select {
	case used := <-provider.entered:
		require.Equal(t, "first-refresh", used)
	default:
	}
	requireStoredAccess(t, svc, provider.url, "second-access")
}

// TestOIDCRefreshSession_ReplacedBefore covers a refresh whose provider was
// replaced before it loads the token: it asks the token endpoint for nothing.
func TestOIDCRefreshSession_ReplacedBefore(t *testing.T) {
	provider := newHeldProvider(t)
	provider.letGo()
	svc, newEntry := newHeldService(t, provider, nil)
	proc := loopOf(t, svc, "alpha")
	require.NoError(t, replaceProvider(svc, newEntry()))

	_, err := svc.refreshStoredTokens(proc.use.live, "alpha")
	require.ErrorIs(t, err, errOIDCLoginEnded)
	require.Empty(t, provider.entered)
}

// sessionChanges are the ways a session ends while its refresh is in flight,
// with the access token that is stored after it; empty is none.
var sessionChanges = []struct {
	name   string
	change func(svc *OIDCService, entry *OIDCProviderEntry) error
	want   string
}{
	{name: "replaced", change: replaceProvider, want: "first-access"},
	{
		name:   "deleted",
		change: func(svc *OIDCService, entry *OIDCProviderEntry) error { return svc.DeleteProvider(entry.Name) },
		want:   "first-access",
	},
	{
		name:   "logout",
		change: func(svc *OIDCService, entry *OIDCProviderEntry) error { return svc.Logout(entry.Name) },
	},
	{
		name: "signed in again",
		change: func(svc *OIDCService, entry *OIDCProviderEntry) error {
			result, err := svc.Login(entry.Name)
			if err == nil && !result.Success {
				err = &MessageError{Msg: result.Error}
			}
			return err
		},
		want: "login-access",
	},
}

// TestOIDCRefreshSession_Ended covers a session that ends while a refresh of it
// waits for the token endpoint: the answer is discarded, also when the refresh
// had been stopped before.
func TestOIDCRefreshSession_Ended(t *testing.T) {
	for _, tt := range sessionChanges {
		for _, kind := range []string{"by hand", "automatic", "stopped"} {
			t.Run(tt.name+"/"+kind, func(t *testing.T) {
				provider := newHeldProvider(t)
				port := freePort(t)
				svc, newEntry := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
					entry.AutoRefresh = 1
					entry.RedirectURL = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
				})
				svc.SetCallback("127.0.0.1", port)
				svc.SetBrowserOpen(answerSignIn(port))

				ended := make(chan error, 1)
				if kind == "by hand" {
					go func() {
						_, err := svc.RefreshToken("alpha")
						ended <- err
					}()
				} else {
					proc := loopOf(t, svc, "alpha")
					entry := newEntry()
					go func() {
						svc.refreshLoop(proc.use.live, proc, entry)
						ended <- nil
					}()
				}
				require.Equal(t, "first-refresh", provider.waitEntered(t))
				if kind == "stopped" {
					require.NoError(t, svc.StopAutoRefresh("alpha"))
				}
				require.NoError(t, tt.change(svc, newEntry()))
				// Stops the loop of the new login.
				require.NoError(t, svc.StopAutoRefresh("alpha"))
				if kind != "by hand" {
					// The change ends the exchange before it is answered.
					select {
					case err := <-ended:
						ended <- err
					case <-time.After(10 * time.Second):
						t.Fatal("the exchange goes on")
					}
				}
				provider.letGo()

				err := <-ended
				if kind == "by hand" {
					require.Error(t, err)
				}
				if tt.want == "" {
					_, err := svc.tokenStore.Load(provider.url)
					require.ErrorIs(t, err, oidc.ErrTokenNotFound)
					return
				}
				requireStoredAccess(t, svc, provider.url, tt.want)
			})
		}
	}
}

// TestOIDCRefreshStopped_ExchangeFinishes covers an ordinary stop while the
// refresh waits for the token endpoint: it stores the token, runs no script and
// asks no second time.
func TestOIDCRefreshStopped_ExchangeFinishes(t *testing.T) {
	provider := newHeldProvider(t)
	marker := filepath.Join(t.TempDir(), "marker")
	svc, _ := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
		entry.AutoRefresh = 1
		entry.Exec = "touch '" + marker + "'"
	})
	require.NoError(t, svc.StartAutoRefresh("alpha"))
	proc := reconcileProcs(svc)["alpha"]
	provider.waitEntered(t)

	require.NoError(t, svc.StopAutoRefresh("alpha"))
	require.Empty(t, svc.GetAllRefreshStatus())
	provider.letGo()

	require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
	requireStoredAccess(t, svc, provider.url, "answered-access")
	require.NoFileExists(t, marker)
	_, err := svc.refreshStoredTokens(proc.use.live, "alpha")
	requireEnded(t, err, errOIDCRefreshStopped)
	require.Empty(t, provider.entered)
}

// TestOIDCSetTokenStore_Uses covers a replaced token store: a standard sign-in
// ends at once and its tokens are not shown any more, but an AWS sign-in, which
// stores nothing there, goes on.
func TestOIDCSetTokenStore_Uses(t *testing.T) {
	svc, _, _ := newAWSSession(t)
	require.NoError(t, svc.AddProvider(reconcileEntry("alpha")))
	aws, standard := useOf(t, svc, "aws", true), useOf(t, svc, "alpha", true)
	svc.showSummary(standard, &OIDCTokenInfo{Provider: "alpha"})

	svc.SetTokenStore(nil)
	require.ErrorIs(t, context.Cause(standard.live), errOIDCStoreChanged)
	require.NoError(t, aws.live.Err())
	require.Equal(t, []string{"aws"}, shownTokens(svc))
}

// TestOIDCClose_Waiting covers the end of the service while a refresh waits for
// the token endpoint: a login that waits ends at once and not after the refresh,
// and what begins meanwhile ends too.
func TestOIDCClose_Waiting(t *testing.T) {
	provider := newHeldProvider(t)
	svc, _ := newHeldService(t, provider, func(entry *OIDCProviderEntry) { entry.AutoRefresh = 1 })
	svc.shutdownWait = time.Minute
	require.NoError(t, svc.StartAutoRefresh("alpha"))
	provider.waitEntered(t)
	login := useOf(t, svc, "alpha", true)

	closed := make(chan error, 1)
	go func() { closed <- svc.Close() }()
	select {
	case <-login.live.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the login waits for the refresh")
	}
	late := useOf(t, svc, "alpha", false)
	provider.letGo()
	require.NoError(t, <-closed)
	require.ErrorIs(t, context.Cause(late.live), errOIDCServiceClosed)
}

// TestOIDCRefreshStopped_Shutdown covers the end of the app while a refresh
// waits for the token endpoint: it waits for the token, but not for long.
func TestOIDCRefreshStopped_Shutdown(t *testing.T) {
	start := func(t *testing.T, wait time.Duration) (*OIDCService, *heldProvider, *refreshProcess) {
		provider := newHeldProvider(t)
		svc, _ := newHeldService(t, provider, func(entry *OIDCProviderEntry) { entry.AutoRefresh = 1 })
		svc.shutdownWait = wait
		require.NoError(t, svc.StartAutoRefresh("alpha"))
		proc := reconcileProcs(svc)["alpha"]
		provider.waitEntered(t)
		return svc, provider, proc
	}

	t.Run("answered in time", func(t *testing.T) {
		svc, provider, _ := start(t, 30*time.Second)
		// Stopped before: the shutdown waits for it all the same.
		require.NoError(t, svc.StopAutoRefresh("alpha"))
		time.AfterFunc(100*time.Millisecond, provider.letGo)
		require.NoError(t, svc.StopAllRefresh())
		requireStoredAccess(t, svc, provider.url, "answered-access")
	})
	t.Run("not answered", func(t *testing.T) {
		svc, provider, proc := start(t, 50*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- svc.StopAllRefresh() }()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("the shutdown waits for the token endpoint")
		}
		provider.letGo()
		require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
		requireStoredAccess(t, svc, provider.url, "first-access")
	})
}

// TestOIDCRefreshStopped_AWS covers the same for an AWS provider: the stop ends
// the request, and no credentials are written after it.
func TestOIDCRefreshStopped_AWS(t *testing.T) {
	for _, logout := range []bool{false, true} {
		t.Run(fmt.Sprintf("logout=%t", logout), func(t *testing.T) {
			provider := newHeldProvider(t)
			provider.aws = true
			key, err := oidc.GenerateDPoPKey()
			require.NoError(t, err)
			client, err := oidcaws.NewClient(&oidcaws.ClientConfig{Region: "us-east-1", TokenEndpointOverride: provider.url + "/token"}, key)
			require.NoError(t, err)

			svc := NewOIDCService(nil)
			svc.SetTokenStore(newTestOIDCTokenStore(t))
			listAWSProvider(t, svc)
			credentials := filepath.Join(t.TempDir(), "credentials")
			entry := &OIDCProviderEntry{
				AutoRefresh: 1, AWSRegion: "us-east-1",
				AWSOutput: handlers.ModeAWSCredentials, AWSCredentialsFile: credentials,
			}
			require.NoError(t, svc.startAWSAutoRefresh("aws", entry, client, "refresh-token"))
			proc := reconcileProcs(svc)["aws"]
			provider.waitEntered(t)

			require.NoError(t, svc.StopAutoRefresh("aws"))
			if logout {
				require.NoError(t, svc.Logout("aws"))
			}
			// The loop ends although the request is not answered.
			require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
			provider.letGo()
			require.NoFileExists(t, credentials)
			require.Zero(t, proc.status.Load().RefreshCount)
		})
	}
}

// TestOIDCRefreshStopped_Output covers an ordinary stop between the refresh of a
// standard provider and its script: no script runs.
func TestOIDCRefreshStopped_Output(t *testing.T) {
	svc, _ := newReconcileService(t)
	stored := roundOf(t, svc, loopOf(t, svc, "alpha"))
	require.NoError(t, svc.StopAutoRefresh("alpha"))
	require.NoError(t, stored.use.live.Err(), "the stop ended the refresh")

	marker := filepath.Join(t.TempDir(), "marker")
	svc.runTokenScript(stored, "touch '"+marker+"'")
	require.NoFileExists(t, marker)
	_, err := svc.runScript(context.Background(), stored, "true")
	requireEnded(t, err, errOIDCRefreshStopped)
}

// TestOIDCRefreshScript_Running covers a change while the script of a refresh
// runs, which holds up none of them: what ends the session of the refresh ends
// the script, also after an ordinary stop, which itself lets it finish.
func TestOIDCRefreshScript_Running(t *testing.T) {
	changes := map[string]func(svc *OIDCService) error{
		"none":   func(*OIDCService) error { return nil },
		"delete": func(svc *OIDCService) error { return svc.DeleteProvider("alpha") },
		"edit": func(svc *OIDCService) error {
			entry := reconcileEntry("alpha")
			entry.ClientID = "other-client"
			return svc.UpdateProvider("alpha", entry)
		},
		"logout": func(svc *OIDCService) error { return svc.Logout("alpha") },
		"other store": func(svc *OIDCService) error {
			svc.backend = nil
			svc.SetDataDir(svc.dataDir)
			return nil
		},
		// The end of the app leaves the script alone.
		"close": func(svc *OIDCService) error { return svc.Close() },
	}
	for name, change := range changes {
		goesOn := name == "none" || name == "close"
		for _, stopped := range []bool{true, false} {
			if name == "none" && !stopped {
				continue
			}
			t.Run(fmt.Sprintf("%s/stopped=%t", name, stopped), func(t *testing.T) {
				svc, _ := newReconcileService(t)
				svc.dataDir = t.TempDir()
				dir := t.TempDir()
				started, finish, finished := filepath.Join(dir, "started"), filepath.Join(dir, "finish"), filepath.Join(dir, "finished")
				script := "touch '" + started + "'; for i in $(seq 1500); do [ -e '" + finish + "' ] && break; sleep 0.02; done; touch '" + finished + "'"

				stored := roundOf(t, svc, loopOf(t, svc, "alpha"))
				ended := make(chan struct{})
				go func() {
					defer close(ended)
					svc.runTokenScript(stored, script)
				}()
				require.Eventually(t, func() bool { _, err := os.Stat(started); return err == nil }, 10*time.Second, 5*time.Millisecond)

				if stopped {
					require.NoError(t, svc.StopAutoRefresh("alpha"))
				}
				require.NoError(t, change(svc))
				if goesOn {
					require.NoError(t, os.WriteFile(finish, nil, 0600))
				}
				select {
				case <-ended:
				case <-time.After(10 * time.Second):
					t.Fatal("the script goes on")
				}
				if goesOn {
					require.FileExists(t, finished)
				} else {
					require.NoFileExists(t, finished)
				}
			})
		}
	}
}

// TestOIDCRefreshScript_NotStarted covers a script whose context has ended
// before its start.
func TestOIDCRefreshScript_NotStarted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	marker := filepath.Join(t.TempDir(), "marker")
	svc, _ := newReconcileService(t)
	stored := roundOf(t, svc, loopOf(t, svc, "alpha"))
	result, err := svc.runScript(ctx, stored, "touch '"+marker+"'")
	require.ErrorIs(t, err, ErrOIDCExecFailed)
	require.False(t, result.Success)
	require.NoFileExists(t, marker)
}

// blockedOutput is an output nobody reads until release is closed.
type blockedOutput struct{ entered, release chan struct{} }

func (o *blockedOutput) Name() string { return "blocked" }

func (o *blockedOutput) Handle(context.Context, *handlers.TokenData) error {
	close(o.entered)
	<-o.release
	return nil
}

// TestOIDCRefreshOutput_Blocked covers an output that nobody reads: it holds up
// the outputs of its own provider and nothing else.
func TestOIDCRefreshOutput_Blocked(t *testing.T) {
	svc, _ := newReconcileService(t)
	svc.outputWait = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The providers share an issuer, but the credentials of AWS are of one
	// provider only.
	useAWS := func(name string, signIn bool) *tokenUse {
		use := useOf(t, svc, name, signIn)
		use.credential = "aws:" + name
		return use
	}
	login := func(name string, output handlers.OutputHandler) error {
		return svc.handOverAWS(useAWS(name, true), output, &handlers.TokenData{}, "during the sign-in")
	}
	blocked := &blockedOutput{entered: make(chan struct{}), release: make(chan struct{})}
	ended := make(chan error, 1)
	refresh := useAWS("alpha", false)
	go func() { ended <- svc.handOverAWS(refresh, blocked, &handlers.TokenData{}, "during the refresh") }()
	<-blocked.entered

	others := make(chan struct{})
	free := &lockCheckHandler{svc: svc}
	go func() {
		defer close(others)
		assert.Len(t, svc.GetAllRefreshStatus(), 2)
		assert.NoError(t, svc.StopAutoRefresh("alpha"))
		assert.ErrorIs(t, login("beta", free), errProviderUndoSave)
		assert.ErrorIs(t, login("alpha", free), errOIDCOutputBusy)
		// The rename is done, but cannot promise that nothing is written.
		assert.ErrorIs(t, svc.UpdateProvider("alpha", reconcileEntry("gamma")), errOIDCOutputBusy)
		_, err := svc.GetProvider("gamma")
		assert.NoError(t, err)
		assert.NoError(t, svc.DeleteProvider("beta"))
		assert.NoError(t, svc.StopAllRefresh())
	}()
	select {
	case <-others:
		assert.Equal(t, 1, free.calls)
	case <-time.After(10 * time.Second):
		assert.Fail(t, "the output holds up the others")
	}

	// A refresh that waits for the output ends with its cancellation.
	cancel()
	if !t.Failed() {
		_, err := svc.lockOutput(ctx, "alpha")
		require.ErrorIs(t, err, context.Canceled)
	}
	close(blocked.release)
	requireEnded(t, <-ended, errOIDCNewerLogin)
	<-others
}

// TestOIDCRefreshAWS_LoginDiscardsStopped covers an AWS sign-in whose write
// fails: the refresh of the login before has ended all the same.
func TestOIDCRefreshAWS_LoginDiscardsStopped(t *testing.T) {
	svc := NewOIDCService(nil)
	listAWSProvider(t, svc)
	proc := loopOf(t, svc, "aws")
	require.NoError(t, proc.use.live.Err())

	output := &lockCheckHandler{svc: svc}
	err := svc.handOverAWS(useOf(t, svc, "aws", true), output, &handlers.TokenData{}, "during the sign-in")
	require.ErrorIs(t, err, errProviderUndoSave)
	require.Equal(t, 1, output.freed)
	require.ErrorIs(t, proc.use.live.Err(), context.Canceled)
	require.Empty(t, svc.GetAllTokens(), "a login that wrote nothing is shown")
}

// TestOIDCStartAutoRefresh_AWS covers a start by hand for an AWS provider: only
// a sign-in starts that refresh.
func TestOIDCStartAutoRefresh_AWS(t *testing.T) {
	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	entry := reconcileEntry("aws")
	entry.Type = OIDCProviderTypeAWS
	entry.AWSOutput = handlers.ModeNone
	require.NoError(t, svc.AddProvider(entry))

	require.ErrorIs(t, svc.StartAutoRefresh("aws"), errOIDCAWSSignInRequired)
	require.Empty(t, svc.GetAllRefreshStatus())

	client := newFakeAWSTokenClient(t, "refresh-token")
	require.NoError(t, svc.startAWSAutoRefresh("aws", entry, client, "refresh-token"))
	require.ErrorIs(t, svc.StartAutoRefresh("aws"), ErrOIDCRefreshAlreadyRunning)
}

// slowOutput is an output that does not end with its context: it writes its name
// to log only when the context has ended, and some time has passed.
type slowOutput struct {
	name    string
	entered chan struct{}
	log     *outputLog
}

func (o *slowOutput) Name() string { return o.name }

func (o *slowOutput) Handle(ctx context.Context, _ *handlers.TokenData) error {
	close(o.entered)
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
	time.Sleep(50 * time.Millisecond)
	o.log.write(o.name)
	return nil
}

// outputLog holds what outputs have written, in order.
type outputLog struct {
	mu      sync.Mutex
	written []string
}

func (l *outputLog) write(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.written = append(l.written, name)
}

func (l *outputLog) names() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.written...)
}

// writtenOutput is an output that writes its name to log at once, and then calls
// after, when it is set.
type writtenOutput struct {
	name  string
	log   *outputLog
	after func()
}

func (o *writtenOutput) Name() string { return o.name }

func (o *writtenOutput) Handle(context.Context, *handlers.TokenData) error {
	o.log.write(o.name)
	if o.after != nil {
		o.after()
	}
	return nil
}

// newAWSSession returns a service with the AWS provider "aws", its entry with an
// auto-refresh, and the refresh of its login, which is registered but runs no
// loop.
func newAWSSession(t *testing.T) (*OIDCService, *OIDCProviderEntry, *refreshProcess) {
	t.Helper()
	svc := NewOIDCService(nil)
	svc.SetTokenStore(newTestOIDCTokenStore(t))
	listAWSProvider(t, svc)
	entry, err := svc.GetProvider("aws")
	require.NoError(t, err)
	entry.AutoRefresh = 3600
	svc.showSummary(useOf(t, svc, "aws", true), &OIDCTokenInfo{Provider: "aws"})
	return svc, entry, loopOf(t, svc, "aws")
}

// TestOIDCSessionAWS_SecondLogin covers a second AWS sign-in while the refresh
// of the first writes its credentials: that write ends before the one of the
// login, the refresh ends, and the one of the login starts.
func TestOIDCSessionAWS_SecondLogin(t *testing.T) {
	svc, entry, proc := newAWSSession(t)
	log := &outputLog{}
	slow := &slowOutput{name: "first refresh", entered: make(chan struct{}), log: log}
	ended := make(chan error, 1)
	go func() { ended <- svc.handOverAWS(proc.use, slow, &handlers.TokenData{}, "during the refresh") }()
	<-slow.entered

	login := useOf(t, svc, "aws", true)
	require.NoError(t, svc.handOverAWS(login, &writtenOutput{name: "second login", log: log}, &handlers.TokenData{}, "during the sign-in"))
	svc.showSummary(login, &OIDCTokenInfo{Provider: "aws", HasRefresh: true})
	requireEnded(t, <-ended, errOIDCNewerLogin)
	require.ErrorIs(t, proc.use.live.Err(), context.Canceled)
	require.NoError(t, svc.startAWSRefreshOf(login, entry, newFakeAWSTokenClient(t, "second-refresh"), "second-refresh"))
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	require.NotSame(t, proc, reconcileProcs(svc)["aws"])

	// Nothing of the first login is written or shown any more.
	late := &writtenOutput{name: "late", log: log}
	requireEnded(t, svc.handOverAWS(proc.use, late, &handlers.TokenData{}, "during the refresh"), errOIDCNewerLogin)
	svc.showSummary(proc.use, &OIDCTokenInfo{})
	require.Equal(t, []string{"first refresh", "second login"}, log.names())
	tokens := svc.GetAllTokens()
	require.Len(t, tokens, 1)
	require.True(t, tokens[0].HasRefresh)
}

// awsSessionEnds are the changes that end what runs for an AWS session, and
// whether the session itself ends.
var awsSessionEnds = []struct {
	name   string
	change func(svc *OIDCService, entry *OIDCProviderEntry) error
	ends   bool
}{
	{name: "delete", change: func(svc *OIDCService, _ *OIDCProviderEntry) error { return svc.DeleteProvider("aws") }, ends: true},
	{
		name: "edit",
		change: func(svc *OIDCService, entry *OIDCProviderEntry) error {
			edited := *entry
			edited.AWSProfile = "other"
			return svc.UpdateProvider("aws", &edited)
		},
		ends: true,
	},
	{name: "logout", change: func(svc *OIDCService, _ *OIDCProviderEntry) error { return svc.Logout("aws") }, ends: true},
	{name: "stop", change: func(svc *OIDCService, _ *OIDCProviderEntry) error { return svc.StopAutoRefresh("aws") }},
}

// TestOIDCSessionAWS_Write covers a change while the credentials of a refresh are
// written, by an output that goes on for a while: when the change returns, the
// write has ended. A write that does not end is an error of the change.
func TestOIDCSessionAWS_Write(t *testing.T) {
	for _, tt := range awsSessionEnds {
		t.Run(tt.name, func(t *testing.T) {
			svc, entry, proc := newAWSSession(t)
			log := &outputLog{}
			slow := &slowOutput{name: "refresh", entered: make(chan struct{}), log: log}
			ended := make(chan error, 1)
			go func() { ended <- svc.handOverAWS(proc.use, slow, &handlers.TokenData{}, "during the refresh") }()
			<-slow.entered

			require.NoError(t, tt.change(svc, entry))
			require.Equal(t, []string{"refresh"}, log.names(), "written after the return")
			require.ErrorIs(t, <-ended, errOIDCLoginEnded)
			require.Error(t, svc.handOverAWS(proc.use, &writtenOutput{name: "late", log: log}, &handlers.TokenData{}, "during the refresh"))
			require.Equal(t, []string{"refresh"}, log.names())
		})
		t.Run(tt.name+" without an end", func(t *testing.T) {
			svc, entry, proc := newAWSSession(t)
			svc.outputWait = 20 * time.Millisecond
			blocked := &blockedOutput{entered: make(chan struct{}), release: make(chan struct{})}
			ended := make(chan error, 1)
			go func() { ended <- svc.handOverAWS(proc.use, blocked, &handlers.TokenData{}, "during the refresh") }()
			<-blocked.entered

			require.ErrorIs(t, tt.change(svc, entry), errOIDCOutputBusy)
			close(blocked.release)
			require.ErrorIs(t, <-ended, errOIDCLoginEnded)
		})
	}
}

// TestOIDCSessionAWS_SharedIssuer covers an AWS provider with the issuer of a
// standard provider that is signed in: every action works on the AWS session, or
// is refused, and the tokens of the other provider stay out of it.
func TestOIDCSessionAWS_SharedIssuer(t *testing.T) {
	svc, entry, _ := newAWSSession(t)
	other := reconcileEntry("alpha")
	other.Issuer = entry.Issuer
	require.NoError(t, svc.AddProvider(other))
	require.NoError(t, svc.tokenStore.Save(entry.Issuer, &oidc.TokenResponse{AccessToken: "alpha-access", RefreshToken: "alpha-refresh"}))

	info, err := svc.GetTokenInfo("aws")
	require.NoError(t, err)
	require.Equal(t, "aws", info.Provider)
	require.False(t, info.HasRefresh, "the token of the other provider is shown")
	_, err = svc.RefreshToken("aws")
	require.ErrorIs(t, err, errOIDCAWSNoTokens)
	_, err = svc.GetRawTokenResponse("aws")
	require.ErrorIs(t, err, errOIDCAWSNoTokens)
	_, err = svc.GetAccessToken("aws")
	require.ErrorIs(t, err, errOIDCAWSNoTokens)
	result, err := svc.ExecuteScript("aws", "env")
	require.NoError(t, err)
	require.False(t, strings.Contains(result.Stdout, "alpha-access"), "the script gets the token of the other provider")
	result, err = svc.ExecuteProgram("aws", "env")
	require.NoError(t, err)
	require.False(t, strings.Contains(result.Stdout, "alpha-access"), "the program gets the token of the other provider")

	require.NoError(t, svc.Logout("aws"))
	requireStoredAccess(t, svc, entry.Issuer, "alpha-access")
	require.Equal(t, []string{"alpha"}, shownTokens(svc))
	require.Empty(t, reconcileProcs(svc))
	_, err = svc.GetTokenInfo("aws")
	require.ErrorIs(t, err, ErrOIDCTokenNotFound)
}

// otherChanges are the changes that end the session of the provider "aws" with
// all others: a failed change of another provider, after which no list is stored
// any more, and other stores.
var otherChanges = []struct {
	name    string
	change  func(svc *OIDCService) error
	wantErr error
}{
	{
		name:    "add",
		change:  func(svc *OIDCService) error { return svc.AddProvider(reconcileEntry("gamma")) },
		wantErr: errProviderUndoSave,
	},
	{
		name:    "update",
		change:  func(svc *OIDCService) error { return svc.UpdateProvider("alpha", reconcileEntry("alpha")) },
		wantErr: errProviderUndoSave,
	},
	{
		name:    "delete",
		change:  func(svc *OIDCService) error { return svc.DeleteProvider("alpha") },
		wantErr: errProviderUndoSave,
	},
	{
		name:   "backend",
		change: func(svc *OIDCService) error { return svc.SetBackend(newMockStorageBackend(), "undo/") },
	},
	{
		name: "directory",
		change: func(svc *OIDCService) error {
			svc.backend = nil
			svc.SetDataDir(svc.dataDir)
			return nil
		},
	},
}

// watchedOutput is an output that, once cancelled, goes on until returned is
// closed, but not for long, and tells which of the two ended it.
type watchedOutput struct {
	entered, returned chan struct{}
	outlived          bool
}

func (o *watchedOutput) Name() string { return "watched" }

func (o *watchedOutput) Handle(ctx context.Context, _ *handlers.TokenData) error {
	close(o.entered)
	<-ctx.Done()
	select {
	case <-o.returned:
		o.outlived = true
	case <-time.After(100 * time.Millisecond):
	}
	return nil
}

// TestOIDCSessionAWS_WriteOther covers a change that is not one of the provider
// whose credentials are written, but ends its session: the write has ended when
// the change returns. The error of the change is its own, also when the write
// does not end.
func TestOIDCSessionAWS_WriteOther(t *testing.T) {
	newService := func(t *testing.T) *OIDCService {
		t.Helper()
		svc, backend := newReconcileService(t)
		listAWSProvider(t, svc)
		require.NoError(t, backend.Delete(context.Background(), "undo/"+oidcProvidersBackendKey))
		backend.putErr = errProviderUndoSave
		return svc
	}
	for _, tt := range otherChanges {
		t.Run(tt.name, func(t *testing.T) {
			svc := newService(t)
			output := &watchedOutput{entered: make(chan struct{}), returned: make(chan struct{})}
			ended := make(chan error, 1)
			use := useOf(t, svc, "aws", false)
			go func() { ended <- svc.handOverAWS(use, output, &handlers.TokenData{}, "during the refresh") }()
			<-output.entered

			require.ErrorIs(t, tt.change(svc), tt.wantErr)
			close(output.returned)
			require.ErrorContains(t, <-ended, "may already be written")
			require.False(t, output.outlived, "written after the return")
		})
		t.Run(tt.name+" without an end", func(t *testing.T) {
			svc := newService(t)
			svc.outputWait = 20 * time.Millisecond
			blocked := &blockedOutput{entered: make(chan struct{}), release: make(chan struct{})}
			ended := make(chan error, 1)
			use := useOf(t, svc, "aws", false)
			go func() { ended <- svc.handOverAWS(use, blocked, &handlers.TokenData{}, "during the refresh") }()
			<-blocked.entered

			require.ErrorIs(t, tt.change(svc), tt.wantErr)
			close(blocked.release)
			require.ErrorContains(t, <-ended, "may already be written")
		})
	}
}

// TestOIDCSessionAWS_WriteWaits covers a change while the credentials of a
// refresh wait for another output of the provider: they are not written.
func TestOIDCSessionAWS_WriteWaits(t *testing.T) {
	for _, tt := range awsSessionEnds {
		t.Run(tt.name, func(t *testing.T) {
			svc, entry, proc := newAWSSession(t)
			unlock, err := svc.lockOutput(context.Background(), "aws")
			require.NoError(t, err)
			log := &outputLog{}
			ended := make(chan error, 1)
			go func() {
				ended <- svc.handOverAWS(proc.use, &writtenOutput{name: "refresh", log: log}, &handlers.TokenData{}, "during the refresh")
			}()
			require.NoError(t, tt.change(svc, entry))
			unlock()
			require.Error(t, <-ended)
			require.Empty(t, log.names())
		})
	}
}

// TestOIDCSessionAWS_LoginEnds covers a session that ends while its login writes
// the credentials: the login fails, and is not shown.
func TestOIDCSessionAWS_LoginEnds(t *testing.T) {
	svc, entry, _ := newAWSSession(t)
	login := useOf(t, svc, "aws", true)
	output := &writtenOutput{name: "login", log: &outputLog{}, after: func() { svc.endCredential(credentialOf(entry)) }}
	require.ErrorIs(t, svc.handOverAWS(login, output, &handlers.TokenData{}, "during the sign-in"), errOIDCLoginEnded)
	svc.showSummary(login, &OIDCTokenInfo{Provider: "aws"})
	require.Empty(t, svc.GetAllTokens())
}

// TestOIDCSessionAWS_LoginReplaced covers an AWS sign-in whose provider was
// replaced, and signed in again, meanwhile: it fails and leaves that session as
// it is.
func TestOIDCSessionAWS_LoginReplaced(t *testing.T) {
	svc, entry, _ := newAWSSession(t)
	login := useOf(t, svc, "aws", true)
	require.NoError(t, replaceProvider(svc, entry))
	again := useOf(t, svc, "aws", true)
	require.NoError(t, svc.finishUse(again, "in the test"))
	svc.showSummary(again, &OIDCTokenInfo{Provider: "aws"})

	log := &outputLog{}
	err := svc.handOverAWS(login, &writtenOutput{name: "login", log: log}, &handlers.TokenData{}, "during the sign-in")
	requireEnded(t, err, errOIDCProviderEnded)
	require.Empty(t, log.names())
	require.NoError(t, again.live.Err())
	require.Equal(t, []string{"aws"}, shownTokens(svc))
}

// TestOIDCSessionAWS_Shutdown covers the end of the app while a login writes its
// credentials: the shutdown waits, but not for long.
func TestOIDCSessionAWS_Shutdown(t *testing.T) {
	svc, _, _ := newAWSSession(t)
	svc.shutdownWait = 20 * time.Millisecond
	log := &outputLog{}
	slow := &slowOutput{name: "login", entered: make(chan struct{}), log: log}
	ended := make(chan error, 1)
	login := useOf(t, svc, "aws", true)
	go func() { ended <- svc.handOverAWS(login, slow, &handlers.TokenData{}, "during the sign-in") }()
	<-slow.entered
	require.NoError(t, svc.StopAllRefresh())
	select {
	case err := <-ended:
		requireEnded(t, err, errOIDCServiceClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("the output was not cancelled")
	}
}

// TestOIDCSession_ScriptTokens covers the time between a refresh and its script:
// the script gets the tokens of the refresh, whatever is stored by then, and
// does not start after another login or a logout.
func TestOIDCSession_ScriptTokens(t *testing.T) {
	tests := []struct {
		name    string
		change  func(t *testing.T, svc *OIDCService, issuer string)
		wantErr error
	}{
		{name: "stored token changed", change: func(t *testing.T, svc *OIDCService, issuer string) {
			require.NoError(t, svc.tokenStore.Save(issuer, &oidc.TokenResponse{AccessToken: "other-access"}))
		}},
		{name: "signed in again", change: func(t *testing.T, svc *OIDCService, _ string) {
			result, err := svc.Login("alpha")
			require.NoError(t, err)
			require.True(t, result.Success, "login error: %s", result.Error)
		}, wantErr: errOIDCNewerLogin},
		{name: "logout", change: func(t *testing.T, svc *OIDCService, _ string) {
			require.NoError(t, svc.Logout("alpha"))
		}, wantErr: errOIDCProviderEnded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newHeldProvider(t)
			provider.letGo()
			port := freePort(t)
			svc, _ := newHeldService(t, provider, func(entry *OIDCProviderEntry) {
				entry.RedirectURL = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
				entry.AutoRefresh = 0
			})
			svc.SetCallback("127.0.0.1", port)
			svc.SetBrowserOpen(answerSignIn(port))

			stored, err := svc.refreshStoredTokens(context.Background(), "alpha")
			require.NoError(t, err)
			defer svc.releaseUse(stored.use)
			marker := filepath.Join(t.TempDir(), "marker")
			tt.change(t, svc, provider.url)

			svc.runTokenScript(stored, "printf %s \"$OIDC_ACCESS_TOKEN\" > '"+marker+"'")
			if tt.wantErr != nil {
				require.NoFileExists(t, marker)
				_, err = svc.runScript(context.Background(), stored, "true")
				requireEnded(t, err, tt.wantErr)
				svc.refreshMu.Lock()
				defer svc.refreshMu.Unlock()
				requireEnded(t, svc.registerRefresh(&refreshProcess{provider: "alpha"}, stored.use), tt.wantErr)
				require.Empty(t, svc.refreshProcs)
				return
			}
			data, err := os.ReadFile(marker)
			require.NoError(t, err)
			require.Equal(t, "answered-access", string(data))
			require.ErrorIs(t, svc.startAutoRefresh(stored.use), ErrOIDCAutoRefreshDisabled)
		})
	}
}

// failingLoadStore fails every Load with err, when it is set.
type failingLoadStore struct {
	oidc.TokenStore
	err error
}

func (s *failingLoadStore) Load(issuer string) (*oidc.TokenResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.TokenStore.Load(issuer)
}

// shownTokens returns the names GetAllTokens lists.
func shownTokens(svc *OIDCService) []string {
	names := []string{}
	for _, info := range svc.GetAllTokens() {
		names = append(names, info.Provider)
	}
	return names
}

// TestOIDCGetAllTokens_AWS covers the summary of an AWS login: it is listed until
// its own session ends, whatever happens to another provider.
func TestOIDCGetAllTokens_AWS(t *testing.T) {
	for _, tt := range awsSessionEnds {
		t.Run(tt.name, func(t *testing.T) {
			svc, entry, _ := newAWSSession(t)
			require.NoError(t, svc.AddProvider(reconcileEntry("alpha")))
			require.Equal(t, []string{"aws"}, shownTokens(svc))
			edited := reconcileEntry("alpha")
			edited.ClientID = "other-client"
			require.NoError(t, svc.UpdateProvider("alpha", edited))
			require.NoError(t, svc.Logout("alpha"))
			require.NoError(t, svc.DeleteProvider("alpha"))
			require.Equal(t, []string{"aws"}, shownTokens(svc))

			require.NoError(t, tt.change(svc, entry))
			if tt.ends {
				require.Equal(t, []OIDCTokenInfo{}, svc.GetAllTokens())
			} else {
				require.Equal(t, []string{"aws"}, shownTokens(svc))
			}
		})
	}
}

// TestOIDCGetAllTokens_AWSRefreshed covers a refresh of an AWS session: the
// summary is the one of the new credentials.
func TestOIDCGetAllTokens_AWSRefreshed(t *testing.T) {
	svc, entry, proc := newAWSSession(t)
	entry.AWSRegion = "us-east-1"
	entry.AWSOutput = handlers.ModeNone
	entry.AutoRefresh = 1
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		svc.awsRefreshLoop(proc.use.live, proc, entry, newFakeAWSTokenClient(t, "refresh-token"), "refresh-token")
	}()
	require.Eventually(t, func() bool { return proc.status.Load().RefreshCount == 1 }, 10*time.Second, 5*time.Millisecond)
	require.NoError(t, svc.StopAutoRefresh("aws"))
	<-ended
	require.Equal(t, "success", proc.status.Load().LastStatus)
	tokens := svc.GetAllTokens()
	require.Len(t, tokens, 1)
	require.True(t, tokens[0].HasRefresh)
	require.Positive(t, tokens[0].ExpiresIn)
}

// TestOIDCGetAllTokens_AWSExpiry covers the time that is left of an AWS login,
// which is the one at the call.
func TestOIDCGetAllTokens_AWSExpiry(t *testing.T) {
	svc, _, proc := newAWSSession(t)
	svc.showSummary(proc.use, &OIDCTokenInfo{
		Provider: "aws", ExpiresIn: 900, ExpiresAt: time.Now().Add(-time.Minute).Format(time.RFC3339),
	})
	tokens := svc.GetAllTokens()
	require.Len(t, tokens, 1)
	require.True(t, tokens[0].IsExpired)
	require.Negative(t, tokens[0].ExpiresIn)
}

// TestOIDCGetAllTokens_ReadFailure covers a token store that cannot be read:
// what was shown last stays, and the result is nil only when nothing is known.
func TestOIDCGetAllTokens_ReadFailure(t *testing.T) {
	svc := NewOIDCService(nil)
	svc.dataDir = t.TempDir()
	store := &failingLoadStore{TokenStore: newTestOIDCTokenStore(t)}
	svc.SetTokenStore(store)
	for _, name := range []string{"alpha", "beta"} {
		entry := reconcileEntry(name)
		entry.Issuer = "https://" + name + ".example.com"
		require.NoError(t, svc.AddProvider(entry))
	}
	require.Equal(t, []OIDCTokenInfo{}, svc.GetAllTokens())

	store.err = errProviderUndoSave
	require.Nil(t, svc.GetAllTokens())

	store.err = nil
	require.NoError(t, store.Save("https://alpha.example.com", &oidc.TokenResponse{AccessToken: "access"}))
	require.Equal(t, []string{"alpha"}, shownTokens(svc))
	store.err = errProviderUndoSave
	require.Equal(t, []string{"alpha"}, shownTokens(svc))

	// The logout is not forgotten while the store cannot be read, and a token
	// that is gone is not shown.
	require.NoError(t, svc.Logout("alpha"))
	require.Nil(t, svc.GetAllTokens())
	store.err = nil
	require.Equal(t, []OIDCTokenInfo{}, svc.GetAllTokens())
}

// TestOIDCSession_OtherStore covers what began before the service got another
// store: the refreshes end, and a login stores nothing in the new one.
func TestOIDCSession_OtherStore(t *testing.T) {
	svc, _ := newReconcileService(t)
	login := useOf(t, svc, "alpha", true)
	previous := svc.currentTokenStore()
	before := reconcileProcs(svc)
	backend := newMockStorageBackend()
	require.NoError(t, svc.SetBackend(backend, "other/"))
	requireReconciled(t, svc, before)

	err := svc.saveTokens(previous, login, login.entry.Issuer, &oidc.TokenResponse{AccessToken: "late-access"}, "during the sign-in")
	require.ErrorIs(t, err, ErrOIDCTokenStoreUnavailable)
	for _, store := range []oidc.TokenStore{previous, svc.currentTokenStore()} {
		_, err = store.Load(login.entry.Issuer)
		require.ErrorIs(t, err, oidc.ErrTokenNotFound)
	}
}

// TestOIDCGetAllTokens_LogoutMeanwhile covers a logout while the stored tokens
// are read: what was read is not shown any more.
func TestOIDCGetAllTokens_LogoutMeanwhile(t *testing.T) {
	provider := newHeldProvider(t)
	svc, _ := newHeldService(t, provider, nil)
	require.Equal(t, []string{"alpha"}, shownTokens(svc))
	svc.SetTokenStore(loadHookStore{TokenStore: svc.tokenStore, onLoad: func() {
		assert.NoError(t, svc.Logout("alpha"))
	}})
	require.Equal(t, []OIDCTokenInfo{}, svc.GetAllTokens())
}

// TestOIDCRefreshSession_AppEnds covers the end of the app while a refresh by
// hand waits for the token endpoint: the refresh ends and stores nothing.
func TestOIDCRefreshSession_AppEnds(t *testing.T) {
	provider := newHeldProvider(t)
	svc, _ := newHeldService(t, provider, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.SetContext(ctx)
	ended := make(chan error, 1)
	go func() {
		_, err := svc.RefreshToken("alpha")
		ended <- err
	}()
	provider.waitEntered(t)
	cancel()
	select {
	case err := <-ended:
		require.ErrorIs(t, err, errOIDCLoginEnded)
	case <-time.After(10 * time.Second):
		t.Fatal("the refresh goes on")
	}
	requireStoredAccess(t, svc, provider.url, "first-access")
}

// TestOIDCSessionAWS_NoLogin covers an AWS provider that is not signed in: no
// script and no program starts for it.
func TestOIDCSessionAWS_NoLogin(t *testing.T) {
	svc := NewOIDCService(nil)
	svc.SetTokenStore(newTestOIDCTokenStore(t))
	listAWSProvider(t, svc)
	marker := filepath.Join(t.TempDir(), "marker")
	_, err := svc.ExecuteScript("aws", "touch '"+marker+"'")
	require.ErrorIs(t, err, ErrOIDCTokenNotFound)
	_, err = svc.ExecuteProgram("aws", "true")
	require.ErrorIs(t, err, ErrOIDCTokenNotFound)
	require.NoFileExists(t, marker)
	require.Empty(t, svc.uses)
}

// TestOIDCSessionAWS_LogoutWithoutStore covers a logout of an AWS provider
// while there is no token store: it is an error, and the login has ended.
func TestOIDCSessionAWS_LogoutWithoutStore(t *testing.T) {
	svc, _, proc := newAWSSession(t)
	svc.SetTokenStore(nil)
	require.Equal(t, []string{"aws"}, shownTokens(svc))
	require.ErrorIs(t, svc.Logout("aws"), ErrOIDCTokenStoreUnavailable)
	require.ErrorIs(t, proc.use.live.Err(), context.Canceled)
	require.Empty(t, reconcileProcs(svc))
	require.Empty(t, svc.GetAllTokens())
}

// TestOIDCRefreshStopped_Write covers a stop just before the credentials of a
// refresh are written: they are not written.
func TestOIDCRefreshStopped_Write(t *testing.T) {
	svc, _, proc := newAWSSession(t)
	stored := roundOf(t, svc, proc)
	require.NoError(t, svc.StopAutoRefresh("aws"))
	log := &outputLog{}
	err := svc.handOverAWS(stored.use, &writtenOutput{name: "late", log: log}, &handlers.TokenData{}, "during the refresh")
	requireEnded(t, err, errOIDCRefreshStopped)
	require.Empty(t, log.names())
	require.Empty(t, svc.steps)
}
