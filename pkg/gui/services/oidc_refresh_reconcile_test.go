package services

import (
	"context"
	"encoding/json"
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
// is saved while the refresh lock is held, so that no refresh starts or stops
// between the change and the end of the refreshes it removes.
func TestOIDCRefreshReconcile_LockOrder(t *testing.T) {
	for _, tt := range reconcileChanges {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend := newReconcileService(t)

			saves, unlocked := 0, 0
			backend.onPut = func() {
				saves++
				if svc.refreshMu.TryLock() {
					unlocked++
					svc.refreshMu.Unlock()
				}
			}
			require.NoError(t, tt.change(svc))
			require.Equal(t, 1, saves)
			require.Zero(t, unlocked, "saved without the refresh lock")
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
	generation := awsGeneration(t, svc)

	// The provider lock stops the start at its lookup, with the refresh lock
	// held.
	started := make(chan error, 1)
	held := func() bool {
		svc.providersMu.Lock()
		defer svc.providersMu.Unlock()
		go func() { started <- svc.startAWSAutoRefresh("aws", entry, generation, client, "refresh-token") }()
		held := assert.Eventually(t, func() bool {
			if svc.refreshMu.TryLock() {
				svc.refreshMu.Unlock()
				return false
			}
			return true
		}, 5*time.Second, time.Millisecond)
		delete(svc.providers, "aws")
		return held
	}()
	require.ErrorIs(t, <-started, ErrOIDCProviderNotFound)
	require.True(t, held, "the provider was looked up without the refresh lock")
	require.Empty(t, reconcileProcs(svc))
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
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *heldProvider) letGo() { p.once.Do(func() { close(p.release) }) }

func newHeldProvider(t *testing.T) *heldProvider {
	t.Helper()

	p := &heldProvider{entered: make(chan struct{}, 16), release: make(chan struct{})}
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
		if r.FormValue("grant_type") == "refresh_token" {
			p.entered <- struct{}{}
			<-p.release
		}
		answer(w, map[string]any{
			"access_token":  "answered-access",
			"refresh_token": "answered-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	})
	return p
}

func (p *heldProvider) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-p.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no refresh request arrived")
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
		{name: "replaced", change: replaceProvider, wantErr: errOIDCProviderReplaced},
		{
			name:    "deleted",
			change:  func(svc *OIDCService, entry *OIDCProviderEntry) error { return svc.DeleteProvider(entry.Name) },
			wantErr: ErrOIDCProviderNotFound,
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

// lockCheckHandler is an output that counts its calls, and those for which the
// refresh lock was free.
type lockCheckHandler struct {
	svc          *OIDCService
	calls, freed int
}

func (h *lockCheckHandler) Name() string { return "lock check" }

func (h *lockCheckHandler) Handle(context.Context, *handlers.TokenData) error {
	h.calls++
	if h.svc.refreshMu.TryLock() {
		h.freed++
		h.svc.refreshMu.Unlock()
	}
	return errProviderUndoSave
}

// TestOIDCRefreshReplaced_Output covers the time between the answer of the token
// endpoint and the output: a refresh that was stopped, or whose provider was
// replaced, writes no credentials and runs no script. A script runs without the
// refresh lock.
func TestOIDCRefreshReplaced_Output(t *testing.T) {
	tests := []struct {
		name    string
		change  func(t *testing.T, svc *OIDCService, cancel context.CancelFunc)
		wantErr error
	}{
		{name: "current", change: func(*testing.T, *OIDCService, context.CancelFunc) {}},
		{
			name:    "stopped",
			change:  func(_ *testing.T, _ *OIDCService, cancel context.CancelFunc) { cancel() },
			wantErr: context.Canceled,
		},
		{
			name: "replaced",
			change: func(t *testing.T, svc *OIDCService, _ context.CancelFunc) {
				require.NoError(t, replaceProvider(svc, reconcileEntry("alpha")))
			},
			wantErr: errOIDCProviderReplaced,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newReconcileService(t)
			_, generation, err := svc.providerGeneration("alpha")
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			proc := &refreshProcess{provider: "alpha", generation: generation, cancel: cancel}
			tt.change(t, svc, cancel)

			for _, mode := range []string{handlers.ModeExec, handlers.ModeAWSCredentials} {
				output := &lockCheckHandler{svc: svc}
				err := svc.handleAWSRefresh(ctx, proc, &OIDCProviderEntry{AWSOutput: mode}, output, &handlers.TokenData{})
				if tt.wantErr != nil {
					require.ErrorIs(t, err, tt.wantErr)
					require.Zero(t, output.calls)
					continue
				}
				require.ErrorIs(t, err, errProviderUndoSave)
				require.Equal(t, 1, output.calls)
				require.Equal(t, mode == handlers.ModeExec, output.freed == 1)
			}

			marker := filepath.Join(t.TempDir(), "marker")
			entry := reconcileEntry("alpha")
			entry.Exec = "touch '" + marker + "'"
			require.ErrorIs(t, svc.runRefreshScript(ctx, proc, entry), tt.wantErr)
			if tt.wantErr != nil {
				require.NoFileExists(t, marker)
			} else {
				require.FileExists(t, marker)
			}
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
	entry, generation, err := svc.providerGeneration("aws")
	require.NoError(t, err)
	started := *entry
	started.AutoRefresh = 1
	require.NoError(t, svc.startAWSAutoRefresh("aws", &started, generation, client, "refresh-token"))
	proc := reconcileProcs(svc)["aws"]
	provider.waitEntered(t)

	require.NoError(t, replaceProvider(svc, entry))
	provider.letGo()
	require.Eventually(t, func() bool { return !proc.status.Load().Running }, 10*time.Second, 5*time.Millisecond)
	require.Zero(t, proc.status.Load().RefreshCount)
}

// startFailures is a log handler that reports each refused start of an
// automatic refresh.
type startFailures struct {
	slog.Handler
	refused chan string
}

func (h *startFailures) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *startFailures) Handle(_ context.Context, record slog.Record) error {
	if strings.Contains(record.Message, "auto-refresh start failed") {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key == "error" {
				h.refused <- attr.Value.String()
			}
			return true
		})
	}
	return nil
}

// TestOIDCRefreshReplaced_Login covers a provider that is deleted and added
// again while the browser sign-in runs: it does not get the refresh loop of
// that login. A provider that stays gets it.
func TestOIDCRefreshReplaced_Login(t *testing.T) {
	for _, providerType := range []OIDCProviderType{OIDCProviderTypeStandard, OIDCProviderTypeAWS} {
		for _, replaced := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/replaced=%t", providerType, replaced), func(t *testing.T) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				port := listener.Addr().(*net.TCPAddr).Port
				require.NoError(t, listener.Close())

				failures := &startFailures{Handler: slog.Default().Handler(), refused: make(chan string, 1)}
				svc := NewOIDCService(slog.New(failures))
				svc.dataDir = t.TempDir()
				svc.SetTokenStore(newTestOIDCTokenStore(t))
				svc.SetCallback("127.0.0.1", port)
				t.Cleanup(func() { _ = svc.StopAllRefresh() })

				entry := reconcileEntry("alpha")
				entry.Type = providerType
				entry.RedirectURL = fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
				entry.AWSRegion = "us-east-1"
				entry.AWSOutput = handlers.ModeNone
				if providerType == OIDCProviderTypeAWS {
					svc.SetAWSEndpointOverrides("", newAWSLoginServer(t))
				} else {
					entry.Issuer = newHeldProvider(t).url
				}
				require.NoError(t, svc.AddProvider(entry))

				svc.SetBrowserOpen(func(authURL string) error {
					if replaced {
						again := *entry
						if err := replaceProvider(svc, &again); err != nil {
							return err
						}
					}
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
				})
				result, err := svc.Login("alpha")
				require.NoError(t, err)
				require.True(t, result.Success, "login error: %s", result.Error)

				// The start runs after the login has returned.
				var refused string
				require.Eventually(t, func() bool {
					select {
					case refused = <-failures.refused:
						return true
					default:
						return len(reconcileProcs(svc)) > 0
					}
				}, 10*time.Second, 5*time.Millisecond)
				if replaced {
					require.Empty(t, reconcileProcs(svc))
					require.Equal(t, errOIDCProviderReplaced.Error(), refused)
				} else {
					require.Empty(t, refused)
					require.Contains(t, reconcileProcs(svc), "alpha")
				}
			})
		}
	}
}

// newAWSLoginServer returns the URL of a token endpoint that answers an AWS
// sign-in with credentials and a refresh token.
func newAWSLoginServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": map[string]any{
				"access_key_id":     "test-key-id",
				"secret_access_key": "secret",
				"session_token":     "session-token",
				"expiration":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			},
			"token_type":    "DPoP",
			"expires_in":    3600,
			"refresh_token": "refresh-token",
		})
	}))
	t.Cleanup(server.Close)
	return server.URL
}
