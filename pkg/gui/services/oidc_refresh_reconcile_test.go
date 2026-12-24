package services

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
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
	tests := []struct {
		name    string
		replace func(backend *reconcileBackend)
		running []string
	}{
		{
			name:    "one provider left",
			replace: func(b *reconcileBackend) { b.data[key] = []byte(`{"providers":[{"name":"alpha"}]}`) },
			running: []string{"alpha"},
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

	// The provider lock stops the start at its lookup, with the refresh lock
	// held.
	started := make(chan error, 1)
	held := func() bool {
		svc.providersMu.Lock()
		defer svc.providersMu.Unlock()
		go func() { started <- svc.startAWSAutoRefresh("aws", entry, client, "refresh-token") }()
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
