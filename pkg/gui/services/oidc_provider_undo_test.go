package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errProviderUndoSave = errors.New("provider undo test: save failed")

// newProviderUndoService returns a service that has saved the providers
// "alpha" and "beta", the backend it saves to, and the list as it was saved.
func newProviderUndoService(t *testing.T) (*OIDCService, *mockStorageBackend, []OIDCProviderEntry) {
	t.Helper()

	backend := newMockStorageBackend()
	svc := NewOIDCService(nil)
	require.NoError(t, svc.SetBackend(backend, "undo/"))
	for _, name := range []string{"alpha", "beta"} {
		require.NoError(t, svc.AddProvider(providerUndoEntry(name)))
	}
	saved := svc.GetProviders()
	require.Len(t, saved, 2)
	return svc, backend, saved
}

func providerUndoEntry(name string) *OIDCProviderEntry {
	return &OIDCProviderEntry{
		Name:        name,
		Issuer:      "https://" + name + ".example.com",
		ClientID:    name + "-client",
		Scopes:      []string{"openid", name},
		RedirectURL: "http://127.0.0.1:8085/callback",
	}
}

// requireProviderUndoList checks that the service lists exactly want, and
// that each provider is found under its own name.
func requireProviderUndoList(t *testing.T, svc *OIDCService, want []OIDCProviderEntry) {
	t.Helper()

	require.ElementsMatch(t, want, svc.GetProviders())
	for i := range want {
		got, err := svc.GetProvider(want[i].Name)
		require.NoError(t, err)
		assert.Equal(t, want[i], *got)
	}
}

func TestOIDCProviderUndo_AddProvider(t *testing.T) {
	svc, backend, saved := newProviderUndoService(t)

	backend.putErr = errProviderUndoSave
	require.ErrorIs(t, svc.AddProvider(providerUndoEntry("gamma")), errProviderUndoSave)
	requireProviderUndoList(t, svc, saved)

	backend.putErr = nil
	require.NoError(t, svc.AddProvider(providerUndoEntry("gamma")))

	// The next start loads what the second try saved.
	next := NewOIDCService(nil)
	require.NoError(t, next.SetBackend(backend, "undo/"))
	assert.Len(t, next.GetProviders(), 3)
	requireProviderUndoList(t, next, svc.GetProviders())
}

// TestOIDCProviderUndo_AddProvider_File covers a save to the data directory.
func TestOIDCProviderUndo_AddProvider_File(t *testing.T) {
	// A regular file where the data directory should be makes the save fail,
	// for root too.
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(dir, nil, 0600))

	svc := NewOIDCService(nil)
	svc.dataDir = dir

	require.Error(t, svc.AddProvider(providerUndoEntry("gamma")))
	requireProviderUndoList(t, svc, nil)

	require.NoError(t, os.Remove(dir))
	require.NoError(t, svc.AddProvider(providerUndoEntry("gamma")))
	assert.Len(t, svc.GetProviders(), 1)
}

func TestOIDCProviderUndo_UpdateProvider(t *testing.T) {
	tests := []struct {
		name    string
		newName string
		taken   bool
	}{
		{name: "same name", newName: "alpha"},
		{name: "rename", newName: "gamma"},
		{name: "rename to a taken name", newName: "beta", taken: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend, saved := newProviderUndoService(t)

			changed := providerUndoEntry(tt.newName)
			changed.Issuer = "https://changed.example.com"
			changed.ClientID = "changed-client"

			backend.putErr = errProviderUndoSave
			err := svc.UpdateProvider("alpha", changed)
			if tt.taken {
				// Refused before the save.
				require.ErrorIs(t, err, ErrOIDCProviderExists)
			} else {
				require.ErrorIs(t, err, errProviderUndoSave)
			}
			requireProviderUndoList(t, svc, saved)
		})
	}
}

// TestOIDCProviderUndo_RenameTaken covers a rename to the name of another
// provider, with a storage that works: neither provider changes.
func TestOIDCProviderUndo_RenameTaken(t *testing.T) {
	svc, backend, saved := newProviderUndoService(t)

	changed := providerUndoEntry("beta")
	changed.ClientID = "changed-client"
	require.ErrorIs(t, svc.UpdateProvider("alpha", changed), ErrOIDCProviderExists)
	requireProviderUndoList(t, svc, saved)

	next := NewOIDCService(nil)
	require.NoError(t, next.SetBackend(backend, "undo/"))
	requireProviderUndoList(t, next, saved)
}

func TestOIDCProviderUndo_DeleteProvider(t *testing.T) {
	svc, backend, saved := newProviderUndoService(t)

	backend.putErr = errProviderUndoSave
	require.ErrorIs(t, svc.DeleteProvider("alpha"), errProviderUndoSave)
	requireProviderUndoList(t, svc, saved)
}

// storeThenFailProviderBackend stores the value of a Put and, once armed,
// returns an error all the same.
type storeThenFailProviderBackend struct {
	*mockStorageBackend
	armed bool
}

func (b *storeThenFailProviderBackend) Put(ctx context.Context, key string, value []byte) error {
	if err := b.mockStorageBackend.Put(ctx, key, value); err != nil {
		return err
	}
	if b.armed {
		return errProviderUndoSave
	}
	return nil
}

// TestOIDCProviderUndo_StoredDespiteError covers a save that stores the list
// and then returns an error: the new list is shown, with the error.
func TestOIDCProviderUndo_StoredDespiteError(t *testing.T) {
	tests := []struct {
		name   string
		change func(svc *OIDCService) error
		want   []string
	}{
		{
			name:   "add",
			change: func(svc *OIDCService) error { return svc.AddProvider(providerUndoEntry("gamma")) },
			want:   []string{"alpha", "beta", "gamma"},
		},
		{
			name:   "update",
			change: func(svc *OIDCService) error { return svc.UpdateProvider("alpha", providerUndoEntry("gamma")) },
			want:   []string{"beta", "gamma"},
		},
		{
			name:   "delete",
			change: func(svc *OIDCService) error { return svc.DeleteProvider("alpha") },
			want:   []string{"beta"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stored, _ := newProviderUndoService(t)
			backend := &storeThenFailProviderBackend{mockStorageBackend: stored}
			svc := NewOIDCService(nil)
			require.NoError(t, svc.SetBackend(backend, "undo/"))

			backend.armed = true
			require.ErrorIs(t, tt.change(svc), errProviderUndoSave)

			names := make([]string, 0, len(tt.want))
			for _, p := range svc.GetProviders() {
				names = append(names, p.Name)
			}
			require.ElementsMatch(t, tt.want, names)

			// The next start loads the same list.
			next := NewOIDCService(nil)
			require.NoError(t, next.SetBackend(stored, "undo/"))
			requireProviderUndoList(t, svc, next.GetProviders())
		})
	}
}

// TestOIDCProviderUndo_ReadFails covers a store that can neither save the new
// list nor give back the stored one: the previous list is shown. It guards
// behaviour that was there before the stored list was read again.
func TestOIDCProviderUndo_ReadFails(t *testing.T) {
	tests := []struct {
		name   string
		damage func(backend *mockStorageBackend)
	}{
		{name: "read error", damage: func(b *mockStorageBackend) { b.getErr = errors.New("provider undo test: read failed") }},
		{name: "damaged list", damage: func(b *mockStorageBackend) { b.data["undo/"+oidcProvidersBackendKey] = []byte("{") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend, saved := newProviderUndoService(t)
			backend.putErr = errProviderUndoSave
			tt.damage(backend)

			require.ErrorIs(t, svc.AddProvider(providerUndoEntry("gamma")), errProviderUndoSave)
			requireProviderUndoList(t, svc, saved)
			require.ErrorIs(t, svc.UpdateProvider("alpha", providerUndoEntry("gamma")), errProviderUndoSave)
			requireProviderUndoList(t, svc, saved)
			require.ErrorIs(t, svc.DeleteProvider("alpha"), errProviderUndoSave)
			requireProviderUndoList(t, svc, saved)
		})
	}
}

// TestOIDCProviderUndo_NothingStored covers a failed save to a store that says
// that it has no list: the list is empty, whatever was shown before.
func TestOIDCProviderUndo_NothingStored(t *testing.T) {
	svc, backend, _ := newProviderUndoService(t)
	delete(backend.data, "undo/"+oidcProvidersBackendKey)

	backend.putErr = errProviderUndoSave
	require.ErrorIs(t, svc.AddProvider(providerUndoEntry("gamma")), errProviderUndoSave)
	requireProviderUndoList(t, svc, nil)

	backend.putErr = nil
	require.NoError(t, svc.AddProvider(providerUndoEntry("gamma")))
	assert.Len(t, svc.GetProviders(), 1)
}

// TestOIDCProviderUndo_DeleteProvider_Refresh checks that the automatic
// refresh stops only when the provider is gone.
func TestOIDCProviderUndo_DeleteProvider_Refresh(t *testing.T) {
	tests := []struct {
		name        string
		putErr      error
		armed       bool
		wantErr     error
		wantRunning bool
	}{
		{name: "deleted"},
		{name: "not deleted", putErr: errProviderUndoSave, wantErr: errProviderUndoSave, wantRunning: true},
		{name: "deleted despite the error", armed: true, wantErr: errProviderUndoSave},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &storeThenFailProviderBackend{mockStorageBackend: newMockStorageBackend()}
			svc := NewOIDCService(nil)
			require.NoError(t, svc.SetBackend(backend, "undo/"))
			t.Cleanup(func() { _ = svc.StopAllRefresh() })

			entry := providerUndoEntry("alpha")
			entry.AutoRefresh = 3600
			require.NoError(t, svc.AddProvider(entry))
			require.NoError(t, svc.StartAutoRefresh("alpha"))
			svc.refreshMu.Lock()
			proc := svc.refreshProcs["alpha"]
			svc.refreshMu.Unlock()

			backend.putErr, backend.armed = tt.putErr, tt.armed
			require.ErrorIs(t, svc.DeleteProvider("alpha"), tt.wantErr)

			status, err := svc.GetRefreshStatus("alpha")
			require.NoError(t, err)
			require.Equal(t, tt.wantRunning, status.Running)
			if tt.wantRunning {
				// The refresh that was started, not a new one.
				svc.refreshMu.Lock()
				defer svc.refreshMu.Unlock()
				require.Same(t, proc, svc.refreshProcs["alpha"])
				return
			}
			require.Eventually(t, func() bool { return !proc.status.Load().Running }, 5*time.Second, 5*time.Millisecond)
		})
	}
}

// TestOIDCProviderUndo_StartRefreshOfDeletedProvider covers a refresh that is
// asked for while its provider leaves the list. The start must look the
// provider up while it holds the refresh lock.
func TestOIDCProviderUndo_StartRefreshOfDeletedProvider(t *testing.T) {
	svc := NewOIDCService(nil)
	t.Cleanup(func() { _ = svc.StopAllRefresh() })
	entry := providerUndoEntry("alpha")
	entry.AutoRefresh = 3600
	require.NoError(t, svc.AddProvider(entry))

	// The provider lock stops the start at its lookup. A start that is there
	// holds the refresh lock; one that looks up before it takes that lock
	// never does.
	started := make(chan error, 1)
	held := func() bool {
		svc.providersMu.Lock()
		defer svc.providersMu.Unlock()
		go func() { started <- svc.StartAutoRefresh("alpha") }()
		held := assert.Eventually(t, func() bool {
			if svc.refreshMu.TryLock() {
				svc.refreshMu.Unlock()
				return false
			}
			return true
		}, 5*time.Second, time.Millisecond)
		delete(svc.providers, "alpha")
		return held
	}()
	require.ErrorIs(t, <-started, ErrOIDCProviderNotFound)
	require.True(t, held, "the provider was looked up without the refresh lock")

	status, err := svc.GetRefreshStatus("alpha")
	require.NoError(t, err)
	assert.False(t, status.Running)
}
