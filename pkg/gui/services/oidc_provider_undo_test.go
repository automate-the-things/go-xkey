package services

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
	}{
		{name: "same name", newName: "alpha"},
		{name: "rename", newName: "gamma"},
		{name: "rename to a taken name", newName: "beta"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, backend, saved := newProviderUndoService(t)

			changed := providerUndoEntry(tt.newName)
			changed.Issuer = "https://changed.example.com"
			changed.ClientID = "changed-client"

			backend.putErr = errProviderUndoSave
			require.ErrorIs(t, svc.UpdateProvider("alpha", changed), errProviderUndoSave)
			requireProviderUndoList(t, svc, saved)
		})
	}
}

func TestOIDCProviderUndo_DeleteProvider(t *testing.T) {
	svc, backend, saved := newProviderUndoService(t)

	backend.putErr = errProviderUndoSave
	require.ErrorIs(t, svc.DeleteProvider("alpha"), errProviderUndoSave)
	requireProviderUndoList(t, svc, saved)
}
