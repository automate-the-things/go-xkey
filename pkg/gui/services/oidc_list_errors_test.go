package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/require"
)

// unreadableIssuerStore is a token store that cannot read one issuer.
type unreadableIssuerStore struct {
	oidc.TokenStore
	issuer string
}

func (s *unreadableIssuerStore) Load(issuer string) (*oidc.TokenResponse, error) {
	if issuer == s.issuer {
		return nil, errProviderUndoSave
	}
	return s.TokenStore.Load(issuer)
}

// TestOIDCListTokens_Unreadable covers a token that cannot be read next to one
// that can, and a provider without a token.
func TestOIDCListTokens_Unreadable(t *testing.T) {
	svc, _, _ := newProviderUndoService(t)
	require.NoError(t, svc.AddProvider(providerUndoEntry("gamma")))
	inner := newTestOIDCTokenStore(t)
	for _, name := range []string{"alpha", "beta"} {
		require.NoError(t, inner.Save(providerUndoEntry(name).Issuer, &oidc.TokenResponse{AccessToken: name}))
	}
	store := &unreadableIssuerStore{TokenStore: inner, issuer: providerUndoEntry("beta").Issuer}
	svc.SetTokenStore(store)

	tokens, err := svc.ListTokens()
	require.ErrorIs(t, err, errProviderUndoSave)
	require.ErrorContains(t, err, "beta")
	require.NotErrorIs(t, err, oidc.ErrTokenNotFound)
	require.Len(t, tokens, 1)
	require.Equal(t, "alpha", tokens[0].Provider)

	store.issuer = ""
	tokens, err = svc.ListTokens()
	require.NoError(t, err)
	require.Len(t, tokens, 2)
}

// TestOIDCListTokens_NoStore covers a service without a token store.
func TestOIDCListTokens_NoStore(t *testing.T) {
	svc, _, _ := newProviderUndoService(t)
	svc.SetTokenStore(nil)
	_, err := svc.ListTokens()
	require.ErrorIs(t, err, ErrOIDCTokenStoreUnavailable)
}

// requireProviderNames checks that the service lists the providers of names.
func requireProviderNames(t *testing.T, svc *OIDCService, names ...string) {
	t.Helper()
	listed, err := svc.ListProviders()
	require.NoError(t, err)
	got := make([]string, 0, len(listed))
	for _, p := range listed {
		got = append(got, p.Name)
	}
	require.ElementsMatch(t, names, got)
}

// TestOIDCListProviders_MalformedFile covers a provider file that cannot be
// decoded: every list call returns the error until a load succeeds.
func TestOIDCListProviders_MalformedFile(t *testing.T) {
	good, bad := t.TempDir(), t.TempDir()
	file := filepath.Join(bad, oidcProvidersFile)
	require.NoError(t, os.WriteFile(file, []byte("{"), 0600))

	svc := NewOIDCService(nil)
	svc.SetDataDir(good)
	require.NoError(t, svc.AddProvider(providerUndoEntry("alpha")))
	requireProviderNames(t, svc, "alpha")

	svc.SetDataDir(bad)
	for range 2 {
		listed, err := svc.ListProviders()
		var syntax *json.SyntaxError
		require.ErrorAs(t, err, &syntax)
		require.Nil(t, listed)
	}

	require.NoError(t, os.WriteFile(file, []byte(`{"providers":[{"name":"beta"}]}`), 0600))
	svc.SetDataDir(bad)
	requireProviderNames(t, svc, "beta")
}

// TestOIDCListProviders_SameBackend covers a backend that is set again after
// its provider list could not be loaded.
func TestOIDCListProviders_SameBackend(t *testing.T) {
	_, backend, _ := newProviderUndoService(t)
	key := "undo/" + oidcProvidersBackendKey
	saved, err := backend.Get(t.Context(), key)
	require.NoError(t, err)
	require.NoError(t, backend.Put(t.Context(), key, []byte("{")))

	svc := NewOIDCService(nil)
	require.NoError(t, svc.SetBackend(backend, "undo/"))
	_, err = svc.ListProviders()
	require.Error(t, err)

	require.NoError(t, backend.Put(t.Context(), key, saved))
	require.NoError(t, svc.SetBackend(backend, "undo/"))
	requireProviderNames(t, svc, "alpha", "beta")
}

// TestOIDCListProviders_AfterChange covers a change that follows a failed
// load: the list is the stored one after a save, and after a save that failed
// when the stored list can be read again.
func TestOIDCListProviders_AfterChange(t *testing.T) {
	key := "undo/" + oidcProvidersBackendKey
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, backend *mockStorageBackend)
		saved   bool
		want    []string
	}{
		{name: "saved", prepare: func(*testing.T, *mockStorageBackend) {}, saved: true, want: []string{"gamma"}},
		{name: "not saved, list readable", prepare: func(t *testing.T, backend *mockStorageBackend) {
			require.NoError(t, backend.Put(t.Context(), key, []byte(`{"providers":[{"name":"beta"}]}`)))
			backend.putErr = errProviderUndoSave
		}, want: []string{"beta"}},
		{name: "not saved, no list", prepare: func(t *testing.T, backend *mockStorageBackend) {
			require.NoError(t, backend.Delete(t.Context(), key))
			backend.putErr = errProviderUndoSave
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newMockStorageBackend()
			require.NoError(t, backend.Put(t.Context(), key, []byte("{")))
			svc := NewOIDCService(nil)
			require.NoError(t, svc.SetBackend(backend, "undo/"))
			_, err := svc.ListProviders()
			require.Error(t, err)

			tc.prepare(t, backend)
			err = svc.AddProvider(providerUndoEntry("gamma"))
			require.Equal(t, tc.saved, err == nil)
			requireProviderNames(t, svc, tc.want...)
		})
	}
}
