package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// fakeAWSKeyHolder stands in for the hardware that holds one key.
type fakeAWSKeyHolder struct {
	key *oidc.DPoPKey
	ref string
}

// heldAWSProofKey signs with a key whose type does not show that it is a
// software key.
type heldAWSProofKey struct{ aws.ProofKey }

func newFakeAWSKeyHolder(t *testing.T) *fakeAWSKeyHolder {
	t.Helper()
	key, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	return &fakeAWSKeyHolder{key: key, ref: "held-key-1"}
}

func (h *fakeAWSKeyHolder) Kind() aws.KeyKind { return aws.KeyKindTPM }

func (h *fakeAWSKeyHolder) held() *aws.HeldKey {
	return &aws.HeldKey{Key: heldAWSProofKey{h.key}, PublicKey: &h.key.PrivateKey.PublicKey}
}

func (h *fakeAWSKeyHolder) LoginKey(context.Context) (*aws.HeldKey, string, error) {
	return h.held(), h.ref, nil
}

func (h *fakeAWSKeyHolder) RefreshKey(_ context.Context, ref string) (*aws.HeldKey, error) {
	if ref != h.ref {
		return nil, &aws.KeyUnavailableError{Kind: h.Kind()}
	}
	return h.held(), nil
}

// putRawAWSSession writes session to a new store without the checks of Save,
// as another program could, and returns the store's directory.
func putRawAWSSession(t *testing.T, session AWSStoredSession) string {
	t.Helper()
	raw, err := json.Marshal(session)
	require.NoError(t, err)
	store := filepath.Join(t.TempDir(), "session")
	backend, err := xkms.NewFileStorageBackend(store)
	require.NoError(t, err)
	require.NoError(t, backend.Put(context.Background(), awsSessionStoreKey, raw))
	return store
}

// runRefusedAWSWorker runs the background worker on the session in store and
// returns the error it stops with. A worker that starts to refresh instead
// fails the test.
func runRefusedAWSWorker(t *testing.T, store string) error {
	t.Helper()
	dir := t.TempDir()
	cmd, _ := awsTestCmd(t)
	cmd.Flags().String("provider-name", "", "")
	for flag, value := range map[string]string{
		"region":           "us-east-1",
		"profile":          "dev",
		"output":           "aws-credentials",
		"credentials-file": filepath.Join(dir, "credentials"),
		"session-store":    store,
		"log-file":         filepath.Join(dir, "worker.log"),
		"auto-refresh":     "1",
	} {
		require.NoError(t, cmd.Flags().Set(flag, value), "--%s", flag)
	}

	stop := make(chan struct{})
	previous := refreshLoopStop
	refreshLoopStop = stop
	defer func() { refreshLoopStop = previous }()

	done := make(chan error, 1)
	go func() { done <- runAWSBackgroundWorker(cmd, nil) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		close(stop)
		<-done
		t.Fatal("the worker started to refresh")
		return nil
	}
}

// TestRunAWSBackgroundWorker_HardwareSessionWithoutItsHolderIsRefused also
// gives each session a usable software key, which the worker must not use.
func TestRunAWSBackgroundWorker_HardwareSessionWithoutItsHolderIsRefused(t *testing.T) {
	for _, kind := range []aws.KeyKind{aws.KeyKindTPM, aws.KeyKindPhone} {
		for _, withPEM := range []bool{false, true} {
			name := string(kind)
			if withPEM {
				name += " with a software key"
			}
			t.Run(name, func(t *testing.T) {
				provider := awstest.NewProvider(t)
				withAWSTokenEndpoint(t, provider.TokenEndpoint())
				session := newAWSProviderSession(t, provider)
				session.DPoPKeyKind = string(kind)
				session.DPoPKeyRef = "held-key-1"
				if !withPEM {
					session.DPoPKeyPEM = ""
				}

				err := runRefusedAWSWorker(t, putRawAWSSession(t, session))

				var unavailable *aws.KeyUnavailableError
				require.ErrorAs(t, err, &unavailable)
				assert.Equal(t, kind, unavailable.Kind)
				assert.Empty(t, provider.Requests())
			})
		}
	}
}

func TestRunAWSBackgroundWorker_UnknownKeyKindRefused(t *testing.T) {
	for _, kind := range []string{"yubikey", "Software", " software", "TPM"} {
		t.Run(kind, func(t *testing.T) {
			provider := awstest.NewProvider(t)
			withAWSTokenEndpoint(t, provider.TokenEndpoint())
			session := newAWSProviderSession(t, provider)
			session.DPoPKeyKind = kind

			err := runRefusedAWSWorker(t, putRawAWSSession(t, session))

			require.ErrorIs(t, err, aws.ErrUnknownDPoPKeyKind)
			assert.Empty(t, provider.Requests())
		})
	}
}

func TestAWSSessionStore_RefusesKeyMaterialInAHardwareSession(t *testing.T) {
	keyPEM := newAWSProviderSession(t, awstest.NewProvider(t)).DPoPKeyPEM
	dir := filepath.Join(t.TempDir(), "session")
	store, err := openAWSSessionStore(&cobra.Command{}, dir)
	require.NoError(t, err)
	earlier := AWSStoredSession{Region: "us-east-1", RefreshToken: "earlier", DPoPKeyKind: "software", DPoPKeyPEM: keyPEM}
	require.NoError(t, store.Save(earlier))

	for _, kind := range []string{"tpm", "phone"} {
		for name, session := range map[string]AWSStoredSession{
			"private key and reference": {DPoPKeyPEM: keyPEM, DPoPKeyRef: "held-key-1"},
			"private key":               {DPoPKeyPEM: keyPEM},
			"no reference":              {DPoPKeyThumbprint: "thumbprint"},
		} {
			session.DPoPKeyKind = kind
			require.ErrorIs(t, store.Save(session), ErrAWSSessionKeyMaterial, "%s: %s", kind, name)
		}
	}
	for _, kind := range []string{"", "software"} {
		for name, session := range map[string]AWSStoredSession{
			"reference":  {DPoPKeyRef: "held-key-1"},
			"thumbprint": {DPoPKeyThumbprint: "thumbprint"},
			"both":       {DPoPKeyRef: "held-key-1", DPoPKeyThumbprint: "thumbprint"},
		} {
			session.DPoPKeyKind, session.DPoPKeyPEM = kind, keyPEM
			require.ErrorIs(t, store.Save(session), ErrAWSSessionKeyMaterial, "%q: %s", kind, name)
		}
	}
	require.ErrorIs(t, store.Save(AWSStoredSession{DPoPKeyKind: "yubikey", DPoPKeyPEM: keyPEM}), aws.ErrUnknownDPoPKeyKind)

	stored, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, earlier, *stored, "a refused session replaces nothing")

	for _, kind := range []string{"tpm", "phone"} {
		held := AWSStoredSession{Region: "us-east-1", DPoPKeyKind: kind, DPoPKeyRef: "held-key-1", DPoPKeyThumbprint: "thumbprint"}
		require.NoError(t, store.Save(held))
		stored, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, held, *stored)
	}
}

// loginWithAWSKeyHolder runs runAWSLogin and returns the stored session as raw
// JSON members. The login's result names the key of holder, unless holder is
// nil: aws.Login takes a hardware kind only from a holder of its own package.
func loginWithAWSKeyHolder(t *testing.T, holder aws.KeyHolder) map[string]any {
	t.Helper()
	h := newAWSLoginHarness(t, awsTokenHandler("test-access-key", "refresh-1"))
	login := awsLogin // the harness restores the original
	awsLogin = func(ctx context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
		result, err := login(ctx, opts, onAuthURL)
		if err != nil || holder == nil {
			return result, err
		}
		held, ref, err := holder.LoginKey(ctx)
		if err != nil {
			return nil, err
		}
		thumbprint, err := aws.Thumbprint(held.PublicKey)
		if err != nil {
			return nil, err
		}
		result.Key, result.DPoPKey = held.Key, nil
		result.KeyKind, result.KeyRef, result.KeyThumbprint = holder.Kind(), ref, thumbprint
		return result, nil
	}

	dir := filepath.Join(t.TempDir(), "session")
	var out bytes.Buffer
	done := startAWSLogin(t, h, &out, filepath.Join(t.TempDir(), "credentials"), awsLoginArgs{output: "none", sessionStore: dir})
	h.redirect(t, url.Values{"code": {"auth-code"}})
	require.NoError(t, <-done)

	backend, err := xkms.NewFileStorageBackend(dir)
	require.NoError(t, err)
	raw, err := backend.Get(context.Background(), awsSessionStoreKey)
	require.NoError(t, err)
	var members map[string]any
	require.NoError(t, json.Unmarshal(raw, &members))
	return members
}

func TestRunAWSLogin_StoresTheReferenceOfAHeldKey(t *testing.T) {
	holder := newFakeAWSKeyHolder(t)
	thumbprint, err := aws.Thumbprint(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)

	session := loginWithAWSKeyHolder(t, holder)

	assert.Equal(t, "tpm", session["dpop_key_kind"])
	assert.Equal(t, holder.ref, session["dpop_key_ref"])
	assert.Equal(t, thumbprint, session["dpop_key_thumbprint"])
	assert.NotContains(t, session, "dpop_key_pem")
}

func TestRunAWSLogin_SoftwareSessionKeepsItsForm(t *testing.T) {
	session := loginWithAWSKeyHolder(t, nil)

	assert.Contains(t, session, "dpop_key_pem")
	for _, member := range []string{"dpop_key_kind", "dpop_key_ref", "dpop_key_thumbprint"} {
		assert.NotContains(t, session, member)
	}
}

// TestAWSLoginProofKey_HardwareLoginWithoutAKey also gives the result a software
// key, which must not take the place of the hardware key.
func TestAWSLoginProofKey_HardwareLoginWithoutAKey(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	key, err := awsLoginProofKey(&aws.LoginResult{KeyKind: aws.KeyKindTPM, DPoPKey: software})

	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, aws.ErrMissingDPoPKey)
	assert.Nil(t, key)
}

func TestAWSHeldSessionKey(t *testing.T) {
	holder := newFakeAWSKeyHolder(t)
	thumbprint, err := aws.Thumbprint(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)
	ctx := context.Background()

	key, err := awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: holder.ref, DPoPKeyThumbprint: thumbprint})
	require.NoError(t, err)
	assert.Equal(t, holder.held().Key, key)

	for name, stored := range map[string]string{"another key": "other", "no thumbprint": ""} {
		key, err := awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: holder.ref, DPoPKeyThumbprint: stored})
		assert.ErrorIs(t, err, ErrAWSSessionKeyMismatch, name)
		assert.ErrorIs(t, err, aws.ErrDPoPKeyUnavailable, name)
		assert.Nil(t, key, name)
	}

	key, err = awsHeldSessionKey(ctx, holder, &AWSStoredSession{DPoPKeyRef: "other", DPoPKeyThumbprint: thumbprint})
	assert.ErrorIs(t, err, aws.ErrDPoPKeyUnavailable)
	assert.Nil(t, key)
}

// TestNewAWSRefreshClient_SignsWithAHeldKey refreshes with a key that is not
// an *oidc.DPoPKey.
func TestNewAWSRefreshClient_SignsWithAHeldKey(t *testing.T) {
	provider := awstest.NewProvider(t)
	holder := newFakeAWSKeyHolder(t)
	refreshToken, err := provider.IssueRefreshToken(&holder.key.PrivateKey.PublicKey)
	require.NoError(t, err)

	client, err := newAWSRefreshClient(&aws.ClientConfig{
		Region:                "us-east-1",
		TokenEndpointOverride: provider.TokenEndpoint(),
	}, holder.held().Key)
	require.NoError(t, err)
	_, _, err = aws.RefreshCredentials(context.Background(), client, refreshToken)
	require.NoError(t, err)
	assert.Equal(t, 1, acceptedRequests(provider))
}
