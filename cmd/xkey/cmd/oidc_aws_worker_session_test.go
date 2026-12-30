package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// newAWSProviderSession returns a session whose refresh token the provider
// issued for the session's own key.
func newAWSProviderSession(t *testing.T, provider *awstest.Provider) AWSStoredSession {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	refreshToken, err := provider.IssueRefreshToken(&key.PublicKey)
	require.NoError(t, err)
	return AWSStoredSession{
		Region:       "us-east-1",
		Profile:      "dev",
		AccessKeyID:  "ASIALOGIN",
		Expiration:   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		RefreshToken: refreshToken,
		DPoPKeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
	}
}

// acceptedRequests returns how many requests the provider has accepted.
func acceptedRequests(provider *awstest.Provider) int {
	accepted := 0
	for _, request := range provider.Requests() {
		if request.Accepted() {
			accepted++
		}
	}
	return accepted
}

// runAWSWorkerForOneRefresh runs the background worker on the session in
// store, as a new process would, until the provider has accepted a refresh,
// and returns the worker's log.
func runAWSWorkerForOneRefresh(t *testing.T, provider *awstest.Provider, store string) string {
	t.Helper()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "worker.log")
	cmd, _ := awsTestCmd(t)
	cmd.Flags().String("provider-name", "", "")
	for flag, value := range map[string]string{
		"region":           "us-east-1",
		"profile":          "dev",
		"output":           "aws-credentials",
		"credentials-file": filepath.Join(dir, "credentials"),
		"session-store":    store,
		"log-file":         logFile,
		"auto-refresh":     "1",
	} {
		require.NoError(t, cmd.Flags().Set(flag, value), "--%s", flag)
	}

	stop := make(chan struct{})
	previous := refreshLoopStop
	refreshLoopStop = stop
	defer func() { refreshLoopStop = previous }()

	before := acceptedRequests(provider)
	done := make(chan error, 1)
	go func() { done <- runAWSBackgroundWorker(cmd, nil) }()
	refreshed := assert.Eventually(t, func() bool { return acceptedRequests(provider) > before },
		20*time.Second, 10*time.Millisecond, "the worker did not refresh")
	// The loop sees stop only between ticks, so the refresh is finished first.
	close(stop)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the worker did not stop")
	}
	log, err := os.ReadFile(logFile)
	require.NoError(t, err)
	require.True(t, refreshed, "worker log:\n%s", log)
	return string(log)
}

// TestRunAWSBackgroundWorker_RefreshesAgainAfterARestart runs the worker twice
// on one store. The provider takes a refresh token once, so the second worker
// can refresh only with the replacement the first one saved.
func TestRunAWSBackgroundWorker_RefreshesAgainAfterARestart(t *testing.T) {
	provider := awstest.NewProvider(t)
	withAWSTokenEndpoint(t, provider.TokenEndpoint())
	store := filepath.Join(t.TempDir(), "session")
	login := newAWSProviderSession(t, provider)
	require.NoError(t, storeAWSSession(&cobra.Command{}, store, login))

	runAWSWorkerForOneRefresh(t, provider, store)
	saved, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	assert.NotEqual(t, login.RefreshToken, saved.RefreshToken, "the spent refresh token is replaced")
	want := login
	want.RefreshToken = saved.RefreshToken
	assert.Equal(t, want, *saved, "nothing else of the session changes")

	log := runAWSWorkerForOneRefresh(t, provider, store)
	assert.Contains(t, log, "Credentials refreshed.")
	assert.NotContains(t, log, "Error")
	assert.Len(t, provider.Thumbprints(), 1, "both workers sign with the session's key")
}

// TestAWSRefreshTokenSaver_LeavesAnotherSessionAlone proves the worker neither
// overwrites the session of a login made since it started nor brings back one
// that was removed.
func TestAWSRefreshTokenSaver_LeavesAnotherSessionAlone(t *testing.T) {
	store, err := openAWSSessionStore(&cobra.Command{}, filepath.Join(t.TempDir(), "session"))
	require.NoError(t, err)
	require.NoError(t, store.Save(AWSStoredSession{Region: "us-east-1", RefreshToken: "first"}))
	save := awsRefreshTokenSaver(store, "first")

	for _, token := range []string{"second", "third", "third"} {
		require.NoError(t, save(token))
		session, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, AWSStoredSession{Region: "us-east-1", RefreshToken: token}, *session)
	}

	newLogin := AWSStoredSession{Region: "eu-west-1", RefreshToken: "new-login"}
	require.NoError(t, store.Save(newLogin))
	require.NoError(t, save("fourth"))
	session, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, newLogin, *session)

	require.NoError(t, store.backend.Delete(t.Context(), store.key))
	require.NoError(t, save("fifth"))
	_, err = store.Load()
	assert.ErrorIs(t, err, xkms.ErrStorageNotFound)
}

// unwritableStorage is a storage backend whose writes fail.
type unwritableStorage struct {
	xkms.StorageBackend
}

var errUnwritable = errors.New("storage is read-only")

func (unwritableStorage) Put(context.Context, string, []byte) error { return errUnwritable }

// TestRunAWSAutoRefresh_FailedSaveIsLoggedAndCredentialsAreWritten proves a
// store that cannot be written costs the refresh neither its credentials nor
// the next refresh, and that the log names the failure and no token.
func TestRunAWSAutoRefresh_FailedSaveIsLoggedAndCredentialsAreWritten(t *testing.T) {
	server := newAWSRefreshServer(t)
	dir := t.TempDir()
	store, err := openAWSSessionStore(&cobra.Command{}, filepath.Join(dir, "session"))
	require.NoError(t, err)
	require.NoError(t, store.Save(AWSStoredSession{RefreshToken: "seed-refresh"}))
	store.backend = unwritableStorage{store.backend}

	client := awsRefreshClient(t, server.URL)
	log := newEventLog(func(log string) bool { return strings.Count(log, "Credentials refreshed.") >= 2 })
	stop := make(chan struct{})
	done := make(chan error, 1)
	credentialsFile := filepath.Join(dir, "credentials")
	go func() {
		done <- runAWSAutoRefreshSaving(client, "seed-refresh", "us-east-1", "default", credentialsFile,
			"aws-credentials", "", filepath.Join(dir, "session"), "", 10*time.Millisecond, log, stop,
			awsRefreshTokenSaver(store, "seed-refresh"))
	}()
	select {
	case <-log.reached:
	case err := <-done:
		t.Fatalf("the refresh loop returned (%v); log:\n%s", err, log.String())
	}
	close(stop)
	require.NoError(t, <-done)

	assert.Contains(t, log.String(), "Warning: failed to save the refreshed session: "+errUnwritable.Error())
	for _, token := range append(server.refreshTokens(), "rotated-") {
		assert.NotContains(t, log.String(), token)
	}
	assert.Equal(t, "rotated-1", server.refreshTokens()[1], "the loop goes on with the replacement")
	credentials, err := os.ReadFile(credentialsFile)
	require.NoError(t, err)
	assert.Contains(t, string(credentials), "AKIAROTATED")
}
