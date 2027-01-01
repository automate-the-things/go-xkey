package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// withAWSTokenEndpoint points the refresh clients at endpoint for the
// duration of the test.
func withAWSTokenEndpoint(t *testing.T, endpoint string) {
	t.Helper()
	original := awsNewClient
	awsNewClient = func(config *aws.ClientConfig, key *oidc.DPoPKey) (*aws.Client, error) {
		config.TokenEndpointOverride = endpoint
		return aws.NewClient(config, key)
	}
	t.Cleanup(func() { awsNewClient = original })
}

// TestRunAWSBackgroundWorker_SessionSavedBeforeHardwareKeysStillRefreshes
// runs the background worker on a session in the form saved before a DPoP key
// could be held by hardware. The stored bytes are written out here, storage
// key included, rather than through AWSStoredSession, so that a change of that
// type or of the store cannot change what the test calls an old session.
func TestRunAWSBackgroundWorker_SessionSavedBeforeHardwareKeysStillRefreshes(t *testing.T) {
	provider := awstest.NewProvider(t)
	withAWSTokenEndpoint(t, provider.TokenEndpoint())

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	refreshToken, err := provider.IssueRefreshToken(&key.PublicKey)
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]string{
		"region":        "us-east-1",
		"profile":       "dev",
		"access_key_id": "ASIAOLDSESSION",
		"expiration":    "2026-12-01T00:00:00Z",
		"refresh_token": refreshToken,
		"dpop_key_pem":  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
	})
	require.NoError(t, err)

	dir := t.TempDir()
	store := filepath.Join(dir, "session")
	backend, err := xkms.NewFileStorageBackend(store)
	require.NoError(t, err)
	require.NoError(t, backend.Put(context.Background(), "oidc/aws-session.json", raw))

	credentialsFile := filepath.Join(dir, "credentials")
	logFile := filepath.Join(dir, "worker.log")
	cmd, _ := awsTestCmd(t)
	cmd.Flags().String("provider-name", "", "")
	for flag, value := range map[string]string{
		"region":           "us-east-1",
		"profile":          "dev",
		"output":           "aws-credentials",
		"credentials-file": credentialsFile,
		"session-store":    store,
		"log-file":         logFile,
		"auto-refresh":     "1",
	} {
		require.NoError(t, cmd.Flags().Set(flag, value), "--%s", flag)
	}

	stop := make(chan struct{})
	previous := refreshLoopStop
	refreshLoopStop = stop
	t.Cleanup(func() { refreshLoopStop = previous })

	done := make(chan error, 1)
	go func() { done <- runAWSBackgroundWorker(cmd, nil) }()

	// The first request is the nonce challenge, the second its answer.
	answered := assert.Eventually(t, func() bool { return len(provider.Requests()) >= 2 },
		20*time.Second, 10*time.Millisecond, "the worker never refreshed")
	// The loop sees stop only between ticks, so the refresh is finished first.
	close(stop)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the worker did not stop")
	}
	require.True(t, answered)

	requests := provider.Requests()
	assert.Equal(t, awstest.RefusedNonce, requests[0].Refusal)
	require.True(t, requests[1].Accepted(), "refresh refused: %s", requests[1].Refusal)
	assert.Equal(t, "refresh_token", requests[1].GrantType)

	thumbprint, err := awstest.Thumbprint(&key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, []string{thumbprint}, provider.Thumbprints(), "the stored key signs every proof")

	log, err := os.ReadFile(logFile)
	require.NoError(t, err)
	assert.Contains(t, string(log), "Credentials refreshed.")

	credentials, err := os.ReadFile(credentialsFile)
	require.NoError(t, err)
	assert.Contains(t, string(credentials), requests[len(requests)-1].AccessKeyID)
}
