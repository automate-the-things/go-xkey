package cmd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// awsLoginHarness runs the real aws.Login flow against a local token
// endpoint and lets a test play the browser: it learns the authorization
// URL the login prints and delivers the redirect to the callback listener.
type awsLoginHarness struct {
	callback oidc.Callback
	authURLs chan string

	// ctx is the context of every login of the harness; cancel ends them.
	ctx    context.Context
	cancel context.CancelFunc
}

// awsLoginLimit bounds the wait for the authorization URL and the login's own
// wait for the browser. It only ends a login that hangs: a sound login on a
// loaded machine under the race detector can need more than ten seconds.
const awsLoginLimit = 2 * time.Minute

// newAWSLoginHarness points awsLogin at a token endpoint served by
// tokenHandler for the duration of the test.
func newAWSLoginHarness(t *testing.T, tokenHandler http.HandlerFunc) *awsLoginHarness {
	t.Helper()

	tokenServer := httptest.NewServer(tokenHandler)
	t.Cleanup(tokenServer.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &awsLoginHarness{
		callback: oidc.Callback{Host: "127.0.0.1", Port: port},
		authURLs: make(chan string, 1),
		ctx:      ctx,
		cancel:   cancel,
	}
	original := awsLogin
	awsLogin = h.loginAt(tokenServer.URL)
	t.Cleanup(func() { awsLogin = original })
	return h
}

// loginAt returns an awsLogin that sends its token requests to tokenEndpoint,
// hands the authorization URL to the harness and ends when h.cancel is called.
// It replaces the caller's context, which `xkey oidc aws` never cancels.
func (h *awsLoginHarness) loginAt(tokenEndpoint string) func(context.Context, aws.LoginOptions, func(string)) (*aws.LoginResult, error) {
	return func(_ context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
		opts.TokenEndpointOverride = tokenEndpoint
		opts.Timeout = awsLoginLimit
		return aws.Login(h.ctx, opts, func(authURL string) {
			onAuthURL(authURL)
			select {
			case h.authURLs <- authURL:
			case <-h.ctx.Done():
			}
		})
	}
}

// redirect waits for the authorization URL and then delivers the browser
// redirect carrying query, with the login's own state unless query sets one.
func (h *awsLoginHarness) redirect(t *testing.T, query url.Values) {
	t.Helper()

	select {
	case authURL := <-h.authURLs:
		h.deliver(t, authURL, query)
	case <-time.After(awsLoginLimit):
		t.Fatal("login never produced an authorization URL")
	}
}

// deliver plays the browser that was sent to authURL: it brings query to the
// callback listener, with the state of authURL unless query sets one.
func (h *awsLoginHarness) deliver(t *testing.T, authURL string, query url.Values) {
	t.Helper()

	parsed, err := url.Parse(authURL)
	require.NoError(t, err)
	if !query.Has("state") {
		query.Set("state", parsed.Query().Get("state"))
	}

	resp, err := http.Get(h.callback.AWSRedirectURL() + "?" + query.Encode())
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
}

// awsTokenHandler answers a token request with temporary credentials and,
// when refreshToken is non-empty, a refresh token.
func awsTokenHandler(accessKeyID, refreshToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(aws.RawTokenResponse{
			AccessToken: &aws.AccessTokenCredentials{
				AccessKeyID:     accessKeyID,
				SecretAccessKey: "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
				SessionToken:    "FwoGZXIvYXdzLoginSessionToken",
				Expiration:      time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			},
			TokenType:    "DPoP",
			ExpiresIn:    3600,
			RefreshToken: refreshToken,
		})
	}
}

// oathStoreNames lists the credential names in the OATH store at storePath.
func oathStoreNames(t *testing.T, storePath string) []string {
	t.Helper()

	store, err := oath.NewFileStore(storePath)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()

	creds, err := store.List()
	require.NoError(t, err)
	names := make([]string, 0, len(creds))
	for _, cred := range creds {
		names = append(names, cred.Name)
	}
	return names
}
