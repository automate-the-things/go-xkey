package cmd

import (
	"context"
	"encoding/json"
	"errors"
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

// Errors of the runner of the login commands.
var (
	// errTestNoAuthURL says that a login gave the browser step nothing to open.
	errTestNoAuthURL = errors.New("login never produced an authorization URL")
	// errTestLoginLimit says that a login hung after its authorization URL.
	errTestLoginLimit = errors.New("login did not end within its limit")
)

// awsLoginLimit bounds a whole login command, and in it the login's own wait
// for the browser. It only ends a login that hangs: a sound login on a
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

// awsLoginRun is a login command that runs in its own goroutine.
type awsLoginRun struct {
	harness *awsLoginHarness
	done    chan struct{} // closed when the command has ended
	err     error         // the command's result; read it only after done
}

// beginAWSLogin starts run, a command that logs in through h. A command that
// still runs when the test ends is cancelled and waited for before the cleanups
// registered earlier, which set back the flags the command reads.
//
// The cancel ends a login, not the refresh loop that can follow it: a test that
// keeps the loop running stops it in a cleanup registered after this call.
func beginAWSLogin(t *testing.T, h *awsLoginHarness, run func() error) *awsLoginRun {
	t.Helper()

	r := &awsLoginRun{harness: h, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.err = run()
	}()
	t.Cleanup(r.end)
	return r
}

// browse waits for the authorization URL and brings the redirect with query to
// the login. It returns the command's own error at once when the command ends
// without a URL, and errTestNoAuthURL when ctx ends first.
func (r *awsLoginRun) browse(ctx context.Context, query url.Values) error {
	select {
	case authURL := <-r.harness.authURLs:
		return r.harness.deliver(ctx, authURL, query)
	case <-r.done:
		if r.err == nil {
			return errTestNoAuthURL
		}
		return r.err
	case <-ctx.Done():
		return errTestNoAuthURL
	}
}

// wait returns the command's result, or errTestLoginLimit when ctx ends first.
func (r *awsLoginRun) wait(ctx context.Context) error {
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return errTestLoginLimit
	}
}

// end cancels the command unless it has ended, and returns when it has. The
// harness serves no later login after a cancel.
func (r *awsLoginRun) end() {
	select {
	case <-r.done:
	default:
		r.harness.cancel()
		<-r.done
	}
}

// completeAWSLogin runs a login command with the browser step that brings query
// to it, and returns the command's result.
func completeAWSLogin(t *testing.T, h *awsLoginHarness, run func() error, query url.Values) error {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), awsLoginLimit)
	defer cancel()
	return completeAWSLoginBy(ctx, t, h, run, query)
}

// completeAWSLoginBy is completeAWSLogin with the end of ctx as the one
// deadline of the URL, the browser step and the command. The command has ended
// when it returns: a failed browser step and the deadline cancel it.
func completeAWSLoginBy(ctx context.Context, t *testing.T, h *awsLoginHarness, run func() error, query url.Values) error {
	t.Helper()

	r := beginAWSLogin(t, h, run)
	err := r.browse(ctx, query)
	if err == nil {
		err = r.wait(ctx)
	}
	r.end()
	if err != nil && r.err != nil && !errors.Is(err, r.err) {
		return errors.Join(err, r.err)
	}
	return err
}

// redirect waits for the authorization URL and then delivers the browser
// redirect carrying query, with the login's own state unless query sets one.
func (h *awsLoginHarness) redirect(t *testing.T, query url.Values) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), awsLoginLimit)
	defer cancel()
	select {
	case authURL := <-h.authURLs:
		require.NoError(t, h.deliver(ctx, authURL, query))
	case <-ctx.Done():
		t.Fatal("login never produced an authorization URL")
	}
}

// deliver plays the browser that was sent to authURL: it brings query to the
// callback listener, with the state of authURL unless query sets one. The end
// of ctx ends the request, with errTestLoginLimit.
func (h *awsLoginHarness) deliver(ctx context.Context, authURL string, query url.Values) error {
	parsed, err := url.Parse(authURL)
	if err != nil {
		return err
	}
	if !query.Has("state") {
		query.Set("state", parsed.Query().Get("state"))
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, h.callback.AWSRedirectURL()+"?"+query.Encode(), http.NoBody)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return errors.Join(errTestLoginLimit, err)
		}
		return err
	}
	return resp.Body.Close()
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
