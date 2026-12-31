package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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

	// endLimit bounds the wait for a command after its cancel.
	endLimit time.Duration

	// abandon ends the process, with report on standard error, when a command
	// still runs at the limit of the cleanup. A test that replaces it lets the
	// command go itself.
	abandon func(report string)
}

// Errors of the runner of the login commands.
var (
	// errTestNoAuthURL says that a login gave the browser step nothing to open.
	errTestNoAuthURL = errors.New("login never produced an authorization URL")
	// errTestLoginLimit says that a login hung after its authorization URL.
	errTestLoginLimit = errors.New("login did not end within its limit")
	// errTestLoginNotEnded says that a login command ignored its cancel.
	errTestLoginNotEnded = errors.New("login command did not end after the cancel")
)

// awsLoginLimit bounds a whole login command, and in it the login's own wait
// for the browser. It only ends a login that hangs: a sound login on a
// loaded machine under the race detector can need more than ten seconds.
const awsLoginLimit = 2 * time.Minute

// awsLoginEndLimit bounds the wait for a login command after its cancel. Like
// awsLoginLimit, it leaves a sound command ample time on a loaded machine.
const awsLoginEndLimit = time.Minute

// abandonedExitCode is the exit status of a test process that a login command
// did not let go on: the one of a panic, not the one of a failed test.
const abandonedExitCode = 2

// processStderr is the standard error of the process. It is read before any
// test runs, because a test can put a file or a pipe in the place of os.Stderr.
var processStderr = os.Stderr

// abandonTestProcess writes report to standard error and ends the process. No
// further cleanup runs, which a panic or a failed test does not ensure.
func abandonTestProcess(report string) {
	_, _ = fmt.Fprintln(processStderr, report)
	os.Exit(abandonedExitCode)
}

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
		endLimit: awsLoginEndLimit,
		abandon:  abandonTestProcess,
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
	t       testing.TB
	harness *awsLoginHarness
	done    chan struct{} // closed when the command has ended
	err     error         // the command's result; read it only after done
}

// beginAWSLogin starts run, a command that logs in through h. A command that
// still runs when the test ends is cancelled and waited for before the cleanups
// registered earlier, which set back the flags the command reads. The wait has
// the limit of the harness. A command that still runs then ends the process:
// nothing can stop its goroutine, and the earlier cleanups must not run under it.
//
// The cancel ends a login, not the refresh loop that can follow it: a test that
// keeps the loop running stops it in a cleanup registered after this call.
func beginAWSLogin(t testing.TB, h *awsLoginHarness, run func() error) *awsLoginRun {
	t.Helper()

	r := &awsLoginRun{t: t, harness: h, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.err = run()
	}()
	t.Cleanup(func() {
		if err := r.end(); err != nil {
			h.abandon(r.report(err))
		}
	})
	return r
}

// report names the test and err, and gives the stacks of all goroutines.
func (r *awsLoginRun) report(err error) string {
	var stacks strings.Builder
	if stackErr := pprof.Lookup("goroutine").WriteTo(&stacks, 2); stackErr != nil {
		err = errors.Join(err, stackErr)
	}
	return fmt.Sprintf("%s: %v\n\n%s", r.t.Name(), err, stacks.String())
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
// harness serves no later login after a cancel. A command that still runs at
// the harness's endLimit fails the test, and end returns errTestLoginNotEnded:
// r.err is then still the command's to write. Call end on the goroutine of the
// test or in a cleanup.
func (r *awsLoginRun) end() error {
	r.t.Helper()

	select {
	case <-r.done:
		return nil
	default:
	}
	r.harness.cancel()
	limit := time.NewTimer(r.harness.endLimit)
	defer limit.Stop()
	select {
	case <-r.done:
		return nil
	case <-limit.C:
		r.t.Error(errTestLoginNotEnded)
		return errTestLoginNotEnded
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
// deadline of the URL, the browser step and the command. A failed browser step
// and the deadline cancel the command. The command has ended when it returns,
// unless the error is errTestLoginNotEnded, which also fails the test.
func completeAWSLoginBy(ctx context.Context, t testing.TB, h *awsLoginHarness, run func() error, query url.Values) error {
	t.Helper()

	r := beginAWSLogin(t, h, run)
	err := r.browse(ctx, query)
	if err == nil {
		err = r.wait(ctx)
	}
	if endErr := r.end(); endErr != nil {
		return errors.Join(err, endErr)
	}
	if err != nil && r.err != nil && !errors.Is(err, r.err) {
		return errors.Join(err, r.err)
	}
	return err
}

// heldLoginLimit is when a held login is let go although the runner reported no
// error. It is far above the endLimit of the test that holds the login.
const heldLoginLimit = 10 * time.Second

// heldLoginTB stands for the test of a login that ignores its cancel. It keeps
// the errors and the cleanups of the runner, and lets the login go at the first
// error: what the runner does after it runs beside the end of the login.
type heldLoginTB struct {
	testing.TB
	letGo    func()
	errs     []any
	cleanups []func()
}

func (tb *heldLoginTB) Error(args ...any) {
	tb.errs = append(tb.errs, args...)
	tb.letGo()
}

func (tb *heldLoginTB) Cleanup(cleanup func()) { tb.cleanups = append(tb.cleanups, cleanup) }

func (tb *heldLoginTB) cleanUp() {
	for _, cleanup := range tb.cleanups {
		cleanup()
	}
}

// TestAWSLoginRun_ReportsACommandThatIgnoresTheCancel covers both places that
// end a command. There is no require before the command is let go and waited
// for, so a failed check leaves no command behind.
func TestAWSLoginRun_ReportsACommandThatIgnoresTheCancel(t *testing.T) {
	errIgnored := errors.New("the login ended late")
	tests := []struct {
		name string
		end  func(ctx context.Context, t *testing.T, tb *heldLoginTB, h *awsLoginHarness, run func() error)
		// abandoned is how often the runner gives up the process.
		abandoned int
	}{
		{name: "on the goroutine of the test", end: func(ctx context.Context, t *testing.T, tb *heldLoginTB, h *awsLoginHarness, run func() error) {
			err := completeAWSLoginBy(ctx, tb, h, run, url.Values{})
			assert.ErrorIs(t, err, errTestNoAuthURL)
			assert.ErrorIs(t, err, errTestLoginNotEnded)
			assert.NotErrorIs(t, err, errIgnored)
		}},
		{name: "in the cleanup", abandoned: 1, end: func(_ context.Context, _ *testing.T, tb *heldLoginTB, h *awsLoginHarness, run func() error) {
			beginAWSLogin(tb, h, run)
			tb.cleanUp()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newAWSLoginHarness(t, nil)
			h.endLimit = 10 * time.Millisecond
			var reports []string
			h.abandon = func(report string) { reports = append(reports, report) }
			ctx, expire := context.WithCancel(context.Background())
			expire()
			held := make(chan struct{})
			tb := &heldLoginTB{TB: t, letGo: sync.OnceFunc(func() { close(held) })}
			// Only a runner without its limit needs the watchdog. The test then
			// fails because errTestLoginNotEnded is missing, and does not hang.
			watchdog := time.AfterFunc(heldLoginLimit, tb.letGo)
			defer watchdog.Stop()

			tt.end(ctx, t, tb, h, func() error {
				<-held
				return errIgnored
			})
			assert.Error(t, h.ctx.Err(), "the command was not cancelled")

			tb.letGo()
			h.endLimit = awsLoginEndLimit
			tb.cleanUp() // waits for the end of the command, which is no error
			assert.Equal(t, []any{errTestLoginNotEnded}, tb.errs)
			assert.Len(t, reports, tt.abandoned)
			for _, report := range reports {
				assert.Contains(t, report, t.Name()+": "+errTestLoginNotEnded.Error())
			}
		})
	}
}

// abandonedLoginChildEnv marks the subprocess of
// TestBeginAWSLogin_EndsTheProcessBeforeAnEarlierCleanup.
const abandonedLoginChildEnv = "XKEY_TEST_ABANDONED_LOGIN_CHILD"

// TestBeginAWSLogin_EndsTheProcessBeforeAnEarlierCleanup leaves a command that
// ignores its cancel to the cleanup, in a subprocess.
func TestBeginAWSLogin_EndsTheProcessBeforeAnEarlierCleanup(t *testing.T) {
	const earlierCleanup = "the earlier cleanup ran"
	if os.Getenv(abandonedLoginChildEnv) != "" {
		h := newAWSLoginHarness(t, nil)
		h.endLimit = 10 * time.Millisecond
		abandon := h.abandon
		h.abandon = func(report string) {
			_ = os.Remove(os.TempDir()) // the empty directory of TestMain, which does not return
			abandon(report)
		}
		t.Cleanup(func() { fmt.Println(earlierCleanup) })
		beginAWSLogin(t, h, func() error {
			<-make(chan struct{})
			return nil
		})
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), awsLoginLimit)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(os.Environ(), abandonedLoginChildEnv+"=1")
	var stdout, stderr strings.Builder
	child.Stdout, child.Stderr = &stdout, &stderr
	err := child.Run()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", &stdout)
	assert.Equal(t, abandonedExitCode, exit.ExitCode(), "%v", err)
	assert.Contains(t, stderr.String(), t.Name()+": "+errTestLoginNotEnded.Error())
	assert.Contains(t, stderr.String(), "beginAWSLogin", "the stack of the command is missing")
	assert.NotContains(t, stdout.String(), earlierCleanup)
}

// TestBeginAWSLogin_WaitsForTheCommandBeforeAnEarlierCleanup leaves a command
// that ends some time after its cancel to the cleanup.
func TestBeginAWSLogin_WaitsForTheCommandBeforeAnEarlierCleanup(t *testing.T) {
	var ended, endedBeforeCleanup atomic.Bool
	var reports []string
	passed := t.Run("login", func(t *testing.T) {
		h := newAWSLoginHarness(t, nil)
		h.abandon = func(report string) { reports = append(reports, report) }
		t.Cleanup(func() { endedBeforeCleanup.Store(ended.Load()) })
		beginAWSLogin(t, h, func() error {
			<-h.ctx.Done()
			time.Sleep(50 * time.Millisecond) // shows a cleanup that does not wait
			ended.Store(true)
			return h.ctx.Err()
		})
	})
	assert.True(t, passed)
	assert.True(t, endedBeforeCleanup.Load(), "the earlier cleanup ran under the command")
	assert.Empty(t, reports, "the runner gave up the process")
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
