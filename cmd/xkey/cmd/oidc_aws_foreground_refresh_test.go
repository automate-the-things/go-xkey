package cmd

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// foregroundAWSLogin is a login that keeps refreshing in the foreground, on a
// server that replaces the refresh token at each refresh. The login itself is
// given the refresh token "seed-refresh".
type foregroundAWSLogin struct {
	server *awsRefreshServer
	run    *awsLoginRun
	stop   func() // ends the refresh loop

	// result is what the login gave runAWSLogin; read it only after finish.
	result *aws.LoginResult
}

// awsRotatedToken returns the token the server gives at refresh number n.
func awsRotatedToken(n int) string { return "rotated-" + strconv.Itoa(n) }

// startForegroundAWSLogin starts the login with a refresh every second.
// change, when not nil, alters the login's result before runAWSLogin sees it.
func startForegroundAWSLogin(t *testing.T, sessionStore string, change func(*aws.LoginResult)) *foregroundAWSLogin {
	t.Helper()
	// Without a session store the status files go to the working directory.
	t.Chdir(t.TempDir())

	stop := make(chan struct{})
	login := &foregroundAWSLogin{server: newAWSRefreshServer(t), stop: sync.OnceFunc(func() { close(stop) })}
	withAWSTokenEndpoint(t, login.server.URL)
	previous := refreshLoopStop
	refreshLoopStop = stop
	t.Cleanup(func() { refreshLoopStop = previous })

	h := newAWSLoginHarness(t, awsTokenHandler("TESTACCESSKEYID01", "seed-refresh"))
	run := awsLogin // the harness restores the original
	awsLogin = func(ctx context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
		result, err := run(ctx, opts, onAuthURL)
		if err == nil && change != nil {
			change(result)
		}
		login.result = result
		return result, err
	}

	var out bytes.Buffer
	login.run = beginAWSLogin(t, h, awsLoginFunc(t, h, &out, filepath.Join(t.TempDir(), "credentials"),
		awsLoginArgs{output: "aws-credentials", autoRefresh: 1, sessionStore: sessionStore}))
	t.Cleanup(login.stop) // before the cleanup of the run, which waits for the loop
	limit, cancel := context.WithTimeout(context.Background(), awsLoginLimit)
	defer cancel()
	require.NoError(t, login.run.browse(limit, url.Values{"code": {"auth-code"}}))
	return login
}

// ended returns a channel that gets the login's error when the login ends.
func (l *foregroundAWSLogin) ended() <-chan error {
	ended := make(chan error, 1)
	go func() {
		<-l.run.done
		ended <- l.run.err
	}()
	return ended
}

// finish waits until the server has answered count refreshes, ends the login
// and returns the refresh tokens the server was shown.
func (l *foregroundAWSLogin) finish(t *testing.T, count int) []string {
	t.Helper()
	refreshed := waitUntil(t, l.ended(), func() bool { return len(l.server.refreshTokens()) >= count })
	// The loop sees stop only between ticks, so the refresh is finished first.
	l.stop()
	require.NoError(t, refreshed, "the login did not refresh %d times", count)
	requireReceive(t, l.run.done, "the login to stop")
	require.NoError(t, l.run.err)
	return l.server.refreshTokens()
}

// TestRunAWSLogin_ForegroundRefreshSavesTheNewestToken proves the stored
// session is usable after the login ends: it holds the token of the last
// refresh, and nothing else of it has changed since the login.
func TestRunAWSLogin_ForegroundRefreshSavesTheNewestToken(t *testing.T) {
	sessionStore := filepath.Join(t.TempDir(), "session")
	login := startForegroundAWSLogin(t, sessionStore, nil)

	presented := login.finish(t, 2)

	assert.Equal(t, []string{"seed-refresh", "rotated-1"}, presented[:2])
	expiration, err := login.result.TokenResponse.GetExpirationTime()
	require.NoError(t, err)
	want := AWSStoredSession{
		Region:       "us-east-1",
		Profile:      "dev",
		AccessKeyID:  "TESTACCESSKEYID01",
		Expiration:   expiration,
		RefreshToken: awsRotatedToken(len(presented)),
	}
	require.NoError(t, setAWSSessionKey(&want, login.result))
	stored, err := loadAWSSession(&cobra.Command{}, sessionStore)
	require.NoError(t, err)
	assert.Equal(t, want, *stored)
}

// TestRunAWSLogin_ResultWithOnlyTheSoftwareKey proves that a login result that
// names its key in DPoPKey alone stores that key and signs its refreshes.
func TestRunAWSLogin_ResultWithOnlyTheSoftwareKey(t *testing.T) {
	for name, noKey := range map[string]aws.ProofKey{"no key": nil, "nil software key": (*oidc.DPoPKey)(nil)} {
		t.Run(name, func(t *testing.T) {
			sessionStore := filepath.Join(t.TempDir(), "session")
			login := startForegroundAWSLogin(t, sessionStore, func(result *aws.LoginResult) {
				result.Key, result.KeyKind, result.KeyThumbprint = noKey, "", ""
			})

			login.finish(t, 1)

			keyPEM, err := login.result.DPoPKey.SerializePrivateKey()
			require.NoError(t, err)
			stored, err := loadAWSSession(&cobra.Command{}, sessionStore)
			require.NoError(t, err)
			assert.Equal(t, keyPEM, stored.DPoPKeyPEM)
			assert.Empty(t, stored.DPoPKeyKind)
		})
	}
}

// TestRunAWSLogin_SoftwareResultWithoutAKeyFails covers a login that stores its
// session and one that only refreshes.
func TestRunAWSLogin_SoftwareResultWithoutAKeyFails(t *testing.T) {
	for name, sessionStore := range map[string]string{
		"with a session store": filepath.Join(t.TempDir(), "session"), "without a session store": "",
	} {
		for _, kind := range []aws.KeyKind{"", aws.KeyKindSoftware} {
			t.Run(name+" kind "+strconv.Quote(string(kind)), func(t *testing.T) {
				login := startForegroundAWSLogin(t, sessionStore, func(result *aws.LoginResult) {
					result.Key, result.DPoPKey, result.KeyKind = nil, nil, kind
				})
				// A login that starts to refresh ends here instead of hanging.
				time.AfterFunc(5*time.Second, login.stop)

				<-login.run.done
				err := login.run.err
				require.ErrorIs(t, err, ErrAWSDPoPKeySerializationFailed)
				require.ErrorIs(t, err, aws.ErrMissingDPoPKey)
				assert.Empty(t, login.server.refreshTokens())
			})
		}
	}
}

// TestRunAWSLogin_ForegroundRefreshLeavesAnotherLoginAlone stores the session
// of another login while the refresh runs.
func TestRunAWSLogin_ForegroundRefreshLeavesAnotherLoginAlone(t *testing.T) {
	sessionStore := filepath.Join(t.TempDir(), "session")
	login := startForegroundAWSLogin(t, sessionStore, nil)
	requireUntil(t, login.ended(), "the first refresh to be saved", func() bool {
		session, err := loadAWSSession(&cobra.Command{}, sessionStore)
		return err == nil && session.RefreshToken == awsRotatedToken(1)
	})

	other := AWSStoredSession{Region: "eu-west-1", Profile: "other", RefreshToken: "other-login"}
	require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, other))
	login.finish(t, len(login.server.refreshTokens())+1)

	stored, err := loadAWSSession(&cobra.Command{}, sessionStore)
	require.NoError(t, err)
	assert.Equal(t, other, *stored)
}

// TestRunAWSLogin_ForegroundRefreshSavesNothingWithoutItsSession covers the
// logins that stored no session. The store holds an earlier session with the
// same refresh token, which a save would therefore change.
func TestRunAWSLogin_ForegroundRefreshSavesNothingWithoutItsSession(t *testing.T) {
	earlier := AWSStoredSession{Region: "eu-west-1", Profile: "earlier", RefreshToken: "seed-refresh"}

	t.Run("no session store", func(t *testing.T) {
		isolatedBackupHome(t)
		require.NoError(t, storeAWSSession(&cobra.Command{}, "", earlier))

		startForegroundAWSLogin(t, "", nil).finish(t, 2)

		stored, err := loadAWSSession(&cobra.Command{}, "")
		require.NoError(t, err)
		assert.Equal(t, earlier, *stored)
	})

	t.Run("session refused by the store", func(t *testing.T) {
		sessionStore := filepath.Join(t.TempDir(), "session")
		require.NoError(t, storeAWSSession(&cobra.Command{}, sessionStore, earlier))

		// The store refuses a hardware key without a reference.
		startForegroundAWSLogin(t, sessionStore, func(result *aws.LoginResult) {
			result.KeyKind = aws.KeyKindTPM
			result.KeyRef = ""
		}).finish(t, 2)

		stored, err := loadAWSSession(&cobra.Command{}, sessionStore)
		require.NoError(t, err)
		assert.Equal(t, earlier, *stored)
	})

	t.Run("store that cannot be opened", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(blocker, []byte("not a directory"), 0o600))

		startForegroundAWSLogin(t, filepath.Join(blocker, "session"), nil).finish(t, 2)

		content, err := os.ReadFile(blocker)
		require.NoError(t, err)
		assert.Equal(t, "not a directory", string(content))
	})
}
