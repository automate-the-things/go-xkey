// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

var errTestNoTPM = errors.New("no TPM in this test")

// withoutTPM gives the test an empty data directory and a host whose TPM does
// not open. It returns how often a TPM was asked for.
func withoutTPM(t *testing.T) *int {
	t.Helper()
	t.Setenv("XKEY_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	opens := 0
	previous := openLocalTPMDevice
	openLocalTPMDevice = func(localtpm.DeviceParams) (*localtpm.Device, error) {
		opens++
		return nil, errTestNoTPM
	}
	t.Cleanup(func() { openLocalTPMDevice = previous })
	return &opens
}

// useAWSProvider sends every login and refresh of the test to provider, which
// checks their proofs, and returns the harness that plays the browser.
func useAWSProvider(t *testing.T, provider *awstest.Provider) *awsLoginHarness {
	t.Helper()
	h := newAWSLoginHarness(t, nil) // restores awsLogin after the test
	awsLogin = h.loginAt(provider.TokenEndpoint())
	withAWSTokenEndpoint(t, provider.TokenEndpoint())
	previous := awsNewProofKeyClient
	awsNewProofKeyClient = func(config *aws.ClientConfig, key aws.ProofKey) (*aws.Client, error) {
		redirected := *config
		redirected.TokenEndpointOverride = provider.TokenEndpoint()
		return previous(&redirected, key)
	}
	t.Cleanup(func() { awsNewProofKeyClient = previous })
	return h
}

// awsKeyLoginCmd returns the `xkey oidc aws` command line of a login that
// writes no credentials, with flags added to it.
func awsKeyLoginCmd(t *testing.T, h *awsLoginHarness, flags map[string]string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd, out := awsTestCmd(t)
	registerAWSDPoPKeyFlag(cmd.Flags())
	registerOIDCCallbackFlags(cmd.Flags())
	setOIDCFlags(t, cmd, map[string]string{
		"region":        "us-east-1",
		"no-browser":    "true",
		"output":        "none",
		"callback-host": "127.0.0.1",
		"callback-port": strconv.Itoa(h.callback.Port),
	})
	setOIDCFlags(t, cmd, flags)
	return cmd, out
}

// putEarlierAWSSession stores the session of an earlier software login and
// returns it with its store.
func putEarlierAWSSession(t *testing.T, provider *awstest.Provider) (AWSStoredSession, string) {
	t.Helper()
	store := filepath.Join(t.TempDir(), "session")
	session := newAWSProviderSession(t, provider)
	require.NoError(t, storeAWSSession(&cobra.Command{}, store, session))
	return session, store
}

// requireAWSSession requires that store holds want.
func requireAWSSession(t *testing.T, want AWSStoredSession, store string) {
	t.Helper()
	stored, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	assert.Equal(t, want, *stored)
}

func TestRunAWSLogin_TPMKey_NoTPM_RefusedBeforeTheBrowser(t *testing.T) {
	opens := withoutTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	earlier, store := putEarlierAWSSession(t, provider)
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "tpm", "session-store": store})

	err := runOIDCAWS(cmd, nil)

	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, errTestNoTPM)
	assert.Equal(t, 1, *opens)
	left, err := os.ReadDir(os.Getenv("XKEY_DATA_DIR"))
	require.NoError(t, err)
	assert.Empty(t, left, "nothing is left where a barrier may be made")
	assert.Empty(t, h.authURLs, "no authorization URL")
	assert.Empty(t, out.String())
	assert.Empty(t, provider.Requests())
	requireAWSSession(t, earlier, store)
}

func TestRunOIDCAWS_UnknownDPoPKeyValueRefused(t *testing.T) {
	for _, value := range []string{"yubikey", "TPM", " tpm", "software,tpm"} {
		t.Run(value, func(t *testing.T) {
			opens := withoutTPM(t)
			provider := awstest.NewProvider(t)
			h := useAWSProvider(t, provider)
			earlier, store := putEarlierAWSSession(t, provider)
			cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": value, "session-store": store})

			require.ErrorIs(t, runOIDCAWS(cmd, nil), aws.ErrUnknownDPoPKeyKind)

			assert.Zero(t, *opens)
			assert.Empty(t, h.authURLs)
			assert.Empty(t, out.String())
			assert.Empty(t, provider.Requests())
			requireAWSSession(t, earlier, store)
		})
	}
}

func TestRunOIDCAWS_PhoneDPoPKeyRefused(t *testing.T) {
	opens := withoutTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "phone"})

	err := runOIDCAWS(cmd, nil)

	var unavailable *aws.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, aws.KeyKindPhone, unavailable.Kind)
	require.ErrorIs(t, err, ErrAWSKeyHolderNotSupported)
	assert.Empty(t, h.authURLs)
	assert.Zero(t, *opens)
}

func TestOIDCAWSCommands_HaveTheDPoPKeyFlag(t *testing.T) {
	for _, cmd := range []*cobra.Command{oidcAWSCmd, oidcProvidersAddCmd} {
		flag := cmd.Flags().Lookup("dpop-key")
		require.NotNil(t, flag, cmd.Name())
		assert.Equal(t, "software", flag.DefValue, cmd.Name())
	}
}

// addAWSProvider runs `xkey oidc providers add` for an AWS provider and
// returns the command, its output and its token store.
func addAWSProvider(t *testing.T, name string, flags map[string]string) (*cobra.Command, *bytes.Buffer, string, error) {
	t.Helper()
	withLoadedConfig(t, nil)
	cmd, out, store := oidcTestCmd(t)
	registerAWSDPoPKeyFlag(cmd.Flags())
	setOIDCFlags(t, cmd, map[string]string{"name": name, "type": "aws", "region": "us-east-1"})
	setOIDCFlags(t, cmd, flags)
	return cmd, out, store, runOIDCProvidersAdd(cmd, nil)
}

func TestOIDCProvidersAdd_UnknownDPoPKeyValueNotSaved(t *testing.T) {
	for value, want := range map[string]error{
		"yubikey": aws.ErrUnknownDPoPKeyKind,
		"TPM":     aws.ErrUnknownDPoPKeyKind,
		"phone":   aws.ErrDPoPKeyUnavailable,
	} {
		t.Run(value, func(t *testing.T) {
			_, _, store, err := addAWSProvider(t, "aws-dev", map[string]string{"dpop-key": value})

			require.ErrorIs(t, err, want)
			assert.NoFileExists(t, getConfigPath(store))
		})
	}
}

func TestOIDCProvidersAdd_SavesAndListsTheDPoPKey(t *testing.T) {
	for _, tt := range []struct {
		name  string
		flags map[string]string
		saved string
	}{
		{name: "default"},
		{name: "software", flags: map[string]string{"dpop-key": "software"}},
		{name: "tpm", flags: map[string]string{"dpop-key": "tpm"}, saved: "tpm"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd, out, store, err := addAWSProvider(t, "aws-dev", tt.flags)
			require.NoError(t, err)

			config, err := loadOIDCConfig(getConfigPath(store))
			require.NoError(t, err)
			require.Len(t, config.Providers, 1)
			assert.Equal(t, tt.saved, config.Providers[0].AWSDPoPKey)

			out.Reset()
			require.NoError(t, runOIDCProvidersList(cmd, nil))
			if tt.saved == "" {
				assert.NotContains(t, out.String(), "DPoP key: ")
			} else {
				assert.Regexp(t, `DPoP key: +`+tt.saved, out.String())
			}
		})
	}
}

// TestRunOIDCLogin_AWSProviderDPoPKeyDrivesTheLogin runs without a TPM, so only
// the software login succeeds. A login that takes its key from the TPM is in
// TestRunOIDCLogin_AWSProviderWithATPMKey.
func TestRunOIDCLogin_AWSProviderDPoPKeyDrivesTheLogin(t *testing.T) {
	for _, value := range []string{"", "software"} {
		t.Run("software "+strconv.Quote(value), func(t *testing.T) {
			opens := withoutTPM(t)
			provider := awstest.NewProvider(t)
			h := useAWSProvider(t, provider)
			saved := awsDevProvider(t)
			saved.AWSDPoPKey = value

			_, err := awsProviderLogin(t, h, saved, nil)

			require.NoError(t, err)
			assert.Zero(t, *opens)
			session, err := loadAWSSession(&cobra.Command{}, saved.AWSSessionStore)
			require.NoError(t, err)
			assert.NotEmpty(t, session.DPoPKeyPEM)
		})
	}
	for value, want := range map[string]error{
		"tpm":     errTestNoTPM,
		"phone":   ErrAWSKeyHolderNotSupported,
		"yubikey": aws.ErrUnknownDPoPKeyKind,
	} {
		t.Run(value, func(t *testing.T) {
			withoutTPM(t)
			provider := awstest.NewProvider(t)
			h := useAWSProvider(t, provider)
			saved := awsDevProvider(t)
			saved.AWSDPoPKey = value
			cmd, store := oidcFlowCmd(t, map[string]string{
				"provider":      saved.Name,
				"callback-port": strconv.Itoa(h.callback.Port),
			})
			require.NoError(t, saveOIDCConfig(getConfigPath(store), OIDCConfig{Providers: []OIDCProvider{saved}}))

			require.ErrorIs(t, runOIDCLogin(cmd, nil), want)

			assert.Empty(t, h.authURLs, "no authorization URL")
			assert.Empty(t, provider.Requests())
			assert.NoFileExists(t, saved.AWSCredentialsFile)
		})
	}
}

// finishAWSLogin runs cmd as `xkey oidc aws` with the browser step.
func finishAWSLogin(t *testing.T, h *awsLoginHarness, cmd *cobra.Command) error {
	t.Helper()
	return completeAWSLogin(t, h, func() error { return runOIDCAWS(cmd, nil) }, url.Values{"code": {"auth-code"}})
}

// loginKeyFunc is a holder of software keys that makes the login's key.
type loginKeyFunc func(ctx context.Context) (*aws.HeldKey, string, error)

func (f loginKeyFunc) Kind() aws.KeyKind { return aws.KeyKindSoftware }

func (f loginKeyFunc) LoginKey(ctx context.Context) (*aws.HeldKey, string, error) { return f(ctx) }

func (f loginKeyFunc) RefreshKey(context.Context, string) (*aws.HeldKey, error) {
	return nil, errTestNoLoginKey
}

var errTestNoLoginKey = errors.New("no login key in this test")

// useLoginKey has the logins of the test get their key from key, a step that
// comes before the authorization URL.
func useLoginKey(t *testing.T, key loginKeyFunc) {
	t.Helper()
	login := awsLogin
	awsLogin = func(ctx context.Context, opts aws.LoginOptions, onAuthURL func(string)) (*aws.LoginResult, error) {
		opts.KeyHolder = key
		return login(ctx, opts, onAuthURL)
	}
	t.Cleanup(func() { awsLogin = login })
}

// TestFinishAWSLogin_LoginEndsBeforeTheFlagsAreSetBack leaves a login behind
// that reads its flags and never gives an authorization URL: once for the
// runner to end at its deadline, and once for the cleanup of the test.
//
// The command ends one tick of the test's own clock after its cancel. That
// clock moves only while every goroutine of the test waits, so a runner that
// does not wait for the command is always seen to leave it running.
func TestFinishAWSLogin_LoginEndsBeforeTheFlagsAreSetBack(t *testing.T) {
	tests := []struct {
		name  string
		login func(ctx context.Context, t *testing.T, h *awsLoginHarness, run func() error)
		// endedOnReturn says that the command has ended when login returns.
		endedOnReturn bool
	}{
		{name: "at the deadline", endedOnReturn: true, login: func(ctx context.Context, t *testing.T, h *awsLoginHarness, run func() error) {
			require.ErrorIs(t, completeAWSLoginBy(ctx, t, h, run, url.Values{}), errTestNoAuthURL)
		}},
		{name: "at the end of the test", login: func(ctx context.Context, t *testing.T, h *awsLoginHarness, run func() error) {
			require.ErrorIs(t, beginAWSLogin(t, h, run).browse(ctx, url.Values{}), errTestNoAuthURL)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withoutTPM(t)
			h := useAWSProvider(t, awstest.NewProvider(t))
			cancelled := h.ctx.Done() // made here: the harness outlives the clock of the test
			cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software"})
			ctx, expire := context.WithCancel(context.Background())
			defer expire()
			useLoginKey(t, func(context.Context) (*aws.HeldKey, string, error) {
				_ = cmd.Flags().Lookup("region").Value.String()
				expire() // the login has read a flag: only now can its limit pass
				<-cancelled
				return nil, "", errTestNoLoginKey
			})

			// The harness makes its channels, cancelled and authURLs, outside the
			// bubble. That is right: an operation on a channel from outside the
			// bubble does not count as durably blocked, so the clock stands still
			// while the login waits for its cancel.
			synctest.Test(t, func(t *testing.T) {
				var ended atomic.Bool
				run := func() error {
					defer ended.Store(true)
					err := runOIDCAWS(cmd, nil)
					time.Sleep(time.Millisecond)
					_ = cmd.Flags().Lookup("region").Value.String()
					return err
				}
				// Stands for the cleanups of the flags: it is registered before
				// the login begins, so it runs after the cleanup of the login.
				t.Cleanup(func() {
					assert.True(t, ended.Load(), "the login still runs")
					h.cancel() // a login that was left running fails the test and does not hang it
				})

				tt.login(ctx, t, h, run)
				assert.Equal(t, tt.endedOnReturn, ended.Load(), "the command has ended")
			})
		})
	}
}

// TestFinishAWSLogin_ReturnsTheErrorOfALoginWithoutURL covers a login that
// fails before its authorization URL: at the limit the error would be another.
func TestFinishAWSLogin_ReturnsTheErrorOfALoginWithoutURL(t *testing.T) {
	withoutTPM(t)
	h := useAWSProvider(t, awstest.NewProvider(t))
	cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software"})
	useLoginKey(t, func(context.Context) (*aws.HeldKey, string, error) {
		return nil, "", errTestNoLoginKey
	})

	require.ErrorIs(t, finishAWSLogin(t, h, cmd), errTestNoLoginKey)
}

// awsLoginHangLimit is what is left of the limit of a login when it hangs.
const awsLoginHangLimit = 50 * time.Millisecond

// TestCompleteAWSLogin_AHungLoginEndsAtTheOneDeadline covers a login that gives
// its authorization URL and hangs after it. The short limit starts when it
// hangs; awsLoginLimit ends a login that never comes that far.
func TestCompleteAWSLogin_AHungLoginEndsAtTheOneDeadline(t *testing.T) {
	tests := []struct {
		name string
		// hang returns the harness of a login that calls hung when it hangs.
		hang    func(t *testing.T, hung func()) *awsLoginHarness
		wantErr error
	}{
		{name: "callback", hang: hangAWSCallback, wantErr: errTestCallbackHung},
		{name: "token exchange", hang: hangAWSTokenExchange, wantErr: ErrAWSTokenExchangeFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withoutTPM(t)
			ctx, expire := context.WithTimeout(context.Background(), awsLoginLimit)
			defer expire()
			h := tt.hang(t, func() { time.AfterFunc(awsLoginHangLimit, expire) })
			cmd, _ := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software"})
			var ended atomic.Bool
			run := func() error {
				defer ended.Store(true)
				return runOIDCAWS(cmd, nil)
			}

			err := completeAWSLoginBy(ctx, t, h, run, url.Values{"code": {"auth-code"}})
			assert.True(t, ended.Load(), "the login still runs")
			require.ErrorIs(t, err, errTestLoginLimit)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// errTestCallbackHung is the error of a login whose callback never answered.
var errTestCallbackHung = errors.New("the callback of this test never answers")

// hangAWSCallback has the login take the callback request and not answer it.
func hangAWSCallback(t *testing.T, hung func()) *awsLoginHarness {
	t.Helper()
	h := newAWSLoginHarness(t, nil) // restores awsLogin after the test
	awsLogin = func(_ context.Context, opts aws.LoginOptions, _ func(string)) (*aws.LoginResult, error) {
		listener, err := net.Listen("tcp", net.JoinHostPort(opts.Callback.Host, strconv.Itoa(opts.Callback.Port)))
		if err != nil {
			return nil, err
		}
		defer func() { _ = listener.Close() }()
		h.authURLs <- opts.Callback.AWSRedirectURL() + "?state=test-state"
		conn, err := listener.Accept()
		if err != nil {
			return nil, err
		}
		defer func() { _ = conn.Close() }()
		hung()
		<-h.ctx.Done()
		return nil, errTestCallbackHung
	}
	return h
}

// hangAWSTokenExchange has the token endpoint take the request of the login and
// not answer it.
func hangAWSTokenExchange(t *testing.T, hung func()) *awsLoginHarness {
	t.Helper()
	return newAWSLoginHarness(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the server sees the client leave only after the body
		hung()
		<-r.Context().Done()
	})
}

func TestRunOIDCAWS_SoftwareDPoPKeyOpensNoTPM(t *testing.T) {
	opens := withoutTPM(t)
	provider := awstest.NewProvider(t)
	h := useAWSProvider(t, provider)
	_, store := putEarlierAWSSession(t, provider)
	cmd, out := awsKeyLoginCmd(t, h, map[string]string{"dpop-key": "software", "session-store": store})

	require.NoError(t, finishAWSLogin(t, h, cmd))

	assert.Zero(t, *opens)
	assert.Regexp(t, `DPoP key: +software`, out.String())
	session, err := loadAWSSession(&cobra.Command{}, store)
	require.NoError(t, err)
	assert.Empty(t, session.DPoPKeyKind)
	assert.NotEmpty(t, session.DPoPKeyPEM)
}
