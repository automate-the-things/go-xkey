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
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/serverid"
	"github.com/automate-the-things/go-xkey/pkg/serverregistry"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func authServerCmd(serverURL string) *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().String("server", serverURL, "")
	return cmd
}

// authServerCACmd is authServerCmd with a --tls-ca file.
func authServerCACmd(serverURL, caFile string) *cobra.Command {
	cmd := authServerCmd(serverURL)
	cmd.Flags().String("tls-ca", caFile, "")
	return cmd
}

// sessionVerbs are the commands that send the stored refresh token.
var sessionVerbs = map[string]func(*cobra.Command, []string) error{
	"refresh": runAuthRefresh,
	"logout":  runAuthLogout,
}

// --- runAuthRefresh ---

func TestRunAuthRefresh_MissingServer(t *testing.T) {
	err := runAuthRefresh(authServerCmd(""), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthServerRequired)
}

func TestRunAuthRefresh_TokenNotFound(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	err := runAuthRefresh(authServerCmd("https://nonexistent.example.com:8443"), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthTokenLoadFailed)
}

func TestRunAuthRefresh_NoRefreshToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const serverURL = "https://webauthn.example.com:8443"

	require.NoError(t, storeAuthToken(context.Background(), slog.Default(), loginServer{URL: serverURL}, makeTestJWT(t)))

	err := runAuthRefresh(authServerCmd(serverURL), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthRefreshTokenMissing)
}

func TestRunAuthRefresh_ServerNotRegistered(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const serverURL = "https://piv.example.com:8443"

	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(), loginServer{URL: serverURL}, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "at", RefreshToken: "rt"}))

	// The server was never registered, which a refresh does not need. The
	// session does not record its server, and that is what ends the command.
	err := runAuthRefresh(authServerCmd(serverURL), nil)
	var unknown *AuthServerUnknownError
	require.ErrorAs(t, err, &unknown)
	assert.Equal(t, serverURL, unknown.URL)
	assert.NotErrorIs(t, err, ErrAuthServerLookupFailed)
}

// sessionTestServer is a pinned TLS server speaking the session plane's
// refresh and logout verbs, registered in the server registry the way an
// enrolled server is.
type sessionTestServer struct {
	*httptest.Server
	status int // answered by every verb when non-zero

	mu       sync.Mutex
	logins   int // PIV login requests, with or without a client certificate
	requests []sessionTestRequest
}

type sessionTestRequest struct {
	path          string
	authorization string
	refreshToken  string
}

func newSessionTestServer(t *testing.T) *sessionTestServer {
	t.Helper()
	s := &sessionTestServer{}
	s.Server = httptest.NewTLSServer(s.handler(t))
	t.Cleanup(s.Close)
	s.register(t, tlsServerPin(t, s.Server))
	return s
}

// newPrivateCASessionTestServer is a session server whose certificate a
// private CA issued. It is not registered. Its CA is in no trust store: the
// trust store of the test is empty.
func newPrivateCASessionTestServer(t *testing.T) (*sessionTestServer, *authTLSFixture) {
	t.Helper()
	resetViperForTest(t)
	seedAuthTrustStore(t)
	s := &sessionTestServer{}
	fixture := newAuthTLSFixtureServing(t, s.handler(t))
	s.Server = fixture.server
	return s, fixture
}

// handler answers the session plane's PIV login, refresh and logout verbs and
// records the refresh and logout requests.
func (s *sessionTestServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/login/piv" {
			s.mu.Lock()
			s.logins++
			s.mu.Unlock()
			if len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			writeTestJSON(t, w, http.StatusOK, map[string]any{
				"access_token":  "login-access-token",
				"refresh_token": "login-refresh-token",
				"token_type":    "Bearer",
				"expires_in":    900,
			})
			return
		}
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode %s request: %v", r.URL.Path, err)
		}
		s.mu.Lock()
		s.requests = append(s.requests, sessionTestRequest{
			path:          r.URL.Path,
			authorization: r.Header.Get("Authorization"),
			refreshToken:  body.RefreshToken,
		})
		s.mu.Unlock()

		switch {
		case s.status != 0:
			http.Error(w, "refresh token reused", s.status)
		case r.URL.Path == "/api/v1/auth/refresh":
			writeTestJSON(t, w, http.StatusOK, map[string]any{
				"access_token":  "rotated-access-token",
				"refresh_token": "rotated-refresh-token",
				"token_type":    "Bearer",
				"expires_in":    900,
			})
		case r.URL.Path == "/api/v1/auth/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

// register records the server in the server registry, with pin when it is not
// empty.
func (s *sessionTestServer) register(t *testing.T, pin string) {
	t.Helper()
	registry, cleanup, err := openServerRegistry(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	require.NoError(t, registry.Register(context.Background(), &serverregistry.ServerEntry{
		URL:           s.URL,
		Name:          "session",
		Protocol:      serverregistry.ProtocolREST,
		CAFingerprint: pin,
	}))
}

func (s *sessionTestServer) received() []sessionTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sessionTestRequest(nil), s.requests...)
}

func (s *sessionTestServer) loginCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func loadStoredSession(t *testing.T, serverURL string) (*tokenstore.TokenEntry, error) {
	t.Helper()
	tokens, cleanup, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	return tokens.Load(context.Background(), serverURL)
}

func TestRunAuthRefresh_RotatesTheStoredPair(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := newSessionTestServer(t)
	storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

	cmd := authServerCmd(srv.URL)
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, runAuthRefresh(cmd, nil))
	assert.Contains(t, out.String(), "Session refreshed for "+srv.URL)

	got := srv.received()
	require.Len(t, got, 1)
	assert.Equal(t, "/api/v1/auth/refresh", got[0].path)
	assert.Equal(t, "old-refresh-token", got[0].refreshToken)

	entry, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "rotated-access-token", entry.Token)
	assert.Equal(t, "rotated-refresh-token", entry.RefreshToken)
	assert.Equal(t, tokenstore.SourcePIV, entry.Source, "a refresh keeps the login's source")
}

func TestRunAuthRefresh_ServerRefusalKeepsTheStoredPair(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := newSessionTestServer(t)
	srv.status = http.StatusUnauthorized
	storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

	err := runAuthRefresh(authServerCmd(srv.URL), nil)
	require.ErrorIs(t, err, ErrAuthRefreshFailed)

	entry, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "old-refresh-token", entry.RefreshToken)
}

// TestRunAuthRefresh_FailedIdentifyKeepsTheSession proves the server is
// identified before the refresh token is used: when that connection fails, the
// server sees no refresh request and the stored pair is still the valid one.
func TestRunAuthRefresh_FailedIdentifyKeepsTheSession(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := newSessionTestServer(t)
	storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

	probe := probeServerID
	t.Cleanup(func() { probeServerID = probe })
	probeErr := errors.New("connection reset")
	probeServerID = func(context.Context, string, *tls.Config) (string, error) { return "", probeErr }

	err := runAuthRefresh(authServerCmd(srv.URL), nil)
	require.ErrorIs(t, err, ErrAuthConnectFailed)
	require.ErrorIs(t, err, probeErr)

	assert.Empty(t, srv.received())
	requireOldSession(t, srv.URL)
}

// --- --tls-ca on refresh and logout ---

func storeOldSession(t *testing.T, serverURL string) {
	t.Helper()
	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(), loginServer{URL: serverURL}, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "old-access-token", RefreshToken: "old-refresh-token", ExpiresIn: 900}))
}

func requireOldSession(t *testing.T, serverURL string) {
	t.Helper()
	entry, err := loadStoredSession(t, serverURL)
	require.NoError(t, err)
	assert.Equal(t, "old-access-token", entry.Token)
	assert.Equal(t, "old-refresh-token", entry.RefreshToken)
}

func TestAuthSessionCommands_DeclareTheLoginTLSCAFlag(t *testing.T) {
	login := authLoginCmd.Flags().Lookup("tls-ca")
	require.NotNil(t, login)
	for _, cmd := range []*cobra.Command{authRefreshCmd, authLogoutCmd} {
		flag := cmd.Flags().Lookup("tls-ca")
		require.NotNil(t, flag, cmd.Name())
		assert.Equal(t, login.Usage, flag.Usage, cmd.Name())
		assert.Contains(t, cmd.Long, "--tls-ca", cmd.Name())
	}
}

// TestAuthSession_PrivateCAByFlag takes one PIV session through login, refresh
// and logout against a server whose CA only --tls-ca supplies.
func TestAuthSession_PrivateCAByFlag(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	isolateCertPIV(t)
	generateTestPIVKey(t)
	srv, fixture := newPrivateCASessionTestServer(t)
	srv.register(t, "")
	caFile := fixture.writeCAFile(t)

	login := authPIVCmd("9a", "software")
	login.Flags().String("tls-ca", caFile, "")
	login.SetOut(io.Discard)
	require.NoError(t, runAuthLoginPIV(login, slog.Default(), srv.URL))

	refresh := authServerCACmd(srv.URL, caFile)
	refresh.SetOut(io.Discard)
	require.NoError(t, runAuthRefresh(refresh, nil))
	entry, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "rotated-access-token", entry.Token)
	assert.Equal(t, "rotated-refresh-token", entry.RefreshToken)
	assert.Equal(t, serverid.Of(srv.Certificate()), entry.ServerID)

	logout := authServerCACmd(srv.URL, caFile)
	logout.SetOut(io.Discard)
	require.NoError(t, runAuthLogout(logout, nil))
	_, err = loadStoredSession(t, srv.URL)
	require.Error(t, err)

	got := srv.received()
	require.Len(t, got, 2)
	assert.Equal(t, "/api/v1/auth/refresh", got[0].path)
	assert.Equal(t, "login-refresh-token", got[0].refreshToken)
	assert.Equal(t, "/api/v1/auth/logout", got[1].path)
	assert.Equal(t, "rotated-refresh-token", got[1].refreshToken)
}

// TestAuthSession_PrivateCAWithoutTheFlag proves the flag is what makes
// TestAuthSession_PrivateCAByFlag pass.
func TestAuthSession_PrivateCAWithoutTheFlag(t *testing.T) {
	want := map[string]error{"refresh": ErrAuthConnectFailed, "logout": ErrAuthLogoutFailed}
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			srv, _ := newPrivateCASessionTestServer(t)
			srv.register(t, "")
			storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

			require.ErrorIs(t, run(authServerCmd(srv.URL), nil), want[verb])
			assert.Empty(t, srv.received())
			requireOldSession(t, srv.URL)
		})
	}
}

// TestAuthSession_PinnedServerWithAnotherCA proves a CA on the command line is
// checked for a pinned server too, before a token is sent.
func TestAuthSession_PinnedServerWithAnotherCA(t *testing.T) {
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			srv, _ := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))
			otherCA := newAuthTLSFixture(t).writeCAFile(t)

			require.ErrorIs(t, run(authServerCACmd(srv.URL, otherCA), nil), ErrAuthConnectFailed)
			assert.Empty(t, srv.received())
			requireOldSession(t, srv.URL)
		})
	}
}

// TestAuthSession_PinnedServerWithItsCA is the companion: the pin and the
// server's own CA together are accepted.
func TestAuthSession_PinnedServerWithItsCA(t *testing.T) {
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

			cmd := authServerCACmd(srv.URL, fixture.writeCAFile(t))
			cmd.SetOut(io.Discard)
			require.NoError(t, run(cmd, nil))
			assert.Len(t, srv.received(), 1)
		})
	}
}

func TestAuthSession_UnreadableCAFile(t *testing.T) {
	for verb, run := range sessionVerbs {
		for _, pinned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pinned=%t", verb, pinned), func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				srv, _ := newPrivateCASessionTestServer(t)
				pin := ""
				if pinned {
					pin = tlsServerPin(t, srv.Server)
				}
				srv.register(t, pin)
				storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

				absent := filepath.Join(t.TempDir(), "absent.pem")
				require.ErrorIs(t, run(authServerCACmd(srv.URL, absent), nil), ErrAuthTLSCARead)
				assert.Empty(t, srv.received())
				requireOldSession(t, srv.URL)
			})
		}
	}
}

// --- the server the tokens go to ---

func storeOldSessionFrom(t *testing.T, serverURL, serverID string) {
	t.Helper()
	server := loginServer{URL: serverURL, Ref: tokenstore.ServerRef{ID: serverID, Name: "127.0.0.1"}}
	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(), server, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "old-access-token", RefreshToken: "old-refresh-token", ExpiresIn: 900}))
}

// TestAuthSession_AnotherTrustedServerGetsNoToken proves a server that passes
// every trust check, and is not the one that issued the session, gets no
// token.
func TestAuthSession_AnotherTrustedServerGetsNoToken(t *testing.T) {
	for verb, run := range sessionVerbs {
		for _, trust := range []string{"trust store", "tls-ca", "pin", "pin and tls-ca"} {
			t.Run(verb+"/"+trust, func(t *testing.T) {
				t.Setenv("XKEY_HOME", t.TempDir())
				srv, fixture := newPrivateCASessionTestServer(t)
				pin, caFile := "", ""
				if strings.Contains(trust, "pin") {
					pin = tlsServerPin(t, srv.Server)
				}
				if strings.Contains(trust, "tls-ca") {
					caFile = fixture.writeCAFile(t)
				}
				if trust == "trust store" {
					seedAuthTrustStore(t, fixture.caCert)
				}
				srv.register(t, pin)
				issuer := serverid.Of(newAuthTLSFixture(t).server.Certificate())
				storeOldSessionFrom(t, srv.URL, issuer)
				before, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)

				err = run(authServerCACmd(srv.URL, caFile), nil)
				var changed *AuthServerChangedError
				require.ErrorAs(t, err, &changed)
				assert.Equal(t, srv.URL, changed.URL)

				assert.Empty(t, srv.received())
				after, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			})
		}
	}
}

// TestAuthSession_UnknownIssuerIsRefused proves a session stored without a
// server identity, for a server without a recorded pin, is not used: the server
// passes every trust check and still gets no token.
func TestAuthSession_UnknownIssuerIsRefused(t *testing.T) {
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, "")
			storeOldSession(t, srv.URL)
			before, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			require.Empty(t, before.ServerID)

			err = run(authServerCACmd(srv.URL, fixture.writeCAFile(t)), nil)
			var unknown *AuthServerUnknownError
			require.ErrorAs(t, err, &unknown)
			assert.Equal(t, srv.URL, unknown.URL)

			assert.Empty(t, srv.received())
			after, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

// TestAuthSession_NoRegistrationIsNeeded: a PIV login needs no entry in the
// server registry, and neither do the commands for its session. The server is
// verified the way that login verifies it.
func TestAuthSession_NoRegistrationIsNeeded(t *testing.T) {
	for verb, run := range sessionVerbs {
		for _, trust := range []string{"trust store", "tls-ca"} {
			t.Run(verb+"/"+trust, func(t *testing.T) {
				t.Setenv("XKEY_HOME", t.TempDir())
				srv, fixture := newPrivateCASessionTestServer(t)
				caFile := ""
				if trust == "tls-ca" {
					caFile = fixture.writeCAFile(t)
				} else {
					seedAuthTrustStore(t, fixture.caCert)
				}
				issuer := serverid.Of(srv.Certificate())
				storeOldSessionFrom(t, srv.URL, issuer)

				cmd := authServerCACmd(srv.URL, caFile)
				cmd.SetOut(io.Discard)
				require.NoError(t, run(cmd, nil))

				got := srv.received()
				require.Len(t, got, 1)
				assert.Equal(t, "/api/v1/auth/"+verb, got[0].path)
				assert.Equal(t, "old-refresh-token", got[0].refreshToken)
				session, err := loadStoredSession(t, srv.URL)
				if verb == "logout" {
					require.ErrorIs(t, err, tokenstore.ErrTokenNotFound)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "rotated-access-token", session.Token)
				assert.Equal(t, "rotated-refresh-token", session.RefreshToken)
				assert.Equal(t, issuer, session.ServerID)
			})
		}
	}
}

// TestAuthSession_UnregisteredServerRefusals: without a registry entry, a
// server gets no token when it holds another key than the session records, when
// the trust does not cover it, and when the session records no server.
func TestAuthSession_UnregisteredServerRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		issuer    func(t *testing.T, srv *sessionTestServer) string
		trusted   bool
		refused   func(t *testing.T, err error, serverURL string)
		connected bool
	}{
		"another trusted key": {
			issuer: func(t *testing.T, _ *sessionTestServer) string {
				return serverid.Of(newAuthTLSFixture(t).server.Certificate())
			},
			trusted: true,
			refused: func(t *testing.T, err error, serverURL string) {
				var changed *AuthServerChangedError
				require.ErrorAs(t, err, &changed)
				assert.Equal(t, serverURL, changed.URL)
			},
			connected: true,
		},
		"not trusted": {
			issuer: func(_ *testing.T, srv *sessionTestServer) string { return serverid.Of(srv.Certificate()) },
			refused: func(t *testing.T, err error, _ string) {
				require.ErrorIs(t, err, ErrAuthConnectFailed)
			},
			connected: true,
		},
		"server not recorded": {
			issuer:  func(*testing.T, *sessionTestServer) string { return "" },
			trusted: true,
			refused: func(t *testing.T, err error, serverURL string) {
				var unknown *AuthServerUnknownError
				require.ErrorAs(t, err, &unknown)
				assert.Equal(t, serverURL, unknown.URL)
			},
		},
	} {
		for verb, run := range sessionVerbs {
			t.Run(verb+"/"+name, func(t *testing.T) {
				t.Setenv("XKEY_HOME", t.TempDir())
				srv, fixture := newPrivateCASessionTestServer(t)
				if tc.trusted {
					seedAuthTrustStore(t, fixture.caCert)
				}
				srv.register(t, tlsServerPin(t, srv.Server))
				removeRegistryEntry(t, srv.URL)
				storeOldSessionFrom(t, srv.URL, tc.issuer(t, srv))
				before, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)

				err = run(authServerCmd(srv.URL), nil)
				tc.refused(t, err, srv.URL)
				assert.NotErrorIs(t, err, ErrAuthServerLookupFailed)
				assert.Equal(t, verb == "logout", errors.Is(err, ErrAuthLogoutFailed))
				assert.NotContains(t, err.Error(), "xkey auth register", "a registration is not what is missing")

				assert.Empty(t, srv.received())
				assert.Equal(t, tc.connected, fixture.conns.openedCount() > 0)
				after, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			})
		}
	}
}

// TestAuthSession_UnreadableEntryIsNotPassedOver: an entry that cannot be read
// may be the one of the server under another spelling of its URL, and it may
// hold a pin. The commands end there, although the server is trusted.
func TestAuthSession_UnreadableEntryIsNotPassedOver(t *testing.T) {
	for name, breakEntry := range map[string]func(t *testing.T, serverURL string){
		"corrupt":   damageRegistryEntry,
		"truncated": truncateRegistryEntry,
	} {
		for verb, run := range sessionVerbs {
			for _, recorded := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/recorded=%t", verb, name, recorded), func(t *testing.T) {
					t.Setenv("XKEY_HOME", t.TempDir())
					srv, fixture := newPrivateCASessionTestServer(t)
					seedAuthTrustStore(t, fixture.caCert)
					registerLoginServer(t, strings.Replace(srv.URL, "https", "Https", 1))
					issuer := ""
					if recorded {
						issuer = serverid.Of(srv.Certificate())
					}
					storeOldSessionFrom(t, srv.URL, issuer)
					breakEntry(t, srv.URL)

					err := run(authServerCmd(srv.URL), nil)
					require.ErrorIs(t, err, ErrAuthServerLookupFailed)
					assert.NotErrorIs(t, err, serverregistry.ErrServerNotFound)
					assert.Contains(t, err.Error(), "the server registry cannot be read completely")
					var unknown *AuthServerUnknownError
					assert.Equal(t, !recorded, errors.As(err, &unknown))

					assert.Zero(t, fixture.conns.openedCount())
					requireOldSession(t, srv.URL)
				})
			}
		}
	}
}

// TestAuthSession_PinDoesNotNameTheIssuer proves a pin in the registry does not
// make up for a session stored without a server identity: the pin can be younger
// than the session. The server matches the pin and still sees no connection.
func TestAuthSession_PinDoesNotNameTheIssuer(t *testing.T) {
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSession(t, srv.URL)
			before, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			require.Empty(t, before.ServerID)

			err = run(authServerCmd(srv.URL), nil)
			var unknown *AuthServerUnknownError
			require.ErrorAs(t, err, &unknown)
			assert.Equal(t, srv.URL, unknown.URL)

			assert.Zero(t, fixture.conns.openedCount())
			assert.Empty(t, srv.received())
			after, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

// TestAuthSession_FailedLookupKeepsTheIssuerAdvice verifies that refresh and
// logout of a session that records no server report both a failed registry
// lookup and their own refusal with its advice, while a session that names its
// server gets the lookup error alone. No connection is made and the stored
// session stays.
func TestAuthSession_FailedLookupKeepsTheIssuerAdvice(t *testing.T) {
	registries := map[string]func(t *testing.T, serverURL string){
		"entry corrupt":      damageRegistryEntry,
		"entry not readable": blockRegistryEntry,
	}
	for verb, run := range sessionVerbs {
		for name, breakRegistry := range registries {
			for _, recorded := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/recorded=%t", verb, name, recorded), func(t *testing.T) {
					t.Setenv("XKEY_HOME", t.TempDir())
					srv, fixture := newPrivateCASessionTestServer(t)
					srv.register(t, tlsServerPin(t, srv.Server))
					issuer := ""
					if recorded {
						issuer = serverid.Of(srv.Certificate())
					}
					storeOldSessionFrom(t, srv.URL, issuer)
					before, err := loadStoredSession(t, srv.URL)
					require.NoError(t, err)
					breakRegistry(t, srv.URL)

					err = run(authServerCmd(srv.URL), nil)
					require.ErrorIs(t, err, ErrAuthServerLookupFailed)
					assert.NotErrorIs(t, err, serverregistry.ErrServerNotFound)

					var unknown *AuthServerUnknownError
					if recorded {
						assert.False(t, errors.As(err, &unknown), "%v", err)
						assert.NotErrorIs(t, err, ErrAuthLogoutFailed)
					} else if assert.ErrorAs(t, err, &unknown) {
						assert.Equal(t, srv.URL, unknown.URL)
						if verb == "logout" {
							assert.ErrorIs(t, err, ErrAuthLogoutFailed)
							assert.Contains(t, err.Error(), "nothing was revoked and the stored session may still be valid")
							assert.NotContains(t, err.Error(), "xkey auth login")
						} else {
							assert.Equal(t, name == "entry corrupt", strings.Contains(err.Error(), pivLoginAgain(srv.URL)),
								"a storage error is fixed first, and the next run names the login")
							assert.NotContains(t, err.Error(), "nothing was revoked")
						}
					}

					assert.Zero(t, fixture.conns.openedCount())
					after, err := loadStoredSession(t, srv.URL)
					require.NoError(t, err)
					assert.Equal(t, before, after)
				})
			}
		}
	}
}

// removeRegistryEntry takes the server's entry out of the registry.
func removeRegistryEntry(t *testing.T, serverURL string) {
	t.Helper()
	registry, cleanup, err := openServerRegistry(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	require.NoError(t, registry.Delete(context.Background(), serverURL))
}

// damageRegistryEntry makes the one entry of the registry unreadable.
func damageRegistryEntry(t *testing.T, _ string) {
	t.Helper()
	root, err := authStoragePath()
	require.NoError(t, err)
	backend, err := xkms.NewFileStorageBackend(root)
	require.NoError(t, err)
	defer func() { require.NoError(t, backend.Close()) }()
	keys, err := backend.List(context.Background(), "servers/")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.NoError(t, backend.Put(context.Background(), keys[0], []byte("{")))
}

// registryEntryFile returns the file of the one entry of the registry, found
// the way the advice describes it.
func registryEntryFile(t *testing.T) string {
	t.Helper()
	root, err := authStoragePath()
	require.NoError(t, err)
	var holding []string
	require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte("servers/")) && bytes.Contains(data, []byte("127.0.0.1")) {
			holding = append(holding, path)
		}
		return err
	}))
	require.Len(t, holding, 1)
	return holding[0]
}

// blockRegistryEntry makes the storage fail to read the one entry of the
// registry, for every user: a directory takes the place of its file.
func blockRegistryEntry(t *testing.T, _ string) {
	t.Helper()
	file := registryEntryFile(t)
	require.NoError(t, os.Remove(file))
	require.NoError(t, os.Mkdir(file, 0o700))
}

// truncateRegistryEntry cuts the file of the one registry entry off before its
// storage key, so nothing in it tells whose entry it is.
func truncateRegistryEntry(t *testing.T, _ string) {
	t.Helper()
	require.NoError(t, os.Truncate(registryEntryFile(t), 2))
}

// requireInOrder checks that text holds every step, each after the one before.
func requireInOrder(t *testing.T, text string, steps ...string) {
	t.Helper()
	rest := text
	for _, step := range steps {
		_, after, found := strings.Cut(rest, step)
		require.True(t, found, "%q is missing or out of order in: %v", step, text)
		rest = after
	}
}

// TestAuthSession_RegistryRepairComesBeforeTheLogin verifies the order of the
// steps that refresh and logout give for a corrupt registry entry:
// what is still valid at the issuer, the check of the server's key, the good
// copy of the entry, and only then the registration, which sends the email and
// can replace the stored token, and the login.
func TestAuthSession_RegistryRepairComesBeforeTheLogin(t *testing.T) {
	stillValid := map[string]string{
		"refresh": "the stored session may still be valid at the server that issued it",
		"logout":  "have it ended at the server that issued it before a new login or registration",
	}
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSession(t, srv.URL)
			before, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			damageRegistryEntry(t, srv.URL)

			err = run(authServerCmd(srv.URL), nil)
			require.ErrorIs(t, err, ErrAuthServerLookupFailed)
			assert.NotErrorIs(t, err, serverregistry.ErrServerNotFound)
			var corrupt *serverregistry.CorruptEntryError
			assert.ErrorAs(t, err, &corrupt)
			var unknown *AuthServerUnknownError
			require.ErrorAs(t, err, &unknown)
			assert.ErrorIs(t, err, unknown)
			assert.Equal(t, verb == "logout", errors.Is(err, ErrAuthLogoutFailed))

			steps := []string{
				stillValid[verb],
				"check the server's key with its operator, not over this connection",
				"put back a known good copy of the server's entry",
				"move the damaged file away",
				"\"xkey auth register --server " + srv.URL + " --email LOGIN\"",
				"sends the account's email and can replace the stored token",
			}
			if verb == "refresh" {
				steps = append(steps, "log in again with \"xkey auth login --piv")
			}
			requireInOrder(t, err.Error(), steps...)
			assert.NotContains(t, err.Error(), before.RefreshToken)

			assert.Zero(t, fixture.conns.openedCount())
			after, err := loadStoredSession(t, srv.URL)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}

	// The command the advice names exists, with its options.
	found, _, err := RootCmd.Find([]string{"auth", "register"})
	require.NoError(t, err)
	assert.Same(t, authRegisterCmd, found)
	for _, name := range []string{"server", "email", "spki-pin", "tls-ca"} {
		assert.NotNil(t, authRegisterCmd.Flags().Lookup(name), name)
	}
}

// TestAuthSession_MovingTheDamagedFileAwayFreesTheEntry verifies the repair the
// advice describes. "xkey auth register" fails on a corrupt entry, before it
// sends the email. With the file moved away it restores the entry, and the
// token of a server that gives one at registration replaces the stored session.
func TestAuthSession_MovingTheDamagedFileAwayFreesTheEntry(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	srv, _ := newPrivateCASessionTestServer(t)
	pin := tlsServerPin(t, srv.Server)
	srv.register(t, pin)
	storeOldSession(t, srv.URL)
	damageRegistryEntry(t, srv.URL)

	client := &fakeAuthClient{
		beginRegistrationResp: &transport.BeginRegistrationResponse{SessionID: "s", OptionsJSON: "{}"},
		finishRegistrationResp: &transport.FinishRegistrationResponse{
			Success:      true,
			CredentialID: "cred-1",
			Token:        "registration-token",
		},
	}
	installAuthDoubles(t, client, &fakeCeremony{registerJSON: []byte("{}")}, nil)
	register := func() error {
		cmd := newAuthRegisterCmd(t, &bytes.Buffer{})
		require.NoError(t, setFlagForTest(t, cmd.Flags(), "server", srv.URL))
		require.NoError(t, setFlagForTest(t, cmd.Flags(), "spki-pin", pin))
		return runAuthRegister(cmd, nil)
	}

	var corrupt *serverregistry.CorruptEntryError
	require.ErrorAs(t, register(), &corrupt)
	assert.Nil(t, client.beginRegistrationReq)
	requireOldSession(t, srv.URL)

	require.NoError(t, os.Rename(registryEntryFile(t), filepath.Join(t.TempDir(), "damaged")))
	err := runAuthRefresh(authServerCmd(srv.URL), nil)
	var unknown *AuthServerUnknownError
	require.ErrorAs(t, err, &unknown, "the session records no server, and no entry is in the way any more")
	assert.NotErrorIs(t, err, ErrAuthServerLookupFailed)

	require.NoError(t, register())
	registry, cleanup, err := openServerRegistry(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	entry, err := registry.Lookup(context.Background(), srv.URL)
	require.NoError(t, err)
	assert.Equal(t, pin, entry.CAFingerprint)
	session, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "registration-token", session.Token)
	assert.Empty(t, session.RefreshToken, "the old session is gone here, and nothing ended it at its issuer")
}

// TestAuthSession_StorageErrorGetsNoFileAdvice verifies that refresh and logout
// show a failure of the storage as the thing to fix. Such an entry can be sound:
// they do not say to replace or move its file, to register or to log in, and
// keep the warning about the session at its issuer.
func TestAuthSession_StorageErrorGetsNoFileAdvice(t *testing.T) {
	stillValid := map[string]string{
		"refresh": "the stored session may still be valid at the server that issued it",
		"logout":  "nothing was revoked and the stored session may still be valid",
	}
	check := func(t *testing.T, verb string, err, cause error) {
		t.Helper()
		require.ErrorIs(t, err, cause)
		var unknown *AuthServerUnknownError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, verb == "logout", errors.Is(err, ErrAuthLogoutFailed))
		requireInOrder(t, err.Error(), cause.Error(), stillValid[verb], "fix the storage error of the server registry")
		for _, advice := range []string{"good copy", "damaged file", "xkey auth register", "xkey auth login"} {
			assert.NotContains(t, err.Error(), advice)
		}
	}

	for verb, run := range sessionVerbs {
		t.Run(verb+"/entry not readable", func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSession(t, srv.URL)
			blockRegistryEntry(t, srv.URL)

			err := run(authServerCmd(srv.URL), nil)
			require.ErrorIs(t, err, ErrAuthServerLookupFailed)
			check(t, verb, err, syscall.EISDIR)

			assert.Zero(t, fixture.conns.openedCount())
			requireOldSession(t, srv.URL)
		})
	}

	// The token store opens at the same path just before the registry, so a
	// command cannot be brought to this failure alone.
	for verb, registryError := range map[string]func(*tokenstore.TokenEntry, string, string, error) error{
		"refresh": refreshRegistryError,
		"logout":  logoutRegistryError,
	} {
		t.Run(verb+"/registry not opened", func(t *testing.T) {
			cause := errors.Join(ErrAuthStorageCreationFailed, os.ErrPermission)
			err := registryError(&tokenstore.TokenEntry{RefreshToken: "rt"}, "https://xkms.example.com:8443", "", cause)
			check(t, verb, err, cause)
		})
	}
}

// TestAuthSession_OtherSpellingOfTheURLIsNamed verifies that refresh and logout
// name the URL the server is registered with when only a trailing slash or the
// case differs. The token store finds the session under both, the registry does
// not. A registration would add a second entry, so it is not advised.
func TestAuthSession_OtherSpellingOfTheURLIsNamed(t *testing.T) {
	const host = "https://xkms.example.com:8443"
	for name, tc := range map[string]struct {
		registered, given string
		corrupt           bool
	}{
		"slash given":            {registered: host, given: host + "/"},
		"slash registered":       {registered: host + "/", given: host},
		"upper case given":       {registered: host, given: "https://XKMS.example.com:8443/"},
		"upper case registered":  {registered: "https://XKMS.example.com:8443", given: "https://XKMS.example.com:8443/"},
		"mixed case registered":  {registered: "https://Xkms.example.com:8443/", given: host},
		"registered and corrupt": {registered: host, given: host + "/", corrupt: true},
	} {
		for verb, run := range sessionVerbs {
			for _, issuer := range []string{"", testServerID} {
				t.Run(fmt.Sprintf("%s/%s/recorded=%t", verb, name, issuer != ""), func(t *testing.T) {
					t.Setenv("XKEY_HOME", t.TempDir())
					registerLoginServer(t, tc.registered)
					storeOldSessionFrom(t, tc.given, issuer)
					if tc.corrupt {
						damageRegistryEntry(t, tc.registered)
					}

					err := run(authServerCmd(tc.given), nil)
					require.ErrorIs(t, err, ErrAuthServerLookupFailed)
					require.ErrorIs(t, err, serverregistry.ErrServerNotFound)
					assert.Contains(t, err.Error(), "the server is registered as "+tc.registered+"; run the command again")
					assert.NotContains(t, err.Error(), "xkey auth register")
					assert.NotContains(t, err.Error(), "xkey auth login")
					var unknown *AuthServerUnknownError
					assert.Equal(t, issuer == "", errors.As(err, &unknown))
					assert.Equal(t, issuer == "", strings.Contains(err.Error(), "may still be valid"))
					requireOldSession(t, tc.given)
				})
			}
		}
	}
}

// TestRunAuthStatus_RefreshableNamesOnlyAWorkingCommand proves the status
// offers a refresh only for a session that refresh accepts. The registry holds
// a pin in every case, and it does not stand in for the recorded server.
func TestRunAuthStatus_RefreshableNamesOnlyAWorkingCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		store     func(t *testing.T, srv *sessionTestServer)
		want      func(serverURL string) string
		refreshes bool
	}{
		"server not recorded": {
			store: func(t *testing.T, srv *sessionTestServer) { storeOldSession(t, srv.URL) },
			want: func(serverURL string) string {
				return "no, the session does not record its server: " + unknownServerAdvice(serverURL)
			},
		},
		"server recorded": {
			store: func(t *testing.T, srv *sessionTestServer) {
				storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))
			},
			want:      func(serverURL string) string { return "yes (xkey auth refresh --server " + serverURL + ")" },
			refreshes: true,
		},
		"no refresh token": {
			store: func(t *testing.T, srv *sessionTestServer) {
				require.NoError(t, storeAuthToken(context.Background(), slog.Default(), loginServer{URL: srv.URL}, makeTestJWT(t)))
			},
			want: func(string) string { return "no (re-run xkey auth login when it expires)" },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, _ := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			tc.store(t, srv)

			cmd := authServerCmd("")
			var out bytes.Buffer
			cmd.SetOut(&out)
			require.NoError(t, runAuthStatus(cmd, nil))
			assert.Contains(t, out.String(), "  Refreshable:    "+tc.want(srv.URL)+"\n")
			assert.Equal(t, 1, strings.Count(out.String(), "Refreshable:"))

			refresh := authServerCmd(srv.URL)
			refresh.SetOut(io.Discard)
			err := runAuthRefresh(refresh, nil)
			assert.Equal(t, tc.refreshes, err == nil, "the refresh does what the status says: %v", err)
		})
	}
}

// TestAuthSession_KeyCheckComesBeforeTheLogin verifies that status and refresh
// say to check the server's key before they name the login command: the login
// shows the slot certificate to the server that now holds the pinned key, and
// that need not be the one that issued the session.
func TestAuthSession_KeyCheckComesBeforeTheLogin(t *testing.T) {
	for name, message := range map[string]func(t *testing.T, serverURL string) string{
		"status": func(t *testing.T, _ string) string {
			cmd := authServerCmd("")
			var out bytes.Buffer
			cmd.SetOut(&out)
			require.NoError(t, runAuthStatus(cmd, nil))
			return out.String()
		},
		"refresh": func(t *testing.T, serverURL string) string {
			err := runAuthRefresh(authServerCmd(serverURL), nil)
			require.Error(t, err)
			return err.Error()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, _ := newPrivateCASessionTestServer(t)
			srv.register(t, tlsServerPin(t, srv.Server))
			storeOldSession(t, srv.URL)

			before, _, found := strings.Cut(message(t, srv.URL), "xkey auth login --piv --server "+srv.URL)
			require.True(t, found, "the login command is named")
			assert.Contains(t, before, "check whether the server's key changed and why, then ")
		})
	}
}

// TestAuthServerErrors_NameThePIVLogin proves both refusals name a login that
// works for a session with a refresh token, with flags that login has.
func TestAuthServerErrors_NameThePIVLogin(t *testing.T) {
	const serverURL = "https://xkms.example.com:8443"
	for _, err := range []error{
		&AuthServerChangedError{URL: serverURL},
		&AuthServerUnknownError{URL: serverURL},
	} {
		t.Run(fmt.Sprintf("%T", err), func(t *testing.T) {
			assert.Contains(t, err.Error(), `"xkey auth login --piv --server `+serverURL+`"`)
			assert.Contains(t, err.Error(), "key changed")
			assert.Contains(t, err.Error(), "a new login does not end the old session")
			for _, name := range []string{"slot", "backend", "tls-ca"} {
				assert.Contains(t, err.Error(), "--"+name)
				assert.NotNil(t, authLoginCmd.Flags().Lookup(name), name)
			}
		})
	}
}

// TestAuthSession_RefusalAdviceFitsTheCommand proves refresh and logout give
// their own advice for both refusals. After a refused logout, a new login would
// replace the only copy of a session that nothing has revoked.
func TestAuthSession_RefusalAdviceFitsTheCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		issuer  func(t *testing.T) string
		refused func(err error, serverURL string) bool
	}{
		"server not recorded": {
			issuer: func(*testing.T) string { return "" },
			refused: func(err error, serverURL string) bool {
				var unknown *AuthServerUnknownError
				return errors.As(err, &unknown) && unknown.URL == serverURL
			},
		},
		"server with another key": {
			issuer: func(t *testing.T) string { return serverid.Of(newAuthTLSFixture(t).server.Certificate()) },
			refused: func(err error, serverURL string) bool {
				var changed *AuthServerChangedError
				return errors.As(err, &changed) && changed.URL == serverURL
			},
		},
	} {
		for verb, run := range sessionVerbs {
			t.Run(verb+"/"+name, func(t *testing.T) {
				t.Setenv("XKEY_HOME", t.TempDir())
				srv, _ := newPrivateCASessionTestServer(t)
				srv.register(t, tlsServerPin(t, srv.Server))
				storeOldSessionFrom(t, srv.URL, tc.issuer(t))
				before, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)

				err = run(authServerCmd(srv.URL), nil)
				require.Error(t, err)
				assert.True(t, tc.refused(err, srv.URL), "%v", err)
				assert.Contains(t, err.Error(), srv.URL)
				assert.Contains(t, err.Error(), "no token was sent")
				if verb == "logout" {
					require.ErrorIs(t, err, ErrAuthLogoutFailed)
					assert.Contains(t, err.Error(), "nothing was revoked")
					assert.Contains(t, err.Error(), "the stored session may still be valid")
					assert.Contains(t, err.Error(), "at the server that issued it")
					assert.NotContains(t, err.Error(), "log in again")
					assert.NotContains(t, err.Error(), "xkey auth login")
				} else {
					assert.Contains(t, err.Error(), pivLoginAgain(srv.URL))
					assert.NotContains(t, err.Error(), "nothing was revoked")
				}

				assert.Empty(t, srv.received())
				after, err := loadStoredSession(t, srv.URL)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			})
		}
	}
}

// TestAuthSession_KnownServerIsAccepted proves the session's own server is
// accepted, with and without a pin in the registry next to the identity the
// session records.
func TestAuthSession_KnownServerIsAccepted(t *testing.T) {
	for verb, run := range sessionVerbs {
		for _, pinned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pinned=%t", verb, pinned), func(t *testing.T) {
				t.Setenv("XKEY_HOME", t.TempDir())
				srv, fixture := newPrivateCASessionTestServer(t)
				pin := ""
				if pinned {
					pin = tlsServerPin(t, srv.Server)
				}
				srv.register(t, pin)
				storeOldSessionFrom(t, srv.URL, serverid.Of(srv.Certificate()))

				cmd := authServerCACmd(srv.URL, fixture.writeCAFile(t))
				cmd.SetOut(io.Discard)
				require.NoError(t, run(cmd, nil))
				got := srv.received()
				require.Len(t, got, 1)
				assert.Equal(t, "old-refresh-token", got[0].refreshToken)

				entry, err := loadStoredSession(t, srv.URL)
				if verb == "logout" {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "rotated-refresh-token", entry.RefreshToken)
				assert.Equal(t, serverid.Of(srv.Certificate()), entry.ServerID)
			})
		}
	}
}

// TestAuthSession_TokensGoToTheIdentifiedKeyOnly answers the identification
// with one key and the token connection with another. The CA of the second is
// trusted, so only the binding to the identified key refuses it.
func TestAuthSession_TokensGoToTheIdentifiedKeyOnly(t *testing.T) {
	want := map[string]error{"refresh": ErrAuthRefreshFailed, "logout": ErrAuthLogoutFailed}
	for verb, run := range sessionVerbs {
		t.Run(verb, func(t *testing.T) {
			t.Setenv("XKEY_HOME", t.TempDir())
			srv, fixture := newPrivateCASessionTestServer(t)
			srv.register(t, "")
			identified := serverid.Of(newAuthTLSFixture(t).server.Certificate())
			storeOldSessionFrom(t, srv.URL, identified)
			probe := probeServerID
			t.Cleanup(func() { probeServerID = probe })
			probeServerID = func(context.Context, string, *tls.Config) (string, error) { return identified, nil }

			err := run(authServerCACmd(srv.URL, fixture.writeCAFile(t)), nil)
			require.ErrorIs(t, err, want[verb])
			var refused *xkms.LoginClientError
			require.ErrorAs(t, err, &refused, "the token connection itself is refused")
			assert.Empty(t, srv.received())
			requireOldSession(t, srv.URL)
		})
	}
}

func TestServerIDPin(t *testing.T) {
	srv := newAuthTLSFixture(t).server
	pin, err := serverIDPin(serverid.Of(srv.Certificate()))
	require.NoError(t, err)
	assert.Equal(t, tlsServerPin(t, srv), pin)

	for _, id := range []string{"", "AAAA", "not base64url!"} {
		_, err := serverIDPin(id)
		assert.ErrorIs(t, err, errAuthServerIDFormat, id)
	}
}

// endAfterAnswer ends the network context once the server's answer is in.
type endAfterAnswer struct {
	sessionRefresher
	end context.CancelFunc
}

func (c endAfterAnswer) Refresh(ctx context.Context, refreshToken string) (*xkms.TokenPair, error) {
	pair, err := c.sessionRefresher.Refresh(ctx, refreshToken)
	c.end()
	return pair, err
}

// TestRotateSession_SavesAfterTheNetworkContextEnds proves the new pair is
// stored when the network context ends between the answer and the save. The
// server has already used up the old refresh token by then. The save refuses an
// ended context itself, because the file store does not look at its context.
func TestRotateSession_SavesAfterTheNetworkContextEnds(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	srv := newSessionTestServer(t)
	storeOldSession(t, srv.URL)
	session, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)

	client, err := newSessionLoginClient(srv.URL, tlsServerPin(t, srv.Server))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	save := func(ctx context.Context, logger *slog.Logger, server loginServer, source string, pair *xkms.TokenPair) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return storeAuthTokenPair(ctx, logger, server, source, pair)
	}

	require.NoError(t, rotateSession(ctx, slog.Default(), endAfterAnswer{client, cancel}, save, loginServer{URL: srv.URL}, session))
	require.ErrorIs(t, ctx.Err(), context.Canceled)

	entry, err := loadStoredSession(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "rotated-access-token", entry.Token)
	assert.Equal(t, "rotated-refresh-token", entry.RefreshToken)
}

// --- runAuthLogout ---

func TestRunAuthLogout_MissingServer(t *testing.T) {
	err := runAuthLogout(authServerCmd(""), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthServerRequired)
}

func TestRunAuthLogout_TokenNotFound(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	err := runAuthLogout(authServerCmd("https://nonexistent.example.com:8443"), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthTokenLoadFailed)
}

// TestRunAuthLogout_NoRefreshToken_DeletesLocalOnly proves a WebAuthn-issued
// session (no refresh token, nothing to revoke server-side) is removed
// locally without attempting a network call.
func TestRunAuthLogout_NoRefreshToken_DeletesLocalOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const serverURL = "https://webauthn.example.com:8443"

	require.NoError(t, storeAuthToken(context.Background(), slog.Default(), loginServer{URL: serverURL}, makeTestJWT(t)))

	err := runAuthLogout(authServerCmd(serverURL), nil)
	require.NoError(t, err)

	tokens, cleanup, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	_, err = tokens.Load(context.Background(), serverURL)
	assert.Error(t, err, "the local session must be gone after logout")
}

// TestRunAuthLogout_RefreshTokenPresent_ServerUnreachable proves a session
// with a refresh token is left intact locally when the server-side revoke
// cannot be attempted (registered, but unreachable): logout must not delete
// a credential the server may still honor.
func TestRunAuthLogout_RefreshTokenPresent_ServerUnreachable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const serverURL = "https://127.0.0.1:1"

	registerTestServer(t, serverURL)
	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(),
		loginServer{URL: serverURL, Ref: tokenstore.ServerRef{ID: "issuer"}}, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "at", RefreshToken: "rt"}))

	err := runAuthLogout(authServerCmd(serverURL), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthLogoutFailed)
	assert.ErrorIs(t, err, ErrAuthConnectFailed)

	tokens, cleanup, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer cleanup()
	_, loadErr := tokens.Load(context.Background(), serverURL)
	assert.NoError(t, loadErr, "the local session must survive a failed server-side revoke")
}

func TestRunAuthLogout_RevokesServerSideThenDeletesLocally(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := newSessionTestServer(t)
	server := loginServer{URL: srv.URL, Ref: tokenstore.ServerRef{ID: serverid.Of(srv.Certificate())}}
	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(), server, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "live-access-token", RefreshToken: "live-refresh-token", ExpiresIn: 900}))

	cmd := authServerCmd(srv.URL)
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, runAuthLogout(cmd, nil))
	assert.Contains(t, out.String(), "Logged out of "+srv.URL)

	got := srv.received()
	require.Len(t, got, 1)
	assert.Equal(t, "/api/v1/auth/logout", got[0].path)
	assert.Equal(t, "Bearer live-access-token", got[0].authorization)
	assert.Equal(t, "live-refresh-token", got[0].refreshToken)

	_, err := loadStoredSession(t, srv.URL)
	assert.Error(t, err, "the local session is removed once the server revoked it")
}

// --- storeAuthTokenPair ---

func TestStoreAuthTokenPair_RoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const serverURL = "https://piv.example.com:8443"

	pair := &xkms.TokenPair{AccessToken: "at", RefreshToken: "rt", TokenType: "Bearer", ExpiresIn: 900}
	require.NoError(t, storeAuthTokenPair(context.Background(), slog.Default(), loginServer{URL: serverURL}, tokenstore.SourcePIV, pair))

	tokens, cleanup, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer cleanup()

	entry, err := tokens.Load(context.Background(), serverURL)
	require.NoError(t, err)
	assert.Equal(t, "at", entry.Token)
	assert.Equal(t, "rt", entry.RefreshToken)
	assert.Equal(t, tokenstore.SourcePIV, entry.Source)
	assert.True(t, entry.HasRefreshToken())
	assert.False(t, entry.IsExpired())
}

func TestStoreAuthTokenPair_StorageFailure(t *testing.T) {
	// authStoragePath resolves through the shared data-dir chain; an
	// XKEY_HOME that cannot be created (nested under a regular file)
	// makes resolution fail, exercising the error path.
	isolateDataDirSources(t)
	blocker := filepath.Join(t.TempDir(), "blocker-file")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))
	t.Setenv("XKEY_HOME", filepath.Join(blocker, "nested"))

	err := storeAuthTokenPair(context.Background(), slog.Default(), loginServer{URL: "https://example.com"}, tokenstore.SourcePIV,
		&xkms.TokenPair{AccessToken: "at"})
	assert.Error(t, err)
}

// --- newSessionLoginClient ---

func TestNewSessionLoginClient_Success(t *testing.T) {
	client, err := newSessionLoginClient("https://example.com:8443", strings.Repeat("a", 64))
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestNewSessionLoginClient_RequiresURL(t *testing.T) {
	_, err := newSessionLoginClient("", strings.Repeat("a", 64))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuthSessionClientCreationFailed)
}

// makeTestJWT returns a syntactically-valid, unsigned JWT string suitable
// for applyJWTClaims (which parses claims without verifying the signature)
// so tests never need a real signing key.
func makeTestJWT(t *testing.T) string {
	t.Helper()
	// header.payload.signature, all base64url; content does not matter
	// beyond being valid JSON so jwt.ParseUnverified succeeds.
	return testJWT(`{"alg":"none"}`, `{"sub":"test"}`, "")
}
