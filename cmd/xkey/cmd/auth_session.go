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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/serverregistry"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
)

// tokenstoreSourcePIV is the token-store source tag for sessions minted by
// PIV login. Kept as its own identifier so auth_piv.go does not need to
// import tokenstore solely for this constant.
const tokenstoreSourcePIV = tokenstore.SourcePIV

// Session refresh/logout errors.
var (
	// ErrAuthSessionClientCreationFailed indicates the session login-plane
	// client could not be constructed.
	ErrAuthSessionClientCreationFailed = errors.New("auth: failed to create session client")

	// ErrAuthRefreshTokenMissing indicates the stored session has no
	// refresh token to rotate, because it was not issued by the session
	// login-plane (e.g. it came from the WebAuthn ceremony, which mints a
	// single access token with no refresh).
	ErrAuthRefreshTokenMissing = errors.New("auth: no refresh token stored for this server; the session was not established via a refreshable login (e.g. PIV)")

	// ErrAuthRefreshFailed indicates the server rejected the refresh
	// request.
	ErrAuthRefreshFailed = errors.New("auth: failed to refresh session")

	// ErrAuthRefreshSaveFailed indicates the rotated pair could not be
	// persisted.
	ErrAuthRefreshSaveFailed = errors.New("auth: failed to store the refreshed token pair")

	// ErrAuthLogoutFailed indicates the server rejected the logout
	// (revoke) request. The local session is left intact so "auth status"
	// keeps reporting its true state.
	ErrAuthLogoutFailed = errors.New("auth: failed to revoke session on the server")

	// ErrAuthLogoutDeleteFailed indicates the local token entry could not
	// be removed after a successful (or unnecessary) server-side revoke.
	ErrAuthLogoutDeleteFailed = errors.New("auth: failed to delete the local session")

	// errAuthServerIDFormat indicates a server identity that is not a
	// base64url SHA-256 hash, so no pin can be made from it.
	errAuthServerIDFormat = errors.New("auth: the server identity is not a SHA-256 thumbprint")
)

// AuthServerChangedError is returned when the server at URL is not the one the
// stored session was issued by. No token was sent to it.
type AuthServerChangedError struct {
	URL string
}

// Error implements the error interface. The advice is that of a refresh.
func (e *AuthServerChangedError) Error() string {
	return fmt.Sprintf("%s: check why the key changed, then %s", e.refusal(), pivLoginAgain(e.URL))
}

// refusal says what was refused, without advice.
func (e *AuthServerChangedError) refusal() string {
	return fmt.Sprintf("auth: the server at %s has a different key from the one the stored session was issued by; "+
		"no token was sent", e.URL)
}

// AuthServerUnknownError is returned when the stored session for URL does not
// record which server issued it. No token was sent.
type AuthServerUnknownError struct {
	URL string
}

// Error implements the error interface. The advice is that of a refresh.
func (e *AuthServerUnknownError) Error() string {
	return fmt.Sprintf("%s: %s", e.refusal(), unknownServerAdvice(e.URL))
}

// refusal says what was refused, without advice.
func (e *AuthServerUnknownError) refusal() string {
	return fmt.Sprintf("auth: the stored session for %s does not record the key of the server that issued it; "+
		"no token was sent", e.URL)
}

// pivLoginAgain tells how to replace a stored session that has a refresh
// token. Only a PIV login stores one. The replaced session is not revoked.
func pivLoginAgain(serverURL string) string {
	return fmt.Sprintf("log in again with \"xkey auth login --piv --server %s\" "+
		"and the options of the first login (--slot, --backend, --tls-ca); "+
		"a new login does not end the old session", serverURL)
}

// keyCheckAdvice is the step before every new login that replaces a session
// without a recorded server.
const keyCheckAdvice = "check whether the server's key changed and why"

// logoutWarning says what a refused logout left behind, and what to do first.
const logoutWarning = "nothing was revoked and the stored session may still be valid; " +
	"have it ended at the server that issued it"

// unknownServerAdvice tells what to do about a stored session that does not
// record its server. The key check comes first: the pin can be younger than the
// session and name another server, and the login shows that server the slot
// certificate.
func unknownServerAdvice(serverURL string) string {
	return keyCheckAdvice + ", then " + pivLoginAgain(serverURL)
}

// registryKeyCheck comes before every advice that names a registration: that
// command sends the account's email and can enroll a credential.
const registryKeyCheck = "check the server's key with its operator, not over this connection"

// registryRepairAdvice tells what to do about err, a failure of the server
// registry for serverURL. registeredURL is the other spelling of the URL that
// the registry has an entry for, or empty. afterRepair follows the repair of an
// entry; in the other cases the next run of the command gives the next advice.
//
// Restoring the entry comes before "xkey auth register": the registration can
// store a new token over the session. That command fails on a corrupt entry as
// well, so its file has to go first. Each entry is a file of its own next to
// those of the sessions, and the file holds its storage key.
func registryRepairAdvice(serverURL, registeredURL, afterRepair string, err error) string {
	if registeredURL != "" {
		return registeredURLAdvice(registeredURL)
	}
	var corrupt *serverregistry.CorruptEntryError
	if !errors.As(err, &corrupt) {
		return "fix the storage error of the server registry shown above and run the command again"
	}
	return registryKeyCheck + "; then put back a known good copy of the server's entry, " +
		"the file in the auth directory of the xkey data directory that holds \"servers/\" and the server's host name; " +
		"only without such a copy move the damaged file away and " +
		fmt.Sprintf("run \"xkey auth register --server %s --email LOGIN\" "+
			"with the options of the first registration (--spki-pin, --tls-ca), which sends the account's email "+
			"and can replace the stored token without ending its session", serverURL) + afterRepair
}

// registeredURLAdvice tells to use the URL the server is registered with.
func registeredURLAdvice(registeredURL string) string {
	return "the server is registered as " + registeredURL + "; run the command again with exactly that URL"
}

// sessionServerEntry returns the registry's entry for serverURL, the URL of a
// stored session. A PIV login needs no entry, so a server without one gets an
// entry that holds its URL alone, as in that login: connectSession then
// verifies it without a pin.
//
// Only a server that has no entry gets that. An entry that cannot be read can
// hold a pin, and so can one under another spelling of the URL: both end the
// command with an error, and registeredURL is then that other spelling, or
// empty.
func sessionServerEntry(ctx context.Context, registry serverregistry.ServerRegistry, serverURL string) (entry *serverregistry.ServerEntry, registeredURL string, err error) {
	entry, err = registry.Lookup(ctx, serverURL)
	if err == nil {
		return entry, "", nil
	}
	lookupErr := errors.Join(ErrAuthServerLookupFailed, err)
	if !errors.Is(err, serverregistry.ErrServerNotFound) {
		return nil, "", lookupErr
	}
	registeredURL, err = otherRegisteredURL(ctx, registry, serverURL)
	if err != nil {
		return nil, "", &DetailError{Err: errors.Join(ErrAuthServerLookupFailed, err), Detail: unreadableEntryDetail}
	}
	if registeredURL != "" {
		return nil, registeredURL, lookupErr
	}
	return &serverregistry.ServerEntry{URL: serverURL}, "", nil
}

// unreadableEntryDetail explains why an entry that is not found under the URL
// of the session still ends the command.
const unreadableEntryDetail = ": the server registry cannot be read completely, " +
	"and it may have an entry for this server under another spelling of its URL"

// otherRegisteredURL returns the spelling of serverURL that the registry has an
// entry for when it has none for serverURL itself, or an empty string. The
// token store ignores a trailing slash and the case of the URL, the registry
// does not, so a session can be found without its server. An entry that is
// there but cannot be read counts: it must not be registered again. When its
// URL cannot be told either, the result is an error.
func otherRegisteredURL(ctx context.Context, registry serverregistry.ServerRegistry, serverURL string) (string, error) {
	trimmed := strings.TrimSuffix(serverURL, "/")
	lower := strings.ToLower(trimmed)
	for _, other := range []string{trimmed, trimmed + "/", lower, lower + "/"} {
		if _, err := registry.Lookup(ctx, other); !errors.Is(err, serverregistry.ErrServerNotFound) {
			return other, nil
		}
	}

	// Every other mix of cases is found only by going through the entries.
	entries, err := registry.List(ctx)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if err := entry.Validate(); err != nil {
			return "", err
		}
		if strings.TrimSuffix(strings.ToLower(entry.URL), "/") == lower {
			return entry.URL, nil
		}
	}
	return "", nil
}

// sessionRefusal is a refusal of connectSession to use the stored session.
type sessionRefusal interface {
	error
	refusal() string
}

// advisedRefusal is a sessionRefusal with other advice than that of its own
// Error method.
type advisedRefusal struct {
	sessionRefusal
	advice string
}

// Error implements the error interface.
func (e *advisedRefusal) Error() string {
	return e.refusal() + ": " + e.advice
}

// Unwrap returns the refusal itself.
func (e *advisedRefusal) Unwrap() error {
	return e.sessionRefusal
}

// withLogoutAdvice gives a refusal of connectSession the advice of a logout.
// A new login is the wrong advice there: it replaces the stored tokens, and the
// next logout then revokes only the new session. Other errors stay as they are.
func withLogoutAdvice(err error) error {
	var refused sessionRefusal
	if errors.As(err, &refused) {
		return &advisedRefusal{refused, logoutWarning + " before a new login replaces the local entry"}
	}
	return err
}

// refreshRegistryError returns err, a failure of the server registry that ends
// a refresh, with what to do about it. For a session that records no server it
// adds the refusal that connectSession would give. registeredURL is as in
// registryRepairAdvice.
func refreshRegistryError(session *tokenstore.TokenEntry, serverURL, registeredURL string, err error) error {
	if session.ServerID != "" {
		return withRegisteredURL(registeredURL, err)
	}
	return errors.Join(err, &advisedRefusal{
		&AuthServerUnknownError{URL: serverURL},
		"the stored session may still be valid at the server that issued it; " +
			registryRepairAdvice(serverURL, registeredURL, "; then "+pivLoginAgain(serverURL), err),
	})
}

// logoutRegistryError is refreshRegistryError for a logout.
func logoutRegistryError(session *tokenstore.TokenEntry, serverURL, registeredURL string, err error) error {
	if session.ServerID != "" {
		return withRegisteredURL(registeredURL, err)
	}
	return errors.Join(err, ErrAuthLogoutFailed, &advisedRefusal{
		&AuthServerUnknownError{URL: serverURL},
		logoutWarning + " before a new login or registration replaces the local entry; then " +
			registryRepairAdvice(serverURL, registeredURL, "", err),
	})
}

// withRegisteredURL adds registeredURL, when there is one, to a failed lookup
// for a session that records its server: with that URL the command works.
func withRegisteredURL(registeredURL string, err error) error {
	if registeredURL == "" {
		return err
	}
	return &DetailError{Err: err, Detail: ": " + registeredURLAdvice(registeredURL)}
}

// authRefreshCmd rotates a stored access/refresh token pair.
var authRefreshCmd = &cobra.Command{
	Use:   "refresh",
	Short: "Rotate the stored access/refresh token pair",
	Long: `Rotate a stored session's access/refresh token pair.

Only sessions established through the session login-plane (currently "xkey
auth login --piv") carry a refresh token; a WebAuthn session has none to
rotate and this command reports ErrAuthRefreshTokenMissing for it.

The server detects refresh-token reuse (replay of an already-rotated token)
and revokes the whole token family; a refresh failure after that point means
the session must be re-established with a fresh login.

The server is identified over its own TLS connection before the refresh token
is sent, so a server that cannot be reached or verified leaves the stored pair
as it was. It must hold the key that the session records.

The server need not be registered: without a registration it is verified by the
xKey trust store, the system pool and --tls-ca, as "xkey auth login --piv"
verifies it. A registration is used when there is one, with its pin; give the
URL as it was registered.

Flags:
  --server  Server URL (required)
  --tls-ca  PEM bundle of CA certificates to trust, in addition to the xKey trust store

Examples:
  # Rotate the session for a server
  xkey auth refresh --server https://xkms.example.com:8443

  # Rotate the session for a server whose CA is in a PEM file
  xkey auth refresh --server https://xkms.example.com:8443 --tls-ca ca-chain.crt`,
	RunE: runAuthRefresh,
}

// authLogoutCmd revokes and deletes a stored session.
var authLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Revoke the stored session and remove it locally",
	Long: `Revoke a stored session and remove it from the local token store.

When the session carries a refresh token (PIV login), the refresh token is
revoked on the server first; the local entry is only deleted once that
revoke succeeds, so "auth status" never reports a session as gone while the
server still honors it. Sessions with no refresh token (WebAuthn) have
nothing to revoke server-side — the access token simply expires on its own
— so this command only removes the local entry for them.

The refresh token goes only to a server that holds the key the session records.
The server need not be registered: without a registration it is verified by the
xKey trust store, the system pool and --tls-ca, as "xkey auth login --piv"
verifies it. A registration is used when there is one, with its pin; give the
URL as it was registered.

Flags:
  --server  Server URL (required)
  --tls-ca  PEM bundle of CA certificates to trust, in addition to the xKey trust store

Examples:
  # Log out of a server
  xkey auth logout --server https://xkms.example.com:8443

  # Log out of a server whose CA is in a PEM file
  xkey auth logout --server https://xkms.example.com:8443 --tls-ca ca-chain.crt`,
	RunE: runAuthLogout,
}

func init() {
	authCmd.AddCommand(authRefreshCmd)
	authCmd.AddCommand(authLogoutCmd)

	authRefreshCmd.Flags().String("server", "", "Server URL (required)")
	authRefreshCmd.Flags().String("tls-ca", "", "PEM bundle of CA certificates to trust, in addition to the xKey trust store")
	authLogoutCmd.Flags().String("server", "", "Server URL (required)")
	authLogoutCmd.Flags().String("tls-ca", "", "PEM bundle of CA certificates to trust, in addition to the xKey trust store")
}

// connectSession identifies the server that session's tokens are about to go
// to, and returns a login-plane client bound to that server's key. The server
// is verified the way the logins verify it: by the pin the registry recorded,
// or else, also when the registry has no entry for the server, by the xKey trust store, the system pool and tlsCAFile (--tls-ca,
// may be empty); a tlsCAFile given for a pinned server is checked as well. It
// must also be the server that issued the session: a different one gives an
// *AuthServerChangedError. A session stored without a server identity is refused
// with an *AuthServerUnknownError before any connection, also when the registry
// holds a pin: the pin can be younger than the session, so it does not tell who
// issued it. No token is sent here.
func connectSession(ctx context.Context, session *tokenstore.TokenEntry, entry *serverregistry.ServerEntry, serverURL, tlsCAFile string) (*xkms.LoginClient, loginServer, error) {
	if session.ServerID == "" {
		return nil, loginServer{}, &AuthServerUnknownError{URL: serverURL}
	}
	server, err := identifyLoginServer(ctx, authClientConfig{
		ServerURL: serverURL,
		SPKIPin:   entry.CAFingerprint,
		TLSCAFile: tlsCAFile,
	})
	if err != nil {
		return nil, loginServer{}, err
	}
	if session.ServerID != server.Ref.ID {
		return nil, loginServer{}, &AuthServerChangedError{URL: serverURL}
	}
	pin, err := serverIDPin(server.Ref.ID)
	if err != nil {
		return nil, loginServer{}, errors.Join(ErrAuthSessionClientCreationFailed, err)
	}
	client, err := newSessionLoginClient(entry.URL, pin)
	if err != nil {
		return nil, loginServer{}, err
	}
	return client, server, nil
}

// serverIDPin converts a server identity to the SPKI pin of the same key. Both
// are the SHA-256 hash of the leaf's SubjectPublicKeyInfo: the identity in
// base64url, the pin in hex.
func serverIDPin(id string) (string, error) {
	sum, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return "", errors.Join(errAuthServerIDFormat, err)
	}
	if len(sum) != sha256.Size {
		return "", errAuthServerIDFormat
	}
	return hex.EncodeToString(sum), nil
}

// newSessionLoginClient builds a session login-plane client that talks only to
// a server holding the key pin names. The pin is the client's one check
// (LoginClientConfig ignores RootCAs when SPKIPin is set), so connectSession
// verifies the server before it takes the pin from it.
func newSessionLoginClient(serverURL, pin string) (*xkms.LoginClient, error) {
	client, err := xkms.NewLoginClient(xkms.LoginClientConfig{
		BaseURL: serverURL,
		SPKIPin: pin,
		Timeout: defaultAuthTimeout,
	})
	if err != nil {
		return nil, errors.Join(ErrAuthSessionClientCreationFailed, err)
	}
	return client, nil
}

// sessionRefresher rotates a token pair; *xkms.LoginClient is the real one.
type sessionRefresher interface {
	Refresh(ctx context.Context, refreshToken string) (*xkms.TokenPair, error)
}

// sessionSaver stores a token pair; storeAuthTokenPair is the real one.
type sessionSaver func(ctx context.Context, logger *slog.Logger, server loginServer, source string, pair *xkms.TokenPair) error

// rotateSession exchanges session's refresh token for a new pair and stores
// it with save.
func rotateSession(ctx context.Context, logger *slog.Logger, client sessionRefresher, save sessionSaver, server loginServer, session *tokenstore.TokenEntry) error {
	pair, err := client.Refresh(ctx, session.RefreshToken)
	if err != nil {
		return errors.Join(ErrAuthRefreshFailed, err)
	}

	// The network deadline does not apply to the save: a slow answer must not
	// cost the new pair.
	if err := save(context.WithoutCancel(ctx), logger, server, session.Source, pair); err != nil {
		return errors.Join(ErrAuthRefreshSaveFailed, err)
	}
	return nil
}

// storeAuthTokenPair persists a session login-plane token pair (access +
// refresh) in the token store, alongside best-effort JWT metadata read from
// the access token. It is the token-pair counterpart to storeAuthToken,
// which only ever stores a single opaque token.
func storeAuthTokenPair(ctx context.Context, logger *slog.Logger, server loginServer, source string, pair *xkms.TokenPair) error {
	tokens, cleanup, err := openTokenStore(logger)
	if err != nil {
		return err
	}
	defer cleanup()

	entry := &tokenstore.TokenEntry{
		ServerURL:    server.URL,
		ServerID:     server.Ref.ID,
		ServerName:   server.Ref.Name,
		TokenType:    tokenstore.TypeBearer,
		Source:       source,
		Token:        pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		IssuedAt:     time.Now().UTC(),
	}
	applyJWTClaims(entry, pair.AccessToken)
	if pair.ExpiresIn > 0 {
		entry.ExpiresAt = time.Now().UTC().Add(time.Duration(pair.ExpiresIn) * time.Second)
	}

	if err := tokens.Save(ctx, entry); err != nil {
		return errors.Join(ErrAuthTokenSaveFailed, err)
	}
	return nil
}

// runAuthRefresh executes the auth refresh command.
func runAuthRefresh(cmd *cobra.Command, args []string) error {
	logger := slog.Default()

	serverURL, _ := cmd.Flags().GetString("server")
	if serverURL == "" {
		return ErrAuthServerRequired
	}
	if err := refuseUSBURL(cmd, serverURL); err != nil {
		return err
	}

	tokens, tokenCleanup, err := openTokenStore(logger)
	if err != nil {
		return err
	}
	defer tokenCleanup()

	ctx, cancel := context.WithTimeout(context.Background(), defaultAuthTimeout)
	defer cancel()

	entry, err := tokens.Load(ctx, serverURL)
	if err != nil {
		return errors.Join(ErrAuthTokenLoadFailed, err)
	}
	if !entry.HasRefreshToken() {
		return ErrAuthRefreshTokenMissing
	}

	registry, registryCleanup, err := openServerRegistry(logger)
	if err != nil {
		return refreshRegistryError(entry, serverURL, "", err)
	}
	defer registryCleanup()

	serverEntry, registeredURL, err := sessionServerEntry(ctx, registry, serverURL)
	if err != nil {
		return refreshRegistryError(entry, serverURL, registeredURL, err)
	}

	// Identify the server before the refresh: the refresh uses up the stored
	// token, so nothing that can fail on the network may come between the
	// server's answer and the store.
	client, server, err := connectSession(ctx, entry, serverEntry, serverURL, cmdFlagString(cmd, "tls-ca"))
	if err != nil {
		return err
	}

	if err := rotateSession(ctx, logger, client, storeAuthTokenPair, server, entry); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Session refreshed for %s.\n", serverURL)
	return nil
}

// runAuthLogout executes the auth logout command.
func runAuthLogout(cmd *cobra.Command, args []string) error {
	logger := slog.Default()
	out := cmd.OutOrStdout()

	serverURL, _ := cmd.Flags().GetString("server")
	if serverURL == "" {
		return ErrAuthServerRequired
	}
	if err := refuseUSBURL(cmd, serverURL); err != nil {
		return err
	}

	tokens, tokenCleanup, err := openTokenStore(logger)
	if err != nil {
		return err
	}
	defer tokenCleanup()

	ctx, cancel := context.WithTimeout(context.Background(), defaultAuthTimeout)
	defer cancel()

	entry, err := tokens.Load(ctx, serverURL)
	if err != nil {
		return errors.Join(ErrAuthTokenLoadFailed, err)
	}

	if entry.HasRefreshToken() {
		registry, registryCleanup, err := openServerRegistry(logger)
		if err != nil {
			return logoutRegistryError(entry, serverURL, "", err)
		}
		defer registryCleanup()

		serverEntry, registeredURL, err := sessionServerEntry(ctx, registry, serverURL)
		if err != nil {
			return logoutRegistryError(entry, serverURL, registeredURL, err)
		}

		client, _, err := connectSession(ctx, entry, serverEntry, serverURL, cmdFlagString(cmd, "tls-ca"))
		if err != nil {
			return errors.Join(ErrAuthLogoutFailed, withLogoutAdvice(err))
		}

		if err := client.Logout(ctx, entry.Token, entry.RefreshToken); err != nil {
			// The session is left intact locally: report the failure
			// rather than deleting a credential the server still honors.
			return errors.Join(ErrAuthLogoutFailed, err)
		}
	} else {
		logger.Debug("no refresh token stored; nothing to revoke server-side, removing local session only",
			slog.String("server", serverURL))
	}

	if err := tokens.Delete(ctx, serverURL); err != nil {
		return errors.Join(ErrAuthLogoutDeleteFailed, err)
	}

	_, _ = fmt.Fprintf(out, "Logged out of %s.\n", serverURL)
	return nil
}
