// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/pkg/browser"
	"github.com/spf13/cobra"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/jeremyhahn/go-xkms/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/urlsafety"

	"github.com/automate-the-things/go-xkey/pkg/oidc/refreshkey"
)

// Default OIDC configuration values.
const (
	defaultOIDCScopes          = "openid,profile,email"
	defaultOIDCTokenStorePath  = "~/.xkey/tokens"
	defaultOIDCCallbackTimeout = 5 * time.Minute
	defaultOIDCProviderTimeout = 30 * time.Second
	oidcCodeVerifierLength     = 43
	oidcStateLength            = 32
)

// OIDC command errors.
var (
	ErrOIDCMissingIssuer         = errors.New("oidc: --issuer is required")
	ErrOIDCMissingClientID       = errors.New("oidc: --client-id is required")
	ErrOIDCMissingProviderName   = errors.New("oidc: provider name is required")
	ErrOIDCDiscoveryFailed       = errors.New("oidc: discovery failed")
	ErrOIDCTokenExchangeFailed   = errors.New("oidc: token exchange failed")
	ErrOIDCTokenRefreshFailed    = errors.New("oidc: token refresh failed")
	ErrOIDCTokenValidationFailed = errors.New("oidc: token validation failed")
	ErrOIDCTokenStoreFailed      = errors.New("oidc: failed to store tokens")
	ErrOIDCTokenLoadFailed       = errors.New("oidc: failed to load tokens")
	ErrOIDCNoTokensFound         = errors.New("oidc: no tokens found")
	ErrOIDCCallbackTimeout       = errors.New("oidc: callback timeout")
	ErrOIDCCallbackFailed        = errors.New("oidc: callback failed")
	ErrOIDCStateMismatch         = errors.New("oidc: state mismatch")
	ErrOIDCProviderNotFound      = errors.New("oidc: provider not found")
	ErrOIDCProviderExists        = errors.New("oidc: provider already exists")
	ErrOIDCConfigLoadFailed      = errors.New("oidc: failed to load config")
	ErrOIDCConfigSaveFailed      = errors.New("oidc: failed to save config")
	ErrOIDCInvalidRefreshToken   = errors.New("oidc: invalid or missing refresh token")
	ErrOIDCExecFailed            = errors.New("oidc: exec command failed")
	ErrOIDCIncompleteEndpoints   = errors.New("oidc: incomplete manual endpoint configuration")
	ErrOIDCNoAuthCode            = errors.New("oidc: no authorization code received")
	ErrOIDCMissingProviderArg    = errors.New("oidc: specify provider name or use --all")
	ErrOIDCInvalidLaunchURL      = errors.New("oidc: authorization URL failed launch validation")
	ErrOIDCRefreshRefused        = errors.New("oidc: token endpoint refused the refresh request")

	// ErrOIDCBackgroundSecretNotSaved refuses a background login whose
	// client secret the detached worker has no saved provider to read from.
	ErrOIDCBackgroundSecretNotSaved = errors.New("oidc: background refresh cannot use a --client-secret that no saved provider holds")

	// ErrOIDCSessionChanged reports that the stored session is not, or no
	// longer, the one a refresh began with: another login replaced it, or it
	// is gone.
	ErrOIDCSessionChanged = errors.New("oidc: the stored session is not the one this refresh began with")

	// ErrOIDCProviderChanged stops a background worker whose saved provider
	// is not the registration its login selected.
	ErrOIDCProviderChanged = errors.New("oidc: the saved provider changed since the login that selected it")

	// ErrOIDCProviderMismatch refuses a refresh with a saved provider of
	// another issuer or client than the active session's.
	ErrOIDCProviderMismatch = errors.New("oidc: the provider does not match the active session")

	// ErrOIDCTokenRedirect refuses a token endpoint's redirect to another
	// origin, which would hand it the credentials in the request.
	ErrOIDCTokenRedirect = errors.New("oidc: token endpoint redirected the request to another origin")

	// ErrOIDCStoreNotConditional reports a token store that cannot replace a
	// session only while it is unchanged.
	ErrOIDCStoreNotConditional = errors.New("oidc: the token store cannot guard a refresh against a new login")
)

// oidcSaveClientSecretHint names the supported way to give a refresh the
// client secret, on the backend and in the token store cmd was run with.
func oidcSaveClientSecretHint(cmd *cobra.Command) string {
	add := "xkey oidc providers add --client-secret"
	var selection string
	if commandFlagIsTrue(cmd, "local") {
		selection += " --local"
	}
	if cmd.Flags().Changed("token-store") {
		selection += " --token-store " + shellArgument(commandFlagString(cmd, "token-store"))
	}
	if selection != "" {
		add += " SECRET" + selection
	}
	return "save the client with '" + add + "', then use --provider NAME" + selection
}

// commandFlagIsTrue reports whether cmd has the boolean flag name, set.
func commandFlagIsTrue(cmd *cobra.Command, name string) bool {
	value, err := commandFlagBool(cmd, name)
	return err == nil && value
}

// shellArgument quotes value for a command line the user may paste, when it
// holds anything a shell would not pass on as it is.
func shellArgument(value string) string {
	plain := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-~:@%+=,", r)
	}
	if value != "" && strings.IndexFunc(value, func(r rune) bool { return !plain(r) }) < 0 {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`").Replace(value) + `"`
}

// openLaunchURL validates url before handing it to the system browser
// opener (github.com/pkg/browser). It is the one place every "xkey oidc"
// subcommand launches a URL through, so authorization URLs -- built around
// an authorization_endpoint that comes from the identity provider, whether
// through discovery or a manually configured endpoint -- can never reach
// the OS launcher with a scheme capable of running code or reading local
// files (go-xkms#1275).
func openLaunchURL(rawURL string) error {
	validated, err := urlsafety.ValidateLaunchURL(rawURL)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCInvalidLaunchURL, Cause: err}
	}
	return launchBrowser(validated.String())
}

// launchBrowser is the system browser opener; tests replace it so a login
// flow never starts a real browser.
var launchBrowser = browser.OpenURL

// refreshLoopStop ends the foreground and background-worker refresh loops
// the way SIGINT or SIGTERM does. It is nil, so never ready, outside tests,
// which close it to stop a loop without signalling the test process.
var refreshLoopStop <-chan struct{}

// newRefreshTicker starts the ticks of a refresh loop and returns their
// channel and the function that stops them. Tests replace it to choose when
// each refresh happens.
var newRefreshTicker = func(interval time.Duration) (<-chan time.Time, func()) {
	ticker := time.NewTicker(interval)
	return ticker.C, ticker.Stop
}

// OIDCExecPayload is the JSON structure passed to exec scripts. The tokens
// are SecretBytes so they stay wipeable until the script has run; they encode
// as the same JSON strings the fields held before. The owner calls Wipe.
type OIDCExecPayload struct {
	Provider     string           `json:"provider"`
	Issuer       string           `json:"issuer"`
	ClientID     string           `json:"client_id"`
	AccessToken  xkms.SecretBytes `json:"access_token"`
	RefreshToken xkms.SecretBytes `json:"refresh_token,omitempty"`
	IDToken      xkms.SecretBytes `json:"id_token,omitempty"`
	ExpiresAt    string           `json:"expires_at"`
	ExpiresIn    int64            `json:"expires_in"`
	Scopes       []string         `json:"scopes"`
	Subject      string           `json:"subject,omitempty"`
	Email        string           `json:"email,omitempty"`
	Name         string           `json:"name,omitempty"`
}

// OIDCDiscoveryDocument represents the OIDC provider configuration.
type OIDCDiscoveryDocument struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JwksURI               string   `json:"jwks_uri"`
	ScopesSupported       []string `json:"scopes_supported"`
}

// OIDCTokenResponse represents the token endpoint response. The tokens are
// SecretBytes, decoded straight from the response without becoming Go strings;
// the owner calls Wipe.
type OIDCTokenResponse struct {
	AccessToken  xkms.SecretBytes `json:"access_token"`
	TokenType    string           `json:"token_type"`
	ExpiresIn    int64            `json:"expires_in"`
	RefreshToken xkms.SecretBytes `json:"refresh_token,omitempty"`
	IDToken      xkms.SecretBytes `json:"id_token,omitempty"`
	Scope        string           `json:"scope,omitempty"`
}

// Wipe zeroes every token the response carries. Safe on a nil receiver.
func (r *OIDCTokenResponse) Wipe() {
	if r == nil {
		return
	}
	r.AccessToken.Wipe()
	r.RefreshToken.Wipe()
	r.IDToken.Wipe()
}

// OIDCStoredToken represents a token stored in the token store. See
// oidc_token_store.go for its definition: AccessToken, RefreshToken, and
// IDToken live in mlocked protected memory (go-xkms#4) rather than as plain
// Go string fields, reached through the AccessToken()/RefreshToken()/
// IDToken() accessors and the SetAccessToken/SetRefreshToken/SetIDToken
// setters.

// OIDCIDTokenClaims represents standard OIDC ID token claims.
type OIDCIDTokenClaims struct {
	jwt.Claims
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	Name          string `json:"name,omitempty"`
	Picture       string `json:"picture,omitempty"`
	Nonce         string `json:"nonce,omitempty"`
}

// OIDCProviderType represents the type of OIDC provider.
type OIDCProviderType string

const (
	// OIDCProviderTypeStandard is a standard OIDC provider with discovery.
	OIDCProviderTypeStandard OIDCProviderType = "oidc"
	// OIDCProviderTypeAWS is an AWS signin provider using DPoP.
	OIDCProviderTypeAWS OIDCProviderType = "aws"
)

// OIDCProvider represents a configured OIDC provider.
type OIDCProvider struct {
	Name         string           `json:"name"`
	Type         OIDCProviderType `json:"type,omitempty"` // "oidc" (default) or "aws"
	Issuer       string           `json:"issuer,omitempty"`
	ClientID     string           `json:"client_id,omitempty"`
	ClientSecret string           `json:"client_secret,omitempty"`
	RedirectURL  string           `json:"redirect_url,omitempty"`
	Scopes       []string         `json:"scopes,omitempty"`
	Exec         string           `json:"exec,omitempty"`
	AutoRefresh  int              `json:"auto_refresh,omitempty"`
	Background   bool             `json:"background,omitempty"`
	LogFile      string           `json:"log_file,omitempty"`

	// Manual endpoints. Set together (authorization, token, and jwks are
	// all required; userinfo is optional) to skip discovery entirely, for
	// providers that publish no .well-known/openid-configuration document.
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	JwksURI               string `json:"jwks_uri,omitempty"`
	UserinfoEndpoint      string `json:"userinfo_endpoint,omitempty"`

	// TokenEncoding selects how the token endpoint request body is
	// encoded: "form" (default, RFC 6749) or "json". Empty means form.
	TokenEncoding oidc.TokenEncoding `json:"token_encoding,omitempty"`

	// AWS-specific fields
	AWSRegion          string `json:"aws_region,omitempty"`
	AWSProfile         string `json:"aws_profile,omitempty"`
	AWSCredentialsFile string `json:"aws_credentials_file,omitempty"`
	AWSOutput          string `json:"aws_output,omitempty"`
	AWSCrossDevice     bool   `json:"aws_cross_device,omitempty"`
	AWSSessionStore    string `json:"aws_session_store,omitempty"`
	AWSDPoPKey         string `json:"aws_dpop_key,omitempty"`
}

// registration identifies the client p stands for: its name, issuer, client
// ID and saved token endpoint. It holds no secret, so it can go in a command
// line.
func (p *OIDCProvider) registration() string {
	digest := sha256.New()
	for _, field := range []string{p.Name, p.Issuer, p.ClientID, p.TokenEndpoint} {
		_, _ = fmt.Fprintf(digest, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// OIDCBackgroundProcess represents a running background refresh process.
type OIDCBackgroundProcess struct {
	Provider  string             `json:"provider"`
	PID       int                `json:"pid"`
	StartedAt time.Time          `json:"started_at"`
	LogFile   string             `json:"log_file"`
	Status    *OIDCRefreshStatus `json:"status,omitempty"`
}

// OIDCRefreshStatus represents the status of a background refresh process.
type OIDCRefreshStatus struct {
	LastRefresh  time.Time `json:"last_refresh"`
	NextRefresh  time.Time `json:"next_refresh"`
	RefreshCount int       `json:"refresh_count"`
	LastStatus   string    `json:"last_status"` // "success" or "error"
	LastError    string    `json:"last_error,omitempty"`
	IntervalSecs int       `json:"interval_secs"`
}

// OIDCConfig represents the OIDC configuration file structure.
type OIDCConfig struct {
	Providers []OIDCProvider `json:"providers"`
}

// OIDCCmd represents the OIDC parent command.
var OIDCCmd = &cobra.Command{
	Use:   "oidc",
	Short: "OpenID Connect authentication",
	Long: `OpenID Connect (OIDC) authentication commands.

Perform browser-based authentication using any OIDC-compliant provider
such as Google, Microsoft, Okta, Auth0, Keycloak, or custom identity providers.

Features:
  - PKCE (Proof Key for Code Exchange) for secure public clients
  - Automatic token refresh
  - Secure token storage
  - Multiple provider support

Examples:
  # Login with Google
  xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID

  # Display current token info
  xkey oidc token

  # Refresh access token
  xkey oidc refresh

  # Logout (clear tokens)
  xkey oidc logout

  # Manage providers
  xkey oidc providers list
  xkey oidc providers add --name google --issuer https://accounts.google.com --client-id YOUR_ID
  xkey oidc providers remove google`,
}

// oidcProvidersCmd represents the providers parent command.
var oidcProvidersCmd = &cobra.Command{
	Use:   "providers",
	Short: "Manage OIDC providers",
	Long: `Manage configured OIDC identity providers.

Add, list, and remove OIDC provider configurations for use with the login command.

Examples:
  xkey oidc providers list
  xkey oidc providers add --name google --issuer https://accounts.google.com --client-id YOUR_ID
  xkey oidc providers remove google`,
}

// oidcLoginCmd performs browser-based OIDC login.
var oidcLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Interactive browser-based login",
	Long: `Perform interactive browser-based OIDC login.

This command initiates the OAuth2 authorization code flow with PKCE:
1. Generates a PKCE code verifier and state parameter
2. Opens your browser to the authorization URL
3. Starts a local server to receive the callback
4. Exchanges the authorization code for tokens
5. Validates the ID token
6. Stores tokens securely
7. Optionally executes a custom script with the tokens

Use --provider to load configuration from a saved provider (simplifies repeated logins).
Use --no-browser to print the authorization URL instead of opening a browser.
Use --exec to run a custom script after login for automation (e.g., AWS credential exchange).

The --exec script receives a JSON payload via stdin and environment variables:
  - OIDC_ACCESS_TOKEN, OIDC_ID_TOKEN, OIDC_REFRESH_TOKEN
  - OIDC_ISSUER, OIDC_SUBJECT, OIDC_EMAIL, OIDC_NAME
  - OIDC_EXPIRES_AT, OIDC_EXPIRES_IN, OIDC_SCOPES

Examples:
  # Login using saved provider (simplest)
  xkey oidc login --provider okta

  # Login using saved provider with auto-refresh
  xkey oidc login --provider okta-aws --auto-refresh 2700

  # Login with explicit flags
  xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID

  # Login without opening browser
  xkey oidc login --issuer https://accounts.google.com --client-id YOUR_ID --no-browser

  # Login with custom scopes
  xkey oidc login --issuer https://example.com --client-id ID --scopes "openid,profile,email,groups"

  # Login and execute custom script (e.g., for AWS credential exchange)
  xkey oidc login --issuer https://dev-123.okta.com --client-id ID --exec ./aws-oidc-exchange.sh

  # AWS login with auto-refresh (keeps AWS credentials fresh)
  xkey oidc login --issuer https://okta.com --client-id ID --exec ./aws-oidc-login.sh --auto-refresh 2700`,
	RunE: runOIDCLogin,
}

// oidcTokenCmd displays current token information.
var oidcTokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Display current token info",
	Long: `Display information about the current OIDC token.

Shows:
  - Provider issuer URL
  - User subject and email
  - Token expiration time
  - Granted scopes
  - Truncated token values

Examples:
  xkey oidc token
  xkey oidc token --show-full   # Show full token values`,
	RunE: runOIDCToken,
}

// oidcRefreshCmd refreshes the access token.
var oidcRefreshCmd = &cobra.Command{
	Use:   "refresh",
	Short: "Refresh access token",
	Long: `Refresh the current access token using the stored refresh token.

This command uses the refresh token to obtain a new access token
without requiring interactive login.

Examples:
  xkey oidc refresh`,
	RunE: runOIDCRefresh,
}

// oidcLogoutCmd clears stored tokens.
var oidcLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Clear stored tokens",
	Long: `Clear stored OIDC tokens.

This removes the locally stored tokens. Note that this does not
revoke the tokens at the provider - they may still be valid until
they expire.

Examples:
  xkey oidc logout
  xkey oidc logout --all   # Clear all stored tokens`,
	RunE: runOIDCLogout,
}

// oidcStatusCmd shows running background refresh processes.
var oidcStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show running background refresh processes",
	Long: `Show all running OIDC background refresh processes.

Displays the provider name, process ID, start time, and log file
for each running background refresh.

Examples:
  xkey oidc status`,
	RunE: runOIDCStatus,
}

// oidcStopCmd stops a background refresh process.
var oidcStopCmd = &cobra.Command{
	Use:   "stop [provider]",
	Short: "Stop a background refresh process",
	Long: `Stop a running OIDC background refresh process.

Stops the background refresh for the specified provider by sending
SIGTERM to the process.

Examples:
  xkey oidc stop okta
  xkey oidc stop --all   # Stop all background refreshes`,
	RunE: runOIDCStop,
}

// oidcProvidersListCmd lists configured providers.
var oidcProvidersListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List configured providers",
	Long: `List all configured OIDC providers.

Examples:
  xkey oidc providers list`,
	RunE: runOIDCProvidersList,
}

// oidcProvidersAddCmd adds a new provider.
var oidcProvidersAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a provider",
	Long: `Add a new OIDC provider configuration.

The provider configuration is stored locally and can be used
with 'xkey oidc login --provider NAME' for simplified authentication.

Supports two provider types:
  - Standard OIDC (--type oidc): Any OpenID Connect provider with discovery
  - AWS Console (--type aws): AWS native signin with DPoP authentication

You can also store --exec, --auto-refresh, --background, and --log-file
settings so they're automatically applied when using the provider.

Examples:
  # Basic OIDC provider
  xkey oidc providers add --name google --issuer https://accounts.google.com --client-id YOUR_ID

  # OIDC provider with client secret
  xkey oidc providers add --name okta --issuer https://dev-123.okta.com --client-id ID --client-secret SECRET

  # AWS provider with auto-refresh in background
  xkey oidc providers add --name aws-prod \
    --type aws \
    --region us-east-1 \
    --profile production \
    --auto-refresh 840 \
    --background \
    --log-file ~/.xkey/logs/aws-prod.log

  # Then login simply with:
  xkey oidc login --provider aws-prod`,
	RunE: runOIDCProvidersAdd,
}

// oidcProvidersRemoveCmd removes a provider.
var oidcProvidersRemoveCmd = &cobra.Command{
	Use:     "remove [name]",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove a provider",
	Long: `Remove an OIDC provider configuration.

Examples:
  xkey oidc providers remove google`,
	Args: cobra.ExactArgs(1),
	RunE: runOIDCProvidersRemove,
}

// runOIDCLogin executes the OIDC login command.
func runOIDCLogin(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	// Check if running as background worker (internal use)
	backgroundWorker, _ := cmd.Flags().GetBool("background-worker")
	if backgroundWorker {
		return runBackgroundWorker(cmd, args)
	}
	if handled, err := runOnOIDCServer(cmd, func() error { return runOIDCServerLogin(cmd) }); handled {
		return err
	}

	providerName, _ := cmd.Flags().GetString("provider")
	issuer, _ := cmd.Flags().GetString("issuer")
	clientID, _ := cmd.Flags().GetString("client-id")
	clientSecret, _ := cmd.Flags().GetString("client-secret")
	redirectURL, _ := cmd.Flags().GetString("redirect-url")
	scopesStr, _ := cmd.Flags().GetString("scopes")
	tokenStore, _ := cmd.Flags().GetString("token-store")
	noBrowser, _ := cmd.Flags().GetBool("no-browser")
	execCmd, _ := cmd.Flags().GetString("exec")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	background, _ := cmd.Flags().GetBool("background")
	logFile, _ := cmd.Flags().GetString("log-file")
	manual, _ := getManualOIDCEndpointFlags(cmd)
	tokenEncodingStr, _ := cmd.Flags().GetString("token-encoding")
	tokenEncoding := oidc.TokenEncoding(tokenEncodingStr)

	// If --provider is specified, load configuration from saved provider
	var savedProvider, savedClientSecret, savedRegistration string
	if providerName != "" {
		configPath := getConfigPath(tokenStore)
		config, err := loadOIDCConfig(configPath)
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCConfigLoadFailed, Cause: err}
		}

		var provider *OIDCProvider
		for i := range config.Providers {
			if config.Providers[i].Name == providerName {
				provider = &config.Providers[i]
				break
			}
		}
		if provider == nil {
			return &DetailError{Err: ErrOIDCProviderNotFound, Detail: fmt.Sprintf(": %s", providerName)}
		}

		// Check if this is an AWS provider - delegate to AWS login flow
		if provider.Type == OIDCProviderTypeAWS {
			return runAWSProviderLogin(cmd, provider)
		}

		// Use provider values as defaults (CLI flags override)
		if issuer == "" {
			issuer = provider.Issuer
		}
		if clientID == "" {
			clientID = provider.ClientID
		}
		if !cmd.Flags().Changed("redirect-url") {
			redirectURL = provider.RedirectURL
		}
		if !cmd.Flags().Changed("scopes") {
			scopesStr = strings.Join(provider.Scopes, ",")
		}
		if execCmd == "" && provider.Exec != "" {
			execCmd = provider.Exec
		}
		if autoRefresh == 0 && provider.AutoRefresh > 0 {
			autoRefresh = provider.AutoRefresh
		}
		if !background && provider.Background {
			background = provider.Background
		}
		if logFile == "" && provider.LogFile != "" {
			logFile = provider.LogFile
		}
		if manual.empty() {
			manual = manualOIDCEndpoints{
				AuthorizationEndpoint: provider.AuthorizationEndpoint,
				TokenEndpoint:         provider.TokenEndpoint,
				JwksURI:               provider.JwksURI,
				UserinfoEndpoint:      provider.UserinfoEndpoint,
			}
		}
		if tokenEncoding == "" {
			tokenEncoding = provider.TokenEncoding
		}

		// The saved secret belongs to the saved registration. A login whose
		// flags name another issuer, client or token endpoint does not use
		// it, and its worker does not follow the saved provider.
		effective := *provider
		effective.Issuer = issuer
		effective.ClientID = clientID
		effective.TokenEndpoint = manual.TokenEndpoint
		if effective.registration() == provider.registration() {
			savedProvider = providerName
			savedClientSecret = provider.ClientSecret
			savedRegistration = provider.registration()
			if clientSecret == "" {
				clientSecret = savedClientSecret
			}
		} else if provider.ClientSecret != "" && clientSecret == "" {
			_, _ = fmt.Fprintf(out, "Note: the client secret saved for '%s' is not used: the flags name another issuer, client ID or token endpoint.\n", providerName)
		}
	}

	if err := tokenEncoding.Validate(); err != nil {
		return err
	}

	// The callback listener is configuration: oidc.callback_host and
	// oidc.callback_port, overridden by --callback-host and --callback-port.
	callback, err := resolveOIDCCallback(cmd)
	if err != nil {
		return err
	}
	if redirectURL == "" {
		redirectURL = callback.RedirectURL()
	}

	if issuer == "" {
		return ErrOIDCMissingIssuer
	}
	if clientID == "" {
		return ErrOIDCMissingClientID
	}

	// The background worker reads the client secret from the saved provider,
	// so a secret held nowhere else would fail its every refresh.
	if background && autoRefresh > 0 && clientSecret != savedClientSecret {
		return &DetailError{Err: ErrOIDCBackgroundSecretNotSaved, Detail: "; " + oidcSaveClientSecretHint(cmd)}
	}

	scopes := strings.Split(scopesStr, ",")
	for i := range scopes {
		scopes[i] = strings.TrimSpace(scopes[i])
	}

	// Resolve provider endpoints: manual endpoints skip discovery entirely,
	// otherwise fetch the issuer's .well-known discovery document.
	discovery, err := resolveOIDCEndpoints(issuer, manual)
	if err != nil {
		if errors.Is(err, ErrOIDCIncompleteEndpoints) {
			return err
		}
		return &SentinelCauseError{Sentinel: ErrOIDCDiscoveryFailed, Cause: err}
	}

	// Generate PKCE code verifier and challenge
	codeVerifier, err := generateCodeVerifier()
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("failed to generate code verifier: %v", err)}
	}
	codeChallenge := generateCodeChallenge(codeVerifier)

	// Generate state parameter
	state, err := generateState()
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("failed to generate state: %v", err)}
	}

	// Build authorization URL
	authURL := buildAuthorizationURL(discovery.AuthorizationEndpoint, clientID, redirectURL, scopes, state, codeChallenge)

	// The listener serves the redirect URL's port on the configured callback
	// host (both loopback families for localhost), never on every interface
	// unless the operator configured an empty host.
	listener, err := callback.ListenAddrs(redirectURL)
	if err != nil {
		return err
	}

	// Create context with timeout for callback
	ctx, cancel := context.WithTimeout(context.Background(), defaultOIDCCallbackTimeout)
	defer cancel()

	// Channel to receive authorization code
	codeChan := make(chan string, 1)
	errChan := make(chan error, 1)
	receivedState := new(atomic.Value)

	// Start callback server
	mux := http.NewServeMux()
	// The handler answers on exactly the redirect URL's path, so a provider
	// registered with any path reaches it and nothing else does.
	mux.Handle("/", oidc.ExactPathHandler(listener.Path, func(w http.ResponseWriter, r *http.Request) {
		handleOIDCCallback(w, r, codeChan, errChan, receivedState)
	}))

	listeners, err := oidc.BindCallback(ctx, nil, listener.Addrs)
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("failed to start callback server: %v", err)}
	}

	server := &http.Server{Handler: mux}
	oidc.ServeCallback(server, listeners, errChan)
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		// The login outcome below is already decided by the time this
		// runs, so a shutdown failure changes nothing about it -- but it
		// is logged, since it means the callback listener outlived its
		// 5-second grace period instead of releasing its port.
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Debug("oidc: callback server shutdown failed", "error", err)
		}
	}()

	// Open browser or print URL
	if noBrowser {
		_, _ = fmt.Fprintln(out, "Open the following URL in your browser:")
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, authURL)
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, "Waiting for authorization callback...")
	} else {
		_, _ = fmt.Fprintln(out, "Opening browser for authentication...")
		if err := openLaunchURL(authURL); err != nil {
			_, _ = fmt.Fprintf(out, "Failed to open browser: %v\n", err)
			_, _ = fmt.Fprintln(out, "Please open the following URL manually:")
			_, _ = fmt.Fprintln(out)
			_, _ = fmt.Fprintln(out, authURL)
		}
		_, _ = fmt.Fprintln(out, "Waiting for authorization callback...")
	}

	// Wait for callback
	var code string
	select {
	case code = <-codeChan:
		// Success
	case err := <-errChan:
		return &SentinelCauseError{Sentinel: ErrOIDCCallbackFailed, Cause: err}
	case <-ctx.Done():
		return ErrOIDCCallbackTimeout
	}

	// Verify state
	if receivedState.Load() != state {
		return ErrOIDCStateMismatch
	}

	// Exchange code for tokens
	tokens, err := exchangeCodeForTokens(discovery.TokenEndpoint, clientID, clientSecret, code, redirectURL, codeVerifier, tokenEncoding)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenExchangeFailed, Cause: err}
	}
	defer tokens.Wipe()

	// Parse and validate ID token
	claims, err := parseIDToken(tokens.IDToken)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenValidationFailed, Cause: err}
	}

	// Store tokens. AccessToken/RefreshToken/IDToken move into mlocked
	// protected memory here (go-xkms#4); storedToken.Destroy wipes them once
	// this command has no further use for them.
	storedToken, err := newOIDCStoredToken(issuer, issuer, clientID, tokens,
		time.Now().Add(time.Duration(tokens.ExpiresIn)*time.Second), scopes)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
	}
	defer storedToken.Destroy()

	tokenCLIStore, err := openOIDCTokenStore(cmd, tokenStore)
	if err != nil {
		return err
	}

	session, err := saveOIDCLogin(tokenCLIStore, storedToken)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
	}

	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, "Login successful!")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "  Provider: %s\n", issuer)
	writeOIDCIdentity(out, claims, "  %-10s%s\n")
	_, _ = fmt.Fprintf(out, "  Expires:  %s\n", storedToken.ExpiresAt.Format(time.RFC3339))

	// Execute custom script if specified
	if execCmd != "" {
		payload := OIDCExecPayload{
			Provider:     issuer,
			Issuer:       issuer,
			ClientID:     clientID,
			AccessToken:  tokens.AccessToken,
			RefreshToken: tokens.RefreshToken,
			IDToken:      tokens.IDToken,
			ExpiresAt:    storedToken.ExpiresAt.Format(time.RFC3339),
			ExpiresIn:    tokens.ExpiresIn,
			Scopes:       scopes,
			Subject:      claims.Subject,
			Email:        claims.Email,
			Name:         claims.Name,
		}

		if err := executeOIDCScript(out, execCmd, payload); err != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: err}
		}
	}

	// Start auto-refresh loop if specified
	if autoRefresh > 0 {
		if len(tokens.RefreshToken) == 0 {
			_, _ = fmt.Fprintln(out, "\nWarning: No refresh token received. Auto-refresh will not work.")
			_, _ = fmt.Fprintln(out, "Tip: Request the 'offline_access' scope to get a refresh token.")
			return nil
		}

		// Determine log file path
		if logFile == "" {
			logFile = getDefaultLogFile(tokenStore, providerName)
		} else {
			logFile = expandPath(logFile)
		}

		if background {
			// Start background process
			worker := oidcBackgroundRefresh{
				name:          providerName,
				savedProvider: savedProvider,
				registration:  savedRegistration,
				session:       session,
				store:         tokenCLIStore,
				tokenEndpoint: discovery.TokenEndpoint,
				tokenStore:    tokenStore,
				tokenStoreSet: cmd.Flags().Changed("token-store"),
				execCmd:       execCmd,
				logFile:       logFile,
				autoRefresh:   autoRefresh,
				encoding:      tokenEncoding,
			}
			if worker.name == "" {
				worker.name = "default"
			}
			worker.barrierPasswordFile, _ = cmd.Flags().GetString("barrier-password-file")
			return startBackgroundRefresh(out, worker)
		}

		_, _ = fmt.Fprintf(out, "\nAuto-refresh enabled: refreshing every %d seconds\n", autoRefresh)
		_, _ = fmt.Fprintln(out, "Press Ctrl+C to stop...")
		_, _ = fmt.Fprintln(out)

		// tokenCLIStore is opened once, here, and reused for every refresh
		// tick below -- not reopened (and, for a barrier-backed store, not
		// re-unsealed) on every interval.
		if cmd.Flags().Changed("token-store") {
			// The user may give the path of the default store.
			tokenStore = expandPath(tokenStore)
		}
		return runAutoRefresh(discovery.TokenEndpoint, clientID, clientSecret, &session, tokenCLIStore, tokenStore, execCmd, providerName, time.Duration(autoRefresh)*time.Second, nil, tokenEncoding, refreshLoopStop)
	}

	return nil
}

// writeOIDCIdentity prints the ID token's subject, email and name, each
// that is set, one line per claim in layout (a format taking the label and
// the value). The provider signs the claims but chooses their content, so
// each value is sanitised before it reaches the terminal.
func writeOIDCIdentity(out io.Writer, claims *OIDCIDTokenClaims, layout string) {
	for _, claim := range []struct{ label, value string }{
		{"Subject:", claims.Subject},
		{"Email:", claims.Email},
		{"Name:", claims.Name},
	} {
		if claim.value != "" {
			_, _ = fmt.Fprintf(out, layout, claim.label, oidc.SanitizeProviderText(claim.value))
		}
	}
}

// runOIDCToken displays current token information.
func runOIDCToken(cmd *cobra.Command, args []string) error {
	if handled, err := runOnOIDCServer(cmd, func() error { return runOIDCServerToken(cmd) }); handled {
		return err
	}
	out := cmd.OutOrStdout()
	tokenStore, _ := cmd.Flags().GetString("token-store")
	showFull, _ := cmd.Flags().GetBool("show-full")

	token, err := loadToken(cmd, tokenStore)
	if err != nil {
		if errors.Is(err, ErrOIDCNoTokensFound) {
			_, _ = fmt.Fprintln(out, "No OIDC tokens found. Run 'xkey oidc login' to authenticate.")
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrOIDCTokenLoadFailed, Cause: err}
	}
	defer token.Destroy()

	// Parse ID token for claims
	idToken := token.IDToken()
	defer secure.Wipe(idToken)
	claims, err := parseIDToken(idToken)
	if err != nil {
		// If we can't parse the ID token, still show what we have
		claims = &OIDCIDTokenClaims{}
	}

	_, _ = fmt.Fprintln(out, "OIDC Token Information")
	_, _ = fmt.Fprintln(out, "======================")
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "Provider:      %s\n", token.Issuer)
	writeOIDCIdentity(out, claims, "%-15s%s\n")

	// Format expiration
	now := time.Now()
	if token.ExpiresAt.After(now) {
		remaining := token.ExpiresAt.Sub(now)
		_, _ = fmt.Fprintf(out, "Expires:       %s (in %s)\n", token.ExpiresAt.Format("2006-01-02 15:04:05 UTC"), formatDuration(remaining))
	} else {
		_, _ = fmt.Fprintf(out, "Expires:       %s (EXPIRED)\n", token.ExpiresAt.Format("2006-01-02 15:04:05 UTC"))
	}

	if len(token.Scopes) > 0 {
		_, _ = fmt.Fprintf(out, "Scopes:        %s\n", strings.Join(token.Scopes, " "))
	}
	writeOIDCRefreshKey(out, token)

	_, _ = fmt.Fprintln(out)
	accessToken := token.AccessToken()
	defer secure.Wipe(accessToken)
	if showFull {
		_, _ = fmt.Fprintf(out, "Access Token:  %s\n", accessToken)
		if len(idToken) > 0 {
			_, _ = fmt.Fprintf(out, "ID Token:      %s\n", idToken)
		}
		if token.HasRefreshToken() {
			refreshToken := token.RefreshToken()
			defer secure.Wipe(refreshToken)
			_, _ = fmt.Fprintf(out, "Refresh Token: %s\n", refreshToken)
		}
	} else {
		_, _ = fmt.Fprintf(out, "Access Token:  %s\n", truncateToken(accessToken))
		if len(idToken) > 0 {
			_, _ = fmt.Fprintf(out, "ID Token:      %s\n", truncateToken(idToken))
		}
	}

	return nil
}

// writeOIDCRefreshKey names the phone that holds the key of a sealed refresh
// token. It writes nothing for a session whose token is in the store.
func writeOIDCRefreshKey(out io.Writer, token *OIDCStoredToken) {
	if token.RefreshKey == refreshkey.KindPhone {
		_, _ = fmt.Fprintf(out, "Refresh Key:   phone %s\n", token.RefreshSeal.Device)
	}
}

// runOIDCRefresh refreshes the access token.
func runOIDCRefresh(cmd *cobra.Command, args []string) error {
	if handled, err := runOnOIDCServer(cmd, func() error { return runOIDCServerRefresh(cmd) }); handled {
		return err
	}
	out := cmd.OutOrStdout()
	tokenStore, _ := cmd.Flags().GetString("token-store")
	providerName, _ := cmd.Flags().GetString("provider")

	tokenCLIStore, err := openOIDCTokenStore(cmd, tokenStore)
	if err != nil {
		return err
	}

	record, err := loadOIDCSession(tokenCLIStore)
	if err != nil {
		if errors.Is(err, ErrOIDCNoTokensFound) {
			_, _ = fmt.Fprintln(out, "No OIDC tokens found. Run 'xkey oidc login' to authenticate.")
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrOIDCTokenLoadFailed, Cause: err}
	}
	defer record.destroy()
	token := record.token

	if err := token.refreshKeyUnavailable(); err != nil {
		return err
	}
	if !token.HasRefreshToken() {
		return ErrOIDCInvalidRefreshToken
	}

	// A named provider carries its manual endpoints (if any) and its token
	// encoding; without one, refresh falls back to discovering the issuer's
	// endpoints and posting the request as a form, exactly as before.
	var tokenEndpoint, clientSecret string
	tokenEncoding := oidc.TokenEncodingForm
	if providerName != "" {
		provider, loadErr := loadProvider(tokenStore, providerName)
		if loadErr != nil {
			return &DetailError{Err: ErrOIDCProviderNotFound, Detail: fmt.Sprintf(": %s", providerName)}
		}
		// The request carries the stored session's refresh token, so it goes
		// only to the endpoints of the issuer and client that own it.
		if provider.Issuer != token.Issuer || provider.ClientID != token.ClientID {
			return &DetailError{Err: ErrOIDCProviderMismatch, Detail: fmt.Sprintf(
				": %s is client %q of %q, the session is client %q of %q",
				providerName, provider.ClientID, provider.Issuer, token.ClientID, token.Issuer)}
		}
		tokenEncoding = provider.TokenEncoding
		clientSecret = provider.ClientSecret
		manual := manualOIDCEndpoints{
			AuthorizationEndpoint: provider.AuthorizationEndpoint,
			TokenEndpoint:         provider.TokenEndpoint,
			JwksURI:               provider.JwksURI,
			UserinfoEndpoint:      provider.UserinfoEndpoint,
		}
		discovery, resolveErr := resolveOIDCEndpoints(token.Issuer, manual)
		if resolveErr != nil {
			if errors.Is(resolveErr, ErrOIDCIncompleteEndpoints) {
				return resolveErr
			}
			return &SentinelCauseError{Sentinel: ErrOIDCDiscoveryFailed, Cause: resolveErr}
		}
		tokenEndpoint = discovery.TokenEndpoint
	} else {
		discovery, discoverErr := discoverOIDCProvider(token.Issuer)
		if discoverErr != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCDiscoveryFailed, Cause: discoverErr}
		}
		tokenEndpoint = discovery.TokenEndpoint
	}

	// Refresh tokens
	refreshToken := token.RefreshToken()
	defer secure.Wipe(refreshToken)
	newTokens, err := refreshTokens(tokenEndpoint, token.ClientID, clientSecret, refreshToken, tokenEncoding)
	if err != nil {
		var refused *oidcTokenEndpointError
		if providerName == "" && errors.As(err, &refused) && refused.refused() {
			return &DetailError{
				Err: &SentinelCauseError{
					Sentinel: ErrOIDCTokenRefreshFailed,
					Cause:    &SentinelCauseError{Sentinel: ErrOIDCRefreshRefused, Cause: err},
				},
				Detail: "; if the client has a secret, " + oidcSaveClientSecretHint(cmd),
			}
		}
		return &SentinelCauseError{Sentinel: ErrOIDCTokenRefreshFailed, Cause: err}
	}
	defer newTokens.Wipe()

	// Update stored token
	if err := token.SetAccessToken(newTokens.AccessToken); err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
	}
	if len(newTokens.RefreshToken) > 0 {
		if err := token.SetRefreshToken(newTokens.RefreshToken); err != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
		}
	}
	if len(newTokens.IDToken) > 0 {
		if err := token.SetIDToken(newTokens.IDToken); err != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
		}
	}
	token.ExpiresAt = time.Now().Add(time.Duration(newTokens.ExpiresIn) * time.Second)

	if err := record.replace(tokenCLIStore); err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
	}

	_, _ = fmt.Fprintln(out, "Token refreshed successfully!")
	_, _ = fmt.Fprintf(out, "  New expiration: %s\n", token.ExpiresAt.Format(time.RFC3339))

	return nil
}

// runOIDCLogout clears stored tokens. The CLI keeps exactly one active
// session (openOIDCTokenStore), so --all and the default form are
// equivalent: both remove that one stored entry. --all is kept only for
// CLI-surface compatibility with earlier releases' flag set.
func runOIDCLogout(cmd *cobra.Command, args []string) error {
	if handled, err := runOnOIDCServer(cmd, func() error { return ErrOIDCServerLogout }); handled {
		return err
	}
	out := cmd.OutOrStdout()
	tokenStore, _ := cmd.Flags().GetString("token-store")
	all, _ := cmd.Flags().GetBool("all")

	tokenCLIStore, err := openOIDCTokenStore(cmd, tokenStore)
	if err != nil {
		return err
	}

	existed, err := tokenCLIStore.Clear()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreFailed, Cause: err}
	}

	if !existed {
		_, _ = fmt.Fprintln(out, "No tokens to clear.")
		return nil
	}

	if all {
		_, _ = fmt.Fprintln(out, "All tokens cleared.")
		return nil
	}
	_, _ = fmt.Fprintln(out, "Tokens cleared.")
	return nil
}

// runOIDCProvidersList lists configured providers.
func runOIDCProvidersList(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	// With an xkmsd configured, the server's credentials are listed first,
	// then this host's local providers: xkey sees both backends.
	if handled, err := runOnOIDCServer(cmd, func() error { return printServerOIDCCredentials(cmd) }); handled {
		if err != nil {
			return err
		}
		writeLine(out, "Local OIDC providers:")
	}
	tokenStore, _ := cmd.Flags().GetString("token-store")
	configPath := getConfigPath(tokenStore)

	config, err := loadOIDCConfig(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintln(out, "No OIDC providers configured.")
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrOIDCConfigLoadFailed, Cause: err}
	}

	if len(config.Providers) == 0 {
		_, _ = fmt.Fprintln(out, "No OIDC providers configured.")
		return nil
	}

	_, _ = fmt.Fprintf(out, "OIDC Providers (%d):\n\n", len(config.Providers))

	for _, provider := range config.Providers {
		_, _ = fmt.Fprintf(out, "  Name:         %s\n", provider.Name)

		// Display type
		pType := provider.Type
		if pType == "" {
			pType = OIDCProviderTypeStandard
		}
		_, _ = fmt.Fprintf(out, "  Type:         %s\n", pType)

		if pType == OIDCProviderTypeAWS {
			// AWS-specific display
			_, _ = fmt.Fprintf(out, "  Region:       %s\n", provider.AWSRegion)
			if provider.AWSProfile != "" {
				_, _ = fmt.Fprintf(out, "  Profile:      %s\n", provider.AWSProfile)
			}
			if provider.AWSCredentialsFile != "" {
				_, _ = fmt.Fprintf(out, "  Credentials:  %s\n", provider.AWSCredentialsFile)
			}
			if provider.AWSOutput != "" {
				_, _ = fmt.Fprintf(out, "  Output:       %s\n", provider.AWSOutput)
			}
			if provider.AWSCrossDevice {
				_, _ = fmt.Fprintf(out, "  Cross-Device: yes\n")
			}
			if provider.AWSSessionStore != "" {
				_, _ = fmt.Fprintf(out, "  Session Store: %s\n", provider.AWSSessionStore)
			}
			if provider.AWSDPoPKey != "" {
				_, _ = fmt.Fprintf(out, "  DPoP key:     %s\n", provider.AWSDPoPKey)
			}
		} else {
			// Standard OIDC display
			_, _ = fmt.Fprintf(out, "  Issuer:       %s\n", provider.Issuer)
			_, _ = fmt.Fprintf(out, "  Client ID:    %s\n", provider.ClientID)
			if provider.ClientSecret != "" {
				_, _ = fmt.Fprintf(out, "  Client Secret: ***\n")
			}
			if provider.RedirectURL != "" {
				_, _ = fmt.Fprintf(out, "  Redirect URL: %s\n", provider.RedirectURL)
			}
			if len(provider.Scopes) > 0 {
				_, _ = fmt.Fprintf(out, "  Scopes:       %s\n", strings.Join(provider.Scopes, ", "))
			}
		}

		// Common fields
		if provider.Exec != "" {
			_, _ = fmt.Fprintf(out, "  Exec:         %s\n", provider.Exec)
		}
		if provider.AutoRefresh > 0 {
			_, _ = fmt.Fprintf(out, "  Auto-Refresh: %d seconds\n", provider.AutoRefresh)
		}
		if provider.Background {
			_, _ = fmt.Fprintf(out, "  Background:   yes\n")
		}
		if provider.LogFile != "" {
			_, _ = fmt.Fprintf(out, "  Log File:     %s\n", provider.LogFile)
		}
		_, _ = fmt.Fprintln(out)
	}

	return nil
}

// runOIDCProvidersAdd adds a new provider.
func runOIDCProvidersAdd(cmd *cobra.Command, args []string) error {
	awsDPoPKey, err := awsDPoPKeyFromFlag(cmd)
	if err != nil {
		return err
	}
	if handled, err := runOnOIDCServer(cmd, func() error { return runOIDCServerProvidersAdd(cmd) }); handled {
		return err
	}
	out := cmd.OutOrStdout()
	name, _ := cmd.Flags().GetString("name")
	providerType, _ := cmd.Flags().GetString("type")
	issuer, _ := cmd.Flags().GetString("issuer")
	clientID, _ := cmd.Flags().GetString("client-id")
	clientSecret, _ := cmd.Flags().GetString("client-secret")
	redirectURL, _ := cmd.Flags().GetString("redirect-url")
	scopesStr, _ := cmd.Flags().GetString("scopes")
	execCmd, _ := cmd.Flags().GetString("exec")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	background, _ := cmd.Flags().GetBool("background")
	logFile, _ := cmd.Flags().GetString("log-file")
	tokenStore, _ := cmd.Flags().GetString("token-store")

	// AWS-specific flags
	awsRegion, _ := cmd.Flags().GetString("region")
	awsProfile, _ := cmd.Flags().GetString("profile")
	awsCredentialsFile, _ := cmd.Flags().GetString("credentials-file")
	awsOutput, _ := cmd.Flags().GetString("output")
	awsCrossDevice, _ := cmd.Flags().GetBool("cross-device")
	awsSessionStore, _ := cmd.Flags().GetString("session-store")

	manual, err := getManualOIDCEndpointFlags(cmd)
	if err != nil {
		return err
	}
	tokenEncodingStr, _ := cmd.Flags().GetString("token-encoding")
	tokenEncoding := oidc.TokenEncoding(tokenEncodingStr)
	if err := tokenEncoding.Validate(); err != nil {
		return err
	}

	if name == "" {
		return ErrOIDCMissingProviderName
	}

	// Determine provider type
	pType := OIDCProviderType(providerType)
	if pType == "" {
		pType = OIDCProviderTypeStandard
	}

	// Validate based on type
	if pType == OIDCProviderTypeAWS {
		if awsRegion == "" {
			return ErrAWSMissingRegion
		}
	} else {
		// Standard OIDC requires issuer and client-id
		if issuer == "" {
			// Provide helpful hint if --region was specified without --type aws
			if awsRegion != "" {
				return &DetailError{Err: ErrOIDCMissingIssuer, Detail: " (hint: use --type aws for AWS providers)"}
			}
			return ErrOIDCMissingIssuer
		}
		if clientID == "" {
			return ErrOIDCMissingClientID
		}
		// A partial set of manual endpoints is refused up front so the
		// mistake surfaces at `providers add` time, not at the next login.
		if !manual.empty() {
			var missing []string
			if manual.AuthorizationEndpoint == "" {
				missing = append(missing, "--authorization-endpoint")
			}
			if manual.TokenEndpoint == "" {
				missing = append(missing, "--token-endpoint")
			}
			if manual.JwksURI == "" {
				missing = append(missing, "--jwks-uri")
			}
			if len(missing) > 0 {
				return &DetailError{Err: ErrOIDCIncompleteEndpoints, Detail: fmt.Sprintf(": %s", strings.Join(missing, ", "))}
			}
		}
	}

	var scopes []string
	if scopesStr != "" {
		scopes = strings.Split(scopesStr, ",")
		for i := range scopes {
			scopes[i] = strings.TrimSpace(scopes[i])
		}
	}

	configPath := getConfigPath(tokenStore)

	config, err := loadOIDCConfig(configPath)
	if err != nil && !os.IsNotExist(err) {
		return &SentinelCauseError{Sentinel: ErrOIDCConfigLoadFailed, Cause: err}
	}
	if config == nil {
		config = &OIDCConfig{Providers: []OIDCProvider{}}
	}

	// Check if provider already exists
	for _, p := range config.Providers {
		if p.Name == name {
			return ErrOIDCProviderExists
		}
	}

	// Convert relative log file path to absolute at storage time
	if logFile != "" {
		logFile = expandPath(logFile)
	}
	// AWSSessionStore is only persisted when --session-store was actually
	// set on this command: an unset value lets runAWSProviderLogin (oidc.go)
	// take the barrier-or-fallback path at login time, the same as `xkey
	// oidc aws` run directly without --session-store, rather than silently
	// pinning every provider added without the flag to the flag's default
	// literal and bypassing barrier auto-detection for all of them.
	if cmd.Flags().Changed("session-store") {
		awsSessionStore = expandPath(awsSessionStore)
	} else {
		awsSessionStore = ""
	}

	if redirectURL == "" && pType != OIDCProviderTypeAWS {
		callback, err := resolveOIDCCallback(cmd)
		if err != nil {
			return err
		}
		redirectURL = callback.RedirectURL()
	}

	provider := OIDCProvider{
		Name:         name,
		Type:         pType,
		Issuer:       issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
		Exec:         execCmd,
		AutoRefresh:  autoRefresh,
		Background:   background,
		LogFile:      logFile,
		// Manual endpoints (standard OIDC only; empty unless supplied)
		AuthorizationEndpoint: manual.AuthorizationEndpoint,
		TokenEndpoint:         manual.TokenEndpoint,
		JwksURI:               manual.JwksURI,
		UserinfoEndpoint:      manual.UserinfoEndpoint,
		TokenEncoding:         tokenEncoding,
		// AWS fields
		AWSRegion:          awsRegion,
		AWSProfile:         awsProfile,
		AWSCredentialsFile: awsCredentialsFile,
		AWSOutput:          awsOutput,
		AWSCrossDevice:     awsCrossDevice,
		AWSSessionStore:    awsSessionStore,
		AWSDPoPKey:         savedAWSDPoPKey(awsDPoPKey),
	}

	config.Providers = append(config.Providers, provider)

	if err := saveOIDCConfig(configPath, *config); err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCConfigSaveFailed, Cause: err}
	}

	if pType == OIDCProviderTypeAWS {
		_, _ = fmt.Fprintf(out, "Added AWS OIDC provider: %s (region: %s)\n", name, awsRegion)
	} else {
		_, _ = fmt.Fprintf(out, "Added OIDC provider: %s\n", name)
	}
	return nil
}

// runOIDCProvidersRemove removes a provider.
func runOIDCProvidersRemove(cmd *cobra.Command, args []string) error {
	if handled, err := runOnOIDCServer(cmd, func() error { return runOIDCServerProvidersRemove(cmd, args[0]) }); handled {
		return err
	}
	out := cmd.OutOrStdout()
	name := args[0]
	tokenStore, _ := cmd.Flags().GetString("token-store")

	configPath := getConfigPath(tokenStore)

	config, err := loadOIDCConfig(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ErrOIDCProviderNotFound
		}
		return &SentinelCauseError{Sentinel: ErrOIDCConfigLoadFailed, Cause: err}
	}

	found := false
	startedBy := loginWorker
	newProviders := make([]OIDCProvider, 0, len(config.Providers))
	for _, p := range config.Providers {
		if p.Name == name {
			found = true
			if p.Type == OIDCProviderTypeAWS {
				startedBy = awsWorker
			}
			continue
		}
		newProviders = append(newProviders, p)
	}

	if !found {
		return ErrOIDCProviderNotFound
	}

	// Stop any running background refresh process for this provider
	worker := loginWorkerOf(cmd, name)
	if slices.ContainsFunc(worker.records(), func(record workerRecord) bool {
		return record.isWorker(startedBy) || record.state == processUnknown
	}) {
		if err := worker.stop(out, startedBy); err != nil {
			// Log warning but don't fail the removal
			fmt.Fprintf(os.Stderr, "Warning: failed to stop background refresh for '%s': %v\n", name, err)
		} else {
			_, _ = fmt.Fprintf(out, "Stopped background refresh for '%s'\n", name)
		}
	}

	config.Providers = newProviders

	if err := saveOIDCConfig(configPath, *config); err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCConfigSaveFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Removed OIDC provider: %s\n", name)
	return nil
}

// discoverOIDCProvider fetches the OIDC discovery document.
func discoverOIDCProvider(issuer string) (*OIDCDiscoveryDocument, error) {
	discoveryURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"

	ctx, cancel := context.WithTimeout(context.Background(), defaultOIDCProviderTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, &MessageError{Msg: fmt.Sprintf("discovery endpoint returned status %d", resp.StatusCode)}
	}

	var doc OIDCDiscoveryDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}

	return &doc, nil
}

// manualOIDCEndpoints is the manual-endpoint half of resolveOIDCEndpoints'
// input: the four endpoint flags a caller may supply to bypass discovery.
type manualOIDCEndpoints struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	JwksURI               string
	UserinfoEndpoint      string
}

// empty returns true if none of the manual endpoints are set.
func (m manualOIDCEndpoints) empty() bool {
	return m.AuthorizationEndpoint == "" && m.TokenEndpoint == "" &&
		m.JwksURI == "" && m.UserinfoEndpoint == ""
}

// resolveOIDCEndpoints returns the provider's endpoints. When any manual
// endpoint is supplied it skips discovery entirely and requires the
// authorization, token, and jwks endpoints (mirroring pkg/oidc's
// ProviderConfig.SkipDiscovery contract); a caller who supplies only some of
// them is refused with a typed error naming what's missing. Otherwise it
// falls back to fetching the issuer's .well-known discovery document.
func resolveOIDCEndpoints(issuer string, manual manualOIDCEndpoints) (*OIDCDiscoveryDocument, error) {
	if manual.empty() {
		return discoverOIDCProvider(issuer)
	}

	var missing []string
	if manual.AuthorizationEndpoint == "" {
		missing = append(missing, "--authorization-endpoint")
	}
	if manual.TokenEndpoint == "" {
		missing = append(missing, "--token-endpoint")
	}
	if manual.JwksURI == "" {
		missing = append(missing, "--jwks-uri")
	}
	if len(missing) > 0 {
		return nil, &DetailError{Err: ErrOIDCIncompleteEndpoints, Detail: fmt.Sprintf(": %s", strings.Join(missing, ", "))}
	}

	return &OIDCDiscoveryDocument{
		Issuer:                issuer,
		AuthorizationEndpoint: manual.AuthorizationEndpoint,
		TokenEndpoint:         manual.TokenEndpoint,
		JwksURI:               manual.JwksURI,
		UserinfoEndpoint:      manual.UserinfoEndpoint,
	}, nil
}

// getManualOIDCEndpointFlags reads the --authorization-endpoint,
// --token-endpoint, --jwks-uri, and --userinfo-endpoint flags from cmd.
func getManualOIDCEndpointFlags(cmd *cobra.Command) (manualOIDCEndpoints, error) {
	authEndpoint, err := cmd.Flags().GetString("authorization-endpoint")
	if err != nil {
		return manualOIDCEndpoints{}, err
	}
	tokenEndpoint, err := cmd.Flags().GetString("token-endpoint")
	if err != nil {
		return manualOIDCEndpoints{}, err
	}
	jwksURI, err := cmd.Flags().GetString("jwks-uri")
	if err != nil {
		return manualOIDCEndpoints{}, err
	}
	userinfoEndpoint, err := cmd.Flags().GetString("userinfo-endpoint")
	if err != nil {
		return manualOIDCEndpoints{}, err
	}
	return manualOIDCEndpoints{
		AuthorizationEndpoint: authEndpoint,
		TokenEndpoint:         tokenEndpoint,
		JwksURI:               jwksURI,
		UserinfoEndpoint:      userinfoEndpoint,
	}, nil
}

// generateCodeVerifier generates a PKCE code verifier.
func generateCodeVerifier() (string, error) {
	b := make([]byte, oidcCodeVerifierLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// generateCodeChallenge generates a PKCE code challenge from a verifier.
func generateCodeChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// generateState generates a random state parameter.
func generateState() (string, error) {
	b := make([]byte, oidcStateLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// buildAuthorizationURL builds the authorization endpoint URL.
func buildAuthorizationURL(endpoint, clientID, redirectURL string, scopes []string, state, codeChallenge string) string {
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURL},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	return endpoint + "?" + params.Encode()
}

// handleOIDCCallback handles the OAuth2 callback.
func handleOIDCCallback(w http.ResponseWriter, r *http.Request, codeChan chan<- string, errChan chan<- error, state *atomic.Value) {
	query := r.URL.Query()

	if errParam := query.Get("error"); errParam != "" {
		// The provider, or anyone who can steer the browser to the loopback
		// URL, controls both parameters, so they reach the terminal only
		// sanitised.
		msg := oidc.SanitizeProviderText(errParam) + ": " + oidc.SanitizeProviderText(query.Get("error_description"))
		// A page that cannot reach the browser (it hung up) changes nothing
		// about the login's outcome, so the write error is only logged.
		if err := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Failed", Message: msg}); err != nil {
			slog.Debug("oidc: failed to write callback response", "error", err)
		}

		errChan <- &MessageError{Msg: msg}
		return
	}

	code := query.Get("code")
	if code == "" {
		if err := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Failed", Message: "No authorization code received"}); err != nil {
			slog.Debug("oidc: failed to write callback response", "error", err)
		}
		errChan <- ErrOIDCNoAuthCode
		return
	}

	state.Store(query.Get("state"))

	if err := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Successful", Message: "You may close this window."}); err != nil {
		slog.Debug("oidc: failed to write callback response", "error", err)
	}

	codeChan <- code
}

// exchangeCodeForTokens exchanges an authorization code for tokens.
// encoding selects the token request body format ("form" or "json",
// defaulting to form); the actual encoding decision is made by
// pkg/oidc.EncodeTokenRequestBody so the CLI and the pkg/oidc.Client used by
// the GUI never diverge on how a provider's token endpoint is addressed.
func exchangeCodeForTokens(endpoint, clientID, clientSecret, code, redirectURL, codeVerifier string, encoding oidc.TokenEncoding) (*OIDCTokenResponse, error) {
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURL},
		"code_verifier": {codeVerifier},
	}

	if clientSecret != "" {
		data.Set("client_secret", clientSecret)
	}

	return doOIDCTokenRequest(endpoint, data, encoding)
}

// refreshTokens refreshes tokens using a refresh token. clientSecret is sent
// only when it is not empty: a public client has none.
// encoding selects the token request body format; see exchangeCodeForTokens.
func refreshTokens(endpoint, clientID, clientSecret string, refreshToken []byte, encoding oidc.TokenEncoding) (*OIDCTokenResponse, error) {
	// url.Values is string-typed, so the refresh token becomes a string here
	// and only here, to form the token request body.
	data := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {string(refreshToken)},
	}

	if clientSecret != "" {
		data.Set("client_secret", clientSecret)
	}

	return doOIDCTokenRequest(endpoint, data, encoding)
}

// oidcTokenEndpointError reports a token endpoint answer other than 200 OK.
type oidcTokenEndpointError struct {
	status int
}

// Error implements the error interface.
func (e *oidcTokenEndpointError) Error() string {
	return fmt.Sprintf("token endpoint returned status %d", e.status)
}

// refused reports whether the endpoint rejected the request itself (4xx), as
// opposed to failing to serve it.
func (e *oidcTokenEndpointError) refused() bool {
	return e.status >= http.StatusBadRequest && e.status < http.StatusInternalServerError
}

// oidcTokenRequestRedirects is how many redirects a token request follows.
const oidcTokenRequestRedirects = 10

// oidcTokenClient sends the token requests. Their body holds credentials,
// and a 307 or 308 repeats it, so no redirect leaves the origin of the
// endpoint the request was made for.
var oidcTokenClient = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(req.URL, via[0].URL) {
			return ErrOIDCTokenRedirect
		}
		if len(via) >= oidcTokenRequestRedirects {
			return &MessageError{Msg: fmt.Sprintf("stopped after %d redirects", oidcTokenRequestRedirects)}
		}
		return nil
	},
}

// sameOrigin reports whether a and b have the same scheme, host and port.
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		return map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// doOIDCTokenRequest POSTs a token request body to endpoint, encoded per
// encoding via pkg/oidc.EncodeTokenRequestBody, and decodes the response. It
// fails with ErrOIDCTokenRedirect when the endpoint redirects to another
// origin.
func doOIDCTokenRequest(endpoint string, data url.Values, encoding oidc.TokenEncoding) (*OIDCTokenResponse, error) {
	body, contentType, err := oidc.EncodeTokenRequestBody(encoding, data)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultOIDCProviderTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := oidcTokenClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, &oidcTokenEndpointError{status: resp.StatusCode}
	}

	var tokens OIDCTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		tokens.Wipe()
		return nil, err
	}

	return &tokens, nil
}

// parseIDToken parses an ID token and extracts claims.
func parseIDToken(idToken []byte) (*OIDCIDTokenClaims, error) {
	if len(idToken) == 0 {
		return &OIDCIDTokenClaims{}, nil
	}

	// go-jose parses a compact JWS from a string, so the ID token becomes a
	// string here and only here.
	token, err := jwt.ParseSigned(string(idToken), []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512,
		jose.ES256, jose.ES384, jose.ES512,
		jose.PS256, jose.PS384, jose.PS512,
	})
	if err != nil {
		return nil, err
	}

	var claims OIDCIDTokenClaims
	if err := token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, err
	}

	return &claims, nil
}

// expandPath expands ~ to the user's home directory and converts relative paths to absolute.
func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, path[2:])
	}
	// Convert relative paths to absolute paths
	if !filepath.IsAbs(path) {
		absPath, err := filepath.Abs(path)
		if err != nil {
			return path
		}
		return absPath
	}
	return path
}

// maxStoreLinks bounds the symbolic links followed from one path of a token
// store, so that links in a circle end.
const maxStoreLinks = 40

// canonicalStorePath returns the one path that stands for the token store at
// path, however the user wrote it: absolute and without symbolic links. What
// does not exist yet resolves through its directory.
func canonicalStorePath(path string) string {
	return resolveStorePath(filepath.Clean(expandPath(path)), maxStoreLinks)
}

// resolveStorePath resolves the absolute path, following at most links
// symbolic links whose targets do not exist yet.
func resolveStorePath(path string, links int) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	dir := filepath.Dir(path)
	if dir == path {
		return path
	}
	dir = resolveStorePath(dir, links)
	path = filepath.Join(dir, filepath.Base(path))
	target, err := os.Readlink(path)
	if err != nil || links == 0 {
		return path
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	return resolveStorePath(target, links-1)
}

// getConfigPath returns the OIDC config path based on the token store path.
func getConfigPath(tokenStore string) string {
	path := expandPath(tokenStore)
	dir := filepath.Dir(path)
	return filepath.Join(dir, "oidc-providers.json")
}

// loadOIDCConfig loads the OIDC configuration file.
func loadOIDCConfig(path string) (*OIDCConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config OIDCConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	return &config, nil
}

// loadProvider loads a specific provider by name from the OIDC config. Names
// that differ only in case can both be saved, so an exact match wins over a
// case-insensitive one.
func loadProvider(tokenStore, providerName string) (*OIDCProvider, error) {
	configPath := getConfigPath(tokenStore)
	config, err := loadOIDCConfig(configPath)
	if err != nil {
		return nil, err
	}

	for i := range config.Providers {
		if config.Providers[i].Name == providerName {
			return &config.Providers[i], nil
		}
	}
	for i := range config.Providers {
		if strings.EqualFold(config.Providers[i].Name, providerName) {
			return &config.Providers[i], nil
		}
	}

	return nil, &DetailError{Err: ErrOIDCProviderNotFound, Detail: ": " + providerName}
}

// readSavedSecret returns the client secret the saved provider holds now. A
// provider that is gone, or is no longer the registration given, is
// ErrOIDCProviderChanged: its secret belongs to another endpoint or client.
func readSavedSecret(tokenStore, providerName, registration string) (string, error) {
	provider, err := loadProvider(tokenStore, providerName)
	if errors.Is(err, ErrOIDCProviderNotFound) {
		return "", &DetailError{Err: ErrOIDCProviderChanged, Detail: ": " + providerName}
	}
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrOIDCConfigLoadFailed, Cause: err}
	}
	if provider.registration() != registration {
		return "", &DetailError{Err: ErrOIDCProviderChanged, Detail: ": " + providerName}
	}
	return provider.ClientSecret, nil
}

// saveOIDCConfig saves the OIDC configuration file.
func saveOIDCConfig(path string, config OIDCConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	return fsutil.WriteFileAtomic(path, data, 0600)
}

// truncateTokenPrefixLen is the maximum number of leading token characters
// truncateToken ever reveals.
const truncateTokenPrefixLen = 8

// truncateToken formats a token for display without --full. It never prints
// a full token, however short: the result is at most an 8-character prefix
// followed by the token's total length, e.g. "abcd1234… (1234 chars)". An
// empty token formats as "(0 chars)".
func truncateToken(token []byte) string {
	prefix := token
	if len(prefix) > truncateTokenPrefixLen {
		prefix = prefix[:truncateTokenPrefixLen]
	}
	if len(prefix) == 0 {
		return fmt.Sprintf("(%d chars)", len(token))
	}
	return fmt.Sprintf("%s… (%d chars)", prefix, len(token))
}

// formatDuration formats a duration for human-readable display.
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	if minutes > 0 {
		return fmt.Sprintf("%d hours %d minutes", hours, minutes)
	}
	return fmt.Sprintf("%d hours", hours)
}

// oidcSessionIDKey is the storage key an older version kept the ID of a
// login under, apart from its tokens. It is read for a session stored that
// way and never written.
const oidcSessionIDKey = "oidc/session-id"

// oidcSession names the login a stored session came from. None of it is
// secret. A refresh keeps it, a new login changes id.
type oidcSession struct {
	issuer   string
	clientID string
	id       string // empty for a session stored without one
}

// saveOIDCLogin stores token as a new login's session and returns its name.
// The ID is part of the token record, so one write stores both. An ID an
// older version stored apart goes first: a worker of that version would take
// the new session for its own while it is there.
func saveOIDCLogin(store *oidcCLITokenStore, token *OIDCStoredToken) (oidcSession, error) {
	id, err := generateState()
	if err != nil {
		return oidcSession{}, err
	}
	err = store.backend.Delete(context.Background(), oidcSessionIDKey)
	if err != nil && !errors.Is(err, xkms.ErrStorageNotFound) {
		return oidcSession{}, err
	}
	token.SessionID = id
	if err := store.Save(token); err != nil {
		return oidcSession{}, err
	}
	return oidcSession{issuer: token.Issuer, clientID: token.ClientID, id: id}, nil
}

// isStoredOIDCSession reports whether store holds session, not another
// login's or none.
func isStoredOIDCSession(store *oidcCLITokenStore, session oidcSession) (bool, error) {
	record, err := loadOIDCSession(store)
	if errors.Is(err, ErrOIDCNoTokensFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer record.destroy()
	return record.session == session, nil
}

// oidcSessionRecord is a stored session loaded for a refresh, together with
// the bytes it was read from. The owner calls destroy.
type oidcSessionRecord struct {
	token   *OIDCStoredToken
	session oidcSession
	stored  xkms.SecretBytes
}

// loadOIDCSession loads the stored session for a refresh. Like
// oidcCLITokenStore.Load it returns ErrOIDCNoTokensFound when nothing usable
// is stored. The ID of a session an older version stored apart from its
// tokens goes into the token, so the next refresh stores the two together.
func loadOIDCSession(store *oidcCLITokenStore) (*oidcSessionRecord, error) {
	ctx := context.Background()
	stored, err := store.backend.Get(ctx, store.key)
	if err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return nil, ErrOIDCNoTokensFound
		}
		return nil, err
	}
	record := &oidcSessionRecord{token: &OIDCStoredToken{}, stored: stored}
	if err := json.Unmarshal(stored, record.token); err != nil {
		record.destroy()
		return nil, oidcStoredSessionError(err)
	}
	if record.token.Issuer == "" {
		record.destroy()
		return nil, ErrOIDCNoTokensFound
	}
	if record.token.SessionID == "" {
		id, err := store.backend.Get(ctx, oidcSessionIDKey)
		if err != nil && !errors.Is(err, xkms.ErrStorageNotFound) {
			record.destroy()
			return nil, err
		}
		record.token.SessionID = string(id)
	}
	record.session = oidcSession{
		issuer:   record.token.Issuer,
		clientID: record.token.ClientID,
		id:       record.token.SessionID,
	}
	return record, nil
}

// destroy wipes the tokens the record holds.
func (r *oidcSessionRecord) destroy() {
	r.token.Destroy()
	r.stored.Wipe()
}

// replace stores the record's token in place of the session it was loaded
// from, and the record then counts as loaded from what it stored. When the store no longer holds that session it is left as it is, and
// the error is ErrOIDCSessionChanged.
func (r *oidcSessionRecord) replace(store *oidcCLITokenStore) error {
	swapper, ok := store.backend.(storage.CompareAndSwapper)
	if !ok {
		return ErrOIDCStoreNotConditional
	}
	data, err := json.Marshal(r.token)
	if err != nil {
		return err
	}
	swapped, current, err := swapper.CompareAndSwap(context.Background(), store.key, r.stored, data)
	defer secure.Wipe(current)
	if err != nil {
		secure.Wipe(data)
		return err
	}
	if !swapped {
		secure.Wipe(data)
		return ErrOIDCSessionChanged
	}
	r.stored.Wipe()
	r.stored = data
	return nil
}

// runAutoRefresh runs a loop that periodically refreshes the token. store is
// opened once by the caller (runOIDCLogin or runBackgroundWorker) and reused
// for every tick below, so a barrier-backed store is unsealed once for the
// life of the loop rather than on every interval (go-xkms#4). If logWriter
// is nil, output goes to stdout. encoding selects the token request body
// format used for every refresh in the loop. clientSecret authenticates each
// refresh and is empty for a public client.
//
// The loop refreshes only the login session names, and ends with
// ErrOIDCSessionChanged, sending nothing, once the store holds another one or
// none. A nil session stands for the first one the loop finds stored.
//
// stop, when non-nil, ends the loop the same way an OS interrupt does; every
// production call site passes nil, so only an OS signal can stop it there.
// It exists so a test can end the loop deterministically after a known
// number of ticks instead of sending the process a real signal.
func runAutoRefresh(tokenEndpoint, clientID, clientSecret string, session *oidcSession, store *oidcCLITokenStore, tokenStorePath, execCmd, providerName string, interval time.Duration, logWriter io.Writer, encoding oidc.TokenEncoding, stop <-chan struct{}) error {
	secret := func() (string, error) { return clientSecret, nil }
	return runAutoRefreshWithSecret(tokenEndpoint, clientID, secret, session, store, loginWorkerAt(tokenStorePath, providerName), execCmd, interval, logWriter, encoding, stop)
}

// runAutoRefreshWithSecret is runAutoRefresh with a client secret that can
// change while the loop runs: currentSecret is called before each request to
// the token endpoint. ErrOIDCProviderChanged from it ends the loop; after any
// other error the loop sends nothing and tries again at the next tick.
//
// The refresh token of a round may be spent once the provider has answered.
// Tokens the store refuses are therefore kept in memory: the next round saves
// them again and refreshes from them, and the end of the loop tries a last
// time.
func runAutoRefreshWithSecret(tokenEndpoint, clientID string, currentSecret func() (string, error), session *oidcSession, store *oidcCLITokenStore, worker oidcLoginWorker, execCmd string, interval time.Duration, logWriter io.Writer, encoding oidc.TokenEncoding, stop <-chan struct{}) error {
	if logWriter == nil {
		logWriter = os.Stdout
	}
	log := func(format string, args ...interface{}) {
		_, _ = fmt.Fprintf(logWriter, format, args...)
	}

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	ticks, stopTicks := newRefreshTicker(interval)
	defer stopTicks()

	refreshCount := 0
	intervalSecs := int(interval.Seconds())

	// unsaved holds the tokens of an earlier round that the store refused,
	// and saveErr says why. Both are nil when the store has the newest ones.
	var unsaved *oidcSessionRecord
	var saveErr error

	// save stores record. It logs the first failure only, not one for each
	// round of a store that stays out of order.
	save := func(record *oidcSessionRecord) error {
		err := record.replace(store)
		if err == nil || errors.Is(err, ErrOIDCSessionChanged) {
			if err == nil && saveErr != nil {
				log("  The refreshed tokens are saved now.\n")
			}
			unsaved, saveErr = nil, nil
			return err
		}
		if saveErr == nil {
			log("  Error storing token: %v. The new tokens are kept in memory and saved again at the next refresh.\n", err)
		}
		unsaved, saveErr = record, err
		return err
	}
	// forget drops the unsaved tokens, when the store holds others.
	forget := func() {
		if unsaved != nil {
			unsaved.destroy()
		}
		unsaved, saveErr = nil, nil
	}
	defer func() {
		if last := unsaved; last != nil {
			_ = save(last) // logged when it failed first
			last.destroy()
		}
	}()

	// Helper to save status. A store without the newest tokens is an error
	// of the round, also when the refresh itself succeeded.
	updateStatus := func(lastStatus, lastError string) {
		if saveErr != nil {
			lastStatus = "error"
			if lastError != "" {
				lastError += "; "
			}
			lastError += fmt.Sprintf("failed to store token: %v", saveErr)
		}
		status := &OIDCRefreshStatus{
			LastRefresh:  time.Now(),
			NextRefresh:  time.Now().Add(interval),
			RefreshCount: refreshCount,
			LastStatus:   lastStatus,
			LastError:    lastError,
			IntervalSecs: intervalSecs,
		}
		if err := saveStatusFile(worker.statusFile(), status); err != nil {
			log("  Warning: failed to save status: %v\n", err)
		}
	}

	// sessionEnded reports whether what the store returned is no longer the
	// session this loop belongs to. A store that cannot be read says nothing
	// about that.
	sessionEnded := func(record *oidcSessionRecord, err error) bool {
		if err != nil {
			return errors.Is(err, ErrOIDCNoTokensFound)
		}
		return record.session != *session
	}
	stopForSession := func() error {
		forget()
		log("  The stored session is another login's or gone. Stopping auto-refresh.\n")
		updateStatus("error", ErrOIDCSessionChanged.Error())
		return ErrOIDCSessionChanged
	}

	// sessionChanged handles a save the store refused with err because it no
	// longer holds what the round loaded: the loop goes on with what is
	// stored when that is still its session.
	sessionChanged := func(err error) error {
		latest, loadErr := loadOIDCSession(store)
		if loadErr == nil {
			defer latest.destroy()
		}
		if sessionEnded(latest, loadErr) {
			return stopForSession()
		}
		log("  Error storing token: %v\n", err)
		updateStatus("error", fmt.Sprintf("failed to store token: %v", err))
		return nil
	}

	// stopBecause ends the loop for a stored session it cannot refresh at
	// any later tick either.
	stopBecause := func(err error) error {
		log("  %v. Stopping auto-refresh.\n", err)
		updateStatus("error", err.Error())
		return err
	}

	// doTick performs one load -> refresh -> save -> (optional exec) cycle.
	// It is a function literal, not inlined in the select below, so that
	// `defer token.Destroy()` fires at the end of THIS call rather than at
	// the end of runAutoRefresh: without that, a long-running background
	// worker would accumulate one mlocked buffer per tick for the life of
	// the process instead of releasing each one before the next tick loads
	// a fresh token. Returns the reason when the loop must stop.
	doTick := func() error {
		refreshCount++
		log("[%s] Refreshing token (#%d)...\n", time.Now().Format("2006-01-02 15:04:05"), refreshCount)

		// Load current token
		record, err := loadOIDCSession(store)
		if session != nil && sessionEnded(record, err) {
			return stopForSession()
		}
		if errors.Is(err, ErrOIDCSessionRefused) {
			return stopBecause(err)
		}
		if err != nil {
			log("  Error loading token: %v\n", err)
			updateStatus("error", fmt.Sprintf("failed to load token: %v", err))
			return nil
		}
		defer func() {
			if record != unsaved {
				record.destroy()
			}
		}()
		if session == nil {
			session = &record.session
		}
		if unsaved != nil && !bytes.Equal(unsaved.stored, record.stored) {
			// Another process has refreshed this session and saved it.
			forget()
		}
		if unsaved != nil {
			record.destroy()
			record = unsaved
			if err := save(record); errors.Is(err, ErrOIDCSessionChanged) {
				return sessionChanged(err)
			}
		}
		token := record.token

		if err := token.refreshKeyUnavailable(); err != nil {
			return stopBecause(err)
		}
		if !token.HasRefreshToken() {
			log("  Error: No refresh token available. Stopping auto-refresh.\n")
			updateStatus("error", "no refresh token available")
			return ErrOIDCInvalidRefreshToken
		}

		// Refresh the token
		refreshToken := token.RefreshToken()
		defer secure.Wipe(refreshToken)
		clientSecret, err := currentSecret()
		if err != nil {
			updateStatus("error", err.Error())
			if errors.Is(err, ErrOIDCProviderChanged) {
				log("  %v. Stopping auto-refresh.\n", err)
				return err
			}
			log("  Error reading the saved provider: %v\n", err)
			return nil
		}
		newTokens, err := refreshTokens(tokenEndpoint, clientID, clientSecret, refreshToken, encoding)
		if err != nil {
			log("  Error refreshing: %v\n", err)
			updateStatus("error", fmt.Sprintf("refresh failed: %v", err))
			return nil
		}
		defer newTokens.Wipe()

		// Update stored token
		if err := token.SetAccessToken(newTokens.AccessToken); err != nil {
			log("  Error storing token: %v\n", err)
			updateStatus("error", fmt.Sprintf("failed to store token: %v", err))
			return nil
		}
		if len(newTokens.RefreshToken) > 0 {
			if err := token.SetRefreshToken(newTokens.RefreshToken); err != nil {
				log("  Error storing token: %v\n", err)
				updateStatus("error", fmt.Sprintf("failed to store token: %v", err))
				return nil
			}
		}
		if len(newTokens.IDToken) > 0 {
			if err := token.SetIDToken(newTokens.IDToken); err != nil {
				log("  Error storing token: %v\n", err)
				updateStatus("error", fmt.Sprintf("failed to store token: %v", err))
				return nil
			}
		}
		token.ExpiresAt = time.Now().Add(time.Duration(newTokens.ExpiresIn) * time.Second)

		// A store that refuses the tokens does not cost this round its use
		// of them.
		if err := save(record); errors.Is(err, ErrOIDCSessionChanged) {
			return sessionChanged(err)
		}

		log("  Token refreshed. New expiration: %s\n", token.ExpiresAt.Format(time.RFC3339))
		updateStatus("success", "")

		// Execute script if specified
		if execCmd != "" {
			idToken := token.IDToken()
			defer secure.Wipe(idToken)
			claims, err := parseIDToken(idToken)
			if err != nil {
				// A malformed ID token means the claims below cannot be
				// trusted; skip this cycle's exec hook rather than run it
				// with an empty Subject/Email/Name.
				log("  Error parsing ID token, skipping exec hook: %v\n", err)
			} else {
				accessToken := token.AccessToken()
				defer secure.Wipe(accessToken)
				latestRefreshToken := token.RefreshToken()
				defer secure.Wipe(latestRefreshToken)
				payload := OIDCExecPayload{
					Provider:     token.Issuer,
					Issuer:       token.Issuer,
					ClientID:     token.ClientID,
					AccessToken:  accessToken,
					RefreshToken: latestRefreshToken,
					IDToken:      idToken,
					ExpiresAt:    token.ExpiresAt.Format(time.RFC3339),
					ExpiresIn:    newTokens.ExpiresIn,
					Scopes:       token.Scopes,
					Subject:      claims.Subject,
					Email:        claims.Email,
					Name:         claims.Name,
				}

				if err := executeOIDCScript(logWriter, execCmd, payload); err != nil {
					log("  Script error: %v\n", err)
				}
			}
		}
		return nil
	}

	for {
		select {
		case <-sigChan:
			log("\n[%s] Auto-refresh stopped.\n", time.Now().Format("2006-01-02 15:04:05"))
			return nil

		case <-stop:
			log("\n[%s] Auto-refresh stopped.\n", time.Now().Format("2006-01-02 15:04:05"))
			return nil

		case <-ticks:
			if err := doTick(); err != nil {
				return err
			}
		}
	}
}

// executeOIDCScript executes a custom script with the OIDC response.
// The payload is passed as JSON via stdin and also as environment variables.
func executeOIDCScript(out io.Writer, cmdStr string, payload OIDCExecPayload) error {
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "Executing: %s\n", cmdStr)

	// Parse the command - support shell execution
	cmd := exec.Command("sh", "-c", cmdStr)

	// Pass payload as JSON via stdin
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return &WrappedError{Msg: "failed to marshal payload", Err: err}
	}
	defer secure.Wipe(payloadJSON)
	cmd.Stdin = bytes.NewReader(payloadJSON)

	// Also set environment variables for simpler scripts. A process
	// environment is []string, so the tokens become strings here and only
	// here: this is the one place the script contract forces it.
	cmd.Env = append(os.Environ(),
		"OIDC_PROVIDER="+payload.Provider,
		"OIDC_ISSUER="+payload.Issuer,
		"OIDC_CLIENT_ID="+payload.ClientID,
		"OIDC_ACCESS_TOKEN="+string(payload.AccessToken),
		"OIDC_REFRESH_TOKEN="+string(payload.RefreshToken),
		"OIDC_ID_TOKEN="+string(payload.IDToken),
		"OIDC_EXPIRES_AT="+payload.ExpiresAt,
		"OIDC_EXPIRES_IN="+fmt.Sprintf("%d", payload.ExpiresIn),
		"OIDC_SCOPES="+strings.Join(payload.Scopes, " "),
		"OIDC_SUBJECT="+payload.Subject,
		"OIDC_EMAIL="+payload.Email,
		"OIDC_NAME="+payload.Name,
	)

	// Capture output
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return &WrappedError{Msg: "script execution failed", Err: err}
	}

	return nil
}

// getDefaultLogFile returns the default log file path for a provider.
func getDefaultLogFile(tokenStore, providerName string) string {
	dir := filepath.Dir(expandPath(tokenStore))
	logsDir := filepath.Join(dir, "logs")
	if providerName == "" {
		providerName = "default"
	}
	return filepath.Join(logsDir, providerName+".log")
}

// getPIDDir returns the directory for PID files.
func getPIDDir(tokenStore string) string {
	dir := filepath.Dir(expandPath(tokenStore))
	return filepath.Join(dir, "pids")
}

// pidDir returns the directory of the PID files of w's token store. Every path
// to a store the user gave leads to the same one.
func (w oidcLoginWorker) pidDir() string {
	if !w.tokenStoreSet {
		return canonicalStorePath(getPIDDir(w.tokenStore))
	}
	return filepath.Join(filepath.Dir(canonicalStorePath(w.tokenStore)), "pids")
}

// pidFile returns the file that holds the PID of w's background worker.
func (w oidcLoginWorker) pidFile() string {
	return w.ownPIDFiles()[0]
}

// plainStorePath returns the canonical path of the directory that w's token
// store is, the way openOIDCTokenStore opens it. ok is false for the barrier.
func (w oidcLoginWorker) plainStorePath() (path string, ok bool) {
	if w.tokenStoreSet {
		return canonicalStorePath(w.tokenStore), true
	}
	dir, err := findDataDir("")
	if err != nil {
		return "", false
	}
	if barrier, err := probeBarrierRootKey(dir); err != nil || barrier {
		return "", false
	}
	return canonicalStorePath(dir), true
}

// otherName returns w with its token store named the other way: the default
// store by its directory, and that directory as the default store. ok is false
// when the store has one name only.
func (w oidcLoginWorker) otherName() (other oidcLoginWorker, ok bool) {
	standard := oidcLoginWorker{name: w.name, tokenStore: defaultOIDCTokenStorePath}
	path, plain := standard.plainStorePath()
	if !plain {
		return oidcLoginWorker{}, false
	}
	if !w.tokenStoreSet {
		return oidcLoginWorker{name: w.name, tokenStore: path, tokenStoreSet: true}, true
	}
	return standard, canonicalStorePath(w.tokenStore) == path
}

// ownPIDDirs returns the directories for the PID files of w's token store
// alone. Other stores in the same directory have their own, and the default
// store uses the shared ones.
func (w oidcLoginWorker) ownPIDDirs() []string {
	if !w.tokenStoreSet {
		return w.sharedPIDDirs()
	}
	return w.givenPIDDirs()
}

// givenPIDDirs returns the directories for the PID files of w's token store
// when the user gives it by its path. There is none for the barrier. The second
// directory, if any, is the one that earlier versions used for a store given as
// a symbolic link.
func (w oidcLoginWorker) givenPIDDirs() []string {
	if !w.tokenStoreSet {
		other, ok := w.otherName()
		if !ok {
			return nil
		}
		w = other
	}
	given := canonicalStorePath(getPIDDir(w.tokenStore))
	return slices.Compact([]string{
		filepath.Join(w.pidDir(), filepath.Base(canonicalStorePath(w.tokenStore))+".store"),
		filepath.Join(given, filepath.Base(expandPath(w.tokenStore))+".store"),
	})
}

// sharedPIDDirs returns the directories whose PID files earlier versions used
// for every token store beside them. The default store still uses them, and so
// do the workers of `oidc aws`. Those of the store's other name come last.
func (w oidcLoginWorker) sharedPIDDirs() []string {
	dirs := []string{w.pidDir(), canonicalStorePath(getPIDDir(w.tokenStore))}
	if other, ok := w.otherName(); ok {
		dirs = append(dirs, other.pidDir(), canonicalStorePath(getPIDDir(other.tokenStore)))
	}
	var distinct []string
	for _, dir := range dirs {
		if !slices.Contains(distinct, dir) {
			distinct = append(distinct, dir)
		}
	}
	return distinct
}

// ownPIDFiles returns the PID files of w's provider in ownPIDDirs.
func (w oidcLoginWorker) ownPIDFiles() []string { return w.filesIn(w.ownPIDDirs()) }

// givenPIDFiles returns the PID files of w's provider in givenPIDDirs.
func (w oidcLoginWorker) givenPIDFiles() []string { return w.filesIn(w.givenPIDDirs()) }

// sharedPIDFiles returns the PID files of w's provider in sharedPIDDirs.
func (w oidcLoginWorker) sharedPIDFiles() []string { return w.filesIn(w.sharedPIDDirs()) }

// pidFiles returns every PID file that can name w's worker, its own first.
func (w oidcLoginWorker) pidFiles() []string {
	if !w.tokenStoreSet {
		return slices.Concat(w.sharedPIDFiles(), w.givenPIDFiles())
	}
	return slices.Concat(w.givenPIDFiles(), w.sharedPIDFiles())
}

// sparePIDDir is the directory, beside a PID file, of the one a login uses
// while the first names a process that the login must leave alone.
const sparePIDDir = "login"

// filesIn returns the PID file of w's provider in each of dirs, and then the
// spare one in each.
func (w oidcLoginWorker) filesIn(dirs []string) []string {
	files := make([]string, 0, 2*len(dirs))
	for _, spare := range []string{"", sparePIDDir} {
		for _, dir := range dirs {
			files = append(files, filepath.Join(dir, spare, cmp.Or(w.name, "default")+".pid"))
		}
	}
	return files
}

// loginWorkerOf returns the worker of provider name in the token store that
// cmd selects.
func loginWorkerOf(cmd *cobra.Command, name string) oidcLoginWorker {
	tokenStore, _ := cmd.Flags().GetString("token-store")
	return oidcLoginWorker{name: name, tokenStore: tokenStore, tokenStoreSet: cmd.Flags().Changed("token-store")}
}

// loginWorkerAt returns the worker of provider name in the token store at
// tokenStore. The path of the default store, as the flag has it, stands for a
// login without --token-store.
func loginWorkerAt(tokenStore, name string) oidcLoginWorker {
	return oidcLoginWorker{name: name, tokenStore: tokenStore, tokenStoreSet: tokenStore != defaultOIDCTokenStorePath}
}

// storeFlag returns the flag, with a space before it, that makes a command in
// a shell use w's token store. It is empty for the default store.
func (w oidcLoginWorker) storeFlag() string {
	if !w.tokenStoreSet {
		return ""
	}
	path := w.tokenStore
	if path != "" {
		// The user can run the command in another directory.
		if absolute, err := filepath.Abs(expandPath(path)); err == nil {
			path = absolute
		}
	}
	return " --token-store " + shellQuote(path)
}

// processState says what is known of the process a PID file names.
type processState int

const (
	processEnded   processState = iota // or the file names none
	processWorker                      // the worker the file is looked up for
	processOther                       // a worker of another provider or token store
	processUnknown                     // runs, but does not show that it is a worker
)

// workerRecord is a PID file and what is known of the process it names.
type workerRecord struct {
	file   string
	name   string // the provider the file is for
	pid    int
	state  processState
	worker backgroundWorker // set for processWorker and processOther
}

// unknownMessage says that nothing was done to the process of a record whose
// state is processUnknown.
func (r workerRecord) unknownMessage() string {
	return fmt.Sprintf("process %d, which %s names, cannot be identified as the background worker of '%s' and was left alone; remove the file if it is not that worker",
		r.pid, r.file, r.name)
}

// isWorker reports whether r names the worker it is looked up for and kind
// started it. An empty kind stands for either command.
func (r workerRecord) isWorker(kind string) bool {
	return r.state == processWorker && (kind == "" || r.worker.kind == kind)
}

// readRecord reads pidFile and finds out whether the process it names is a
// worker of w's provider, in w's token store if it is one of `oidc login`.
func (w oidcLoginWorker) readRecord(pidFile string) workerRecord {
	record := workerRecord{file: pidFile, name: cmp.Or(w.name, "default")}
	pid, running := isProcessRunning(pidFile)
	record.pid = pid
	if !running {
		return record
	}
	worker, ok := readWorker(pid)
	switch {
	case ok && worker.startedAfter(pidFile):
		record.state = processUnknown
	case ok:
		record.worker, record.state = worker, processOther
		if cmp.Or(worker.name, "default") == record.name && (worker.kind == awsWorker || worker.sameStore(w)) {
			record.state = processWorker
		}
	case !hasExited(pid):
		record.state = processUnknown
	}
	return record
}

// records returns what the PID files that can name w's worker say.
func (w oidcLoginWorker) records() []workerRecord {
	var records []workerRecord
	for _, file := range w.pidFiles() {
		if _, err := os.Stat(file); err == nil {
			records = append(records, w.readRecord(file))
		}
	}
	return records
}

// allRecords returns the records of every provider in w's token store. Each
// process is in it once, and no worker of another store is.
func (w oidcLoginWorker) allRecords() ([]workerRecord, error) {
	dirs := slices.Concat(w.givenPIDDirs(), w.sharedPIDDirs())
	for _, dir := range slices.Clone(dirs) {
		dirs = append(dirs, filepath.Join(dir, sparePIDDir))
	}
	var records []workerRecord
	seen := map[int]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, &WrappedError{Msg: "failed to read PID directory", Err: err}
		}
		for _, entry := range entries {
			name, ok := strings.CutSuffix(entry.Name(), ".pid")
			if !ok {
				continue
			}
			of := w
			of.name = name
			record := of.readRecord(filepath.Join(dir, entry.Name()))
			if record.state == processOther {
				continue
			}
			if record.state != processEnded {
				if seen[record.pid] {
					continue
				}
				seen[record.pid] = true
			}
			records = append(records, record)
		}
	}
	return records, nil
}

// newPIDFile returns the file for the PID of w's new worker, and makes its
// directory. That is w.pidFile() unless the login must leave the process it
// names alone: an unknown one, or the worker of the AWS provider of that name.
func (w oidcLoginWorker) newPIDFile() (string, error) {
	first := w.pidFile()
	var taken error
	for _, file := range []string{first, filepath.Join(filepath.Dir(first), sparePIDDir, filepath.Base(first))} {
		record := w.readRecord(file)
		if record.state == processUnknown {
			taken = errors.Join(taken, &MessageError{Msg: record.unknownMessage()})
			continue
		}
		if record.isWorker(awsWorker) {
			taken = errors.Join(taken, &MessageError{Msg: fmt.Sprintf("%s names the worker of 'xkey oidc aws' (PID %d)", file, record.pid)})
			continue
		}
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return "", &WrappedError{Msg: "failed to create PID directory", Err: err}
		}
		return file, nil
	}
	return "", &WrappedError{Msg: "no PID file is free for the new worker", Err: taken}
}

// moveSharedPIDFile gives the worker of an earlier version its own PID file.
// Nothing happens unless the file at shared names a running login worker of
// that provider and of a store the user gave. Status, stop and the next login
// of that store then still find the worker after another login writes to shared.
func moveSharedPIDFile(shared string) error {
	pid, running := isProcessRunning(shared)
	if !running {
		return nil
	}
	worker, ok := readWorker(pid)
	if !ok || worker.kind != loginWorker || worker.startedAfter(shared) || !worker.tokenStoreSet || cmp.Or(worker.name, "default")+".pid" != filepath.Base(shared) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(worker.pidFile()), 0700); err != nil {
		return &WrappedError{Msg: "failed to create PID directory", Err: err}
	}
	release, err := lockWorkerPIDFiles(worker.ownPIDFiles())
	if err != nil {
		return err
	}
	defer release()
	for _, file := range worker.ownPIDFiles() {
		if worker.readRecord(file).state == processWorker {
			return nil
		}
	}
	own, err := worker.newPIDFile()
	if err != nil {
		return err
	}
	if err := movePIDFile(shared, own); err != nil {
		return &WrappedError{Msg: "failed to move the PID file of a worker", Err: err}
	}
	return nil
}

// movePIDFile moves the PID file from to the path to, which a symbolic link
// to the store can place in another file system. The file keeps its time, as
// that says when the worker started.
func movePIDFile(from, to string) error {
	info, err := os.Stat(from)
	if err != nil {
		return err
	}
	pid, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(to, pid, 0600); err != nil {
		return err
	}
	return errors.Join(os.Chtimes(to, info.ModTime(), info.ModTime()), os.Remove(from))
}

// statusFileOf returns the file for the refresh status of the worker that
// pidFile names.
func statusFileOf(pidFile string) string {
	return strings.TrimSuffix(pidFile, ".pid") + ".status.json"
}

// statusFile returns the status file of this process, which refreshes w's
// session. It is beside the PID file that names the process, if there is one.
func (w oidcLoginWorker) statusFile() string {
	self := strconv.Itoa(os.Getpid())
	for _, pidFile := range w.ownPIDFiles() {
		if pid, err := os.ReadFile(pidFile); err == nil && string(pid) == self {
			return statusFileOf(pidFile)
		}
	}
	return statusFileOf(w.pidFile())
}

// getStatusFile returns the status file path for a provider in the token store
// at tokenStore.
func getStatusFile(tokenStore, providerName string) string {
	return statusFileOf(loginWorkerAt(tokenStore, providerName).pidFile())
}

// saveStatusFile saves the refresh status to statusFile.
func saveStatusFile(statusFile string, status *OIDCRefreshStatus) error {
	if err := os.MkdirAll(filepath.Dir(statusFile), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(statusFile, data, 0600)
}

// loadStatusFile loads the refresh status from statusFile.
func loadStatusFile(statusFile string) (*OIDCRefreshStatus, error) {
	data, err := os.ReadFile(statusFile)
	if err != nil {
		return nil, err
	}
	var status OIDCRefreshStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// loadRefreshStatus loads the refresh status of a provider. Where its token
// store has none, that is the one earlier versions, and `oidc aws`, keep for
// every store in the directory.
func loadRefreshStatus(tokenStore, providerName string) (*OIDCRefreshStatus, error) {
	status, err := loadStatusFile(getStatusFile(tokenStore, providerName))
	if errors.Is(err, os.ErrNotExist) {
		return loadStatusFile(filepath.Join(getPIDDir(tokenStore), cmp.Or(providerName, "default")+".status.json"))
	}
	return status, err
}

// refreshStatus returns the status that the worker r names has saved since
// started. The worker of an earlier version saves it in a file that the worker
// of another token store can write too, so that one does not count while the
// PID file beside it names another process.
func (r workerRecord) refreshStatus(started time.Time) (*OIDCRefreshStatus, error) {
	status, err := loadStatusFile(statusFileOf(r.file))
	if !errors.Is(err, os.ErrNotExist) || !r.worker.tokenStoreSet {
		return status, err
	}
	shared := filepath.Join(getPIDDir(r.worker.tokenStore), r.name+".pid")
	if pid, running := isProcessRunning(shared); running && pid != r.pid {
		return nil, err
	}
	status, err = loadRefreshStatus(r.worker.tokenStore, r.name)
	if err == nil && status.LastRefresh.Before(started) {
		return nil, os.ErrNotExist
	}
	return status, err
}

// backgroundWorkerCommand builds the detached worker a --background login
// hands its refresh loop to: this same executable, run with args. Tests
// replace it with a stand-in process.
var backgroundWorkerCommand = func(args ...string) (*exec.Cmd, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return exec.Command(executable, args...), nil
}

// oidcBackgroundRefresh describes the refresh loop a --background login hands
// to its detached worker. It holds no client secret: the worker reads that
// from savedProvider.
type oidcBackgroundRefresh struct {
	name                string // label of the PID, status and log files
	savedProvider       string // the login's --provider, empty without one
	registration        string // savedProvider's registration when the login read it
	session             oidcSession
	store               *oidcCLITokenStore // where the login stored session
	tokenEndpoint       string
	tokenStore          string // --token-store's value, which the PID, status and provider files sit beside
	tokenStoreSet       bool   // whether the user gave --token-store
	execCmd             string
	logFile             string
	barrierPasswordFile string
	autoRefresh         int // seconds
	encoding            oidc.TokenEncoding
}

// startBackgroundRefresh starts a background refresh process in place of the
// one that runs under the same name. Two logins do so one after the other,
// and one whose session is no longer the stored one starts and stops nothing:
// the newer login's worker, if it asked for one, is the one to keep.
//
// --token-store is forwarded only when the login set it: the flag bypasses
// the barrier, so passing its default would point the worker at another store
// than the one the login saved to. An empty value is forwarded too, as it
// selects a store of its own.
//
// worker.barrierPasswordFile, if non-empty, is forwarded to the detached process as
// --barrier-password-file so it can unseal a barrier-backed token store
// non-interactively (go-xkms#4). A --barrier-password VALUE is never
// forwarded on argv: that would put the barrier password in `ps` output for
// any local user to read. A password supplied only via --barrier-password
// (not --barrier-password-file or XKEY_BARRIER_PASSWORD, which the detached
// process inherits from its environment like any other exec.Command with no
// Env override) does not reach the background worker; use one of the other
// two non-interactive sources for --background --auto-refresh.
func startBackgroundRefresh(out io.Writer, worker oidcBackgroundRefresh) error {
	// Ensure log directory exists
	logDir := filepath.Dir(worker.logFile)
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return &WrappedError{Msg: "failed to create log directory", Err: err}
	}

	// Ensure PID directory exists
	self := oidcLoginWorker{name: worker.name, tokenStore: worker.tokenStore, tokenStoreSet: worker.tokenStoreSet}
	if err := os.MkdirAll(filepath.Dir(self.pidFile()), 0700); err != nil {
		return &WrappedError{Msg: "failed to create PID directory", Err: err}
	}

	// Open log file
	logFileHandle, err := os.OpenFile(worker.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return &WrappedError{Msg: "failed to open log file", Err: err}
	}

	// Build command to run ourselves with special --background-worker flag
	args := []string{
		"oidc", "login",
		"--background-worker",
		"--token-endpoint", worker.tokenEndpoint,
		"--issuer", worker.session.issuer,
		"--client-id", worker.session.clientID,
		"--session-id", worker.session.id,
		"--auto-refresh", strconv.Itoa(worker.autoRefresh),
		"--log-file", worker.logFile,
		"--provider-name", worker.name,
	}
	if worker.savedProvider != "" {
		args = append(args, "--provider", worker.savedProvider, "--provider-registration", worker.registration)
	}
	if worker.tokenStoreSet {
		// A system without /proc does not tell the directory a relative
		// path starts at.
		path := worker.tokenStore
		if path != "" {
			path = expandPath(path)
		}
		args = append(args, "--token-store", path)
	}
	if worker.execCmd != "" {
		args = append(args, "--exec", worker.execCmd)
	}
	if worker.encoding != "" {
		args = append(args, "--token-encoding", string(worker.encoding))
	}
	if worker.barrierPasswordFile != "" {
		args = append(args, "--barrier-password-file", worker.barrierPasswordFile)
	}

	cmd, err := backgroundWorkerCommand(args...)
	if err != nil {
		return &WrappedError{Msg: "failed to get executable path", Err: errors.Join(err, logFileHandle.Close())}
	}
	cmd.Stdout = logFileHandle
	cmd.Stderr = logFileHandle

	// The shared files are always locked before a store's own ones.
	shared := self.sharedPIDFiles()
	release, err := lockWorkerPIDFiles(shared)
	if err != nil {
		return errors.Join(err, logFileHandle.Close())
	}
	for _, file := range shared {
		if err := moveSharedPIDFile(file); err != nil {
			release()
			return errors.Join(err, logFileHandle.Close())
		}
	}
	// The worker of the login before this one can have the store under its
	// other name, and then also be in the files of that one.
	replaced := self.ownPIDFiles()
	if _, twoNames := self.otherName(); twoNames {
		replaced = self.pidFiles()
		releaseShared := release
		defer releaseShared()
		release, err = lockWorkerPIDFiles(self.givenPIDFiles())
	} else if self.tokenStoreSet {
		release()
		release, err = lockWorkerPIDFiles(replaced)
	}
	if err != nil {
		return errors.Join(err, logFileHandle.Close())
	}
	defer release()
	current, err := isStoredOIDCSession(worker.store, worker.session)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenLoadFailed, Cause: errors.Join(err, logFileHandle.Close())}
	}
	if !current {
		_, _ = fmt.Fprintf(out, "No background refresh started for '%s': a newer login or a logout replaced this session\n", worker.name)
		return logFileHandle.Close()
	}

	// This login replaced the stored session, so a worker of the login before
	// it has nothing left to refresh.
	for _, file := range replaced {
		stopped, err := stopPreviousWorker(out, file, self)
		if err == nil && stopped {
			err = os.Remove(file)
		}
		if err != nil {
			return errors.Join(err, logFileHandle.Close())
		}
	}
	for _, record := range self.records() {
		if record.state == processUnknown {
			_, _ = fmt.Fprintf(out, "Note: %s\n", record.unknownMessage())
		}
	}
	pidFile, err := self.newPIDFile()
	if err != nil {
		return errors.Join(err, logFileHandle.Close())
	}

	// Start the process
	if err := cmd.Start(); err != nil {
		return &WrappedError{Msg: "failed to start background process", Err: errors.Join(err, logFileHandle.Close())}
	}

	// Write PID file
	if err := fsutil.WriteFileAtomic(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		killErr := cmd.Process.Kill()
		return &WrappedError{Msg: "failed to write PID file", Err: errors.Join(err, killErr, logFileHandle.Close())}
	}

	// Don't wait for the process - let it run in background. There is no
	// caller left to report a cleanup failure to at this point, so each is
	// logged instead of dropped.
	go func() {
		if waitErr := cmd.Wait(); waitErr != nil {
			slog.Debug("oidc login: background worker exited with an error", "error", waitErr)
		}
		if closeErr := logFileHandle.Close(); closeErr != nil {
			slog.Warn("oidc login: failed to close background worker log file", "error", closeErr)
		}
		removeEndedWorker(pidFile, cmd.Process.Pid)
	}()

	_, _ = fmt.Fprintf(out, "Background refresh started for '%s'\n", worker.name)
	_, _ = fmt.Fprintf(out, "  PID:      %d\n", cmd.Process.Pid)
	_, _ = fmt.Fprintf(out, "  Log file: %s\n", worker.logFile)
	_, _ = fmt.Fprintf(out, "\nTo see running refreshes: xkey oidc status%s\n", self.storeFlag())
	_, _ = fmt.Fprintf(out, "To stop this one:         xkey oidc stop %s%s\n", shellQuote(worker.name), self.storeFlag())

	return nil
}

// removeEndedWorker removes pidFile once its worker, process pid, has ended.
func removeEndedWorker(pidFile string, pid int) {
	release, err := lockWorkerPIDFile(pidFile, 0)
	if err != nil {
		slog.Debug("oidc: left the PID file of an ended worker", "error", err)
		return
	}
	defer release()
	// A newer worker may have written its own PID by now.
	if data, err := os.ReadFile(pidFile); err != nil || string(data) != strconv.Itoa(pid) {
		return
	}
	if err := os.Remove(pidFile); err != nil {
		slog.Warn("oidc: failed to remove PID file", "error", err)
	}
}

// runBackgroundWorker runs the actual auto-refresh loop (called by background
// process). It reads the client secret from the saved provider the login
// named with --provider; --provider-name is only a label and loads nothing.
func runBackgroundWorker(cmd *cobra.Command, args []string) (err error) {
	tokenEndpoint, _ := cmd.Flags().GetString("token-endpoint")
	clientID, _ := cmd.Flags().GetString("client-id")
	tokenStore, _ := cmd.Flags().GetString("token-store")
	execCmd, _ := cmd.Flags().GetString("exec")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	logFile, _ := cmd.Flags().GetString("log-file")
	providerName, _ := cmd.Flags().GetString("provider-name")
	savedProvider, _ := cmd.Flags().GetString("provider")
	registration, _ := cmd.Flags().GetString("provider-registration")
	session := oidcSession{clientID: clientID}
	session.issuer, _ = cmd.Flags().GetString("issuer")
	session.id, _ = cmd.Flags().GetString("session-id")
	tokenEncodingStr, _ := cmd.Flags().GetString("token-encoding")
	tokenEncoding := oidc.TokenEncoding(tokenEncodingStr)

	// Open log file for writing
	var logWriter io.Writer = os.Stdout
	if logFile != "" {
		f, openErr := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if openErr != nil {
			return &WrappedError{Msg: "failed to open log file", Err: openErr}
		}
		defer func() {
			if closeErr := f.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
		}()
		logWriter = f
	}

	_, _ = fmt.Fprintf(logWriter, "[%s] Background refresh started for '%s'\n", time.Now().Format("2006-01-02 15:04:05"), providerName)
	_, _ = fmt.Fprintf(logWriter, "  Token endpoint: %s\n", tokenEndpoint)
	_, _ = fmt.Fprintf(logWriter, "  Refresh interval: %d seconds\n", autoRefresh)
	if execCmd != "" {
		_, _ = fmt.Fprintf(logWriter, "  Exec command: %s\n", execCmd)
	}
	_, _ = fmt.Fprintf(logWriter, "\n")

	clientSecret := func() (string, error) { return "", nil }
	if savedProvider != "" {
		// The endpoint and client come from the login, so a secret saved
		// for another registration must not go to them. The provider can
		// change while the worker runs, so every refresh reads it again.
		clientSecret = func() (string, error) {
			return readSavedSecret(tokenStore, savedProvider, registration)
		}
	}
	// Only a changed provider ends the worker. Any other failure to read the
	// secret may pass, and the refresh loop reads it again each time. Without
	// an interval there is no loop to do so.
	if _, secretErr := clientSecret(); secretErr != nil {
		if errors.Is(secretErr, ErrOIDCProviderChanged) || autoRefresh <= 0 {
			_, _ = fmt.Fprintf(logWriter, "  %v. Stopping auto-refresh.\n", secretErr)
			return secretErr
		}
		_, _ = fmt.Fprintf(logWriter, "  Error reading the saved provider: %v\n", secretErr)
	}

	// Opened once for the life of this (detached) process, exactly as the
	// foreground loop opens it once for the life of runOIDCLogin: a
	// barrier-backed store is unsealed here, not re-unsealed on every tick.
	tokenCLIStore, err := openOIDCTokenStore(cmd, tokenStore)
	if err != nil {
		return err
	}

	return runAutoRefreshWithSecret(tokenEndpoint, clientID, clientSecret, &session, tokenCLIStore, loginWorkerOf(cmd, providerName), execCmd, time.Duration(autoRefresh)*time.Second, logWriter, tokenEncoding, refreshLoopStop)
}

// workerLockTimeout bounds the wait for another command that replaces or
// stops the same worker. That one waits for previousWorkerStopTimeout at most.
const workerLockTimeout = 30 * time.Second

// lockWorkerPIDFile takes the lock that whoever replaces a worker, or removes
// its PID file, holds meanwhile. The lock is a file beside pidFile, which
// create (os.O_CREATE or 0) makes when it is missing; it stays there, and the
// system drops the lock itself when its holder ends.
func lockWorkerPIDFile(pidFile string, create int) (release func(), err error) {
	file, err := os.OpenFile(pidFile+".lock", os.O_RDWR|create, 0600)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to open the background worker lock", Err: err}
	}
	deadline := time.Now().Add(workerLockTimeout)
	for {
		locked, err := tryLockFile(file)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to take the background worker lock", Err: errors.Join(err, file.Close())}
		}
		if locked {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(&MessageError{Msg: "another command holds the background worker lock " + file.Name()}, file.Close())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() {
		if err := errors.Join(releaseLockFile(file), file.Close()); err != nil {
			slog.Debug("oidc: failed to release the background worker lock", "error", err)
		}
	}, nil
}

// lockPIDFiles takes the lock of every file that can name w's worker. Like a
// login, it takes those of the shared files first.
func (w oidcLoginWorker) lockPIDFiles() (release func(), err error) {
	releaseShared, err := lockWorkerPIDFiles(w.sharedPIDFiles())
	if err != nil {
		return nil, err
	}
	releaseGiven, err := lockWorkerPIDFiles(w.givenPIDFiles())
	if err != nil {
		releaseShared()
		return nil, err
	}
	return func() {
		releaseGiven()
		releaseShared()
	}, nil
}

// lockWorkerPIDFiles takes the lock of each of pidFiles, always in the same
// order, so that two commands never wait for each other. A file whose
// directory does not exist names no worker and needs no lock.
func lockWorkerPIDFiles(pidFiles []string) (release func(), err error) {
	var releases []func()
	release = func() {
		for _, unlock := range slices.Backward(releases) {
			unlock()
		}
	}
	for _, pidFile := range slices.Sorted(slices.Values(pidFiles)) {
		unlock, err := lockWorkerPIDFile(pidFile, os.O_CREATE)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		releases = append(releases, unlock)
	}
	return release, nil
}

// previousWorkerStopTimeout bounds the wait for a replaced worker to exit.
const previousWorkerStopTimeout = 2 * time.Second

// stopPreviousWorker ends the background worker the PID file names, and
// reports whether there is one. A PID can belong to an unrelated process by
// now, so only a process whose arguments are those of the worker for this name
// is signaled. A worker in the middle of a request exits after it; it cannot
// store the result over the new login's session, so the new worker does not
// wait longer for it.
func stopPreviousWorker(out io.Writer, pidFile string, worker oidcLoginWorker) (bool, error) {
	pid, running := isProcessRunning(pidFile)
	if !running {
		return false, nil
	}
	found, ok := readWorker(pid)
	if !ok || found.kind != loginWorker || found.startedAfter(pidFile) || !found.sameAs(worker) {
		return false, nil
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false, &WrappedError{Msg: "failed to find the previous background worker", Err: err}
	}
	if err := process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return false, &WrappedError{Msg: "failed to stop the previous background worker", Err: err}
	}
	deadline := time.Now().Add(previousWorkerStopTimeout)
	for isBackgroundWorker(pid, worker) {
		if time.Now().After(deadline) {
			_, _ = fmt.Fprintf(out, "The worker of the previous login (PID %d) stops after its current refresh\n", pid)
			return true, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = fmt.Fprintf(out, "Stopped the worker of the previous login (PID %d)\n", pid)
	return true, nil
}

// workerExecutable returns the path of the program a worker runs. Tests
// replace it, as their stand-ins run another one.
var workerExecutable = os.Executable

// commandLineTimeout bounds the wait for the arguments of a process that has
// just started. They take less than a millisecond unless the system is busy.
const commandLineTimeout = 2 * time.Second

// workerStartTolerance is how long after its PID file a worker can seem to have
// started.
const workerStartTolerance = 10 * time.Second

// readCommandLine reads the arguments of the process at proc, its directory
// in /proc. Tests replace it to show a process that has just started.
var readCommandLine = func(proc string) ([]byte, error) { return os.ReadFile(proc + "/cmdline") }

// isBackgroundWorker reports whether process pid is the background worker of
// the login that want describes.
func isBackgroundWorker(pid int, want oidcLoginWorker) bool {
	worker, ok := readLoginWorker(pid)
	return ok && worker.sameAs(want)
}

// oidcLoginWorker says which login a background worker refreshes.
type oidcLoginWorker struct {
	name          string
	tokenStore    string
	tokenStoreSet bool // whether the login was given --token-store
}

// sameAs reports whether both workers refresh the same provider in the same
// token store.
func (w oidcLoginWorker) sameAs(other oidcLoginWorker) bool {
	return cmp.Or(w.name, "default") == cmp.Or(other.name, "default") && w.sameStore(other)
}

// sameStore reports whether both workers use the same token store. Without
// --token-store that is the barrier, or the data directory as a plain one,
// which the user can also give by its path.
func (w oidcLoginWorker) sameStore(other oidcLoginWorker) bool {
	if !w.tokenStoreSet && !other.tokenStoreSet {
		return true
	}
	path, plain := w.plainStorePath()
	otherPath, otherPlain := other.plainStorePath()
	return plain && otherPlain && path == otherPath
}

// The subcommands of `xkey oidc` that start a background worker.
const (
	loginWorker = "login"
	awsWorker   = "aws"
)

// backgroundWorker is what the command line of a background worker tells.
type backgroundWorker struct {
	oidcLoginWorker        // only the name is set for an awsWorker
	kind            string // loginWorker or awsWorker
	logFile         string
	started         time.Time // zero when /proc told the rest
}

// readLoginWorker reads from the command line of process pid which login it
// refreshes. ok is false when the process is not an `oidc login` background
// worker of this program, or when the system does not tell.
func readLoginWorker(pid int) (worker oidcLoginWorker, ok bool) {
	found, ok := readWorker(pid)
	return found.oidcLoginWorker, ok && found.kind == loginWorker
}

// hasExited reports whether process pid has ended and only waits for its
// parent. The system does not show its program any more.
func hasExited(pid int) bool {
	if !hasProc() {
		process, err := readSystemProcess(pid)
		return err == nil && process.ended
	}
	_, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	return errors.Is(err, os.ErrNotExist)
}

// readWorker reads from the command line of process pid which worker it is.
// ok is false when the process is not a background worker of this program, or
// when the system does not tell. A worker that another version started can run
// from another directory, so the name of the program is what counts.
func readWorker(pid int) (worker backgroundWorker, ok bool) {
	want, err := workerExecutable()
	if err != nil {
		return backgroundWorker{}, false
	}
	// For a moment after its start a process already shows its program, but
	// still an empty command line. The program is read again each time, as it
	// is gone once the process has ended.
	var process processInfo
	for deadline := time.Now().Add(commandLineTimeout); ; time.Sleep(time.Millisecond) {
		process, err = readProcess(pid)
		if err != nil || process.ended || filepath.Base(process.program) != filepath.Base(want) {
			return backgroundWorker{}, false
		}
		if len(process.args) > 0 {
			break
		}
		if time.Now().After(deadline) {
			return backgroundWorker{}, false
		}
	}
	args := process.args
	worker.started = process.started
	if len(args) < 3 || args[1] != "oidc" || (args[2] != loginWorker && args[2] != awsWorker) {
		return backgroundWorker{}, false
	}
	worker.kind = args[2]
	// Both commands give every flag but --background-worker a value of its
	// own. A value, such as the --exec command, is never read as a flag.
	region := ""
	for i := 3; i < len(args); i++ {
		flag := args[i]
		if flag == "--background-worker" {
			ok = true
			continue
		}
		i++
		if i == len(args) {
			break
		}
		switch flag {
		case "--provider-name":
			worker.name = args[i]
		case "--region":
			region = args[i]
		case "--log-file":
			worker.logFile = args[i]
		case "--token-store":
			worker.tokenStore, worker.tokenStoreSet = args[i], true
		}
	}
	if worker.kind == awsWorker && worker.name == "" {
		worker.name = "aws-" + region
	}
	// A relative path starts at the worker's directory, not at this one's.
	if ok && worker.tokenStoreSet && !filepath.IsAbs(worker.tokenStore) && !strings.HasPrefix(worker.tokenStore, "~/") {
		dir, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
		if err != nil {
			return backgroundWorker{}, false
		}
		worker.tokenStore = filepath.Join(dir, worker.tokenStore)
	}
	return worker, ok
}

// isProcessRunning checks if a process with the given PID file is running.
// startedAfter reports whether the worker started after pidFile was written. The
// process the file names has ended then, and its PID is another one's. The
// system tells the time in whole seconds, and its clock can be set meanwhile.
func (b backgroundWorker) startedAfter(pidFile string) bool {
	if b.started.IsZero() {
		return false
	}
	info, err := os.Stat(pidFile)
	return err != nil || b.started.After(info.ModTime().Add(workerStartTolerance))
}

func isProcessRunning(pidFile string) (int, bool) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}

	// Check if process exists
	process, err := os.FindProcess(pid)
	if err != nil {
		return pid, false
	}

	// On Unix, FindProcess always succeeds. Send signal 0 to check if process exists.
	err = process.Signal(syscall.Signal(0))
	return pid, err == nil
}

// noWorkerError reports that no background worker of provider name runs.
func noWorkerError(name string) error {
	return &MessageError{Msg: fmt.Sprintf("no running process for '%s'", name)}
}

// removeStalePIDFile removes pidFile unless a login has started a worker and
// named it there since the caller read the file.
func removeStalePIDFile(pidFile string) error {
	release, err := lockWorkerPIDFile(pidFile, os.O_CREATE)
	if err != nil {
		return err
	}
	defer release()
	if _, running := isProcessRunning(pidFile); running {
		return nil
	}
	if err := os.Remove(pidFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// runOIDCStatus shows running background refresh processes.
func runOIDCStatus(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	tokenStore, _ := cmd.Flags().GetString("token-store")
	records, err := loginWorkerOf(cmd, "").allRecords()
	if err != nil {
		return err
	}

	var running []OIDCBackgroundProcess
	var unknown []workerRecord
	for _, record := range records {
		pidFile, providerName := record.file, record.name
		if record.state == processUnknown {
			unknown = append(unknown, record)
			continue
		}
		if record.state == processEnded {
			// Clean up stale PID file. A failure here is not fatal to
			// listing (the next invocation will retry), but it is logged
			// since a persistently unremovable PID file would otherwise
			// keep reappearing here silently.
			if rmErr := removeStalePIDFile(pidFile); rmErr != nil {
				slog.Debug("oidc: failed to remove stale PID file", "path", pidFile, "error", rmErr)
			}
			continue
		}

		startTime := time.Time{}
		if info, err := os.Stat(pidFile); err == nil {
			startTime = info.ModTime()
		}

		// The worker knows its log file. A relative path of an earlier
		// version starts at a directory that does not show here, so try the
		// provider config then, and fall back to the default.
		logFile := record.worker.logFile
		if !filepath.IsAbs(logFile) {
			logFile = ""
		}
		if provider, err := loadProvider(tokenStore, providerName); logFile == "" && err == nil && provider.LogFile != "" {
			// Provider log file is already stored as absolute path
			logFile = provider.LogFile
		}
		if logFile == "" {
			logFile = getDefaultLogFile(tokenStore, providerName)
		}

		// Try to load refresh status
		var status *OIDCRefreshStatus
		if s, err := record.refreshStatus(startTime); err == nil {
			status = s
		}

		running = append(running, OIDCBackgroundProcess{
			Provider:  providerName,
			PID:       record.pid,
			StartedAt: startTime,
			LogFile:   logFile,
			Status:    status,
		})
	}

	defer func() {
		for _, record := range unknown {
			_, _ = fmt.Fprintf(out, "Note: %s\n", record.unknownMessage())
		}
	}()
	if len(running) == 0 {
		_, _ = fmt.Fprintln(out, "No background refresh processes running.")
		return nil
	}

	_, _ = fmt.Fprintf(out, "Background Refresh Processes (%d):\n\n", len(running))
	for _, proc := range running {
		_, _ = fmt.Fprintf(out, "  Provider:     %s\n", proc.Provider)
		_, _ = fmt.Fprintf(out, "  PID:          %d\n", proc.PID)
		if !proc.StartedAt.IsZero() {
			_, _ = fmt.Fprintf(out, "  Started:      %s (%s ago)\n", proc.StartedAt.Format("2006-01-02 15:04:05"), formatDuration(time.Since(proc.StartedAt)))
		}
		// Display refresh status if available
		if proc.Status != nil {
			statusIcon := "✓"
			if proc.Status.LastStatus == "error" {
				statusIcon = "✗"
			}
			if !proc.Status.LastRefresh.IsZero() {
				_, _ = fmt.Fprintf(out, "  Last Refresh: %s (%s ago) %s\n",
					proc.Status.LastRefresh.Format("2006-01-02 15:04:05"),
					formatDuration(time.Since(proc.Status.LastRefresh)),
					statusIcon)
			}
			if !proc.Status.NextRefresh.IsZero() && proc.Status.NextRefresh.After(time.Now()) {
				_, _ = fmt.Fprintf(out, "  Next Refresh: in %s\n", formatDuration(time.Until(proc.Status.NextRefresh)))
			}
			_, _ = fmt.Fprintf(out, "  Refreshes:    %d", proc.Status.RefreshCount)
			switch {
			case proc.Status.LastStatus == "success":
				_, _ = fmt.Fprintf(out, " successful\n")
			case proc.Status.LastError != "":
				_, _ = fmt.Fprintf(out, " (last error: %s)\n", proc.Status.LastError)
			default:
				_, _ = fmt.Fprintln(out)
			}
		}
		_, _ = fmt.Fprintf(out, "  Log file:     %s\n", proc.LogFile)
		_, _ = fmt.Fprintln(out)
	}

	return nil
}

// runOIDCStop stops a background refresh process.
func runOIDCStop(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	stopAll, _ := cmd.Flags().GetBool("all")

	if stopAll {
		records, err := loginWorkerOf(cmd, "").allRecords()
		if err != nil {
			return err
		}
		if len(records) == 0 {
			_, _ = fmt.Fprintln(out, "No background refresh processes running.")
			return nil
		}

		slices.SortStableFunc(records, func(a, b workerRecord) int { return strings.Compare(a.name, b.name) })
		stopped := 0
		for _, record := range records {
			var err error
			switch record.state {
			case processWorker:
				// The workers that are left have their own records here.
				_, err = loginWorkerOf(cmd, record.name).stopOne(out, record.worker.kind)
			case processUnknown:
				err = &MessageError{Msg: record.unknownMessage()}
			default:
				err = errors.Join(noWorkerError(record.name), removeStalePIDFile(record.file))
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %s: %v\n", record.name, err)
			} else {
				stopped++
			}
		}

		if stopped == 0 {
			_, _ = fmt.Fprintln(out, "No background refresh processes were running.")
		} else {
			_, _ = fmt.Fprintf(out, "Stopped %d background refresh process(es).\n", stopped)
		}
		return nil
	}

	if len(args) == 0 {
		return ErrOIDCMissingProviderArg
	}

	return loginWorkerOf(cmd, args[0]).stop(out, "")
}

// stop ends w's background worker as stopOne does, and names each other
// worker that still runs under the same name with the command that stops it.
func (w oidcLoginWorker) stop(out io.Writer, kind string) error {
	left, err := w.stopOne(out, kind)
	if err != nil {
		return err
	}
	for _, record := range left {
		_, _ = fmt.Fprintf(out, "Note: the worker of 'xkey oidc %s' (PID %d) has the same name and still runs; stop it with: xkey oidc stop %s%s\n",
			record.worker.kind, record.pid, shellQuote(w.name), w.storeFlag())
	}
	return nil
}

// stopOne ends w's background worker. It chooses the PID file and ends the
// process under the locks that every command which moves or replaces a worker
// takes, so the worker it ends is the one it chose. A process that is not
// known to be that worker gets no signal.
//
// kind is the command that started the worker. When it is empty, the worker of
// a login goes before the one of the AWS provider of the same name.
// It returns the other workers it could have chosen, which still run.
func (w oidcLoginWorker) stopOne(out io.Writer, kind string) (left []workerRecord, err error) {
	if len(w.records()) == 0 {
		return nil, noWorkerError(w.name)
	}
	release, err := w.lockPIDFiles()
	if err != nil {
		return nil, err
	}
	defer release()
	notStopped := noWorkerError(w.name)
	var workers []workerRecord
	for _, record := range w.records() {
		switch record.state {
		case processWorker:
			if record.isWorker(kind) {
				workers = append(workers, record)
			}
		case processUnknown:
			notStopped = errors.Join(notStopped, &MessageError{Msg: record.unknownMessage()})
		case processEnded:
			if err := os.Remove(record.file); err != nil && !errors.Is(err, os.ErrNotExist) {
				notStopped = errors.Join(notStopped, err)
			}
		}
	}
	if len(workers) == 0 {
		return nil, notStopped
	}
	chosen := workers[max(0, slices.IndexFunc(workers, func(record workerRecord) bool { return record.isWorker(loginWorker) }))]
	if err := stopProcess(out, chosen.file, w.name); err != nil {
		return nil, err
	}
	// Two files can name one process.
	named := []int{chosen.pid}
	for _, record := range workers {
		if !slices.Contains(named, record.pid) {
			named = append(named, record.pid)
			left = append(left, record)
		}
	}
	return left, nil
}

// stopProcess stops a process by PID file, whose lock the caller holds.
func stopProcess(out io.Writer, pidFile, providerName string) error {
	pid, running := isProcessRunning(pidFile)
	if !running {
		// Clean up the stale file; a failed removal doesn't change that
		// there is no running process to stop, but it is joined in so it
		// isn't lost. The file already being gone is not a failure worth
		// reporting.
		notRunningErr := noWorkerError(providerName)
		if rmErr := os.Remove(pidFile); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(notRunningErr, rmErr)
		}
		return notRunningErr
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		return &WrappedError{Msg: "failed to find process", Err: err}
	}

	if err := process.Signal(syscall.SIGTERM); err != nil {
		return &WrappedError{Msg: "failed to stop process", Err: err}
	}

	// Wait a moment for graceful shutdown
	time.Sleep(100 * time.Millisecond)

	// The process is already stopped at this point, so a failure removing
	// its PID file is reported to the user rather than the command, which
	// has already succeeded at what it was asked to do.
	if rmErr := os.Remove(pidFile); rmErr != nil {
		_, _ = fmt.Fprintf(out, "Warning: failed to remove PID file %s: %v\n", pidFile, rmErr)
	}

	_, _ = fmt.Fprintf(out, "Stopped background refresh for '%s' (PID %d)\n", providerName, pid)
	return nil
}

// runAWSProviderLogin handles login for AWS-type providers.
func runAWSProviderLogin(cmd *cobra.Command, provider *OIDCProvider) error {
	keyKind, err := awsDPoPKeySetting(provider.AWSDPoPKey)
	if err != nil {
		return err
	}

	// Get CLI flag overrides
	background, _ := cmd.Flags().GetBool("background")
	logFile, _ := cmd.Flags().GetString("log-file")
	autoRefresh, _ := cmd.Flags().GetInt("auto-refresh")
	execCmd, _ := cmd.Flags().GetString("exec")
	noBrowser, _ := cmd.Flags().GetBool("no-browser")

	// Apply provider defaults
	if !background && provider.Background {
		background = provider.Background
	}
	if logFile == "" && provider.LogFile != "" {
		logFile = provider.LogFile
	}
	if autoRefresh == 0 && provider.AutoRefresh > 0 {
		autoRefresh = provider.AutoRefresh
	}
	if execCmd == "" && provider.Exec != "" {
		execCmd = provider.Exec
	}

	region := provider.AWSRegion
	profile := provider.AWSProfile
	if profile == "" {
		profile = "default"
	}
	credentialsFile := provider.AWSCredentialsFile
	if credentialsFile == "" {
		credentialsFile = "~/.aws/credentials"
	}
	output := provider.AWSOutput
	if output == "" {
		output = "aws-credentials"
	}
	crossDevice := provider.AWSCrossDevice
	// sessionStoreExplicit reflects whether this provider was actually
	// configured with a --session-store value at `providers add` time
	// (runOIDCProvidersAdd only persists AWSSessionStore when its own
	// --session-store flag was explicitly set): a real configuration choice
	// bypasses barrier auto-detection for a plain file at that exact path,
	// exactly like `xkey oidc aws --session-store` does directly; an unset
	// provider follows the barrier-or-fallback decision, rooted at the
	// shared xkey data directory.
	sessionStoreExplicit := provider.AWSSessionStore != ""
	sessionStore := provider.AWSSessionStore
	if sessionStore == "" {
		sessionStore = "~/.xkey/aws-session"
	}

	callback, err := resolveOIDCCallback(cmd)
	if err != nil {
		return err
	}

	// Call the AWS login implementation directly
	return runAWSLoginWithKey(
		cmd,
		cmd.OutOrStdout(),
		region,
		profile,
		crossDevice,
		noBrowser,
		output,
		credentialsFile,
		execCmd,
		autoRefresh,
		sessionStore,
		sessionStoreExplicit,
		background,
		logFile,
		provider.Name,
		callback,
		keyKind,
	)
}

func init() {
	// Register oidc command with root
	RootCmd.AddCommand(OIDCCmd)

	// Add subcommands to oidc command
	OIDCCmd.AddCommand(oidcLoginCmd)
	OIDCCmd.AddCommand(oidcTokenCmd)
	OIDCCmd.AddCommand(oidcRefreshCmd)
	OIDCCmd.AddCommand(oidcLogoutCmd)
	OIDCCmd.AddCommand(oidcProvidersCmd)
	OIDCCmd.AddCommand(oidcStatusCmd)
	OIDCCmd.AddCommand(oidcStopCmd)

	// Add provider subcommands
	oidcProvidersCmd.AddCommand(oidcProvidersListCmd)
	oidcProvidersCmd.AddCommand(oidcProvidersAddCmd)
	oidcProvidersCmd.AddCommand(oidcProvidersRemoveCmd)

	// oidc login flags
	oidcLoginCmd.Flags().String("provider", "", "Use saved provider configuration by name")
	oidcLoginCmd.Flags().String("issuer", "", "OIDC provider issuer URL")
	oidcLoginCmd.Flags().String("client-id", "", "OAuth2 client ID")
	oidcLoginCmd.Flags().String("client-secret", "", "OAuth2 client secret (optional)")
	oidcLoginCmd.Flags().String("redirect-url", "", "Callback URL (default: http://localhost:<oidc.callback_port>/callback)")
	registerOIDCCallbackFlags(oidcLoginCmd.Flags())
	oidcLoginCmd.Flags().String("scopes", defaultOIDCScopes, "Scopes to request (comma-separated)")
	oidcLoginCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
	oidcLoginCmd.Flags().Bool("no-browser", false, "Don't open browser, print URL instead")
	oidcLoginCmd.Flags().String("exec", "", "Execute script after login (receives JSON payload via stdin)")
	oidcLoginCmd.Flags().Int("auto-refresh", 0, "Auto-refresh interval in seconds (0 to disable)")
	oidcLoginCmd.Flags().Bool("background", false, "Run auto-refresh in background (requires --auto-refresh)")
	oidcLoginCmd.Flags().String("log-file", "", "Log file for background refresh (default: auto-generated)")
	oidcLoginCmd.Flags().String("authorization-endpoint", "", "Manual authorization endpoint (skips discovery; requires --token-endpoint and --jwks-uri)")
	oidcLoginCmd.Flags().String("token-endpoint", "", "Manual token endpoint (skips discovery; requires --authorization-endpoint and --jwks-uri)")
	oidcLoginCmd.Flags().String("jwks-uri", "", "Manual JWKS URI (skips discovery; requires --authorization-endpoint and --token-endpoint)")
	oidcLoginCmd.Flags().String("userinfo-endpoint", "", "Manual userinfo endpoint (optional; only used with manual endpoints)")
	oidcLoginCmd.Flags().String("token-encoding", "", "Token request body encoding: form (default) or json")
	addBarrierPasswordFlags(oidcLoginCmd)

	// Hidden flags for background worker mode (used internally). Note
	// --token-endpoint above is dual-purpose: a user-supplied manual
	// endpoint and the resolved endpoint carried across the re-exec.
	oidcLoginCmd.Flags().Bool("background-worker", false, "Internal: run as background worker")
	oidcLoginCmd.Flags().String("provider-name", "", "Internal: provider name for PID file")
	oidcLoginCmd.Flags().String("session-id", "", "Internal: ID of the login the worker refreshes")
	oidcLoginCmd.Flags().String("provider-registration", "", "Internal: registration of --provider the login selected")
	_ = oidcLoginCmd.Flags().MarkHidden("background-worker")
	_ = oidcLoginCmd.Flags().MarkHidden("session-id")
	_ = oidcLoginCmd.Flags().MarkHidden("provider-registration")
	_ = oidcLoginCmd.Flags().MarkHidden("provider-name")

	// oidc token flags
	oidcTokenCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
	oidcTokenCmd.Flags().Bool("show-full", false, "Show full token values")
	addBarrierPasswordFlags(oidcTokenCmd)

	// oidc refresh flags
	oidcRefreshCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
	oidcRefreshCmd.Flags().String("provider", "", "Use saved provider configuration by name (required for manual-endpoint providers)")
	addBarrierPasswordFlags(oidcRefreshCmd)

	// oidc logout flags
	oidcLogoutCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
	oidcLogoutCmd.Flags().Bool("all", false, "Clear all stored tokens")
	addBarrierPasswordFlags(oidcLogoutCmd)

	// oidc status flags
	oidcStatusCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")

	// oidc stop flags
	oidcStopCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
	oidcStopCmd.Flags().Bool("all", false, "Stop all background refresh processes")

	// oidc providers list flags
	oidcProvidersListCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")

	// oidc providers add flags
	oidcProvidersAddCmd.Flags().String("name", "", "Provider name (required)")
	oidcProvidersAddCmd.Flags().String("type", "oidc", "Provider type: oidc (default) or aws")

	// Standard OIDC flags
	oidcProvidersAddCmd.Flags().String("issuer", "", "OIDC provider issuer URL (required for type=oidc)")
	oidcProvidersAddCmd.Flags().String("client-id", "", "OAuth2 client ID (required for type=oidc)")
	oidcProvidersAddCmd.Flags().String("client-secret", "", "OAuth2 client secret (optional)")
	oidcProvidersAddCmd.Flags().String("redirect-url", "", "Callback URL (default: http://localhost:<oidc.callback_port>/callback)")
	registerOIDCCallbackFlags(oidcProvidersAddCmd.Flags())
	oidcProvidersAddCmd.Flags().String("scopes", "", "Scopes to request (comma-separated)")
	oidcProvidersAddCmd.Flags().String("authorization-endpoint", "", "Manual authorization endpoint (skips discovery; requires --token-endpoint and --jwks-uri)")
	oidcProvidersAddCmd.Flags().String("token-endpoint", "", "Manual token endpoint (skips discovery; requires --authorization-endpoint and --jwks-uri)")
	oidcProvidersAddCmd.Flags().String("jwks-uri", "", "Manual JWKS URI (skips discovery; requires --authorization-endpoint and --token-endpoint)")
	oidcProvidersAddCmd.Flags().String("userinfo-endpoint", "", "Manual userinfo endpoint (optional; only used with manual endpoints)")
	oidcProvidersAddCmd.Flags().String("token-encoding", "", "Token request body encoding: form (default) or json")

	// AWS-specific flags
	oidcProvidersAddCmd.Flags().StringP("region", "r", "", "AWS region (required for type=aws)")
	oidcProvidersAddCmd.Flags().String("profile", "default", "AWS profile name")
	oidcProvidersAddCmd.Flags().String("credentials-file", "~/.aws/credentials", "AWS credentials file path")
	oidcProvidersAddCmd.Flags().StringP("output", "o", "aws-credentials", "AWS output mode: aws-credentials, json, exec, none")
	registerAWSDPoPKeyFlag(oidcProvidersAddCmd.Flags())
	oidcProvidersAddCmd.Flags().Bool("cross-device", false, "Enable AWS cross-device authentication")
	oidcProvidersAddCmd.Flags().String("session-store", "~/.xkey/aws-session", "Directory of an unencrypted AWS session store (bypasses the barrier when set)")

	// Common flags
	oidcProvidersAddCmd.Flags().String("exec", "", "Script to execute after login")
	oidcProvidersAddCmd.Flags().Int("auto-refresh", 0, "Auto-refresh interval in seconds (0 to disable)")
	oidcProvidersAddCmd.Flags().Bool("background", false, "Run auto-refresh in background by default")
	oidcProvidersAddCmd.Flags().String("log-file", "", "Log file for background refresh")
	oidcProvidersAddCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")

	// oidc providers remove flags
	oidcProvidersRemoveCmd.Flags().String("token-store", defaultOIDCTokenStorePath, "Directory of an unencrypted token store (bypasses the barrier when set)")
}
