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

package services

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	wailsruntime "github.com/automate-the-things/go-xkey/pkg/gui/wailsrt"
	oidcaws "github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	"github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/jeremyhahn/go-xkms/sdk/go/urlsafety"
	"github.com/pkg/browser"
)

// Default OIDC service configuration values.
const (
	oidcCallbackTimeout = 5 * time.Minute
	oidcProvidersFile   = "oidc-providers.json"
	oidcScriptsDir      = "oidc-scripts"

	// oidcProvidersBackendKey is the storage key used for provider
	// configuration when persisting through a storage.Backend.
	oidcProvidersBackendKey = "providers.json"

	// oidcTokenSaveContext is the message put before the store's own error
	// when the token store refuses the tokens the provider issued.
	oidcTokenSaveContext = "oidc_service: the tokens could not be stored"
)

// OIDCProviderType distinguishes standard OIDC from AWS.
type OIDCProviderType string

const (
	// OIDCProviderTypeStandard is a standard OIDC provider with discovery.
	OIDCProviderTypeStandard OIDCProviderType = "oidc"

	// OIDCProviderTypeAWS is an AWS signin provider.
	OIDCProviderTypeAWS OIDCProviderType = "aws"
)

// OIDCProviderEntry is the GUI-facing provider configuration.
type OIDCProviderEntry struct {
	Name         string           `json:"name"`
	Type         OIDCProviderType `json:"type"`
	Template     string           `json:"template,omitempty"`
	Issuer       string           `json:"issuer"`
	ClientID     string           `json:"client_id"`
	ClientSecret string           `json:"client_secret,omitempty"`
	RedirectURL  string           `json:"redirect_url"`
	Scopes       []string         `json:"scopes"`
	Exec         string           `json:"exec,omitempty"`
	AutoRefresh  int              `json:"auto_refresh"`
	Background   bool             `json:"background"`
	LogFile      string           `json:"log_file,omitempty"`
	DPoP         bool             `json:"dpop,omitempty"`
	// AWS-specific fields.
	AWSRegion          string `json:"aws_region,omitempty"`
	AWSProfile         string `json:"aws_profile,omitempty"`
	AWSCredentialsFile string `json:"aws_credentials_file,omitempty"`
	AWSOutput          string `json:"aws_output,omitempty"`
	AWSCrossDevice     bool   `json:"aws_cross_device,omitempty"`
	AWSSessionStore    string `json:"aws_session_store,omitempty"`
}

// OIDCProviderTemplateInfo is the GUI-facing template summary.
type OIDCProviderTemplateInfo struct {
	Name           string           `json:"name"`
	Description    string           `json:"description"`
	Issuer         string           `json:"issuer"`
	Scopes         []string         `json:"scopes"`
	RequiresRegion bool             `json:"requires_region"`
	RequiresIssuer bool             `json:"requires_issuer"`
	Type           OIDCProviderType `json:"type"`
	DPoP           bool             `json:"dpop"`
}

// OIDCTokenInfo is the GUI-facing token information.
type OIDCTokenInfo struct {
	Provider   string   `json:"provider"`
	Issuer     string   `json:"issuer"`
	Subject    string   `json:"subject"`
	Email      string   `json:"email"`
	Name       string   `json:"name"`
	ExpiresAt  string   `json:"expires_at"`
	ExpiresIn  int64    `json:"expires_in"`
	Scopes     []string `json:"scopes"`
	IsExpired  bool     `json:"is_expired"`
	HasRefresh bool     `json:"has_refresh"`
	HasDPoP    bool     `json:"has_dpop"`
}

// OIDCLoginResult contains the result of a login operation.
type OIDCLoginResult struct {
	Success bool           `json:"success"`
	Token   *OIDCTokenInfo `json:"token,omitempty"`
	Error   string         `json:"error,omitempty"`
}

// OIDCRefreshStatus represents background refresh status.
type OIDCRefreshStatus struct {
	Provider     string `json:"provider"`
	Running      bool   `json:"running"`
	LastRefresh  string `json:"last_refresh,omitempty"`
	NextRefresh  string `json:"next_refresh,omitempty"`
	RefreshCount int    `json:"refresh_count"`
	LastStatus   string `json:"last_status,omitempty"`
	LastError    string `json:"last_error,omitempty"`
}

// OIDCExecResult contains the result of script execution.
type OIDCExecResult struct {
	Success  bool   `json:"success"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Error    string `json:"error,omitempty"`
}

// OIDCSavedScript describes a script saved to the data directory.
type OIDCSavedScript struct {
	Name     string `json:"name"`
	FileName string `json:"file_name"`
}

// oidcExecPayload is the JSON structure passed to exec scripts.
type oidcExecPayload struct {
	Provider     string   `json:"provider"`
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token,omitempty"`
	IDToken      string   `json:"id_token,omitempty"`
	ExpiresAt    string   `json:"expires_at"`
	ExpiresIn    int      `json:"expires_in"`
	Scopes       []string `json:"scopes"`
	Subject      string   `json:"subject,omitempty"`
	Email        string   `json:"email,omitempty"`
	Name         string   `json:"name,omitempty"`
}

// oidcProvidersConfig is the on-disk provider configuration file structure.
type oidcProvidersConfig struct {
	Providers []OIDCProviderEntry `json:"providers"`
}

// refreshProcess tracks a background refresh goroutine.
type refreshProcess struct {
	provider string
	cancel   context.CancelFunc
	status   atomic.Pointer[OIDCRefreshStatus]
}

// BrowserOpenFunc allows tests to replace the browser open call.
type BrowserOpenFunc func(url string) error

// validatedBrowserOpen wraps open so that every URL it is handed passes
// urlsafety.ValidateLaunchURL first. The authorization URL it launches is
// built around an authorization_endpoint that provider discovery already
// requires to be https-or-loopback (see the oidc package), but this is the
// point where it actually reaches a subprocess -- including for providers
// configured with SkipDiscovery, which bypass that check -- so it gets its
// own guard rather than trusting the caller (go-xkms#1275).
func validatedBrowserOpen(open BrowserOpenFunc) BrowserOpenFunc {
	return func(rawURL string) error {
		validated, err := urlsafety.ValidateLaunchURL(rawURL)
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrOIDCInvalidLaunchURL, Cause: err}
		}
		return open(validated.String())
	}
}

// OIDCService manages OIDC authentication for the xKey GUI. It is bound
// to the Wails runtime so every exported method is callable from the frontend.
type OIDCService struct {
	ctx           context.Context
	log           *slog.Logger
	dataDir       string
	backend       xkms.StorageBackend
	backendPrefix string
	// Lock order: tokenWriteMu, then providersMu, then refreshMu, then
	// tokenStoreMu. A caller can skip a lock, but never takes an earlier one
	// while it holds a later one.
	//
	// tokenWriteMu makes the check and the save of a login or a refresh one
	// step for Logout, whose delete then either follows the save or prevents
	// it, and for the deletion or rename of a provider, which ends the logins
	// only after the provider list was saved. It is the only one of the four that is held during a store call.
	//
	// tokenStoreMu guards tokenStore, tokenStoreChanges and logins. It is
	// also held from the check of a tokenUse to the start of the process or
	// the registration of the refresh loop that depends on it, but never
	// while that process runs, nor during a store call, a network call or the
	// browser.
	tokenWriteMu sync.Mutex
	tokenStoreMu sync.Mutex
	tokenStore   oidc.TokenStore
	// tokenStoreChanges counts the calls of SetTokenStore, so that a login
	// can tell whether the store it took is still the active one.
	tokenStoreChanges uint64
	// logins has the state of the logins of each provider, by its name.
	logins       map[string]*providerLogins
	providers    map[string]*OIDCProviderEntry
	providersMu  sync.RWMutex
	refreshProcs map[string]*refreshProcess
	refreshMu    sync.Mutex
	browserOpen  BrowserOpenFunc
	callback     oidc.Callback
	callbackErr  error

	// awsAuthorizeEndpoint and awsTokenEndpoint override the AWS sign-in
	// endpoints Login uses for OIDCProviderTypeAWS providers; empty means
	// the real regional endpoints. Set only by tests, through
	// SetAWSEndpointOverrides.
	awsAuthorizeEndpoint string
	awsTokenEndpoint     string

	// bindCallback opens the listeners of a login's callback server in place
	// of oidc.BindCallback, for the addresses the login would bind. Set only
	// by tests; nil in production.
	bindCallback func(addrs []string) ([]net.Listener, error)

	// beforeStart runs between the check of a tokenUse and the start that
	// depends on it. Set only by tests; nil in production.
	beforeStart func()
}

// NewOIDCService creates a new OIDCService.
func NewOIDCService(log *slog.Logger) *OIDCService {
	if log == nil {
		log = slog.Default()
	}
	defaults := xkeyconfig.DefaultConfig().OIDC
	return &OIDCService{
		log:          log.With("service", "oidc"),
		providers:    make(map[string]*OIDCProviderEntry),
		refreshProcs: make(map[string]*refreshProcess),
		browserOpen:  validatedBrowserOpen(browser.OpenURL),
		callback:     oidc.Callback{Host: defaults.CallbackHost, Port: defaults.CallbackPort},
	}
}

// SetCallback configures the local callback listener from the oidc section
// of the unified config: the host the listener binds and the port of the
// default redirect URL. Unset, the built-in defaults apply (#140, item 8).
func (s *OIDCService) SetCallback(host string, port int) {
	s.providersMu.Lock()
	defer s.providersMu.Unlock()
	s.callback = oidc.Callback{Host: host, Port: port}
	s.callbackErr = nil
}

// SetCallbackUnavailable records that the oidc section could not be loaded,
// so Login fails closed with the cause instead of binding the built-in
// defaults in place of whatever the operator configured. SetCallback clears
// it.
func (s *OIDCService) SetCallbackUnavailable(err error) {
	s.providersMu.Lock()
	defer s.providersMu.Unlock()
	s.callbackErr = err
}

// Callback returns the local callback listener configuration.
func (s *OIDCService) Callback() oidc.Callback {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()
	return s.callback
}

// callbackReady returns the error recorded by SetCallbackUnavailable, if any.
func (s *OIDCService) callbackReady() error {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()
	return s.callbackErr
}

// SetDataDir points provider configuration and saved scripts at the given
// data directory and loads any existing providers. This is the fallback
// path used when no barrier backend is available.
//
// go-qrdb's seal barrier is the ONE at-rest encryption xkey relies on; there
// is no independent key this process can use to encrypt an OIDC token file
// on disk, and a file "encrypted" with a key compiled into the binary is not
// encrypted at all. So without a barrier, OIDC access and refresh tokens are
// held on a DAO factory over an in-memory store only: they never touch disk,
// and they do not survive a restart (go-xkms#1203). SetBackend is the
// barrier-backed path, which persists tokens for real.
func (s *OIDCService) SetDataDir(dir string) {
	s.dataDir = dir

	tokenStore, err := newOIDCTokenStore(qrdbsdk.NewMemoryKVStore())
	if err != nil {
		s.log.Error("OIDC token store unavailable", "error", err)
	}
	s.SetTokenStore(tokenStore)
	s.log.Warn("no barrier available: OIDC tokens are kept in memory only and will not survive a restart",
		"remedy", "run 'xkey barrier init' to persist OIDC tokens encrypted at rest")

	if err := s.loadProviders(); err != nil {
		s.log.Warn("failed to load OIDC providers", "error", err)
	}
}

// SetBackend configures the OIDC service to persist providers and tokens
// through the given storage.Backend (typically a barrier backend for
// transparent AES-256-GCM encryption). The prefix is prepended to all
// provider-config storage keys (e.g., "oidc/"). When a backend is set,
// SetDataDir is not required -- all data flows through the backend.
//
// Tokens go through go-qrdb's own DAO/entity pattern rather than a raw
// Put/Get: xkey hosts no go-qrdb node of its own (it is a local desktop
// client, not a server), so sdk.NewKVStoreAdapter bridges the SAME
// barrier-backed backend to a KVStore and sdk.NewStoreDAOFactory serves it as
// the DAO factory oidc.NewDAOStore takes -- one storage.Backend, two
// complementary views, rather than a second, private persistence scheme for
// tokens alongside the provider-config store.
func (s *OIDCService) SetBackend(backend xkms.StorageBackend, prefix string) error {
	if backend == nil {
		return ErrOIDCTokenStoreUnavailable
	}

	s.backend = backend
	s.backendPrefix = prefix

	// Create token store backed by the barrier via go-qrdb's DAO layer.
	kv, err := xkms.NewKVStoreAdapter(backend)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOIDCTokenStoreUnavailable, Cause: err}
	}
	tokenStore, err := newOIDCTokenStore(kv)
	if err != nil {
		return err
	}
	s.SetTokenStore(tokenStore)

	// Load providers from the backend.
	if loadErr := s.loadProviders(); loadErr != nil {
		s.log.Warn("failed to load OIDC providers from backend", "error", loadErr)
	}

	return nil
}

// newOIDCTokenStore builds the OIDC token store on a DAO factory over kv,
// xkey's one store for every go-qrdb database.
func newOIDCTokenStore(kv qrdbsdk.KVStore) (oidc.TokenStore, error) {
	store, err := oidc.NewDAOStore(xkms.NewStoreDAOFactory(kv))
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCTokenStoreUnavailable, Cause: err}
	}
	return store, nil
}

// SetTokenStore replaces the token store; nil removes it. An operation that
// already took the store finishes on the one it took, except a login, which
// fails: its tokens would not be in the active store.
func (s *OIDCService) SetTokenStore(store oidc.TokenStore) {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	s.tokenStore = store
	s.tokenStoreChanges++
}

// currentTokenStore returns the token store, nil when there is none. A caller
// takes it once, checks that value and uses that same value, because the
// field can be replaced at any time.
func (s *OIDCService) currentTokenStore() oidc.TokenStore {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	return s.tokenStore
}

// errOIDCLoginEnded reports work whose login no longer counts.
var errOIDCLoginEnded = &MessageError{Msg: "oidc_service: the login no longer counts"}

// providerLogins is the state of the logins of one provider.
type providerLogins struct {
	// live is canceled by end when the provider is logged out, renamed or
	// deleted.
	live context.Context
	end  context.CancelFunc
	// completed counts the logins that have succeeded.
	completed uint64
}

// tokenUse is what an operation on the tokens of a provider depends on, as it
// was when the operation began. The operation has lost its basis when the
// token store was set again, when the provider was logged out, renamed or
// deleted, or when a newer login of the provider was completed.
type tokenUse struct {
	provider string
	changes  uint64 // tokenStoreChanges
	live     context.Context
	login    uint64 // providerLogins.completed
	// anyStore is set for AWS logins, which do not use the token store.
	anyStore bool
	// signIn is set until the login of this use is completed. The last login
	// to complete is the one that counts, so others do not end a sign-in.
	signIn bool
}

// beginTokenUse returns the token store, nil when there is none, and the
// basis of an operation on the tokens of the named provider. A caller that
// also looks the provider up does so afterwards, so that a deletion in
// between is noticed.
func (s *OIDCService) beginTokenUse(provider string) (oidc.TokenStore, *tokenUse) {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	logins := s.logins[provider]
	if logins == nil {
		logins = &providerLogins{}
		logins.live, logins.end = context.WithCancel(context.Background())
		if s.logins == nil {
			s.logins = make(map[string]*providerLogins)
		}
		s.logins[provider] = logins
	}
	return s.tokenStore, &tokenUse{
		provider: provider,
		changes:  s.tokenStoreChanges,
		live:     logins.live,
		login:    logins.completed,
	}
}

// endLogins ends every use of the tokens of the named provider that has begun.
func (s *OIDCService) endLogins(provider string) {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	if logins := s.logins[provider]; logins != nil {
		logins.end()
		delete(s.logins, provider)
	}
}

// endAllLogins ends every use of the tokens of any provider that has begun,
// and returns the token store, nil when there is none.
func (s *OIDCService) endAllLogins() oidc.TokenStore {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	for _, logins := range s.logins {
		logins.end()
	}
	clear(s.logins)
	return s.tokenStore
}

// checkLocked returns nil while use has its basis, and otherwise an error
// that ends with detail, which says when the change was noticed and where the
// tokens are. The caller holds tokenStoreMu.
func (s *OIDCService) checkLocked(use *tokenUse, detail string) error {
	switch {
	case !use.anyStore && use.changes != s.tokenStoreChanges:
		return &SentinelCauseError{
			Sentinel: ErrOIDCTokenStoreUnavailable,
			Cause:    &MessageError{Msg: "it was removed or replaced " + detail},
		}
	case use.live.Err() != nil:
		return &SentinelCauseError{
			Sentinel: errOIDCLoginEnded,
			Cause:    &MessageError{Msg: "the provider was logged out, renamed or deleted " + detail},
		}
	case !use.signIn && use.login != s.logins[use.provider].completed:
		return &SentinelCauseError{
			Sentinel: errOIDCLoginEnded,
			Cause:    &MessageError{Msg: "a newer login was completed " + detail},
		}
	}
	return nil
}

// checkUse is checkLocked for a caller that does not hold tokenStoreMu.
func (s *OIDCService) checkUse(use *tokenUse, detail string) error {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	return s.checkLocked(use, detail)
}

// finishUse checks use after its tokens were written. A sign-in that still has
// its basis is then the login that counts, and ends the work that waits for an
// older one.
func (s *OIDCService) finishUse(use *tokenUse, detail string) error {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	if err := s.checkLocked(use, detail); err != nil {
		return err
	}
	if use.signIn {
		logins := s.logins[use.provider]
		logins.completed++
		use.login, use.signIn = logins.completed, false
	}
	return nil
}

// startWith calls start while use has its basis, and returns the error of the
// check otherwise. Nothing can end the use between the check and the end of
// start, so start must not block and must not take a lock of the service.
func (s *OIDCService) startWith(use *tokenUse, detail string, start func()) error {
	s.tokenStoreMu.Lock()
	defer s.tokenStoreMu.Unlock()
	if err := s.checkLocked(use, detail); err != nil {
		return err
	}
	if s.beforeStart != nil {
		s.beforeStart()
	}
	start()
	return nil
}

// runCommand starts cmd while use has its basis and waits for it. checkErr is
// set when the use had ended and cmd was not started.
func (s *OIDCService) runCommand(cmd *exec.Cmd, use *tokenUse) (runErr, checkErr error) {
	checkErr = s.startWith(use, "before the script started", func() { runErr = cmd.Start() })
	if checkErr == nil && runErr == nil {
		runErr = cmd.Wait()
	}
	return runErr, checkErr
}

// saveTokens writes the tokens of use to store, unless the provider was logged
// out or deleted or has a newer login. A store that is no longer the active one
// is still written, and reported after the write: a refresh has already used up
// the old refresh token. Both errors are returned when the write failed and
// the use has ended.
//
// Tokens saved to a store that was replaced during the save stay there. A
// store has no conditional delete, and the new store can share its storage, so
// taking them back could remove tokens that others wrote.
func (s *OIDCService) saveTokens(store oidc.TokenStore, use *tokenUse, issuer string, tokens *oidc.TokenResponse, during string) error {
	s.tokenWriteMu.Lock()
	defer s.tokenWriteMu.Unlock()

	provider := *use
	provider.anyStore = true
	if err := s.checkUse(&provider, during+"; the tokens were not stored"); err != nil {
		return err
	}
	if err := store.Save(issuer, tokens); err != nil {
		saveErr := &WrappedError{Msg: oidcTokenSaveContext, Err: err}
		if endedErr := s.checkUse(use, during); endedErr != nil {
			return errors.Join(saveErr, endedErr)
		}
		return saveErr
	}
	return s.finishUse(use, during+"; the tokens may still be in the previous store")
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *OIDCService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetBrowserOpen allows replacing the browser open function (for testing).
func (s *OIDCService) SetBrowserOpen(fn BrowserOpenFunc) {
	s.browserOpen = fn
}

// SetAWSEndpointOverrides points the AWS OIDC login flow at authorizeURL
// and tokenURL instead of the real regional AWS sign-in endpoints (used
// for testing).
func (s *OIDCService) SetAWSEndpointOverrides(authorizeURL, tokenURL string) {
	s.awsAuthorizeEndpoint = authorizeURL
	s.awsTokenEndpoint = tokenURL
}

// Close ends all waiting work, stops all background refresh goroutines and
// closes the token store.
func (s *OIDCService) Close() error {
	store := s.endAllLogins()
	if err := s.StopAllRefresh(); err != nil {
		s.log.Warn("failed to stop all refresh processes", "error", err)
	}
	if store != nil {
		return store.Close()
	}
	return nil
}

// --- Provider management ---

// GetTemplates returns all available provider templates for the GUI template selector.
func (s *OIDCService) GetTemplates() []OIDCProviderTemplateInfo {
	templates := make([]OIDCProviderTemplateInfo, 0, len(oidc.BuiltinTemplates)+1)

	for _, tmpl := range oidc.BuiltinTemplates {
		// The local provider list logs in through the browser; a template
		// whose login is only imported or device-approved (openai,
		// anthropic) is a server-side OIDC credential template.
		if !tmpl.SupportsFlow(oidc.FlowAuthorizationCode) {
			continue
		}
		provType := OIDCProviderTypeStandard
		if tmpl.CustomResponseHandler == "aws" {
			provType = OIDCProviderTypeAWS
		}

		templates = append(templates, OIDCProviderTemplateInfo{
			Name:           tmpl.Name,
			Description:    tmpl.Description,
			Issuer:         tmpl.Issuer,
			Scopes:         tmpl.Scopes,
			RequiresRegion: tmpl.RequiresRegion,
			RequiresIssuer: tmpl.Issuer == "",
			Type:           provType,
			DPoP:           tmpl.DPoP,
		})
	}

	// Add synthetic "custom" entry for manual configuration.
	templates = append(templates, OIDCProviderTemplateInfo{
		Name:           "custom",
		Description:    "Custom OIDC provider",
		RequiresIssuer: true,
		Type:           OIDCProviderTypeStandard,
	})

	return templates
}

// GetProviders returns all configured OIDC providers.
func (s *OIDCService) GetProviders() []OIDCProviderEntry {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	entries := make([]OIDCProviderEntry, 0, len(s.providers))
	for _, p := range s.providers {
		entries = append(entries, *p)
	}
	return entries
}

// GetProvider returns a single provider by name.
func (s *OIDCService) GetProvider(name string) (*OIDCProviderEntry, error) {
	if name == "" {
		return nil, ErrOIDCProviderNameRequired
	}
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	p, ok := s.providers[name]
	if !ok {
		return nil, ErrOIDCProviderNotFound
	}
	cpy := *p
	return &cpy, nil
}

// AddProvider adds a new OIDC provider configuration.
// When entry.Template is set, template defaults (issuer, scopes, client_id,
// auto_refresh) are applied before saving -- the same pattern as ApplyTemplate
// in oidc/templates.go.
func (s *OIDCService) AddProvider(entry *OIDCProviderEntry) error {
	if entry == nil {
		return ErrOIDCInvalidProvider
	}
	if entry.Name == "" {
		return ErrOIDCProviderNameRequired
	}

	// Apply template defaults when a template is specified.
	if entry.Template != "" && entry.Template != "custom" {
		if err := s.applyTemplate(entry); err != nil {
			return err
		}
	}

	s.providersMu.Lock()
	defer s.providersMu.Unlock()

	if _, exists := s.providers[entry.Name]; exists {
		return ErrOIDCProviderExists
	}

	if entry.Type == "" {
		entry.Type = OIDCProviderTypeStandard
	}
	if entry.RedirectURL == "" {
		entry.RedirectURL = s.callback.RedirectURL()
	}

	previous := maps.Clone(s.providers)
	cpy := *entry
	s.providers[entry.Name] = &cpy
	return s.saveProvidersOrRestore(previous)
}

// applyTemplate applies defaults from a builtin template to the entry,
// without overwriting values already set by the user.
func (s *OIDCService) applyTemplate(entry *OIDCProviderEntry) error {
	tmpl, err := oidc.GetTemplate(entry.Template)
	if err != nil {
		return &DetailError{Err: ErrOIDCTemplateNotFound, Detail: fmt.Sprintf(": %s", entry.Template)}
	}

	// Set provider type based on template.
	if tmpl.CustomResponseHandler == "aws" {
		entry.Type = OIDCProviderTypeAWS
	} else if entry.Type == "" {
		entry.Type = OIDCProviderTypeStandard
	}

	// Apply defaults without overwriting user-provided values.
	if entry.Issuer == "" && tmpl.Issuer != "" {
		entry.Issuer = tmpl.Issuer
	}
	if len(entry.Scopes) == 0 && len(tmpl.Scopes) > 0 {
		entry.Scopes = make([]string, len(tmpl.Scopes))
		copy(entry.Scopes, tmpl.Scopes)
	}
	if entry.ClientID == "" && tmpl.ClientID != "" {
		entry.ClientID = tmpl.ClientID
	}
	if entry.AutoRefresh == 0 && tmpl.DefaultAutoRefresh > 0 {
		entry.AutoRefresh = tmpl.DefaultAutoRefresh
	}
	if entry.AWSProfile == "" && tmpl.DefaultAWSProfile != "" {
		entry.AWSProfile = tmpl.DefaultAWSProfile
	}
	if tmpl.DPoP && !entry.DPoP {
		entry.DPoP = true
	}

	return nil
}

// UpdateProvider updates an existing OIDC provider configuration.
func (s *OIDCService) UpdateProvider(name string, entry *OIDCProviderEntry) error {
	if name == "" {
		return ErrOIDCProviderNameRequired
	}
	if entry == nil {
		return ErrOIDCInvalidProvider
	}

	cpy := *entry
	renamed := cpy.Name != name
	if renamed {
		// The old name goes away as in removeProvider.
		s.tokenWriteMu.Lock()
		defer s.tokenWriteMu.Unlock()
	}
	s.providersMu.Lock()
	defer s.providersMu.Unlock()

	if _, exists := s.providers[name]; !exists {
		return ErrOIDCProviderNotFound
	}

	previous := maps.Clone(s.providers)

	// If renaming, remove old key.
	if renamed {
		delete(s.providers, name)
	}

	s.providers[cpy.Name] = &cpy
	if err := s.saveProvidersOrRestore(previous); err != nil {
		return err
	}
	if renamed {
		s.endLogins(name)
	}
	return nil
}

// DeleteProvider removes a provider, ends its logins and stops any running
// refresh for it. When the list cannot be saved, the provider stays, with its
// logins and its refresh.
func (s *OIDCService) DeleteProvider(name string) error {
	if name == "" {
		return ErrOIDCProviderNameRequired
	}
	if err := s.removeProvider(name); err != nil {
		return err
	}

	// Stop the refresh last: once the provider is gone and its logins have
	// ended, no loop can be registered after the stop.
	if err := s.StopAutoRefresh(name); err != nil {
		s.log.Warn("failed to stop auto-refresh of deleted provider", "provider", name, "error", err)
	}
	return nil
}

// removeProvider removes a provider from the saved list and ends its logins.
func (s *OIDCService) removeProvider(name string) error {
	// A login or refresh that is about to store tokens waits until it is known
	// whether the provider is gone, and then stores nothing if it is.
	s.tokenWriteMu.Lock()
	defer s.tokenWriteMu.Unlock()
	s.providersMu.Lock()
	defer s.providersMu.Unlock()

	if _, exists := s.providers[name]; !exists {
		return ErrOIDCProviderNotFound
	}

	previous := maps.Clone(s.providers)
	delete(s.providers, name)
	if err := s.saveProvidersOrRestore(previous); err != nil {
		return err
	}
	s.endLogins(name)
	return nil
}

// DiscoverProvider discovers OIDC endpoints from an issuer URL.
func (s *OIDCService) DiscoverProvider(issuer string) (*oidc.Provider, error) {
	if issuer == "" {
		return nil, ErrOIDCInvalidIssuer
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := &oidc.ProviderConfig{
		Issuer:      issuer,
		ClientID:    "discovery",
		RedirectURL: "http://localhost/callback",
	}

	provider, err := oidc.NewProvider(ctx, cfg)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCDiscoveryFailed, Cause: err}
	}

	return provider, nil
}

// --- Login / Token ---

// Login initiates a browser-based OIDC login with PKCE for the named provider.
func (s *OIDCService) Login(providerName string) (*OIDCLoginResult, error) {
	store, use := s.beginTokenUse(providerName)
	use.signIn = true
	entry, err := s.GetProvider(providerName)
	if err != nil {
		s.log.Warn("login failed: provider lookup", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	if entry.Type == OIDCProviderTypeAWS {
		return s.loginAWS(use, entry)
	}

	// A configuration that failed to load is not replaced by the built-in
	// callback: the login fails closed with the cause.
	if cfgErr := s.callbackReady(); cfgErr != nil {
		s.log.Warn("login refused: OIDC callback configuration unavailable", "provider", providerName, "error", cfgErr)
		return &OIDCLoginResult{Success: false, Error: "OIDC callback configuration unavailable: " + cfgErr.Error()}, nil
	}

	// The script and the auto-refresh read the tokens from the store, so a
	// login without one cannot succeed: it is refused before the browser opens.
	if store == nil {
		s.log.Warn("login refused: token store unavailable", "provider", providerName)
		return &OIDCLoginResult{Success: false, Error: ErrOIDCTokenStoreUnavailable.Error()}, nil
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	// Discover provider endpoints.
	provCfg := &oidc.ProviderConfig{
		Issuer:       entry.Issuer,
		ClientID:     entry.ClientID,
		ClientSecret: entry.ClientSecret,
		RedirectURL:  entry.RedirectURL,
		Scopes:       entry.Scopes,
	}

	oidcProvider, err := oidc.NewProvider(ctx, provCfg)
	if err != nil {
		s.log.Warn("login failed: provider discovery", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	client := oidc.NewClient(oidcProvider, provCfg)

	// Generate DPoP key only when explicitly enabled by the user.
	// Auto-detection via SupportsDPoP() is available for UI hints but
	// should not auto-enable DPoP — the user must opt in.
	var dpopKey *oidc.DPoPKey
	if entry.DPoP {
		dpopKey, err = oidc.GenerateDPoPKey()
		if err != nil {
			s.log.Warn("failed to generate DPoP key", "error", err)
		} else {
			client.SetDPoPKey(dpopKey)
			s.log.Info("enabling DPoP token binding", "provider", providerName)
		}
	}

	// Generate PKCE parameters.
	pkceParams, err := oidc.GeneratePKCEParams()
	if err != nil {
		s.log.Warn("login failed: PKCE generation", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: "failed to generate PKCE: " + err.Error()}, nil
	}

	state, err := oidc.GenerateState()
	if err != nil {
		s.log.Warn("login failed: state generation", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: "failed to generate state: " + err.Error()}, nil
	}

	authOpts := &oidc.AuthCodeOptions{
		State:        state,
		CodeVerifier: pkceParams.CodeVerifier,
	}

	authURL, err := client.AuthCodeURL(authOpts)
	if err != nil {
		s.log.Warn("login failed: auth URL generation", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	// The listener serves the redirect URL's port on the configured
	// callback host (the loopback pair for localhost), never every
	// interface unless configured so; a callback host that cannot serve the
	// redirect host, or a redirect the plain-http listener cannot serve, is
	// refused here rather than waiting out the callback timeout.
	listener, err := s.Callback().ListenAddrs(entry.RedirectURL)
	if err != nil {
		s.log.Warn("login failed: callback listener", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	// Start local callback server.
	callbackCtx, callbackCancel := context.WithTimeout(ctx, oidcCallbackTimeout)
	defer callbackCancel()

	codeChan := make(chan string, 1)
	errChan := make(chan error, 1)
	var receivedState atomic.Value

	mux := http.NewServeMux()
	// The handler answers on exactly the redirect URL's path, so a provider
	// registered with any path reaches it and nothing else does.
	mux.Handle("/", oidc.ExactPathHandler(listener.Path, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()

		if errParam := query.Get("error"); errParam != "" {
			if writeErr := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Failed"}); writeErr != nil {
				s.log.Debug("failed to write OIDC callback error page", "error", writeErr)
			}
			errChan <- &MessageError{Msg: oidc.SanitizeProviderText(errParam) + ": " + oidc.SanitizeProviderText(query.Get("error_description"))}
			return
		}

		code := query.Get("code")
		if code == "" {
			if writeErr := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Failed", Message: "No code received"}); writeErr != nil {
				s.log.Debug("failed to write OIDC callback no-code page", "error", writeErr)
			}
			errChan <- ErrOIDCCallbackNoCode
			return
		}

		receivedState.Store(query.Get("state"))

		// The token exchange and the save are still to come, so the page
		// does not say how the sign-in ends.
		if writeErr := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Sign-in received", Message: "The app shows the result. You may close this window."}); writeErr != nil {
			s.log.Debug("failed to write OIDC callback received page", "error", writeErr)
		}
		codeChan <- code
	}))

	var listeners []net.Listener
	if s.bindCallback != nil {
		addrs := make([]string, 0, len(listener.Addrs))
		for _, addr := range listener.Addrs {
			addrs = append(addrs, addr.Addr)
		}
		listeners, err = s.bindCallback(addrs)
	} else {
		listeners, err = oidc.BindCallback(ctx, &net.ListenConfig{Control: setReuseAddr}, listener.Addrs)
	}
	if err != nil {
		s.log.Warn("login failed: callback server", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: "failed to start callback server: " + err.Error()}, nil
	}

	server := &http.Server{Handler: mux}
	oidc.ServeCallback(server, listeners, errChan)
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
			s.log.Debug("failed to shut down OIDC callback server", "error", shutdownErr)
		}
	}()

	// Open browser.
	if s.browserOpen != nil {
		if browserErr := s.browserOpen(authURL); browserErr != nil {
			s.log.Warn("failed to open browser", "error", browserErr)
		}
	}

	// Wait for callback.
	var code string
	select {
	case code = <-codeChan:
		// received authorization code
	case cbErr := <-errChan:
		s.log.Warn("login failed: callback error", "provider", providerName, "error", cbErr)
		return &OIDCLoginResult{Success: false, Error: cbErr.Error()}, nil
	case <-callbackCtx.Done():
		s.log.Warn("login failed: callback timeout", "provider", providerName)
		return &OIDCLoginResult{Success: false, Error: "callback timeout waiting for authorization"}, nil
	}

	// Verify state.
	if rs, ok := receivedState.Load().(string); !ok || rs != state {
		s.log.Warn("login failed: state mismatch", "provider", providerName)
		return &OIDCLoginResult{Success: false, Error: "state mismatch — possible CSRF attack"}, nil
	}

	// Exchange code for tokens.
	tokenResp, err := client.Exchange(ctx, code, authOpts)
	if err != nil {
		s.log.Warn("login failed: token exchange", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	// Persist DPoP key with tokens for refresh continuity.
	if dpopKey != nil {
		if setErr := tokenResp.SetDPoPKey(dpopKey); setErr != nil {
			s.log.Warn("failed to persist DPoP key", "error", setErr)
		}
	}

	// Log token exchange result for diagnostics.
	s.log.Info("OIDC token exchange complete",
		"provider", providerName,
		"has_refresh_token", tokenResp.RefreshToken != "",
		"has_id_token", tokenResp.IDToken != "",
		"has_dpop_key", tokenResp.DPoPKeyPEM != "",
		"expires_in", tokenResp.ExpiresIn,
	)

	// Store tokens. The auto-refresh and every later use read them from the
	// active store, so a login whose tokens are not there has failed: the
	// store can have been removed or replaced during the sign-in. So has a
	// login whose provider was logged out, renamed or deleted meanwhile.
	storeErr := s.checkUse(use, "during the sign-in; the tokens were not stored")
	if storeErr == nil {
		storeErr = s.saveTokens(store, use, entry.Issuer, tokenResp, "during the sign-in")
	}
	if storeErr != nil {
		s.log.Warn("login failed: token store", "provider", providerName, "error", storeErr)
		return &OIDCLoginResult{Success: false, Error: storeErr.Error()}, nil
	}

	// Build token info.
	info := s.tokenResponseToInfo(providerName, entry, tokenResp)

	// Execute script if configured.
	if entry.Exec != "" {
		go s.runTokenScript(&storedTokens{use: use, entry: entry, tokens: tokenResp}, entry.Exec)
	}

	// Start auto-refresh if configured.
	if entry.AutoRefresh > 0 && tokenResp.RefreshToken != "" {
		go s.startLoginRefresh(use)
	}

	return &OIDCLoginResult{Success: true, Token: info}, nil
}

// loginAWS performs the AWS OIDC sign-in for entry through the shared
// oidcaws.Login flow -- the same code the "xkey oidc aws" CLI command
// calls -- writes the resulting credentials through the provider's
// configured output mode, and returns the outcome in the OIDCLoginResult
// shape used by every provider type.
func (s *OIDCService) loginAWS(use *tokenUse, entry *OIDCProviderEntry) (*OIDCLoginResult, error) {
	providerName := use.provider
	use.anyStore = true
	if entry.AWSRegion == "" {
		return &OIDCLoginResult{Success: false, Error: ErrOIDCAWSRegionRequired.Error()}, nil
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	result, err := oidcaws.Login(ctx, oidcaws.LoginOptions{
		Region:                    entry.AWSRegion,
		CrossDevice:               entry.AWSCrossDevice,
		Callback:                  s.Callback(),
		Timeout:                   oidcCallbackTimeout,
		AuthorizeEndpointOverride: s.awsAuthorizeEndpoint,
		TokenEndpointOverride:     s.awsTokenEndpoint,
	}, func(authURL string) {
		if s.browserOpen == nil {
			return
		}
		if openErr := s.browserOpen(authURL); openErr != nil {
			s.log.Warn("failed to open browser for AWS login", "provider", providerName, "error", openErr)
		}
	})
	if err != nil {
		s.log.Warn("AWS login failed", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	profile, credentialsFile := awsOutputDefaults(entry)

	tokenData, err := result.TokenResponse.ToTokenData(entry.AWSRegion)
	if err != nil {
		s.log.Warn("AWS login failed: token conversion", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	handler, err := handlers.NewForMode(entry.AWSOutput, profile, credentialsFile, entry.Exec)
	if err != nil {
		s.log.Warn("AWS login failed: output handler", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}
	// The credentials are not written for a provider that was logged out,
	// renamed or deleted during the sign-in. The canceled context keeps the
	// handler from starting its command, and ends one that has started.
	handleErr := s.checkUse(use, "during the sign-in; the credentials were not written")
	if handleErr == nil {
		handleCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(use.live, cancel)()
		handleErr = handler.Handle(handleCtx, tokenData)
	}
	if handleErr == nil {
		handleErr = s.finishUse(use, "during the sign-in; the credentials may already be written")
	}
	if handleErr != nil {
		s.log.Warn("AWS login failed: writing credentials", "provider", providerName, "error", handleErr)
		return &OIDCLoginResult{Success: false, Error: handleErr.Error()}, nil
	}

	info := s.awsTokenInfo(providerName, entry, result.TokenResponse)

	s.log.Info("AWS OIDC login complete",
		"provider", providerName,
		"region", entry.AWSRegion,
		"has_refresh_token", result.TokenResponse.RefreshToken != "",
	)

	// Start auto-refresh if configured, mirroring the standard flow below.
	if entry.AutoRefresh > 0 && result.TokenResponse.RefreshToken != "" {
		go func() {
			client, clientErr := oidcaws.NewClient(&oidcaws.ClientConfig{
				Region:                    entry.AWSRegion,
				CrossDevice:               entry.AWSCrossDevice,
				RedirectURL:               s.Callback().AWSRedirectURL(),
				AuthorizeEndpointOverride: s.awsAuthorizeEndpoint,
				TokenEndpointOverride:     s.awsTokenEndpoint,
			}, result.DPoPKey)
			if clientErr != nil {
				s.log.Warn("AWS auto-refresh start failed: client", "provider", providerName, "error", clientErr)
				return
			}
			if startErr := s.startAWSRefreshOf(use, entry, client, result.TokenResponse.RefreshToken); startErr != nil {
				s.log.Warn("AWS auto-refresh start failed", "provider", providerName, "error", startErr)
			}
		}()
	}

	return &OIDCLoginResult{Success: true, Token: info}, nil
}

// awsOutputDefaults resolves entry's AWS profile and credentials file
// against the shared handlers package defaults, the same defaults the CLI
// applies when the flags are left unset.
func awsOutputDefaults(entry *OIDCProviderEntry) (profile, credentialsFile string) {
	profile = entry.AWSProfile
	if profile == "" {
		profile = handlers.DefaultAWSProfile
	}
	credentialsFile = entry.AWSCredentialsFile
	if credentialsFile == "" {
		credentialsFile = handlers.DefaultAWSCredentialsPath
	}
	return profile, credentialsFile
}

// awsTokenInfo builds the GUI-facing token summary for a completed AWS
// login. AWS credentials are not OIDC tokens, so the subject/email/name
// claims are left empty; ExpiresAt/ExpiresIn/IsExpired reflect the AWS
// credential expiration rather than an ID token's, and HasDPoP is always
// true because AWS sign-in always DPoP-binds the credentials it issues.
func (s *OIDCService) awsTokenInfo(providerName string, entry *OIDCProviderEntry, tokenResp *oidcaws.TokenResponse) *OIDCTokenInfo {
	info := &OIDCTokenInfo{
		Provider:   providerName,
		Issuer:     entry.Issuer,
		HasRefresh: tokenResp.RefreshToken != "",
		HasDPoP:    true,
	}
	if expiration, expErr := tokenResp.GetExpirationTime(); expErr == nil {
		info.ExpiresAt = expiration.Format(time.RFC3339)
		info.ExpiresIn = int64(time.Until(expiration).Seconds())
		info.IsExpired = tokenResp.IsCredentialsExpired()
	}
	return info
}

// startAWSAutoRefresh starts the AWS refresh loop for a refresh token that
// belongs to no login of this service.
func (s *OIDCService) startAWSAutoRefresh(providerName string, entry *OIDCProviderEntry, client *oidcaws.Client, refreshToken string) error {
	_, use := s.beginTokenUse(providerName)
	use.anyStore = true
	return s.startAWSRefreshOf(use, entry, client, refreshToken)
}

// startAWSRefreshOf starts a goroutine-based refresh loop for an AWS
// provider, sharing the refreshProcs bookkeeping (status, cancellation)
// StartAutoRefresh uses for standard OIDC providers, but refreshing AWS
// credentials through oidcaws.RefreshCredentials instead of the standard
// token store. It starts nothing when use, the login of the refresh token, has
// ended.
func (s *OIDCService) startAWSRefreshOf(use *tokenUse, entry *OIDCProviderEntry, client *oidcaws.Client, refreshToken string) error {
	providerName := use.provider
	if entry.AutoRefresh <= 0 {
		return ErrOIDCAutoRefreshDisabled
	}

	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	if _, exists := s.refreshProcs[providerName]; exists {
		return ErrOIDCRefreshAlreadyRunning
	}

	refreshCtx, cancel := context.WithCancel(context.Background())
	proc := &refreshProcess{provider: providerName, cancel: cancel}
	proc.status.Store(&OIDCRefreshStatus{Provider: providerName, Running: true})
	if err := s.registerRefresh(proc, use); err != nil {
		return err
	}

	go s.awsRefreshLoop(refreshCtx, proc, entry, client, refreshToken)

	s.log.Info("started AWS auto-refresh", "provider", providerName, "interval_secs", entry.AutoRefresh)
	return nil
}

// awsRefreshLoop runs the periodic AWS credential refresh in a goroutine,
// mirroring refreshLoop's status bookkeeping for standard OIDC providers.
func (s *OIDCService) awsRefreshLoop(ctx context.Context, proc *refreshProcess, entry *OIDCProviderEntry, client *oidcaws.Client, refreshToken string) {
	ticker := time.NewTicker(time.Duration(entry.AutoRefresh) * time.Second)
	defer ticker.Stop()

	profile, credentialsFile := awsOutputDefaults(entry)

	for {
		select {
		case <-ctx.Done():
			status := proc.status.Load()
			if status != nil {
				updated := *status
				updated.Running = false
				proc.status.Store(&updated)
			}
			return

		case <-ticker.C:
			tokenResp, nextRefreshToken, err := oidcaws.RefreshCredentials(ctx, client, refreshToken)
			// A loop that was stopped meanwhile writes no credentials.
			err = cmp.Or(err, ctx.Err())

			status := proc.status.Load()
			if status == nil {
				status = &OIDCRefreshStatus{Provider: proc.provider, Running: true}
			}
			updated := *status
			updated.RefreshCount++
			updated.LastRefresh = time.Now().Format(time.RFC3339)
			updated.NextRefresh = time.Now().Add(time.Duration(entry.AutoRefresh) * time.Second).Format(time.RFC3339)

			if err != nil {
				updated.LastStatus = "error"
				updated.LastError = err.Error()
				proc.status.Store(&updated)
				s.log.Warn("AWS auto-refresh failed", "provider", proc.provider, "error", err)
				continue
			}
			refreshToken = nextRefreshToken

			tokenData, convErr := tokenResp.ToTokenData(entry.AWSRegion)
			if convErr == nil {
				var handler handlers.OutputHandler
				if handler, convErr = handlers.NewForMode(entry.AWSOutput, profile, credentialsFile, entry.Exec); convErr == nil {
					convErr = handler.Handle(ctx, tokenData)
				}
			}

			if convErr != nil {
				updated.LastStatus = "error"
				updated.LastError = convErr.Error()
				s.log.Warn("AWS auto-refresh output failed", "provider", proc.provider, "error", convErr)
			} else {
				updated.LastStatus = "success"
				updated.LastError = ""
			}
			proc.status.Store(&updated)
		}
	}
}

// GetTokenInfo returns the current token information for the named provider.
func (s *OIDCService) GetTokenInfo(providerName string) (*OIDCTokenInfo, error) {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return nil, err
	}

	store := s.currentTokenStore()
	if store == nil {
		return nil, ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := store.Load(entry.Issuer)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
	}

	return s.tokenResponseToInfo(providerName, entry, tokenResp), nil
}

// GetRawTokenResponse returns the raw JSON token response for the named
// provider. This includes the access token, refresh token, ID token, and
// all other fields from the provider's token endpoint response.
func (s *OIDCService) GetRawTokenResponse(providerName string) (string, error) {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return "", err
	}

	store := s.currentTokenStore()
	if store == nil {
		return "", ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := store.Load(entry.Issuer)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
	}

	data, err := json.MarshalIndent(tokenResp, "", "  ")
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// GetAccessToken returns only the access token string for the named provider.
// Unlike GetRawTokenResponse which returns the full JSON, this returns just
// the bearer token suitable for Authorization headers.
func (s *OIDCService) GetAccessToken(providerName string) (string, error) {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return "", err
	}

	store := s.currentTokenStore()
	if store == nil {
		return "", ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := store.Load(entry.Issuer)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
	}

	accessToken := tokenResp.AccessToken

	// Defensive: if the stored access token looks like a JSON object (e.g.,
	// the full token response was accidentally stored as the access_token),
	// extract just the access_token field from the nested JSON.
	if trimmed := strings.TrimSpace(accessToken); strings.HasPrefix(trimmed, "{") {
		var nested struct {
			AccessToken string `json:"access_token"`
		}
		if json.Unmarshal([]byte(trimmed), &nested) == nil && nested.AccessToken != "" {
			s.log.Warn("access_token contained nested JSON, extracted inner access_token",
				"provider", providerName)
			return nested.AccessToken, nil
		}
	}

	return accessToken, nil
}

// storedTokens are the tokens that a login or a refresh has just stored.
type storedTokens struct {
	use    *tokenUse
	entry  *OIDCProviderEntry
	tokens *oidc.TokenResponse
}

// RefreshToken refreshes the access token for the named provider. It fails
// with ErrOIDCTokenStoreUnavailable when the token store is removed or
// replaced meanwhile, and stores nothing when the provider is logged out.
func (s *OIDCService) RefreshToken(providerName string) (*OIDCTokenInfo, error) {
	stored, err := s.refreshStoredTokens(providerName)
	if err != nil {
		return nil, err
	}
	return s.tokenResponseToInfo(providerName, stored.entry, stored.tokens), nil
}

// refreshStoredTokens refreshes the tokens of the named provider, saves them
// to the store they were loaded from, and returns them.
func (s *OIDCService) refreshStoredTokens(providerName string) (*storedTokens, error) {
	store, use := s.beginTokenUse(providerName)
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return nil, err
	}

	if store == nil {
		return nil, ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := store.Load(entry.Issuer)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
	}

	if tokenResp.RefreshToken == "" {
		s.log.Warn("no refresh token in stored response",
			"provider", providerName,
			"issuer", entry.Issuer,
			"configured_scopes", entry.Scopes,
		)
		return nil, ErrOIDCNoRefreshToken
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	provCfg := &oidc.ProviderConfig{
		Issuer:       entry.Issuer,
		ClientID:     entry.ClientID,
		ClientSecret: entry.ClientSecret,
		RedirectURL:  entry.RedirectURL,
		Scopes:       entry.Scopes,
	}

	oidcProvider, err := oidc.NewProvider(ctx, provCfg)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCRefreshFailed, Cause: err}
	}

	client := oidc.NewClient(oidcProvider, provCfg)

	// Restore DPoP key from stored tokens for binding continuity.
	if tokenResp.DPoPKeyPEM != "" {
		dpopKey, dpopErr := tokenResp.GetDPoPKey()
		if dpopErr == nil {
			client.SetDPoPKey(dpopKey)
		} else {
			s.log.Warn("failed to restore DPoP key for refresh", "error", dpopErr)
		}
	}

	newTokens, err := client.Refresh(ctx, tokenResp.RefreshToken)
	if err != nil {
		var tokenErr *oidc.TokenRequestError
		if errors.As(err, &tokenErr) && tokenErr.Description != "" {
			return nil, &DetailError{Err: ErrOIDCRefreshFailed, Detail: ": " + oidc.SanitizeProviderText(tokenErr.Description)}
		}
		return nil, &SentinelCauseError{Sentinel: ErrOIDCRefreshFailed, Cause: err}
	}

	// Preserve refresh token if not rotated.
	if newTokens.RefreshToken == "" {
		newTokens.RefreshToken = tokenResp.RefreshToken
	}

	// Preserve DPoP key across refresh (same key must be used for binding).
	if tokenResp.DPoPKeyPEM != "" && newTokens.DPoPKeyPEM == "" {
		newTokens.DPoPKeyPEM = tokenResp.DPoPKeyPEM
	}

	if storeErr := s.saveTokens(store, use, entry.Issuer, newTokens, "during the refresh"); storeErr != nil {
		s.log.Warn("failed to store refreshed tokens", "provider", providerName, "error", storeErr)
		return nil, storeErr
	}

	return &storedTokens{use: use, entry: entry, tokens: newTokens}, nil
}

// Logout clears stored tokens for the named provider. It also ends a login or
// refresh of the provider that is still going on, and the script and refresh
// loop that wait to start after one.
func (s *OIDCService) Logout(providerName string) error {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return err
	}

	// End the logins first: then no loop can be registered after the stop.
	s.endLogins(providerName)
	if err := s.StopAutoRefresh(providerName); err != nil {
		s.log.Warn("failed to stop auto-refresh during logout", "provider", providerName, "error", err)
	}

	store := s.currentTokenStore()
	if store == nil {
		return ErrOIDCTokenStoreUnavailable
	}

	// After a save that has begun, so that its tokens are deleted too.
	s.tokenWriteMu.Lock()
	defer s.tokenWriteMu.Unlock()
	if err := store.Delete(entry.Issuer); err != nil {
		// Treat "not found" as success.
		if errors.Is(err, oidc.ErrTokenNotFound) {
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrOIDCLogoutFailed, Cause: err}
	}
	return nil
}

// GetAllTokens returns token information for all providers that have stored tokens.
func (s *OIDCService) GetAllTokens() []OIDCTokenInfo {
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	var infos []OIDCTokenInfo
	store := s.currentTokenStore()
	if store == nil {
		return infos
	}

	for name, entry := range s.providers {
		tokenResp, err := store.Load(entry.Issuer)
		if err != nil {
			continue
		}
		infos = append(infos, *s.tokenResponseToInfo(name, entry, tokenResp))
	}

	return infos
}

// --- Background Refresh ---

// StartAutoRefresh starts a goroutine-based refresh loop for the named provider.
func (s *OIDCService) StartAutoRefresh(providerName string) error {
	_, use := s.beginTokenUse(providerName)
	return s.startAutoRefresh(use)
}

// startLoginRefresh starts the refresh loop after the login of use, unless
// that login no longer counts.
func (s *OIDCService) startLoginRefresh(use *tokenUse) {
	if err := s.startAutoRefresh(use); err != nil {
		s.log.Warn("auto-refresh start failed", "provider", use.provider, "error", err)
	}
}

// registerRefresh adds proc to the running refresh loops, or cancels it when
// use has ended. The caller holds refreshMu.
func (s *OIDCService) registerRefresh(proc *refreshProcess, use *tokenUse) error {
	err := s.startWith(use, "before the refresh started", func() { s.refreshProcs[proc.provider] = proc })
	if err != nil {
		proc.cancel()
	}
	return err
}

// startAutoRefresh starts the refresh loop of the provider of use. It starts
// nothing when use has ended.
func (s *OIDCService) startAutoRefresh(use *tokenUse) error {
	providerName := use.provider
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return err
	}

	if entry.AutoRefresh <= 0 {
		return ErrOIDCAutoRefreshDisabled
	}

	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	if _, exists := s.refreshProcs[providerName]; exists {
		return ErrOIDCRefreshAlreadyRunning
	}

	refreshCtx, cancel := context.WithCancel(context.Background())

	proc := &refreshProcess{
		provider: providerName,
		cancel:   cancel,
	}

	initialStatus := &OIDCRefreshStatus{
		Provider: providerName,
		Running:  true,
	}
	proc.status.Store(initialStatus)

	if err := s.registerRefresh(proc, use); err != nil {
		return err
	}

	go s.refreshLoop(refreshCtx, proc, entry)

	s.log.Info("started auto-refresh", "provider", providerName, "interval_secs", entry.AutoRefresh)
	return nil
}

// StopAutoRefresh stops the background refresh loop for the named provider.
func (s *OIDCService) StopAutoRefresh(providerName string) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	proc, exists := s.refreshProcs[providerName]
	if !exists {
		return nil // Not running, treat as success.
	}

	proc.cancel()
	delete(s.refreshProcs, providerName)

	s.log.Info("stopped auto-refresh", "provider", providerName)
	return nil
}

// StopAllRefresh stops all running background refresh goroutines.
func (s *OIDCService) StopAllRefresh() error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	for name, proc := range s.refreshProcs {
		proc.cancel()
		delete(s.refreshProcs, name)
	}
	return nil
}

// GetRefreshStatus returns the status of the background refresh for the named provider.
func (s *OIDCService) GetRefreshStatus(providerName string) (*OIDCRefreshStatus, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	proc, exists := s.refreshProcs[providerName]
	if !exists {
		return &OIDCRefreshStatus{Provider: providerName, Running: false}, nil
	}

	status := proc.status.Load()
	if status == nil {
		return &OIDCRefreshStatus{Provider: providerName, Running: true}, nil
	}

	cpy := *status
	return &cpy, nil
}

// GetAllRefreshStatus returns refresh status for all providers.
func (s *OIDCService) GetAllRefreshStatus() []OIDCRefreshStatus {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	result := make([]OIDCRefreshStatus, 0, len(s.refreshProcs))
	for _, proc := range s.refreshProcs {
		if status := proc.status.Load(); status != nil {
			cpy := *status
			result = append(result, cpy)
		}
	}
	return result
}

// --- Script Execution ---

// ExecuteScript runs a shell script with OIDC token data available via
// stdin (JSON) and environment variables.
func (s *OIDCService) ExecuteScript(providerName string, script string) (*OIDCExecResult, error) {
	if script == "" {
		return nil, ErrOIDCExecEmpty
	}

	store, use := s.beginTokenUse(providerName)
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: err.Error()}, err
	}

	var tokenResp *oidc.TokenResponse
	if store != nil {
		var loadErr error
		tokenResp, loadErr = store.Load(entry.Issuer)
		if loadErr != nil {
			s.log.Debug("no stored token available for script execution", "provider", providerName, "error", loadErr)
		}
	}

	return s.runScript(&storedTokens{use: use, entry: entry, tokens: tokenResp}, script)
}

// runTokenScript runs the script of a login or a refresh with the tokens that
// it stored, unless that login no longer counts. It does not read the store
// again.
func (s *OIDCService) runTokenScript(stored *storedTokens, script string) {
	if _, err := s.runScript(stored, script); err != nil {
		s.log.Warn("token script failed", "provider", stored.use.provider, "error", err)
	}
}

// runScript runs script with the given tokens, which can be nil, unless their
// use has ended.
func (s *OIDCService) runScript(stored *storedTokens, script string) (*OIDCExecResult, error) {
	payload := s.buildExecPayload(stored.use.provider, stored.entry, stored.tokens)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: "failed to marshal payload"}, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: err}
	}

	cmd := exec.Command("sh", "-c", script)
	cmd.Stdin = bytes.NewReader(payloadJSON)

	envVars := []string{
		"OIDC_PROVIDER=" + payload.Provider,
		"OIDC_ISSUER=" + payload.Issuer,
		"OIDC_CLIENT_ID=" + payload.ClientID,
		"OIDC_ACCESS_TOKEN=" + payload.AccessToken,
		"OIDC_REFRESH_TOKEN=" + payload.RefreshToken,
		"OIDC_ID_TOKEN=" + payload.IDToken,
		"OIDC_EXPIRES_AT=" + payload.ExpiresAt,
		"OIDC_EXPIRES_IN=" + fmt.Sprintf("%d", payload.ExpiresIn),
		"OIDC_SCOPES=" + strings.Join(payload.Scopes, " "),
		"OIDC_SUBJECT=" + payload.Subject,
		"OIDC_EMAIL=" + payload.Email,
		"OIDC_NAME=" + payload.Name,
	}
	cmd.Env = append(os.Environ(), envVars...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr, checkErr := s.runCommand(cmd, stored.use)
	if checkErr != nil {
		return &OIDCExecResult{Success: false, Error: checkErr.Error()}, checkErr
	}
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return &OIDCExecResult{
				Success:  false,
				ExitCode: -1,
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
				Error:    runErr.Error(),
			}, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: runErr}
		}
	}

	return &OIDCExecResult{
		Success:  exitCode == 0,
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

// ExecuteProgram runs a program with the OIDC token payload passed via stdin
// and environment variables. Unlike ExecuteScript which runs through sh -c,
// this executes the program binary directly.
func (s *OIDCService) ExecuteProgram(providerName string, programPath string) (*OIDCExecResult, error) {
	if programPath == "" {
		return nil, ErrOIDCExecEmpty
	}

	store, use := s.beginTokenUse(providerName)
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: err.Error()}, err
	}

	var tokenResp *oidc.TokenResponse
	if store != nil {
		var loadErr error
		tokenResp, loadErr = store.Load(entry.Issuer)
		if loadErr != nil {
			s.log.Debug("no stored token available for program execution", "provider", providerName, "error", loadErr)
		}
	}

	payload := s.buildExecPayload(providerName, entry, tokenResp)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: "failed to marshal payload"}, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: err}
	}

	cmd := exec.Command(programPath)
	cmd.Stdin = bytes.NewReader(payloadJSON)

	envVars := []string{
		"OIDC_PROVIDER=" + payload.Provider,
		"OIDC_ISSUER=" + payload.Issuer,
		"OIDC_CLIENT_ID=" + payload.ClientID,
		"OIDC_ACCESS_TOKEN=" + payload.AccessToken,
		"OIDC_REFRESH_TOKEN=" + payload.RefreshToken,
		"OIDC_ID_TOKEN=" + payload.IDToken,
		"OIDC_EXPIRES_AT=" + payload.ExpiresAt,
		"OIDC_EXPIRES_IN=" + fmt.Sprintf("%d", payload.ExpiresIn),
		"OIDC_SCOPES=" + strings.Join(payload.Scopes, " "),
		"OIDC_SUBJECT=" + payload.Subject,
		"OIDC_EMAIL=" + payload.Email,
		"OIDC_NAME=" + payload.Name,
	}
	cmd.Env = append(os.Environ(), envVars...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr, checkErr := s.runCommand(cmd, use)
	if checkErr != nil {
		return &OIDCExecResult{Success: false, Error: checkErr.Error()}, checkErr
	}
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return &OIDCExecResult{
				Success:  false,
				ExitCode: -1,
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
				Error:    runErr.Error(),
			}, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: runErr}
		}
	}

	return &OIDCExecResult{
		Success:  exitCode == 0,
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

// SaveScript saves a script to the OIDC scripts directory under the data
// directory. The script is written as an executable shell script.
func (s *OIDCService) SaveScript(name string, content string) (*OIDCSavedScript, error) {
	if name == "" {
		return nil, ErrOIDCScriptNameRequired
	}
	if content == "" {
		return nil, ErrOIDCScriptContentRequired
	}

	dir, err := s.scriptsDir()
	if err != nil {
		return nil, err
	}

	// Sanitize the name to a safe filename.
	safeName := sanitizeScriptName(name)
	fileName := safeName + ".sh"
	path := filepath.Join(dir, fileName)

	if err := os.WriteFile(path, []byte(content), 0700); err != nil {
		return nil, &WrappedError{Msg: "oidc_service: failed to save script", Err: err}
	}

	s.log.Info("OIDC script saved", "name", name, "path", path)
	return &OIDCSavedScript{Name: name, FileName: fileName}, nil
}

// ListScripts returns the scripts saved in the OIDC scripts directory.
func (s *OIDCService) ListScripts() ([]*OIDCSavedScript, error) {
	dir, err := s.scriptsDir()
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, &WrappedError{Msg: "oidc_service: failed to list scripts", Err: err}
	}

	scripts := make([]*OIDCSavedScript, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".sh") {
			continue
		}
		scripts = append(scripts, &OIDCSavedScript{
			Name:     strings.TrimSuffix(name, ".sh"),
			FileName: name,
		})
	}

	return scripts, nil
}

// GetScriptContent returns the content of a saved script.
func (s *OIDCService) GetScriptContent(fileName string) (string, error) {
	if fileName == "" {
		return "", ErrOIDCScriptNameRequired
	}

	dir, err := s.scriptsDir()
	if err != nil {
		return "", err
	}

	path := filepath.Join(dir, filepath.Base(fileName))
	data, err := os.ReadFile(path) // #nosec G304 -- filename validated via scriptsDir
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrOIDCScriptNotFound
		}
		return "", &WrappedError{Msg: "oidc_service: failed to read script", Err: err}
	}

	return string(data), nil
}

// DeleteScript removes a saved script from the scripts directory.
func (s *OIDCService) DeleteScript(fileName string) error {
	if fileName == "" {
		return ErrOIDCScriptNameRequired
	}

	dir, err := s.scriptsDir()
	if err != nil {
		return err
	}

	path := filepath.Join(dir, filepath.Base(fileName))
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return ErrOIDCScriptNotFound
		}
		return &WrappedError{Msg: "oidc_service: failed to delete script", Err: err}
	}

	s.log.Info("OIDC script deleted", "fileName", fileName)
	return nil
}

// ExecuteScriptFile executes a script file from disk (either a saved script
// or a user-browsed path) with OIDC token environment variables.
func (s *OIDCService) ExecuteScriptFile(providerName string, filePath string) (*OIDCExecResult, error) {
	if filePath == "" {
		return nil, ErrOIDCExecEmpty
	}

	data, err := os.ReadFile(filePath) // #nosec G304 -- user-selected file via dialog or saved scripts
	if err != nil {
		return &OIDCExecResult{
			Success:  false,
			ExitCode: -1,
			Error:    fmt.Sprintf("failed to read script: %v", err),
		}, &WrappedError{Msg: "oidc_service: failed to read script file", Err: err}
	}

	return s.ExecuteScript(providerName, string(data))
}

// BrowseScriptFile opens a native file dialog for the user to select a script
// file. Returns the selected file path, or an empty string if cancelled.
func (s *OIDCService) BrowseScriptFile() (string, error) {
	filePath, err := wailsruntime.OpenFileDialog(s.ctx, wailsruntime.OpenDialogOptions{
		Title: "Select Script",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "Shell Scripts", Pattern: "*.sh;*.bash"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
	if err != nil {
		return "", &WrappedError{Msg: "oidc_service: file dialog error", Err: err}
	}
	return filePath, nil
}

// GetSavedScriptPath returns the full path to a saved script file.
func (s *OIDCService) GetSavedScriptPath(fileName string) (string, error) {
	if fileName == "" {
		return "", ErrOIDCScriptNameRequired
	}

	dir, err := s.scriptsDir()
	if err != nil {
		return "", err
	}

	path := filepath.Join(dir, filepath.Base(fileName))
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return "", ErrOIDCScriptNotFound
		}
		return "", &WrappedError{Msg: "oidc_service: failed to stat script", Err: err}
	}

	return path, nil
}

// scriptsDir returns the OIDC scripts directory, creating it if needed.
func (s *OIDCService) scriptsDir() (string, error) {
	if s.dataDir == "" {
		return "", ErrOIDCScriptDirUnavailable
	}
	dir := filepath.Join(s.dataDir, oidcScriptsDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", &WrappedError{Msg: "oidc_service: failed to create scripts dir", Err: err}
	}
	return dir, nil
}

// sanitizeScriptName converts a human-readable script name into a safe filename.
func sanitizeScriptName(name string) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		if r == ' ' {
			return '_'
		}
		return -1 // drop
	}, name)
	if safe == "" {
		safe = "script"
	}
	return safe
}

// --- Internal helpers ---

// refreshLoop runs the periodic token refresh in a goroutine.
func (s *OIDCService) refreshLoop(ctx context.Context, proc *refreshProcess, entry *OIDCProviderEntry) {
	ticker := time.NewTicker(time.Duration(entry.AutoRefresh) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			status := proc.status.Load()
			if status != nil {
				updated := *status
				updated.Running = false
				proc.status.Store(&updated)
			}
			return

		case <-ticker.C:
			stored, err := s.refreshStoredTokens(proc.provider)
			// A loop that was stopped meanwhile runs no script.
			err = cmp.Or(err, ctx.Err())

			status := proc.status.Load()
			if status == nil {
				status = &OIDCRefreshStatus{Provider: proc.provider, Running: true}
			}
			updated := *status
			updated.RefreshCount++
			updated.LastRefresh = time.Now().Format(time.RFC3339)
			updated.NextRefresh = time.Now().Add(time.Duration(entry.AutoRefresh) * time.Second).Format(time.RFC3339)

			if err != nil {
				updated.LastStatus = "error"
				updated.LastError = err.Error()
				s.log.Warn("auto-refresh failed", "provider", proc.provider, "error", err)
			} else {
				updated.LastStatus = "success"
				updated.LastError = ""

				// Execute script if configured.
				if entry.Exec != "" {
					s.runTokenScript(stored, entry.Exec)
				}
			}
			proc.status.Store(&updated)
		}
	}
}

// tokenResponseToInfo converts an oidc.TokenResponse to an OIDCTokenInfo.
func (s *OIDCService) tokenResponseToInfo(providerName string, entry *OIDCProviderEntry, tokenResp *oidc.TokenResponse) *OIDCTokenInfo {
	info := &OIDCTokenInfo{
		Provider:   providerName,
		Issuer:     entry.Issuer,
		Scopes:     entry.Scopes,
		HasRefresh: tokenResp.RefreshToken != "",
		HasDPoP:    tokenResp.DPoPKeyPEM != "",
	}

	if tokenResp.Expiry.IsZero() && tokenResp.ExpiresIn > 0 {
		info.ExpiresAt = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Format(time.RFC3339)
		info.ExpiresIn = int64(tokenResp.ExpiresIn)
		info.IsExpired = false
	} else if !tokenResp.Expiry.IsZero() {
		info.ExpiresAt = tokenResp.Expiry.Format(time.RFC3339)
		info.ExpiresIn = int64(time.Until(tokenResp.Expiry).Seconds())
		info.IsExpired = tokenResp.IsExpired()
	}

	// Parse scope from token response if available.
	if tokenResp.Scope != "" && len(info.Scopes) == 0 {
		info.Scopes = strings.Split(tokenResp.Scope, " ")
	}

	// Try to extract claims from the ID token (best-effort, no verification).
	if tokenResp.IDToken != "" {
		s.extractIDTokenClaims(tokenResp.IDToken, info)
	}

	return info
}

// extractIDTokenClaims extracts basic claims from an ID token without
// signature verification (display-only, used after a verified exchange).
func (s *OIDCService) extractIDTokenClaims(idToken string, info *OIDCTokenInfo) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return
	}

	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return
	}

	var claims struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if json.Unmarshal(decoded, &claims) == nil {
		info.Subject = claims.Sub
		info.Email = claims.Email
		info.Name = claims.Name
	}
}

// buildExecPayload constructs the JSON payload for script execution.
func (s *OIDCService) buildExecPayload(providerName string, entry *OIDCProviderEntry, tokenResp *oidc.TokenResponse) oidcExecPayload {
	payload := oidcExecPayload{
		Provider: providerName,
		Issuer:   entry.Issuer,
		ClientID: entry.ClientID,
		Scopes:   entry.Scopes,
	}

	if tokenResp != nil {
		payload.AccessToken = tokenResp.AccessToken
		payload.RefreshToken = tokenResp.RefreshToken
		payload.IDToken = tokenResp.IDToken
		payload.ExpiresIn = tokenResp.ExpiresIn

		if !tokenResp.Expiry.IsZero() {
			payload.ExpiresAt = tokenResp.Expiry.Format(time.RFC3339)
		}
	}

	return payload
}

// loadProviders loads the provider configuration. When a storage.Backend
// is configured (barrier mode), providers are read from the backend.
// Otherwise, they are read from the filesystem data directory.
func (s *OIDCService) loadProviders() error {
	if s.backend != nil {
		return s.loadProvidersFromBackend()
	}
	return s.loadProvidersFromFile()
}

// loadProvidersFromBackend loads providers from the storage.Backend.
func (s *OIDCService) loadProvidersFromBackend() error {
	key := s.backendPrefix + oidcProvidersBackendKey
	data, err := s.backend.Get(context.Background(), key)
	if err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return nil
		}
		return err
	}

	var config oidcProvidersConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}

	s.providers = make(map[string]*OIDCProviderEntry, len(config.Providers))
	for i := range config.Providers {
		p := config.Providers[i]
		s.providers[p.Name] = &p
	}

	return nil
}

// loadProvidersFromFile loads providers from the filesystem data directory.
func (s *OIDCService) loadProvidersFromFile() error {
	if s.dataDir == "" {
		return nil
	}

	path := filepath.Join(s.dataDir, oidcProvidersFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	var config oidcProvidersConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}

	s.providers = make(map[string]*OIDCProviderEntry, len(config.Providers))
	for i := range config.Providers {
		p := config.Providers[i]
		s.providers[p.Name] = &p
	}

	return nil
}

// saveProviders persists the provider configuration. When a storage.Backend
// is configured (barrier mode), providers are written to the backend.
// Otherwise, they are written to the filesystem data directory.
// Caller must hold s.providersMu.
func (s *OIDCService) saveProviders() error {
	if s.backend != nil {
		return s.saveProvidersToBackend()
	}
	return s.saveProvidersToFile()
}

// saveProvidersOrRestore persists the changed provider list. When the save
// fails, it puts previous back, so that the list shows what the next start
// loads, and returns the error of the save.
// Caller must hold s.providersMu for writing.
func (s *OIDCService) saveProvidersOrRestore(previous map[string]*OIDCProviderEntry) error {
	if err := s.saveProviders(); err != nil {
		s.providers = previous
		return err
	}
	return nil
}

// saveProvidersToBackend persists providers to the storage.Backend.
func (s *OIDCService) saveProvidersToBackend() error {
	config := oidcProvidersConfig{
		Providers: make([]OIDCProviderEntry, 0, len(s.providers)),
	}
	for _, p := range s.providers {
		config.Providers = append(config.Providers, *p)
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	key := s.backendPrefix + oidcProvidersBackendKey
	return s.backend.Put(context.Background(), key, data)
}

// saveProvidersToFile persists providers to the filesystem data directory.
func (s *OIDCService) saveProvidersToFile() error {
	if s.dataDir == "" {
		return nil
	}

	config := oidcProvidersConfig{
		Providers: make([]OIDCProviderEntry, 0, len(s.providers)),
	}
	for _, p := range s.providers {
		config.Providers = append(config.Providers, *p)
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	path := filepath.Join(s.dataDir, oidcProvidersFile)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	return fsutil.WriteFileAtomic(path, data, 0600)
}
