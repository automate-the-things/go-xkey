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
	"slices"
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

// oidcSession names one login of a provider. The zero session is that of a
// provider that nobody changed or signed in to.
type oidcSession struct {
	// generation is that of the provider.
	generation uint64
	// key is what the login is stored under, see sessionKey, and number counts
	// the logins and logouts of that key. The session of a refresh loop for a
	// standard provider has neither: the loop goes on over a new login, and
	// takes the session of the stored tokens for each refresh.
	key    string
	number uint64
}

// sessionKey returns what the login of a provider is stored under: the tokens of
// a standard provider under its issuer, the credentials of an AWS provider under
// its name.
func sessionKey(name string, entry *OIDCProviderEntry) string {
	if entry.Type == OIDCProviderTypeAWS {
		return "aws:" + name
	}
	return "issuer:" + entry.Issuer
}

// oidcTokens are the tokens of one login or refresh, with the configuration and
// the session they belong to.
type oidcTokens struct {
	entry    *OIDCProviderEntry
	session  oidcSession
	response *oidc.TokenResponse
}

// oidcSummary is the token information shown for a session.
type oidcSummary struct {
	session oidcSession
	info    OIDCTokenInfo
}

// oidcWorkKind tells what a work does.
type oidcWorkKind int

const (
	// oidcWorkExchange is a request to the token endpoint, with what is done
	// with the answer.
	oidcWorkExchange oidcWorkKind = iota
	// oidcWorkOutput gives AWS credentials to the output of the provider.
	oidcWorkOutput
	// oidcWorkScript runs the script after a login or a refresh.
	oidcWorkScript
)

// oidcWork is something that runs for a session, until done is closed.
type oidcWork struct {
	kind     oidcWorkKind
	provider string
	session  oidcSession
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
}

// refreshProcess tracks a background refresh goroutine.
type refreshProcess struct {
	provider string
	// session is the one the refresh was started for.
	session oidcSession
	// cancel ends the refresh at once and discards the exchange in flight.
	cancel context.CancelFunc
	// going ends with the context of cancel, and also with stop, which lets
	// an exchange in flight finish. A refresh without them has only cancel.
	going  context.Context
	stop   context.CancelFunc
	status atomic.Pointer[OIDCRefreshStatus]
}

// newRefreshProcess returns the process of a refresh to be started, and the
// context of its exchanges.
func newRefreshProcess(providerName string, session oidcSession) (context.Context, *refreshProcess) {
	ctx, cancel := context.WithCancel(context.Background())
	going, stop := context.WithCancel(ctx)
	proc := &refreshProcess{
		provider: providerName,
		session:  session,
		cancel:   cancel,
		going:    going,
		stop:     stop,
	}
	proc.status.Store(&OIDCRefreshStatus{Provider: providerName, Running: true})
	return ctx, proc
}

// untilStopped returns the context that ends with any stop of the refresh. ctx
// is the one of its exchanges.
func (p *refreshProcess) untilStopped(ctx context.Context) context.Context {
	if p.going == nil {
		return ctx
	}
	return p.going
}

// letFinish stops the refresh, and lets an exchange in flight finish.
func (p *refreshProcess) letFinish() {
	if p.stop == nil {
		p.cancel()
		return
	}
	p.stop()
}

// markStopped shows the refresh as not running.
func (p *refreshProcess) markStopped() {
	if status := p.status.Load(); status != nil {
		updated := *status
		updated.Running = false
		p.status.Store(&updated)
	}
}

// errOIDCProviderReplaced says that a provider was changed, or deleted and
// added again, while a login or a refresh for it was running.
var errOIDCProviderReplaced = errors.New("oidc_service: provider was replaced meanwhile")

// errOIDCSessionEnded says that the user signed out, or signed in again, while
// a login or a refresh of the session before was running.
var errOIDCSessionEnded = errors.New("oidc_service: session ended meanwhile")

// errOIDCOutputBusy says that an earlier output of the provider does not end.
var errOIDCOutputBusy = errors.New("oidc_service: an earlier output of the provider is still running")

const (
	// oidcShutdownWait is how long the shutdown waits for exchanges in
	// flight. It is less than the time the app gives the service to close.
	oidcShutdownWait = 750 * time.Millisecond

	// oidcOutputWait is how long an output, and what ends a session, waits for
	// an earlier output of the same provider.
	oidcOutputWait = 5 * time.Second
)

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
	tokenStore    oidc.TokenStore
	providers     map[string]*OIDCProviderEntry
	refreshProcs  map[string]*refreshProcess

	// generations counts, for each provider name, how often its provider was
	// deleted or given another configuration for its refresh. A name is
	// never removed, so a provider that is added again is told apart from the
	// one before it. providersMu guards it.
	generations map[string]uint64

	// sessions counts, for each session key, the logins and logouts.
	// summaries holds, for each provider name, the token information shown
	// last. works holds everything that runs for a session, also after the
	// refresh that started it was stopped. outputs holds, for each provider
	// name, the one slot for its output. refreshMu guards the four.
	sessions  map[string]uint64
	summaries map[string]oidcSummary
	works     map[*oidcWork]struct{}
	outputs   map[string]chan struct{}

	shutdownWait time.Duration
	outputWait   time.Duration

	// refreshMu guards refreshProcs and what is named above, and providersMu
	// guards the provider list. The order of the locks is: the output slot of a
	// provider, then refreshMu, then providersMu. None is taken while a later
	// one is held.
	//
	// No output, script, network call, browser or wait for one of them happens
	// under a mutex, only under the slot. What a session may still do is
	// checked, and put in works, in one critical section of refreshMu, see
	// whileCurrent. What ends the session cancels its works in such a section
	// too, and then waits without a mutex for the outputs among them. So
	// nothing of the session is written after that.
	refreshMu   sync.Mutex
	providersMu sync.RWMutex

	browserOpen BrowserOpenFunc
	callback    oidc.Callback
	callbackErr error

	// awsAuthorizeEndpoint and awsTokenEndpoint override the AWS sign-in
	// endpoints Login uses for OIDCProviderTypeAWS providers; empty means
	// the real regional endpoints. Set only by tests, through
	// SetAWSEndpointOverrides.
	awsAuthorizeEndpoint string
	awsTokenEndpoint     string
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
		generations:  make(map[string]uint64),
		sessions:     make(map[string]uint64),
		summaries:    make(map[string]oidcSummary),
		works:        make(map[*oidcWork]struct{}),
		outputs:      make(map[string]chan struct{}),
		shutdownWait: oidcShutdownWait,
		outputWait:   oidcOutputWait,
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
	defer s.awaitReplaced(s.replaceStores())
	s.dataDir = dir

	tokenStore, err := newOIDCTokenStore(qrdbsdk.NewMemoryKVStore())
	if err != nil {
		s.log.Error("OIDC token store unavailable", "error", err)
	}
	s.tokenStore = tokenStore
	s.log.Warn("no barrier available: OIDC tokens are kept in memory only and will not survive a restart",
		"remedy", "run 'xkey barrier init' to persist OIDC tokens encrypted at rest")

	if err := s.loadProviders(); err != nil {
		s.log.Warn("failed to load OIDC providers", "error", err)
	}
}

// replaceStores is called before the providers and the tokens come from another
// store, and the function it returns afterwards. Every provider gets a new
// generation, so that no login or refresh from before uses the new store. That
// function returns the outputs that this cancels.
func (s *OIDCService) replaceStores() (done func() []*oidcWork) {
	s.refreshMu.Lock()
	s.providersMu.Lock()
	before := s.providers

	return func() []*oidcWork {
		defer s.refreshMu.Unlock()
		defer s.providersMu.Unlock()
		for name := range before {
			s.generations[name]++
		}
		clear(s.summaries)
		return s.stopUnlistedRefreshes()
	}
}

// awaitReplaced ends the replacement of the stores with done, and waits for the
// outputs that it cancelled. One that does not end in time is logged and is no
// error: the new stores are in use, and the caller must not take others.
func (s *OIDCService) awaitReplaced(done func() []*oidcWork) {
	var busy error
	s.awaitOutputs("", done(), &busy)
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

	defer s.awaitReplaced(s.replaceStores())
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
	s.tokenStore = tokenStore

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

// SetTokenStore sets the token store (used for testing).
func (s *OIDCService) SetTokenStore(store oidc.TokenStore) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.tokenStore = store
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

// Close stops all background refresh goroutines and closes the token store.
func (s *OIDCService) Close() error {
	if err := s.StopAllRefresh(); err != nil {
		s.log.Warn("failed to stop all refresh processes", "error", err)
	}
	if s.tokenStore != nil {
		return s.tokenStore.Close()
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
	entry, _, err := s.providerGeneration(name)
	return entry, err
}

// providerGeneration returns a provider by name, and its generation.
func (s *OIDCService) providerGeneration(name string) (*OIDCProviderEntry, uint64, error) {
	if name == "" {
		return nil, 0, ErrOIDCProviderNameRequired
	}
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	p, ok := s.providers[name]
	if !ok {
		return nil, 0, ErrOIDCProviderNotFound
	}
	cpy := *p
	return &cpy, s.generations[name], nil
}

// providerOfGeneration returns a provider by name. The error is
// errOIDCProviderReplaced when it is no longer the one of that generation.
func (s *OIDCService) providerOfGeneration(name string, generation uint64) (*OIDCProviderEntry, error) {
	entry, current, err := s.providerGeneration(name)
	if err != nil {
		return nil, err
	}
	if current != generation {
		return nil, errOIDCProviderReplaced
	}
	return entry, nil
}

// whileCurrent calls act with the provider, unless ctx is cancelled, the provider
// is no longer the one of the session, or the session has ended. No provider
// changes, no refresh stops and no session ends while act runs, so act must not
// wait for the network, an output, a script or the browser.
func (s *OIDCService) whileCurrent(ctx context.Context, name string, session oidcSession, act func(entry *OIDCProviderEntry)) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	entry, err := s.providerOfGeneration(name, session.generation)
	if err != nil {
		return err
	}
	if s.sessions[session.key] != session.number {
		return errOIDCSessionEnded
	}
	act(entry)
	return nil
}

// currentSession returns the session of entry, which is of that generation.
// Caller must hold s.refreshMu.
func (s *OIDCService) currentSession(name string, entry *OIDCProviderEntry, generation uint64) oidcSession {
	key := sessionKey(name, entry)
	return oidcSession{generation: generation, key: key, number: s.sessions[key]}
}

// loginSession returns a provider by name with the session that a login of it
// replaces. A login that ends after another login, a logout or a change of the
// provider is not current any more, see whileCurrent.
func (s *OIDCService) loginSession(name string) (*OIDCProviderEntry, oidcSession, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	entry, generation, err := s.providerGeneration(name)
	if err != nil {
		return nil, oidcSession{}, err
	}
	return entry, s.currentSession(name, entry, generation), nil
}

// endSession ends the session of a key, with everything that runs for it, before
// a login or after a logout. A new session of the key starts.
// Caller must hold s.refreshMu.
func (s *OIDCService) endSession(key string) {
	s.sessions[key]++
	for name, proc := range s.refreshProcs {
		if proc.session.key == key {
			s.endRefresh(name, proc)
		}
	}
	for name, summary := range s.summaries {
		if summary.session.key == key {
			delete(s.summaries, name)
		}
	}
	s.cancelWorks(func(work *oidcWork) bool { return work.session.key == key })
}

// endRefresh ends a refresh loop at once, with its exchange in flight.
// Caller must hold s.refreshMu.
func (s *OIDCService) endRefresh(name string, proc *refreshProcess) {
	proc.cancel()
	delete(s.refreshProcs, name)
	s.log.Info("stopped auto-refresh", "provider", name)
}

// cancelWorks cancels the works that match.
// Caller must hold s.refreshMu.
func (s *OIDCService) cancelWorks(match func(work *oidcWork) bool) {
	for work := range s.works {
		if match(work) {
			work.cancel()
		}
	}
}

// beginWork records a work of the kind, in the critical section that checks its
// session and that going has not ended. It calls start, when there is one, in
// the same section, with the context of the work, which ends with ctx. The
// caller calls endWork afterwards.
func (s *OIDCService) beginWork(ctx, going context.Context, kind oidcWorkKind, name string, session oidcSession, start func(ctx context.Context)) (*oidcWork, error) {
	var work *oidcWork
	err := s.whileCurrent(going, name, session, func(*OIDCProviderEntry) {
		workCtx, cancel := context.WithCancel(ctx)
		work = s.addWork(&oidcWork{kind: kind, provider: name, session: session, ctx: workCtx, cancel: cancel})
		if start != nil {
			start(workCtx)
		}
	})
	return work, err
}

// addWork records a work. Caller must hold s.refreshMu.
func (s *OIDCService) addWork(work *oidcWork) *oidcWork {
	work.done = make(chan struct{})
	s.works[work] = struct{}{}
	return work
}

// endWork records that a work is done.
func (s *OIDCService) endWork(work *oidcWork) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	close(work.done)
	delete(s.works, work)
}

// beginExchange records that proc starts an exchange, which an ordinary stop
// lets finish. It returns nil when the refresh was stopped before. The end of
// the work leaves the context of proc as it is.
func (s *OIDCService) beginExchange(ctx context.Context, proc *refreshProcess) *oidcWork {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	if proc.untilStopped(ctx).Err() != nil {
		return nil
	}
	return s.addWork(&oidcWork{kind: oidcWorkExchange, provider: proc.provider, session: proc.session, ctx: ctx, cancel: proc.cancel})
}

// awaitOutputs waits until the cancelled outputs of the provider have ended, and
// the outputs in ended, which its caller cancelled for other providers, so that
// nothing is written after the caller has returned. When one does not end in
// time, that is the error of the caller, unless it has another.
// Caller must hold no lock.
func (s *OIDCService) awaitOutputs(name string, ended []*oidcWork, callerErr *error) {
	s.refreshMu.Lock()
	for work := range s.works {
		if work.kind == oidcWorkOutput && work.provider == name && work.ctx.Err() != nil {
			ended = append(ended, work)
		}
	}
	s.refreshMu.Unlock()

	limit := time.After(s.outputWait)
	for _, work := range ended {
		select {
		case <-work.done:
		case <-limit:
			s.log.Warn("an output of the provider does not end", "provider", work.provider)
			if *callerErr == nil {
				*callerErr = errOIDCOutputBusy
			}
			return
		}
	}
}

// writeOutput gives credentials of the session to the output of the provider,
// after an earlier output of the same provider, unless the session has ended.
func (s *OIDCService) writeOutput(ctx context.Context, name string, session oidcSession, handler handlers.OutputHandler, tokenData *handlers.TokenData) error {
	unlock, err := s.lockOutput(ctx, name)
	if err != nil {
		return err
	}
	defer unlock()

	work, err := s.beginWork(ctx, ctx, oidcWorkOutput, name, session, nil)
	if err != nil {
		return err
	}
	defer s.endWork(work)
	defer work.cancel()
	return handler.Handle(work.ctx, tokenData)
}

// lockOutput waits until no other output of the provider runs, but not for
// long. The caller calls unlock after its own. It holds no lock of the service
// meanwhile.
func (s *OIDCService) lockOutput(ctx context.Context, providerName string) (unlock func(), err error) {
	s.refreshMu.Lock()
	slot, exists := s.outputs[providerName]
	if !exists {
		slot = make(chan struct{}, 1)
		s.outputs[providerName] = slot
	}
	s.refreshMu.Unlock()

	limit := time.NewTimer(s.outputWait)
	defer limit.Stop()
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-limit.C:
		return nil, errOIDCOutputBusy
	}
}

// AddProvider adds a new OIDC provider configuration.
// When entry.Template is set, template defaults (issuer, scopes, client_id,
// auto_refresh) are applied before saving -- the same pattern as ApplyTemplate
// in oidc/templates.go.
func (s *OIDCService) AddProvider(entry *OIDCProviderEntry) (err error) {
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

	// The list that a failed save leaves can lack another provider.
	var ended []*oidcWork
	defer func() { s.awaitOutputs("", ended, &err) }()
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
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
	ended, err = s.saveProvidersOrRestore(previous)
	return err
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

// UpdateProvider updates an existing OIDC provider configuration. A rename
// that was stored stops the refresh of the old name, and a stored change of
// what the refresh does stops the refresh. A rename to the name of another
// provider is refused with ErrOIDCProviderExists.
func (s *OIDCService) UpdateProvider(name string, entry *OIDCProviderEntry) (err error) {
	if name == "" {
		return ErrOIDCProviderNameRequired
	}
	if entry == nil {
		return ErrOIDCInvalidProvider
	}

	var ended []*oidcWork
	defer func() { s.awaitOutputs(name, ended, &err) }()
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.providersMu.Lock()
	defer s.providersMu.Unlock()

	if _, exists := s.providers[name]; !exists {
		return ErrOIDCProviderNotFound
	}

	previous := maps.Clone(s.providers)

	// A rename takes no name another provider has, and removes the old key.
	if entry.Name != name {
		if _, taken := s.providers[entry.Name]; taken {
			return ErrOIDCProviderExists
		}
		delete(s.providers, name)
	}

	cpy := *entry
	s.providers[cpy.Name] = &cpy
	ended, err = s.saveProvidersOrRestore(previous)
	return err
}

// DeleteProvider removes a provider and stops any running refresh for it. When
// the deletion is not stored, the provider and its refresh stay.
func (s *OIDCService) DeleteProvider(name string) (err error) {
	if name == "" {
		return ErrOIDCProviderNameRequired
	}

	var ended []*oidcWork
	defer func() { s.awaitOutputs(name, ended, &err) }()
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.providersMu.Lock()
	defer s.providersMu.Unlock()

	if _, exists := s.providers[name]; !exists {
		ended = s.stopUnlistedRefreshes()
		return ErrOIDCProviderNotFound
	}

	previous := maps.Clone(s.providers)
	delete(s.providers, name)
	ended, err = s.saveProvidersOrRestore(previous)
	return err
}

// renewGenerations gives a new generation to every provider that was deleted or
// given another configuration for its refresh since the list was previous. What
// is shown for an AWS login goes with it; stored tokens stay those of their
// issuer.
// Caller must hold s.refreshMu, and s.providersMu for writing, taken in that
// order.
func (s *OIDCService) renewGenerations(previous map[string]*OIDCProviderEntry) {
	for name, before := range previous {
		now, listed := s.providers[name]
		if listed && sameRefresh(before, now) {
			continue
		}
		s.generations[name]++
		if !listed || now.Type == OIDCProviderTypeAWS || s.summaries[name].session.key != sessionKey(name, now) {
			delete(s.summaries, name)
		}
	}
}

// sameRefresh reports whether a refresh does the same for a and b: it asks the
// same issuer as the same client, at the same interval, and gives the result
// to the same output and script.
func sameRefresh(a, b *OIDCProviderEntry) bool {
	return (a.Type == OIDCProviderTypeAWS) == (b.Type == OIDCProviderTypeAWS) &&
		a.Issuer == b.Issuer &&
		a.ClientID == b.ClientID &&
		a.ClientSecret == b.ClientSecret &&
		slices.Equal(a.Scopes, b.Scopes) &&
		a.AutoRefresh == b.AutoRefresh &&
		a.Exec == b.Exec &&
		a.AWSRegion == b.AWSRegion &&
		a.AWSProfile == b.AWSProfile &&
		a.AWSCredentialsFile == b.AWSCredentialsFile &&
		a.AWSOutput == b.AWSOutput &&
		a.AWSCrossDevice == b.AWSCrossDevice
}

// sameSignIn reports whether a sign-in in the browser does the same for a and b,
// of which sameRefresh is true. A refresh goes on over a change of these
// settings, a sign-in with the old ones does not.
func sameSignIn(a, b *OIDCProviderEntry) bool {
	return a.DPoP == b.DPoP && a.RedirectURL == b.RedirectURL
}

// stopUnlistedRefreshes stops every refresh whose provider is not in the list,
// or has another configuration than the refresh was started with, and leaves
// the others as they are. It does not wait for the loops to end, and returns
// the outputs that it cancels for the caller to wait for, see awaitOutputs.
// Caller must hold s.refreshMu and s.providersMu, taken in that order.
func (s *OIDCService) stopUnlistedRefreshes() (ended []*oidcWork) {
	current := func(name string, generation uint64) bool {
		_, listed := s.providers[name]
		return listed && generation == s.generations[name]
	}
	// The end of a refresh cancels its output, so the outputs are taken first.
	for work := range s.works {
		if work.kind == oidcWorkOutput && work.ctx.Err() == nil && !current(work.provider, work.session.generation) {
			ended = append(ended, work)
		}
	}
	for name, proc := range s.refreshProcs {
		if !current(name, proc.session.generation) {
			s.endRefresh(name, proc)
		}
	}
	s.cancelWorks(func(work *oidcWork) bool { return !current(work.provider, work.session.generation) })
	return ended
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
	entry, before, err := s.loginSession(providerName)
	if err != nil {
		s.log.Warn("login failed: provider lookup", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	if entry.Type == OIDCProviderTypeAWS {
		return s.loginAWS(providerName, entry, before)
	}

	// A configuration that failed to load is not replaced by the built-in
	// callback: the login fails closed with the cause.
	if cfgErr := s.callbackReady(); cfgErr != nil {
		s.log.Warn("login refused: OIDC callback configuration unavailable", "provider", providerName, "error", cfgErr)
		return &OIDCLoginResult{Success: false, Error: "OIDC callback configuration unavailable: " + cfgErr.Error()}, nil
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

		if writeErr := oidc.WriteCallbackPage(w, oidc.CallbackPage{Title: "Authentication Successful", Message: "You may close this window."}); writeErr != nil {
			s.log.Debug("failed to write OIDC callback success page", "error", writeErr)
		}
		codeChan <- code
	}))

	listeners, err := oidc.BindCallback(ctx, &net.ListenConfig{Control: setReuseAddr}, listener.Addrs)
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

	// Store the tokens, unless the provider was replaced or its session ended
	// since the browser was opened: a late answer undoes no logout and replaces
	// no newer login. Nor does it bring tokens for settings that have changed.
	login := &oidcTokens{entry: entry, response: tokenResp}
	info := s.tokenResponseToInfo(providerName, entry, tokenResp)
	var commitErr error
	if err := s.whileCurrent(ctx, providerName, before, func(current *OIDCProviderEntry) {
		if !sameSignIn(entry, current) {
			commitErr = errOIDCProviderReplaced
			return
		}
		var stored bool
		if stored, commitErr = s.storeTokens(entry, before.key, tokenResp); !stored {
			return
		}
		s.endSession(before.key)
		login.session = s.currentSession(providerName, entry, before.generation)
		s.summaries[providerName] = oidcSummary{session: login.session, info: *info}
	}); err != nil {
		commitErr = err
	}
	if commitErr != nil {
		err := commitErr
		s.log.Warn("login failed: storing tokens", "provider", providerName, "error", err)
		return &OIDCLoginResult{Success: false, Error: err.Error()}, nil
	}

	// Execute script if configured.
	if entry.Exec != "" {
		go func() {
			scriptCtx := context.Background()
			if execErr := s.runTokenScript(scriptCtx, scriptCtx, providerName, login); execErr != nil {
				s.log.Warn("post-login script failed", "provider", providerName, "error", execErr)
			}
		}()
	}

	// Start auto-refresh if configured.
	if entry.AutoRefresh > 0 && tokenResp.RefreshToken != "" {
		go func() {
			if startErr := s.startAutoRefreshAfterLogin(providerName, login.session); startErr != nil {
				s.log.Warn("auto-refresh start failed", "provider", providerName, "error", startErr)
			}
		}()
	}

	return &OIDCLoginResult{Success: true, Token: info}, nil
}

// storeTokens saves the tokens of a login or a refresh for the issuer of entry,
// whose session has that key, and reports whether they are the stored ones now.
// A failed save may still have stored them, so the stored tokens are read again:
// the session of tokens that are still stored goes on, and that of tokens that
// are not there any more ends.
// Caller must hold s.refreshMu.
func (s *OIDCService) storeTokens(entry *OIDCProviderEntry, key string, tokens *oidc.TokenResponse) (stored bool, err error) {
	if s.tokenStore == nil {
		return false, ErrOIDCTokenStoreUnavailable
	}
	saveErr := s.tokenStore.Save(entry.Issuer, tokens)
	if saveErr == nil {
		return true, nil
	}

	current, err := s.tokenStore.Load(entry.Issuer)
	switch {
	case err == nil:
		stored = current.AccessToken == tokens.AccessToken && current.RefreshToken == tokens.RefreshToken
	case errors.Is(err, oidc.ErrTokenNotFound):
		s.endSession(key)
	default:
		s.log.Warn("failed to read OIDC tokens after a failed save", "error", err)
	}
	return stored, &SentinelCauseError{Sentinel: errOIDCTokensNotSaved, Cause: saveErr}
}

// loginAWS performs the AWS OIDC sign-in for entry through the shared
// oidcaws.Login flow -- the same code the "xkey oidc aws" CLI command
// calls -- writes the resulting credentials through the provider's
// configured output mode, and returns the outcome in the OIDCLoginResult
// shape used by every provider type. before is the session it replaces.
func (s *OIDCService) loginAWS(providerName string, entry *OIDCProviderEntry, before oidcSession) (*OIDCLoginResult, error) {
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
	info := s.awsTokenInfo(providerName, entry, result.TokenResponse)
	session, handleErr := s.handleAWSLogin(ctx, providerName, entry, before, handler, tokenData, info)
	if handleErr != nil {
		s.log.Warn("AWS login failed: writing credentials", "provider", providerName, "error", handleErr)
		return &OIDCLoginResult{Success: false, Error: handleErr.Error()}, nil
	}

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
			if startErr := s.startAWSAutoRefresh(providerName, entry, session, client, result.TokenResponse.RefreshToken); startErr != nil {
				s.log.Warn("AWS auto-refresh start failed", "provider", providerName, "error", startErr)
			}
		}()
	}

	return &OIDCLoginResult{Success: true, Token: info}, nil
}

// handleAWSLogin starts the session of an AWS login, unless the session before,
// which was the current one when it began, has ended, and gives its credentials
// to the output of the provider. The session before ends first, with its refresh, and a write of it
// in progress ends before the one of the login starts. info is what is shown.
func (s *OIDCService) handleAWSLogin(ctx context.Context, providerName string, entry *OIDCProviderEntry, before oidcSession, handler handlers.OutputHandler, tokenData *handlers.TokenData, info *OIDCTokenInfo) (oidcSession, error) {
	var session oidcSession
	if err := s.whileCurrent(ctx, providerName, before, func(*OIDCProviderEntry) {
		s.endSession(before.key)
		session = s.currentSession(providerName, entry, before.generation)
	}); err != nil {
		return session, err
	}
	if err := s.writeOutput(ctx, providerName, session, handler, tokenData); err != nil {
		return session, err
	}
	return session, s.showSummary(ctx, providerName, session, info)
}

// showSummary makes info the token information shown for the session, unless
// the session has ended.
func (s *OIDCService) showSummary(ctx context.Context, name string, session oidcSession, info *OIDCTokenInfo) error {
	return s.whileCurrent(ctx, name, session, func(*OIDCProviderEntry) {
		s.summaries[name] = oidcSummary{session: session, info: *info}
	})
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
		Scopes:     []string{},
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

// startAWSAutoRefresh starts a goroutine-based refresh loop for an AWS
// provider, sharing the refreshProcs bookkeeping (status, cancellation)
// StartAutoRefresh uses for standard OIDC providers, but refreshing AWS
// credentials through oidcaws.RefreshCredentials instead of the standard
// token store. session is that of the login: the error is
// ErrOIDCProviderNotFound when the provider was deleted since,
// errOIDCProviderReplaced when it was replaced, and errOIDCSessionEnded when the
// user signed out or in again.
func (s *OIDCService) startAWSAutoRefresh(providerName string, entry *OIDCProviderEntry, session oidcSession, client *oidcaws.Client, refreshToken string) error {
	if entry.AutoRefresh <= 0 {
		return ErrOIDCAutoRefreshDisabled
	}

	running := false
	if err := s.whileCurrent(context.Background(), providerName, session, func(*OIDCProviderEntry) {
		if _, running = s.refreshProcs[providerName]; running {
			return
		}
		refreshCtx, proc := newRefreshProcess(providerName, session)
		// Any stop ends the exchange in flight: credentials that arrive after
		// it are of no use.
		proc.stop = proc.cancel
		s.refreshProcs[providerName] = proc

		go func() {
			defer proc.cancel()
			s.awsRefreshLoop(refreshCtx, proc, entry, client, refreshToken)
		}()
	}); err != nil {
		return err
	}
	if running {
		return ErrOIDCRefreshAlreadyRunning
	}

	s.log.Info("started AWS auto-refresh", "provider", providerName, "interval_secs", entry.AutoRefresh)
	return nil
}

// awsRefreshLoop runs the periodic AWS credential refresh in a goroutine,
// mirroring refreshLoop's status bookkeeping for standard OIDC providers. A
// tick is one exchange, with the output of its credentials.
func (s *OIDCService) awsRefreshLoop(ctx context.Context, proc *refreshProcess, entry *OIDCProviderEntry, client *oidcaws.Client, refreshToken string) {
	ticker := time.NewTicker(time.Duration(entry.AutoRefresh) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-proc.untilStopped(ctx).Done():
			proc.markStopped()
			return

		case <-ticker.C:
			exchange := s.beginExchange(ctx, proc)
			if exchange == nil {
				continue
			}
			refreshToken = s.refreshAWS(ctx, proc, entry, client, refreshToken)
			s.endWork(exchange)
		}
	}
}

// refreshAWS refreshes the AWS credentials once and gives them to the output of
// the provider. It returns the refresh token for the next time.
func (s *OIDCService) refreshAWS(ctx context.Context, proc *refreshProcess, entry *OIDCProviderEntry, client *oidcaws.Client, refreshToken string) string {
	tokenResp, nextRefreshToken, err := oidcaws.RefreshCredentials(ctx, client, refreshToken)
	if ctx.Err() != nil {
		// Cancelled during the request: the result is not used.
		return refreshToken
	}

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
		return refreshToken
	}

	profile, credentialsFile := awsOutputDefaults(entry)
	tokenData, convErr := tokenResp.ToTokenData(entry.AWSRegion)
	if convErr == nil {
		var handler handlers.OutputHandler
		if handler, convErr = handlers.NewForMode(entry.AWSOutput, profile, credentialsFile, entry.Exec); convErr == nil {
			convErr = s.writeOutput(ctx, proc.provider, proc.session, handler, tokenData)
		}
	}

	if convErr == nil {
		info := s.awsTokenInfo(proc.provider, entry, tokenResp)
		info.HasRefresh = nextRefreshToken != ""
		convErr = s.showSummary(ctx, proc.provider, proc.session, info)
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
	return nextRefreshToken
}

// GetTokenInfo returns the current token information for the named provider.
func (s *OIDCService) GetTokenInfo(providerName string) (*OIDCTokenInfo, error) {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return nil, err
	}
	if entry.Type == OIDCProviderTypeAWS {
		return s.awsSessionInfo(providerName)
	}

	if s.tokenStore == nil {
		return nil, ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := s.tokenStore.Load(entry.Issuer)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
	}

	return s.tokenResponseToInfo(providerName, entry, tokenResp), nil
}

// awsSessionInfo returns the token information of the current AWS login. The
// tokens stored for the issuer are those of a standard provider.
func (s *OIDCService) awsSessionInfo(providerName string) (*OIDCTokenInfo, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	summary, known := s.summaries[providerName]
	if !known {
		return nil, ErrOIDCTokenNotFound
	}
	info := summary.now()
	return &info, nil
}

// GetRawTokenResponse returns the raw JSON token response for the named
// provider. This includes the access token, refresh token, ID token, and
// all other fields from the provider's token endpoint response.
func (s *OIDCService) GetRawTokenResponse(providerName string) (string, error) {
	entry, err := s.GetProvider(providerName)
	if err != nil {
		return "", err
	}

	if entry.Type == OIDCProviderTypeAWS {
		return "", errOIDCAWSNoTokens
	}
	if s.tokenStore == nil {
		return "", ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := s.tokenStore.Load(entry.Issuer)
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

	if entry.Type == OIDCProviderTypeAWS {
		return "", errOIDCAWSNoTokens
	}
	if s.tokenStore == nil {
		return "", ErrOIDCTokenStoreUnavailable
	}

	tokenResp, err := s.tokenStore.Load(entry.Issuer)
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

// RefreshToken refreshes the access token for the named provider. It returns
// an error and stores nothing when the provider was replaced, or the user
// signed out or in again, meanwhile. A failed save is an error too. An AWS
// provider has no token to refresh: its auto-refresh renews the credentials.
func (s *OIDCService) RefreshToken(providerName string) (*OIDCTokenInfo, error) {
	_, generation, err := s.providerGeneration(providerName)
	if err != nil {
		return nil, err
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	tokens, err := s.refreshToken(ctx, providerName, generation)
	if err != nil {
		return nil, err
	}
	return s.tokenResponseToInfo(providerName, tokens.entry, tokens.response), nil
}

// storedTokens returns the stored tokens for the provider of that generation.
// The configuration, the tokens and their session belong together, so they are
// taken under one check, with the store itself.
func (s *OIDCService) storedTokens(ctx context.Context, providerName string, generation uint64) (*oidcTokens, error) {
	var (
		stored  *oidcTokens
		loadErr error
	)
	if err := s.whileCurrent(ctx, providerName, oidcSession{generation: generation}, func(entry *OIDCProviderEntry) {
		if entry.Type == OIDCProviderTypeAWS {
			loadErr = errOIDCAWSNoTokens
			return
		}
		if s.tokenStore == nil {
			loadErr = ErrOIDCTokenStoreUnavailable
			return
		}
		response, err := s.tokenStore.Load(entry.Issuer)
		if err != nil {
			loadErr = &SentinelCauseError{Sentinel: ErrOIDCTokenNotFound, Cause: err}
			return
		}
		stored = &oidcTokens{entry: entry, session: s.currentSession(providerName, entry, generation), response: response}
	}); err != nil {
		return nil, err
	}
	return stored, loadErr
}

// refreshToken refreshes the access token for the provider of that generation,
// and returns the new tokens, once they are stored. It stores nothing when ctx is cancelled, the
// provider was replaced, or the user signed out or in again meanwhile.
func (s *OIDCService) refreshToken(ctx context.Context, providerName string, generation uint64) (*oidcTokens, error) {
	stored, err := s.storedTokens(ctx, providerName, generation)
	if err != nil {
		return nil, err
	}
	entry, session, tokenResp := stored.entry, stored.session, stored.response

	if tokenResp.RefreshToken == "" {
		s.log.Warn("no refresh token in stored response",
			"provider", providerName,
			"issuer", entry.Issuer,
			"configured_scopes", entry.Scopes,
		)
		return nil, ErrOIDCNoRefreshToken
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

	var saveErr error
	if err := s.whileCurrent(ctx, providerName, session, func(*OIDCProviderEntry) {
		var saved bool
		if saved, saveErr = s.storeTokens(entry, session.key, newTokens); saved {
			s.summaries[providerName] = oidcSummary{session: session, info: *s.tokenResponseToInfo(providerName, entry, newTokens)}
		}
	}); err != nil {
		return nil, err
	}
	if saveErr != nil {
		return nil, saveErr
	}

	return &oidcTokens{entry: entry, session: session, response: newTokens}, nil
}

// Logout clears stored tokens for the named provider, and ends everything that
// runs for them: the refresh, also one in flight, and the script.
func (s *OIDCService) Logout(providerName string) (err error) {
	defer s.awaitOutputs(providerName, nil, &err)

	// Under one lock, so no refresh stores a token after the deletion.
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	entry, err := s.GetProvider(providerName)
	if err != nil {
		return err
	}

	if proc, exists := s.refreshProcs[providerName]; exists {
		s.endRefresh(providerName, proc)
	}
	s.endSession(sessionKey(providerName, entry))
	s.cancelWorks(func(work *oidcWork) bool { return work.provider == providerName })
	if entry.Type == OIDCProviderTypeAWS {
		// The stored tokens of the issuer are those of a standard provider.
		return nil
	}

	if s.tokenStore == nil {
		return ErrOIDCTokenStoreUnavailable
	}

	if err := s.tokenStore.Delete(entry.Issuer); err != nil {
		// Treat "not found" as success.
		if errors.Is(err, oidc.ErrTokenNotFound) {
			return nil
		}
		return &SentinelCauseError{Sentinel: ErrOIDCLogoutFailed, Cause: err}
	}
	return nil
}

// GetAllTokens returns token information for all providers that have stored
// tokens or a current AWS login. Where the store cannot be read, it is the
// information shown last. The result is nil, and not empty, when nothing is
// known because of that: then what is on show stays right.
func (s *OIDCService) GetAllTokens() []OIDCTokenInfo {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.providersMu.RLock()
	defer s.providersMu.RUnlock()

	infos := []OIDCTokenInfo{}
	unread := s.tokenStore == nil
	for name, entry := range s.providers {
		if entry.Type != OIDCProviderTypeAWS && s.tokenStore != nil {
			tokenResp, err := s.tokenStore.Load(entry.Issuer)
			switch {
			case err == nil:
				session := s.currentSession(name, entry, s.generations[name])
				s.summaries[name] = oidcSummary{session: session, info: *s.tokenResponseToInfo(name, entry, tokenResp)}
			case errors.Is(err, oidc.ErrTokenNotFound):
				delete(s.summaries, name)
			default:
				s.log.Warn("failed to read OIDC tokens", "provider", name, "error", err)
				unread = true
			}
		}
		if summary, known := s.summaries[name]; known {
			infos = append(infos, summary.now())
		}
	}

	if unread && len(infos) == 0 {
		return nil
	}
	return infos
}

// now returns the token information with the time that is left now.
func (m oidcSummary) now() OIDCTokenInfo {
	info := m.info
	if expiry, err := time.Parse(time.RFC3339, info.ExpiresAt); err == nil {
		info.ExpiresIn = int64(time.Until(expiry).Seconds())
		info.IsExpired = info.ExpiresIn <= 0
	}
	return info
}

// --- Background Refresh ---

// StartAutoRefresh starts a goroutine-based refresh loop for the named provider.
func (s *OIDCService) StartAutoRefresh(providerName string) error {
	// The provider is looked up under the refresh lock, which a change of the
	// provider list holds too: no provider can leave the list between the
	// lookup and the registration of its refresh.
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	entry, generation, err := s.providerGeneration(providerName)
	if err != nil {
		return err
	}
	return s.startRefreshLoop(providerName, entry, generation)
}

// startAutoRefreshAfterLogin does the same as StartAutoRefresh, if the session
// of the login still goes on.
func (s *OIDCService) startAutoRefreshAfterLogin(providerName string, session oidcSession) error {
	var startErr error
	if err := s.whileCurrent(context.Background(), providerName, session, func(entry *OIDCProviderEntry) {
		startErr = s.startRefreshLoop(providerName, entry, session.generation)
	}); err != nil {
		return err
	}
	return startErr
}

// startRefreshLoop starts the refresh loop for entry, which is of that
// generation.
// Caller must hold s.refreshMu since it looked up entry.
func (s *OIDCService) startRefreshLoop(providerName string, entry *OIDCProviderEntry, generation uint64) error {
	if entry.AutoRefresh <= 0 {
		return ErrOIDCAutoRefreshDisabled
	}

	if _, exists := s.refreshProcs[providerName]; exists {
		return ErrOIDCRefreshAlreadyRunning
	}

	// Only a login gives the AWS refresh its first credentials.
	if entry.Type == OIDCProviderTypeAWS {
		return errOIDCAWSSignInRequired
	}

	refreshCtx, proc := newRefreshProcess(providerName, oidcSession{generation: generation})
	s.refreshProcs[providerName] = proc

	go func() {
		defer proc.cancel()
		s.refreshLoop(refreshCtx, proc, entry)
	}()

	s.log.Info("started auto-refresh", "provider", providerName, "interval_secs", entry.AutoRefresh)
	return nil
}

// StopAutoRefresh stops the background refresh loop for the named provider. No
// further exchange or script starts. For a standard provider an exchange in
// flight finishes and stores its token, and a running script goes on. For an AWS
// provider the exchange is cancelled, and nothing is written after the return.
func (s *OIDCService) StopAutoRefresh(providerName string) (err error) {
	defer s.awaitOutputs(providerName, nil, &err)
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	proc, exists := s.refreshProcs[providerName]
	if !exists {
		return nil // Not running, treat as success.
	}

	proc.letFinish()
	delete(s.refreshProcs, providerName)

	s.log.Info("stopped auto-refresh", "provider", providerName)
	return nil
}

// StopAllRefresh stops all running background refresh goroutines. It waits a
// short time for the exchanges and outputs in flight, and then discards the
// others.
func (s *OIDCService) StopAllRefresh() error {
	s.refreshMu.Lock()
	for name, proc := range s.refreshProcs {
		proc.letFinish()
		delete(s.refreshProcs, name)
	}
	var inFlight []*oidcWork
	for work := range s.works {
		if work.kind != oidcWorkScript {
			inFlight = append(inFlight, work)
		}
	}
	s.refreshMu.Unlock()

	limit := time.After(s.shutdownWait)
	for _, work := range inFlight {
		select {
		case <-work.done:
		case <-limit:
			for _, other := range inFlight {
				other.cancel()
			}
			s.log.Warn("discarded token refreshes that did not end in time")
			return nil
		}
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

	entry, err := s.GetProvider(providerName)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: err.Error()}, err
	}
	run, err := startScript(context.Background(), s.scriptPayload(providerName, entry), script)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: "failed to marshal payload"}, err
	}
	return run.wait()
}

// scriptPayload returns what a script of the provider is given, with the
// stored tokens.
func (s *OIDCService) scriptPayload(providerName string, entry *OIDCProviderEntry) oidcExecPayload {
	var tokenResp *oidc.TokenResponse
	if s.tokenStore != nil && entry.Type != OIDCProviderTypeAWS {
		var loadErr error
		tokenResp, loadErr = s.tokenStore.Load(entry.Issuer)
		if loadErr != nil {
			s.log.Debug("no stored token available for script execution", "provider", providerName, "error", loadErr)
		}
	}

	return s.buildExecPayload(providerName, entry, tokenResp)
}

// scriptRun is a script that was started.
type scriptRun struct {
	cmd            *exec.Cmd
	stdout, stderr bytes.Buffer
	startErr       error
}

// startScript starts a shell script that is given payload, and does not wait
// for it. The end of ctx ends the script. The error says that payload cannot be
// given; one of the start itself comes from wait.
func startScript(ctx context.Context, payload oidcExecPayload, script string) (*scriptRun, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: err}
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", script)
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

	run := &scriptRun{cmd: cmd}
	cmd.Stdout = &run.stdout
	cmd.Stderr = &run.stderr
	run.startErr = cmd.Start()
	return run, nil
}

// wait waits for the script to end and returns its result.
func (r *scriptRun) wait() (*OIDCExecResult, error) {
	runErr := r.startErr
	if runErr == nil {
		runErr = r.cmd.Wait()
	}
	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return &OIDCExecResult{
				Success:  false,
				ExitCode: -1,
				Stdout:   r.stdout.String(),
				Stderr:   r.stderr.String(),
				Error:    runErr.Error(),
			}, &SentinelCauseError{Sentinel: ErrOIDCExecFailed, Cause: runErr}
		}
	}

	return &OIDCExecResult{
		Success:  exitCode == 0,
		ExitCode: exitCode,
		Stdout:   r.stdout.String(),
		Stderr:   r.stderr.String(),
	}, nil
}

// ExecuteProgram runs a program with the OIDC token payload passed via stdin
// and environment variables. Unlike ExecuteScript which runs through sh -c,
// this executes the program binary directly.
func (s *OIDCService) ExecuteProgram(providerName string, programPath string) (*OIDCExecResult, error) {
	if programPath == "" {
		return nil, ErrOIDCExecEmpty
	}

	entry, err := s.GetProvider(providerName)
	if err != nil {
		return &OIDCExecResult{Success: false, Error: err.Error()}, err
	}

	var tokenResp *oidc.TokenResponse
	if s.tokenStore != nil && entry.Type != OIDCProviderTypeAWS {
		var loadErr error
		tokenResp, loadErr = s.tokenStore.Load(entry.Issuer)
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

	runErr := cmd.Run()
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
		case <-proc.untilStopped(ctx).Done():
			proc.markStopped()
			return

		case <-ticker.C:
			exchange := s.beginExchange(ctx, proc)
			if exchange == nil {
				continue
			}
			tokens, err := s.refreshToken(ctx, proc.provider, proc.session.generation)
			s.endWork(exchange)
			if ctx.Err() != nil {
				// Cancelled during the request: the result is not used.
				continue
			}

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
					if execErr := s.runTokenScript(ctx, proc.untilStopped(ctx), proc.provider, tokens); execErr != nil && !errors.Is(execErr, context.Canceled) {
						s.log.Warn("post-refresh script failed", "provider", proc.provider, "error", execErr)
					}
				}
			}
			proc.status.Store(&updated)
		}
	}
}

// runTokenScript runs the script of the provider with the tokens of a login or a
// refresh, unless their session, or going, has ended. The script starts at that
// check, and runs without the locks. The end of ctx or of the session ends it,
// the end of going does not.
func (s *OIDCService) runTokenScript(ctx, going context.Context, providerName string, tokens *oidcTokens) error {
	var (
		run      *scriptRun
		startErr error
	)
	work, err := s.beginWork(ctx, going, oidcWorkScript, providerName, tokens.session, func(ctx context.Context) {
		run, startErr = startScript(ctx, s.buildExecPayload(providerName, tokens.entry, tokens.response), tokens.entry.Exec)
	})
	if err != nil {
		return err
	}
	defer s.endWork(work)
	defer work.cancel()
	if startErr != nil {
		return startErr
	}
	_, err = run.wait()
	return err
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
// Otherwise, they are read from the filesystem data directory. The list in
// memory stays as it is when none has been stored yet.
func (s *OIDCService) loadProviders() error {
	if s.backend != nil {
		return s.loadProvidersFromBackend()
	}
	if s.dataDir == "" {
		return nil
	}
	return s.showProviders(s.readProvidersFromFile())
}

// loadProvidersFromBackend loads providers from the storage.Backend.
func (s *OIDCService) loadProvidersFromBackend() error {
	return s.showProviders(s.readProvidersFromBackend())
}

// showProviders takes the result of a read of the stored list and makes that
// list the one in memory. It changes nothing when the read failed, and a list
// that has not been stored yet is no error.
func (s *OIDCService) showProviders(stored map[string]*OIDCProviderEntry, err error) error {
	if err != nil {
		if s.providersNotStored(err) {
			return nil
		}
		return err
	}
	s.providers = stored
	return nil
}

// readProviders returns the stored provider list, and changes nothing in
// memory.
func (s *OIDCService) readProviders() (map[string]*OIDCProviderEntry, error) {
	if s.backend != nil {
		return s.readProvidersFromBackend()
	}
	return s.readProvidersFromFile()
}

// providersNotStored reports whether err, from readProviders, says that no
// provider list has been stored yet. A storage.Backend says so only with
// xkms.ErrStorageNotFound: a file missing underneath it is a failed read.
func (s *OIDCService) providersNotStored(err error) bool {
	if s.backend != nil {
		return errors.Is(err, xkms.ErrStorageNotFound)
	}
	return errors.Is(err, os.ErrNotExist)
}

// readProvidersFromBackend reads the stored provider list from the
// storage.Backend. The error is xkms.ErrStorageNotFound when no list has been
// stored yet.
func (s *OIDCService) readProvidersFromBackend() (map[string]*OIDCProviderEntry, error) {
	key := s.backendPrefix + oidcProvidersBackendKey
	data, err := s.backend.Get(context.Background(), key)
	if err != nil {
		return nil, err
	}
	return decodeProviders(data)
}

// readProvidersFromFile reads the stored provider list from the filesystem
// data directory. The error is os.ErrNotExist when no list has been stored
// yet.
func (s *OIDCService) readProvidersFromFile() (map[string]*OIDCProviderEntry, error) {
	data, err := os.ReadFile(filepath.Join(s.dataDir, oidcProvidersFile))
	if err != nil {
		return nil, err
	}
	return decodeProviders(data)
}

// decodeProviders decodes a stored provider list, keyed by provider name.
func decodeProviders(data []byte) (map[string]*OIDCProviderEntry, error) {
	var config oidcProvidersConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	providers := make(map[string]*OIDCProviderEntry, len(config.Providers))
	for i := range config.Providers {
		p := config.Providers[i]
		providers[p.Name] = &p
	}
	return providers, nil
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

// saveProvidersOrRestore persists the changed provider list and returns the
// error of the save. A failed save may still have stored the list, so the
// stored list is read again and shown: that is what the next start loads. When
// it cannot be read, previous is put back. The refresh of every provider that
// is not in the resulting list, or is changed in it, stops; the outputs that
// this cancels are returned.
// Caller must hold s.refreshMu, and s.providersMu for writing, taken in that
// order.
func (s *OIDCService) saveProvidersOrRestore(previous map[string]*OIDCProviderEntry) (ended []*oidcWork, saveErr error) {
	defer func() {
		s.renewGenerations(previous)
		ended = s.stopUnlistedRefreshes()
	}()

	saveErr = s.saveProviders()
	if saveErr == nil {
		return nil, nil
	}

	stored, err := s.readProviders()
	switch {
	case err == nil:
		s.providers = stored
	case s.providersNotStored(err):
		s.providers = make(map[string]*OIDCProviderEntry)
	default:
		s.log.Warn("failed to read OIDC providers after a failed save", "error", err)
		s.providers = previous
	}
	return nil, saveErr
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
