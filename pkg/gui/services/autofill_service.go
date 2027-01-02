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
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// AutoFillService errors.
var (
	ErrAutoFillNotConfigured      = errors.New("autofill_service: not configured")
	ErrAutoFillAppLocked          = errors.New("autofill_service: app is locked")
	ErrAutoFillDisabled           = errors.New("autofill_service: browser extension disabled")
	ErrAutoFillRateLimit          = errors.New("autofill_service: rate limit exceeded")
	ErrAutoFillDomainBlocked      = errors.New("autofill_service: domain blocked by policy")
	ErrAutoFillInvalidID          = errors.New("autofill_service: invalid credential ID")
	ErrAutoFillNotFound           = errors.New("autofill_service: credential not found")
	ErrAutoFillAuthFailed         = errors.New("autofill_service: CTAP2 authentication failed")
	ErrAutoFillChallengeRequired  = errors.New("autofill_service: challenge required for authentication")
	ErrAutoFillVerificationFailed = errors.New("autofill_service: assertion verification failed")
	ErrAutoFillPolicyEnforced     = errors.New("autofill_service: setting locked by enterprise policy")
	ErrAutoFillSaveInvalidInput   = errors.New("autofill_service: domain, username, and password are required")
	ErrAutoFillCredentialExists   = errors.New("autofill_service: credential already exists for this domain and username")
	ErrAutoFillDomainIgnored      = errors.New("autofill_service: domain is on the ignored list")
	ErrAutoFillStoreNotConfigured = errors.New("autofill_service: password store not configured")
	ErrAutoFillVersionRequired    = errors.New("autofill_service: an update needs the version of the offer")
	ErrAutoFillChanged            = errors.New("autofill_service: credential was changed since the update was offered")
)

// autofillRPID is the WebAuthn Relying Party ID for autofill credentials.
// This credential appears in the FIDO2 credential management UI as
// "xKey Extension" (ID: "xkey-autofill").
const autofillRPID = "xkey-autofill"

// registrationFile is the filename for persisted autofill credential registration.
const registrationFile = "registration.json"

// Audit operation types for autofill events.
const (
	opAutoFillSearch           audit.OperationType = "autofill_search"
	opAutoFillCredentialAccess audit.OperationType = "autofill_credential_access"
	opAutoFillTOTPAccess       audit.OperationType = "autofill_totp_access"
	opAutoFillAuthentication   audit.OperationType = "autofill_authentication"
	opAutoFillSave             audit.OperationType = "autofill_save"
	opAutoFillUpdate           audit.OperationType = "autofill_update"
	opAutoFillCheck            audit.OperationType = "autofill_check"
	opAutoFillIgnoreDomain     audit.OperationType = "autofill_ignore_domain"
)

// autofillRegistration persists the CTAP2 credential registration for
// autofill operations. Stored in ~/.xkey/data/extension/autofill/.
type autofillRegistration struct {
	CredentialID  []byte    `json:"credential_id"`
	PublicKeyCOSE []byte    `json:"public_key_cose"`
	RegisteredAt  time.Time `json:"registered_at"`
}

// EnterpriseExtensionPolicy holds SO-enforced enterprise policy overrides
// for the browser extension. When set, these fields override user-level
// settings and cannot be changed by the user.
type EnterpriseExtensionPolicy struct {
	Enabled               bool
	RequireAuthentication bool
	ForceAudit            bool
	AllowedDomains        []string
	BlockedDomains        []string
	MaxFillsPerMinute     int

	// UserCanConfigure mirrors PolicySection.UserCanConfigureExtension: when
	// false the user may not change any extension setting through SetEnabled,
	// SetRequireAuthentication or SetPolicy, even one this section does not
	// otherwise lock.
	UserCanConfigure bool
}

// AutoFillService mediates credential lookups and TOTP generation for the
// browser extension autofill pipeline. It coordinates between the static
// password store, the OATH store, the app lock, CTAP2 authentication,
// and server-side assertion verification, enforcing domain-based policy,
// rate limiting, and audit logging.
// PolicyPersistFunc is called after policy changes to persist the updated
// policy to the config file. It receives the full current policy.
type PolicyPersistFunc func(policy *xkms.AutoFillPolicy) error

// AutoFillService struct fields.
type AutoFillService struct {
	ctx              context.Context
	log              *slog.Logger
	policy           atomic.Pointer[xkms.AutoFillPolicy]
	passwordSvc      *StaticPasswordService
	oathSvc          *OATHService
	appLockSvc       *AppLockService
	auditStore       audit.Logger
	rateLimiter      *xkms.AutoFillRateLimiter
	enabled          atomic.Bool // master toggle: browser extension enabled
	auth             *authenticator.Authenticator
	verifier         *xkms.AssertionVerifier
	credID           []byte
	registrationDir  string
	registrationMu   sync.Mutex
	persistPolicy    PolicyPersistFunc
	enterprisePolicy atomic.Pointer[EnterpriseExtensionPolicy]
	policyMu         sync.Mutex // serializes policy changes, so memory and the saved policy agree
	ignoredDomains   sync.Map   // map[string]bool -- domains the user chose to never save
	ignoredMu        sync.Mutex // serializes changes of the ignored list and guards ignoredStore
	ignoredStore     *ignoredDomainStore
	writeMu          sync.Mutex // serializes SaveCredential and UpdateCredential
}

// NewAutoFillService creates a new AutoFillService with secure defaults.
// The master toggle starts disabled; call SetEnabled(true) to activate.
func NewAutoFillService(
	passwordSvc *StaticPasswordService,
	oathSvc *OATHService,
	appLockSvc *AppLockService,
	auditStore audit.Logger,
	logger *slog.Logger,
) *AutoFillService {
	if logger == nil {
		logger = slog.Default()
	}
	defaultPolicy := xkms.DefaultAutoFillPolicy()
	svc := &AutoFillService{
		log:         logger.With("component", "autofill_service"),
		passwordSvc: passwordSvc,
		oathSvc:     oathSvc,
		appLockSvc:  appLockSvc,
		auditStore:  auditStore,
		rateLimiter: xkms.NewAutoFillRateLimiter(defaultPolicy.MaxFillsPerMinute),
	}
	svc.policy.Store(defaultPolicy)
	svc.enabled.Store(false)
	return svc
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *AutoFillService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetPolicyPersistFunc sets the callback used to persist policy changes
// to the config file when the user toggles settings in the GUI.
func (s *AutoFillService) SetPolicyPersistFunc(fn PolicyPersistFunc) {
	s.persistPolicy = fn
}

// SetEnabled sets the master toggle. When disabled, all operations return
// ErrAutoFillDisabled. Returns ErrAutoFillPolicyEnforced if enterprise
// policy forbids enabling the extension, or a *PolicyDeniedError if
// UserCanConfigureExtension is false.
func (s *AutoFillService) SetEnabled(enabled bool) error {
	if ep := s.enterprisePolicy.Load(); ep != nil {
		if !ep.UserCanConfigure {
			err := &PolicyDeniedError{Field: "user_can_configure_extension"}
			if auditErr := s.auditPreconditionFailure(audit.OpPolicyDenied, "set_enabled", err); auditErr != nil {
				return errors.Join(err, auditErr)
			}
			return err
		}
		if enabled && !ep.Enabled {
			return ErrAutoFillPolicyEnforced
		}
	}
	s.enabled.Store(enabled)
	return nil
}

// IsEnabled reports whether the autofill extension is in effect: the master
// toggle is on and the enterprise policy, if any, does not disable it. A
// toggle set before the policy arrived does not outlive a policy that turns
// the extension off.
func (s *AutoFillService) IsEnabled() bool {
	if ep := s.enterprisePolicy.Load(); ep != nil && !ep.Enabled {
		return false
	}
	return s.enabled.Load()
}

// SetAuthenticator sets the shared FIDO2 authenticator used for CTAP2
// challenge-response authentication. This is the same authenticator
// that powers the USB virtual device and WebAuthn operations.
func (s *AutoFillService) SetAuthenticator(auth *authenticator.Authenticator) {
	s.registrationMu.Lock()
	defer s.registrationMu.Unlock()
	s.auth = auth
	// Reset registration state so it reloads with the new authenticator.
	s.verifier = nil
	s.credID = nil
}

// SetRegistrationDir sets the directory where autofill credential
// registration state is persisted (e.g., ~/.xkey/data/extension/autofill/).
func (s *AutoFillService) SetRegistrationDir(dir string) {
	s.registrationDir = dir
}

// SetEnterprisePolicy sets the SO enterprise policy overrides. When set,
// these override user-level settings and cannot be changed by the user.
// Enterprise domain block lists are always enforced on top of user lists.
func (s *AutoFillService) SetEnterprisePolicy(p *EnterpriseExtensionPolicy) {
	s.enterprisePolicy.Store(p)
	if p != nil {
		s.log.Info("enterprise extension policy applied",
			"enabled", p.Enabled,
			"require_auth", p.RequireAuthentication,
			"force_audit", p.ForceAudit,
			"max_fills_per_minute", p.MaxFillsPerMinute,
		)
		if p.MaxFillsPerMinute > 0 {
			s.rateLimiter.SetLimit(p.MaxFillsPerMinute)
		}
	}
}

// GetEnterprisePolicy returns the current enterprise policy, or nil if none.
func (s *AutoFillService) GetEnterprisePolicy() *EnterpriseExtensionPolicy {
	return s.enterprisePolicy.Load()
}

// SetPolicy validates a new autofill policy, persists it through the callback
// set with SetPolicyPersistFunc, and applies it, updating the rate limiter to
// match. When the policy cannot be persisted the current one stays in effect
// and the error is returned. Returns a *PolicyDeniedError if
// UserCanConfigureExtension is false, or ErrAutoFillPolicyEnforced if the
// policy is weaker than the enterprise policy.
func (s *AutoFillService) SetPolicy(policy *xkms.AutoFillPolicy) error {
	return s.changePolicy(policy, s.persistPolicy)
}

// ApplyAutoFillPolicy applies a policy that was read from the configuration.
// It makes the same checks as SetPolicy and does not persist the policy again.
// It is a function rather than a method because every exported method of
// AutoFillService is bound to the web page.
func ApplyAutoFillPolicy(s *AutoFillService, policy *xkms.AutoFillPolicy) error {
	return s.changePolicy(policy, nil)
}

// changePolicy checks policy, hands it to persist unless that is nil, and
// applies it only after persist succeeded.
func (s *AutoFillService) changePolicy(policy *xkms.AutoFillPolicy, persist PolicyPersistFunc) error {
	ep := s.enterprisePolicy.Load()
	if ep != nil && !ep.UserCanConfigure {
		err := &PolicyDeniedError{Field: "user_can_configure_extension"}
		if auditErr := s.auditPreconditionFailure(audit.OpPolicyDenied, "set_policy", err); auditErr != nil {
			return errors.Join(err, auditErr)
		}
		return err
	}
	if policy == nil {
		return ErrAutoFillNotConfigured
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if ep != nil && s.weakensEnterprisePolicy(ep, policy) {
		return ErrAutoFillPolicyEnforced
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if persist != nil {
		if err := persist(policy); err != nil {
			return err
		}
	}
	s.policy.Store(policy)
	s.rateLimiter.SetLimit(policy.MaxFillsPerMinute)
	return nil
}

// weakensEnterprisePolicy reports whether policy asks for less than ep fixes:
// no authentication or no audit where ep requires them, a higher fill limit (0
// is no limit), or an allowed domain that ep does not permit. Domain lists that
// only leave out the enterprise entries are not weaker, because the enterprise
// lists are enforced in addition to the user's.
func (s *AutoFillService) weakensEnterprisePolicy(ep *EnterpriseExtensionPolicy, policy *xkms.AutoFillPolicy) bool {
	if ep.RequireAuthentication && !policy.RequireAuthentication {
		return true
	}
	if ep.ForceAudit && !policy.AuditEnabled {
		return true
	}
	if ep.MaxFillsPerMinute > 0 &&
		(policy.MaxFillsPerMinute == 0 || policy.MaxFillsPerMinute > ep.MaxFillsPerMinute) {
		return true
	}
	for _, domain := range policy.AllowedDomains {
		if !s.isEnterpriseDomainAllowed(ep, domain) {
			return true
		}
	}
	return false
}

// GetPolicy returns the current autofill policy.
func (s *AutoFillService) GetPolicy() *xkms.AutoFillPolicy {
	return s.policy.Load()
}

// GetRequireAuthentication returns whether CTAP2 authentication is required
// for autofill operations. This is the value behind the GUI toggle.
func (s *AutoFillService) GetRequireAuthentication() bool {
	return s.policy.Load().RequireAuthentication
}

// SetRequireAuthentication updates the RequireAuthentication flag on the
// current policy and persists it to the config file if a persist callback
// is registered. Returns ErrAutoFillPolicyEnforced if enterprise policy
// requires authentication and the caller attempts to disable it, or a
// *PolicyDeniedError if UserCanConfigureExtension is false.
func (s *AutoFillService) SetRequireAuthentication(required bool) error {
	if ep := s.enterprisePolicy.Load(); ep != nil {
		if !ep.UserCanConfigure {
			err := &PolicyDeniedError{Field: "user_can_configure_extension"}
			if auditErr := s.auditPreconditionFailure(audit.OpPolicyDenied, "set_require_authentication", err); auditErr != nil {
				return errors.Join(err, auditErr)
			}
			return err
		}
		if !required && ep.RequireAuthentication {
			return ErrAutoFillPolicyEnforced
		}
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	p := s.policy.Load()
	updated := *p
	updated.RequireAuthentication = required
	s.policy.Store(&updated)
	s.log.Info("autofill authentication requirement changed", "require_authentication", required)
	if s.persistPolicy != nil {
		return s.persistPolicy(&updated)
	}
	return nil
}

// SearchCredentials searches all stored passwords for entries whose URL
// matches the given domain, and cross-references OATH accounts to indicate
// TOTP availability on each result.
func (s *AutoFillService) SearchCredentials(domain string) ([]ipc.AutofillCredential, error) {
	if s.auditStore != nil {
		if auditErr := s.auditStore.LogServiceEvent(audit.OpAutofillRequested, map[string]any{"domain": domain}); auditErr != nil {
			return nil, auditErr
		}
	}

	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(opAutoFillSearch, domain, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	if !s.rateLimiter.Allow() {
		return nil, ErrAutoFillRateLimit
	}

	policy := s.policy.Load()
	if err := s.checkDomainPolicy(domain); err != nil {
		return nil, err
	}

	entries, err := s.passwordSvc.ListPasswords()
	if err != nil {
		return nil, err
	}

	// Prefetch OATH accounts once for cross-referencing. Best-effort: a
	// failure here only means autofill results omit TOTP availability, not
	// that the password search itself should fail.
	var oathAccounts []OATHAccount
	if s.oathSvc != nil {
		var oathErr error
		oathAccounts, oathErr = s.oathSvc.ListAccounts()
		if oathErr != nil {
			s.log.Warn("failed to list OATH accounts for autofill cross-reference", "error", oathErr)
		}
	}

	results := make([]ipc.AutofillCredential, 0)
	for _, entry := range entries {
		if entry.URL == "" {
			continue
		}
		if !xkms.AutoFillMatchesEntry(domain, entry.URL, entry.MatchPatterns) {
			continue
		}
		hasTotp, totpID := s.matchOATHAccount(domain, oathAccounts)
		results = append(results, ipc.AutofillCredential{
			ID:       entry.ID,
			Title:    entry.Title,
			Username: entry.Username,
			URL:      entry.URL,
			HasTOTP:  hasTotp,
			TOTPID:   totpID,
		})
	}

	auditEnabled := policy.AuditEnabled
	if ep := s.enterprisePolicy.Load(); ep != nil && ep.ForceAudit {
		auditEnabled = true
	}
	if s.auditStore != nil && auditEnabled {
		if auditErr := s.auditStore.LogServiceEvent(opAutoFillSearch, map[string]any{
			"domain":  domain,
			"matches": len(results),
		}); auditErr != nil {
			return nil, auditErr
		}
	}

	return results, nil
}

// GetCredential retrieves a credential's username and password for form
// filling. When the policy requires authentication, a CTAP2 challenge-response
// flow is performed: the authenticator prompts for PIN and touch in the
// desktop app (or via phone biometrics), signs the challenge, and the
// assertion is verified server-side before credentials are released.
func (s *AutoFillService) GetCredential(id, challenge string) (*ipc.AutofillFillResult, error) {
	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(opAutoFillCredentialAccess, id, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}
	if id == "" {
		return nil, ErrAutoFillInvalidID
	}
	if !s.rateLimiter.Allow() {
		return nil, ErrAutoFillRateLimit
	}

	policy := s.policy.Load()
	var assertion *ipc.AutofillAssertion

	// Enterprise policy can force authentication even if user disabled it.
	requireAuth := policy.RequireAuthentication
	if ep := s.enterprisePolicy.Load(); ep != nil && ep.RequireAuthentication {
		requireAuth = true
	}

	if requireAuth {
		if challenge == "" {
			return nil, ErrAutoFillChallengeRequired
		}
		if s.auth == nil {
			return nil, ErrAutoFillNotConfigured
		}

		var err error
		assertion, err = s.authenticateWithCTAP2(challenge)
		if err != nil {
			return nil, err
		}
	}

	entry, err := s.passwordSvc.GetPassword(id)
	if err != nil {
		return nil, ErrAutoFillNotFound
	}

	auditEnabled := policy.AuditEnabled
	if ep := s.enterprisePolicy.Load(); ep != nil && ep.ForceAudit {
		auditEnabled = true
	}
	if s.auditStore != nil && auditEnabled {
		if auditErr := s.auditStore.LogServiceEvent(opAutoFillCredentialAccess, map[string]any{
			"credential_id":      id,
			"assertion_verified": assertion != nil,
		}); auditErr != nil {
			return nil, auditErr
		}
	}

	return &ipc.AutofillFillResult{
		Username:  entry.Username,
		Password:  entry.Password,
		Assertion: assertion,
	}, nil
}

// SaveCredential saves a new credential from a browser form submission.
// It checks preconditions, validates inputs, deduplicates against existing
// entries by domain + username, and creates the entry via the password store.
func (s *AutoFillService) SaveCredential(domain, username, password, title string) (*ipc.AutofillResult, error) {
	if err := s.checkCredentialWrite(opAutoFillSave, domain, username, password); err != nil {
		return nil, err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	entries, err := s.passwordSvc.ListPasswords()
	if err != nil {
		return nil, err
	}
	if login, differs := findLogin(entries, domain, username, password); differs {
		return &ipc.AutofillResult{Exists: true, PasswordDiffers: true, ExistingID: login.ID, ExistingVersion: login.UpdatedAt}, nil
	} else if login != nil {
		return &ipc.AutofillResult{Exists: true}, nil
	}

	// Determine the title: use provided title, fall back to domain.
	entryTitle := title
	if entryTitle == "" {
		entryTitle = domain
	}

	if err := s.writeAudited(opAutoFillSave, domain, username, func() error {
		return s.addCredential(staticpw.StaticPassword{
			Name:     domain + " (" + username + ")",
			Title:    entryTitle,
			Username: username,
			Password: password,
			URL:      "https://" + domain,
		}, len(entries))
	}); err != nil {
		return nil, err
	}

	s.log.Info("credential saved from browser extension",
		"domain", domain,
		"username", username)

	return &ipc.AutofillResult{Saved: true}, nil
}

// UpdateCredential changes the password of the stored credential id, which has
// to belong to domain and username. version is the ExistingVersion of the result
// that offered the update: the update is refused when the credential has changed
// since. Every other field stays as it is. It is
// the only autofill request that changes a stored password: SaveCredential
// reports an existing credential and leaves it alone.
func (s *AutoFillService) UpdateCredential(id, version, domain, username, password string) (*ipc.AutofillResult, error) {
	if err := s.checkCredentialWrite(opAutoFillUpdate, domain, username, password); err != nil {
		return nil, err
	}
	if id == "" {
		return nil, ErrAutoFillInvalidID
	}
	if version == "" {
		return nil, ErrAutoFillVersionRequired
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	// No other change of the store may come between the read and the write.
	end, err := s.passwordSvc.beginChange()
	if err != nil {
		return nil, err
	}
	defer end()

	entries, err := s.passwordSvc.ListPasswords()
	if err != nil {
		return nil, err
	}
	belongs := false
	for i := range entries {
		if entries[i].ID == id {
			belongs = isLoginOf(&entries[i], domain, username)
			break
		}
	}
	if !belongs {
		return nil, ErrAutoFillNotFound
	}

	pw, err := s.passwordSvc.loadedEntry(id, version)
	if errors.Is(err, errStaticPWEntryEdited) || errors.Is(err, errStaticPWEntryChanged) {
		return nil, &SentinelCauseError{Sentinel: ErrAutoFillChanged, Cause: err}
	}
	if err != nil {
		return nil, err
	}
	if pw.ReadOnly {
		return nil, ErrStaticPWReadOnly
	}
	pw.Password = password
	if err := s.writeAudited(opAutoFillUpdate, domain, username, func() error {
		return s.passwordSvc.store.Update(pw)
	}); err != nil {
		return nil, err
	}

	s.log.Info("credential password updated from browser extension",
		"domain", domain,
		"username", username)

	return &ipc.AutofillResult{Updated: true}, nil
}

// CheckCredential reports whether the login of username on domain is stored and
// whether its password differs from the submitted one, with the ID and the
// version an update request needs. It changes nothing and never returns the
// stored password. It is refused where a save is refused.
func (s *AutoFillService) CheckCredential(domain, username, password string) (*ipc.AutofillResult, error) {
	if err := s.checkCredentialWrite(opAutoFillCheck, domain, username, password); err != nil {
		return nil, err
	}
	entries, err := s.passwordSvc.ListPasswords()
	if err != nil {
		return nil, err
	}
	result := &ipc.AutofillResult{}
	if login, differs := findLogin(entries, domain, username, password); login != nil {
		result = &ipc.AutofillResult{Exists: true, PasswordDiffers: differs, ExistingID: login.ID, ExistingVersion: login.UpdatedAt}
	}
	if err := s.auditCredentialEvent(opAutoFillCheck, domain, username, nil); err != nil {
		return nil, err
	}
	return result, nil
}

// checkCredentialWrite runs the checks that a save and an update share: the
// service is enabled and unlocked, the input is complete, the store is there,
// the rate limit is not used up and the domain is not ignored.
func (s *AutoFillService) checkCredentialWrite(op audit.OperationType, domain, username, password string) error {
	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(op, domain, err); auditErr != nil {
			return auditErr
		}
		return err
	}
	if domain == "" || username == "" || password == "" {
		return ErrAutoFillSaveInvalidInput
	}
	if s.passwordSvc == nil {
		return ErrAutoFillStoreNotConfigured
	}
	if !s.rateLimiter.Allow() {
		return ErrAutoFillRateLimit
	}
	if err := s.checkDomainPolicy(domain); err != nil {
		return err
	}
	if s.IsIgnoredDomain(domain) {
		return ErrAutoFillDomainIgnored
	}
	return nil
}

// checkDomainPolicy refuses a domain that the user's or the enterprise allow and
// block lists exclude. The enterprise lists override the user's policy.
func (s *AutoFillService) checkDomainPolicy(domain string) error {
	if !s.policy.Load().IsDomainAllowed(domain) {
		return ErrAutoFillDomainBlocked
	}
	if ep := s.enterprisePolicy.Load(); ep != nil && !s.isEnterpriseDomainAllowed(ep, domain) {
		return ErrAutoFillDomainBlocked
	}
	return nil
}

// auditCredentialEvent records a save, an update or a check, and the error of a
// change that failed.
func (s *AutoFillService) auditCredentialEvent(op audit.OperationType, domain, username string, failure error) error {
	auditEnabled := s.policy.Load().AuditEnabled
	if ep := s.enterprisePolicy.Load(); ep != nil && ep.ForceAudit {
		auditEnabled = true
	}
	if s.auditStore == nil || !auditEnabled {
		return nil
	}
	details := map[string]any{
		"domain":   domain,
		"username": username,
	}
	if failure != nil {
		return s.auditStore.Log(audit.Entry{Timestamp: time.Now(), Operation: op, Error: failure.Error(), Details: details})
	}
	return s.auditStore.LogServiceEvent(op, details)
}

// writeAudited records the event of a change of the store and then makes the
// change, so a change that cannot be recorded is not made. A change that fails
// after its event is recorded a second time, with its error.
func (s *AutoFillService) writeAudited(op audit.OperationType, domain, username string, write func() error) error {
	if err := s.auditCredentialEvent(op, domain, username, nil); err != nil {
		return err
	}
	if err := write(); err != nil {
		return errors.Join(err, s.auditCredentialEvent(op, domain, username, err))
	}
	return nil
}

// addCredential stores pw under its name. The store derives an entry's ID from
// the name, so when an unrelated entry already has it, a number is appended.
// With stored entries in the store, at most that many names can be taken.
func (s *AutoFillService) addCredential(pw staticpw.StaticPassword, stored int) error {
	name := pw.Name
	for n := 1; ; n++ {
		if n > 1 {
			pw.Name = fmt.Sprintf("%s %d", name, n)
		}
		candidate := pw
		err := s.passwordSvc.addEntry(&candidate)
		if !errors.Is(err, staticpw.ErrPasswordExists) || n > stored {
			return err
		}
	}
}

// isLoginOf reports whether entry is the login that a save or an update of
// username on domain is about: its URL has exactly this host, and the user name
// is equal. Filling is wider: it also offers the logins of related domains.
func isLoginOf(entry *StaticPasswordEntry, domain, username string) bool {
	return domain != "" && urlHost(entry.URL) == strings.ToLower(domain) && entry.Username == username
}

// urlHost returns the host of a stored URL in lower case and without the port,
// written as a browser writes it in location.hostname. A URL may be stored
// without a scheme. It returns "" when rawURL names no host.
func urlHost(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// findLogin returns the stored login of username on domain, or nil when there is
// none, and whether its password differs from the submitted one. When several
// entries match, it is one with the submitted password, or else the first one.
func findLogin(entries []StaticPasswordEntry, domain, username, password string) (login *StaticPasswordEntry, differs bool) {
	for i := range entries {
		entry := &entries[i]
		if !isLoginOf(entry, domain, username) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(entry.Password), []byte(password)) == 1 {
			return entry, false
		}
		if login == nil {
			login = entry
		}
	}
	return login, login != nil
}

// IgnoreDomain adds a domain to the ignored list so the extension will not
// prompt to save credentials for it. The list is saved to the file opened with
// OpenIgnoredDomains; when that fails the domain is not added and the error is
// returned.
func (s *AutoFillService) IgnoreDomain(domain string) (*ipc.AutofillResult, error) {
	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(opAutoFillIgnoreDomain, domain, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	if domain == "" {
		return nil, &DetailError{Err: ErrAutoFillSaveInvalidInput, Detail: ": domain is required"}
	}

	if err := s.addIgnoredDomain(strings.ToLower(domain)); err != nil {
		return nil, err
	}

	// Audit log the ignore operation.
	policy := s.policy.Load()
	auditEnabled := policy.AuditEnabled
	if ep := s.enterprisePolicy.Load(); ep != nil && ep.ForceAudit {
		auditEnabled = true
	}
	if s.auditStore != nil && auditEnabled {
		if auditErr := s.auditStore.LogServiceEvent(opAutoFillIgnoreDomain, map[string]any{
			"domain": domain,
		}); auditErr != nil {
			return nil, auditErr
		}
	}

	s.log.Info("domain added to ignore list", "domain", domain)

	return &ipc.AutofillResult{Saved: true}, nil
}

// IsIgnoredDomain reports whether the given domain is on the ignored list.
func (s *AutoFillService) IsIgnoredDomain(domain string) bool {
	_, ok := s.ignoredDomains.Load(strings.ToLower(domain))
	return ok
}

// GetTOTPForDomain finds an OATH account whose issuer or account name matches
// the given domain, generates a TOTP code, and returns it.
func (s *AutoFillService) GetTOTPForDomain(domain string) (*ipc.AutofillTOTP, error) {
	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(opAutoFillTOTPAccess, domain, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}
	if s.oathSvc == nil {
		return nil, ErrAutoFillNotConfigured
	}

	accounts, err := s.oathSvc.ListAccounts()
	if err != nil {
		return nil, err
	}

	hasMatch, totpID := s.matchOATHAccount(domain, accounts)
	if !hasMatch {
		return nil, ErrAutoFillNotFound
	}

	return s.generateAndAuditTOTP(totpID)
}

// GetTOTPByID generates a TOTP code for the given OATH account ID.
func (s *AutoFillService) GetTOTPByID(id string) (*ipc.AutofillTOTP, error) {
	if err := s.checkPreconditions(); err != nil {
		if auditErr := s.auditPreconditionFailure(opAutoFillTOTPAccess, id, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}
	if s.oathSvc == nil {
		return nil, ErrAutoFillNotConfigured
	}
	if id == "" {
		return nil, ErrAutoFillInvalidID
	}

	return s.generateAndAuditTOTP(id)
}

// GetStatus returns the current autofill system state.
func (s *AutoFillService) GetStatus() *ipc.AutofillStatus {
	policy := s.policy.Load()
	appLocked := false
	if s.appLockSvc != nil {
		appLocked = s.appLockSvc.IsLocked()
	}
	return &ipc.AutofillStatus{
		Available:        s.passwordSvc != nil,
		AppLocked:        appLocked,
		FillMode:         string(policy.FillMode),
		ExtensionEnabled: s.IsEnabled(),
	}
}

// GetAutoFillPolicy converts the internal policy to the IPC result type.
func (s *AutoFillService) GetAutoFillPolicy() *ipc.AutofillPolicyResult {
	policy := s.policy.Load()
	return &ipc.AutofillPolicyResult{
		FillMode:              string(policy.FillMode),
		TOTPPolicy:            string(policy.TOTPPolicy),
		SessionTimeoutSec:     policy.SessionTimeoutSec,
		RequireAuthentication: policy.RequireAuthentication,
		AllowedDomains:        policy.AllowedDomains,
		BlockedDomains:        policy.BlockedDomains,
		MaxFillsPerMinute:     policy.MaxFillsPerMinute,
		AuditEnabled:          policy.AuditEnabled,
	}
}

// ---------------------------------------------------------------------------
// IPC AutofillHandler interface implementation
// ---------------------------------------------------------------------------

// HandleAutofillSearch implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillSearch(domain string) (*ipc.AutofillResult, error) {
	creds, err := s.SearchCredentials(domain)
	if err != nil {
		return nil, err
	}
	return &ipc.AutofillResult{Credentials: creds}, nil
}

// HandleAutofillGet implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillGet(id, challenge string) (*ipc.AutofillResult, error) {
	fill, err := s.GetCredential(id, challenge)
	if err != nil {
		return nil, autofillRefusal(err)
	}
	return &ipc.AutofillResult{Fill: fill}, nil
}

// HandleAutofillTOTP implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillTOTP(domain string) (*ipc.AutofillResult, error) {
	totp, err := s.GetTOTPForDomain(domain)
	if err != nil {
		return nil, err
	}
	return &ipc.AutofillResult{TOTP: totp}, nil
}

// HandleAutofillTOTPByID implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillTOTPByID(id string) (*ipc.AutofillResult, error) {
	totp, err := s.GetTOTPByID(id)
	if err != nil {
		return nil, err
	}
	return &ipc.AutofillResult{TOTP: totp}, nil
}

// HandleAutofillStatus implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillStatus() (*ipc.AutofillResult, error) {
	status := s.GetStatus()
	return &ipc.AutofillResult{Status: status}, nil
}

// HandleAutofillPolicy implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillPolicy() (*ipc.AutofillResult, error) {
	policy := s.GetAutoFillPolicy()
	return &ipc.AutofillResult{Policy: policy}, nil
}

// HandleAutofillSave implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillSave(domain, username, password, title string) (*ipc.AutofillResult, error) {
	result, err := s.SaveCredential(domain, username, password, title)
	if err != nil {
		return nil, autofillRefusal(err)
	}
	return result, nil
}

// HandleAutofillCheck implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillCheck(domain, username, password string) (*ipc.AutofillResult, error) {
	result, err := s.CheckCredential(domain, username, password)
	if err != nil {
		return nil, autofillRefusal(err)
	}
	return result, nil
}

// HandleAutofillUpdate implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillUpdate(id, version, domain, username, password string) (*ipc.AutofillResult, error) {
	result, err := s.UpdateCredential(id, version, domain, username, password)
	if err != nil {
		return nil, autofillRefusal(err)
	}
	return result, nil
}

// autofillRefusals maps the errors a user can act on to the fixed ipc errors
// whose text reaches the browser extension. The first match counts. An error
// that is not listed reaches the extension as a general failure.
var autofillRefusals = []struct{ err, public error }{
	{ErrAutoFillDisabled, ipc.ErrAutofillDisabled},
	{ErrAutoFillAppLocked, ipc.ErrAutofillLocked},
	{ErrStaticPWBarrierSealed, ipc.ErrBarrierSealed},
	{ErrAutoFillRateLimit, ipc.ErrAutofillRateLimited},
	{ErrAutoFillDomainIgnored, ipc.ErrAutofillDomainIgnored},
	{ErrAutoFillNotFound, ipc.ErrAutofillNotFound},
	{ErrStaticPWReadOnly, ipc.ErrAutofillReadOnly},
	{ErrAutoFillChanged, ipc.ErrAutofillChanged},
	{authenticator.ErrUserPresenceDenied, ipc.ErrAutofillDenied},
	{authenticator.ErrUserPresenceTimeout, ipc.ErrAutofillTimedOut},
	{context.DeadlineExceeded, ipc.ErrAutofillTimedOut},
}

// autofillRefusal wraps err in the ipc error that tells the browser extension
// why its request was refused. The result still matches err.
func autofillRefusal(err error) error {
	for _, refusal := range autofillRefusals {
		if errors.Is(err, refusal.err) {
			return &SentinelCauseError{Sentinel: refusal.public, Cause: err}
		}
	}
	return err
}

// HandleAutofillIgnoreDomain implements ipc.AutofillHandler.
func (s *AutoFillService) HandleAutofillIgnoreDomain(domain string) (*ipc.AutofillResult, error) {
	return s.IgnoreDomain(domain)
}

// HandleAutofillFocus implements ipc.AutofillHandler. The service layer has no
// knowledge of the GUI window; the caller (guiIPCHandler) is responsible for
// raising the window. This method exists solely to satisfy the interface.
func (s *AutoFillService) HandleAutofillFocus() (*ipc.AutofillResult, error) {
	return &ipc.AutofillResult{}, nil
}

// ---------------------------------------------------------------------------
// CTAP2 authentication
// ---------------------------------------------------------------------------

// authenticateWithCTAP2 performs CTAP2 challenge-response authentication.
// It ensures a credential is registered, calls GetAssertion on the shared
// authenticator (which triggers PIN + touch in the GUI), and verifies the
// assertion server-side.
func (s *AutoFillService) authenticateWithCTAP2(challenge string) (*ipc.AutofillAssertion, error) {
	if err := s.ensureRegistered(); err != nil {
		return nil, err
	}

	challengeBytes, err := base64.StdEncoding.DecodeString(challenge)
	if err != nil {
		return nil, &DetailError{Err: ErrAutoFillAuthFailed, Detail: ": invalid challenge encoding"}
	}

	clientDataHash := sha256.Sum256(challengeBytes)

	allowList := []authenticator.CredentialDescriptor{
		{Type: "public-key", ID: s.credID},
	}

	// Use the authenticator's internal PIN hash to get past the "a PIN is set,
	// so present a pinUvAuthParam" precondition without running the CTAP2
	// clientPin ECDH ceremony. The PIN hash is never exposed over IPC or USB.
	//
	// This is not user verification and uv is therefore not requested: the
	// authenticator would have to read the expected hash back to itself to
	// "verify" it. The ceremony's real signal is the user presence gesture
	// collected below, which the assertion reports in its UP flag.
	pinHash := s.auth.GetState().PINHash

	resp, err := s.auth.GetAssertion(
		clientDataHash[:],
		autofillRPID,
		allowList,
		&authenticator.GetAssertionOptions{
			Options:         map[string]bool{"up": true, "uv": false},
			InternalPINHash: pinHash,
		},
	)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAutoFillAuthFailed, Cause: err}
	}

	if err := s.verifier.Verify(resp.AuthData, resp.Signature, clientDataHash[:]); err != nil {
		s.log.Warn("CTAP2 assertion verification failed",
			"error", err)
		return nil, &SentinelCauseError{Sentinel: ErrAutoFillVerificationFailed, Cause: err}
	}

	if s.auditStore != nil {
		if auditErr := s.auditStore.LogServiceEvent(opAutoFillAuthentication, map[string]any{
			"assertion_verified": true,
		}); auditErr != nil {
			return nil, auditErr
		}
	}

	return &ipc.AutofillAssertion{
		AuthData:     base64.StdEncoding.EncodeToString(resp.AuthData),
		Signature:    base64.StdEncoding.EncodeToString(resp.Signature),
		CredentialID: base64.StdEncoding.EncodeToString(s.credID),
	}, nil
}

// ensureRegistered ensures a CTAP2 credential is registered for autofill.
// On first call, it either loads the registration from disk or creates a
// new credential via MakeCredential. Subsequent calls are a fast no-op.
func (s *AutoFillService) ensureRegistered() error {
	// Fast path: already initialized.
	if s.verifier != nil && s.credID != nil {
		return nil
	}

	s.registrationMu.Lock()
	defer s.registrationMu.Unlock()

	// Double-check after acquiring lock.
	if s.verifier != nil && s.credID != nil {
		return nil
	}

	// Try loading from persisted state.
	if s.loadRegistration() {
		return nil
	}

	// Register a new credential.
	return s.registerCredential()
}

// newAutofillVerifier builds the assertion verifier for the in-process autofill
// ceremony.
//
// It opts out of the user verification check. The service asks the local
// authenticator for an assertion and then verifies it here, in the same
// process. That authenticator sets UV only for a real clientPIN ceremony or a
// key backend that performs biometrics, and neither happens on this path — it
// collects a user presence gesture instead. Requiring UV here could only ever
// be satisfied by a UV flag this same process fabricated, which is not a
// security control.
//
// User presence, the genuine signal, is still required. The opt-out is scoped
// to this constructor: an SDK consumer verifying an assertion from a real
// authenticator outside this process still gets the strict default.
func newAutofillVerifier(publicKeyCOSE []byte) (*xkms.AssertionVerifier, error) {
	return xkms.NewAssertionVerifierWithOptions(autofillRPID, publicKeyCOSE,
		xkms.AutoFillVerifierOptions{AllowMissingUV: true})
}

// registerCredential creates a new discoverable CTAP2 credential for the
// autofill RP, extracts the credential ID and COSE public key from the
// attested auth data, creates a verifier, and persists the registration.
func (s *AutoFillService) registerCredential() error {
	if s.auth == nil {
		return ErrAutoFillNotConfigured
	}

	clientDataHash := sha256.Sum256([]byte("xkey-autofill-registration"))

	// Use the authenticator's internal PIN hash to get past the "a PIN is set,
	// so present a pinUvAuthParam" precondition without running the CTAP2
	// clientPin ECDH ceremony. The PIN hash is never exposed over IPC or USB.
	//
	// As in authenticateWithCTAP2, this is not user verification and uv is not
	// requested; registration is gated on the user presence gesture.
	regPINHash := s.auth.GetState().PINHash

	resp, err := s.auth.MakeCredential(
		clientDataHash[:],
		authenticator.RelyingParty{
			ID:   autofillRPID,
			Name: "xKey Extension",
		},
		authenticator.User{
			ID:          []byte("xkey-autofill-user"),
			Name:        "xKey AutoFill",
			DisplayName: "xKey AutoFill",
		},
		[]authenticator.PublicKeyCredentialParam{
			{Type: "public-key", Alg: authenticator.COSEAlgES256},
		},
		&authenticator.MakeCredentialOptions{
			Options:         map[string]bool{"rk": true, "uv": false},
			InternalPINHash: regPINHash,
		},
	)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillAuthFailed, Cause: err}
	}

	authData, err := authenticator.ParseAuthData(resp.AuthData)
	if err != nil {
		return &DetailError{Err: ErrAutoFillAuthFailed, Detail: fmt.Sprintf(": failed to parse auth data: %v", err)}
	}

	if !authData.HasAttestedCredentialData() {
		return &DetailError{Err: ErrAutoFillAuthFailed, Detail: ": no attested credential data in response"}
	}

	s.credID = authData.CredentialID
	pubKeyCOSE := authData.PublicKey

	verifier, err := newAutofillVerifier(pubKeyCOSE)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillAuthFailed, Cause: err}
	}
	s.verifier = verifier

	s.saveRegistration(pubKeyCOSE)

	s.log.Info("autofill CTAP2 credential registered",
		"rp_id", autofillRPID,
		"cred_id_len", len(s.credID))

	return nil
}

// loadRegistration attempts to load the autofill credential registration
// from the persisted JSON file. Returns true if successfully loaded.
func (s *AutoFillService) loadRegistration() bool {
	if s.registrationDir == "" {
		return false
	}

	data, err := os.ReadFile(filepath.Join(s.registrationDir, registrationFile))
	if err != nil {
		return false
	}

	var reg autofillRegistration
	if err := json.Unmarshal(data, &reg); err != nil {
		s.log.Warn("failed to parse autofill registration file", "error", err)
		return false
	}

	if len(reg.CredentialID) == 0 || len(reg.PublicKeyCOSE) == 0 {
		return false
	}

	verifier, err := newAutofillVerifier(reg.PublicKeyCOSE)
	if err != nil {
		s.log.Warn("failed to create verifier from stored registration", "error", err)
		return false
	}

	s.credID = reg.CredentialID
	s.verifier = verifier

	s.log.Info("loaded autofill CTAP2 registration from disk",
		"registered_at", reg.RegisteredAt)

	return true
}

// saveRegistration persists the autofill credential registration to disk.
// Errors are logged but do not prevent the service from operating (the
// credential will be re-registered on next restart).
func (s *AutoFillService) saveRegistration(pubKeyCOSE []byte) {
	if s.registrationDir == "" {
		return
	}

	reg := autofillRegistration{
		CredentialID:  s.credID,
		PublicKeyCOSE: pubKeyCOSE,
		RegisteredAt:  time.Now(),
	}

	data, err := json.Marshal(reg)
	if err != nil {
		s.log.Error("failed to marshal autofill registration", "error", err)
		return
	}

	if err := os.MkdirAll(s.registrationDir, 0700); err != nil {
		s.log.Error("failed to create autofill registration dir", "error", err)
		return
	}

	if err := fsutil.WriteFileAtomic(filepath.Join(s.registrationDir, registrationFile), data, 0600); err != nil {
		s.log.Error("failed to write autofill registration", "error", err)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// checkPreconditions verifies the master toggle, enterprise policy, and
// app lock state.
func (s *AutoFillService) checkPreconditions() error {
	// Off by the user's toggle or by enterprise policy.
	if !s.IsEnabled() {
		return ErrAutoFillDisabled
	}
	if s.appLockSvc != nil && s.appLockSvc.IsLocked() {
		return ErrAutoFillAppLocked
	}
	return nil
}

// auditPreconditionFailure logs audit.OpAutofillDenied when an autofill
// operation is denied due to the extension being disabled, the app being
// locked, or a policy enforcement. requestedOp records which autofill
// feature was denied (search, save, TOTP access, etc.) in the entry's
// details; the Operation itself is always OpAutofillDenied so every denial
// — regardless of which feature triggered it — is queryable as one
// category. These events are always logged regardless of the user's
// audit-enabled setting. The caller must propagate a non-nil return:
// OpAutofillDenied is SeveritySecurity, so a failed write must fail the
// denied request rather than let it proceed unaudited.
func (s *AutoFillService) auditPreconditionFailure(requestedOp audit.OperationType, detail string, err error) error {
	if s.auditStore == nil {
		return nil
	}
	return s.auditStore.LogServiceEvent(audit.OpAutofillDenied, map[string]any{
		"denied":       true,
		"reason":       err.Error(),
		"detail":       detail,
		"requested_op": string(requestedOp),
	})
}

// isEnterpriseDomainAllowed checks the enterprise domain allow/block lists.
// Enterprise blocked domains always block. If enterprise allowed domains are
// specified, they restrict the universe (domain must be in the allow list).
func (s *AutoFillService) isEnterpriseDomainAllowed(ep *EnterpriseExtensionPolicy, domain string) bool {
	domainLower := strings.ToLower(domain)
	for _, blocked := range ep.BlockedDomains {
		//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
		// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
		// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
		// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
		// which values compare equal, so the existing equivalence is kept deliberately.
		if strings.ToLower(blocked) == domainLower {
			return false
		}
	}
	if len(ep.AllowedDomains) > 0 {
		for _, allowed := range ep.AllowedDomains {
			//nolint:gocritic // equalFold: strings.EqualFold is NOT equivalent here. It uses
			// Unicode simple case folding, which disagrees with a ToLower comparison in BOTH
			// directions (measured: "\u03c2"/"\u03c3" and "\u017f"/"s" match under EqualFold but not ToLower;
			// "\u0130"/"i" matches under ToLower but not EqualFold). Swapping it would silently change
			// which values compare equal, so the existing equivalence is kept deliberately.
			if strings.ToLower(allowed) == domainLower {
				return true
			}
		}
		return false
	}
	return true
}

// matchOATHAccount checks whether any OATH account matches the given domain
// by comparing the lowercase issuer against the domain base (domain without
// the TLD). Returns whether a match was found and the matching account's ID.
func (s *AutoFillService) matchOATHAccount(domain string, accounts []OATHAccount) (bool, string) {
	domainBase := extractDomainBase(domain)
	if domainBase == "" {
		return false, ""
	}
	for _, acct := range accounts {
		if acct.Type != "totp" {
			continue
		}
		issuerLower := strings.ToLower(acct.Issuer)
		accountLower := strings.ToLower(acct.AccountName)
		if strings.Contains(issuerLower, domainBase) || strings.Contains(domainBase, issuerLower) {
			return true, acct.ID
		}
		if strings.Contains(accountLower, domainBase) {
			return true, acct.ID
		}
	}
	return false, ""
}

// extractDomainBase strips the TLD (last dot-segment) from a domain,
// returning the base for fuzzy matching. For example, "github.com" becomes
// "github". Returns the input unchanged if no dot is present.
func extractDomainBase(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return ""
	}
	idx := strings.LastIndex(domain, ".")
	if idx <= 0 {
		return domain
	}
	return domain[:idx]
}

// generateAndAuditTOTP generates a TOTP code for the given account ID,
// converts it to the IPC type, and writes an audit log entry.
func (s *AutoFillService) generateAndAuditTOTP(id string) (*ipc.AutofillTOTP, error) {
	code, err := s.oathSvc.GenerateTOTP(id)
	if err != nil {
		return nil, err
	}

	policy := s.policy.Load()
	if s.auditStore != nil && policy.AuditEnabled {
		if auditErr := s.auditStore.LogServiceEvent(opAutoFillTOTPAccess, map[string]any{
			"account_id": id,
		}); auditErr != nil {
			return nil, auditErr
		}
	}

	// Resolve the issuer for the response.
	issuer := ""
	if accounts, listErr := s.oathSvc.ListAccounts(); listErr == nil {
		for _, acct := range accounts {
			if acct.ID == id {
				issuer = acct.Issuer
				break
			}
		}
	}

	return &ipc.AutofillTOTP{
		Code:      code.Code,
		TimeLeft:  code.TimeLeft,
		Period:    code.Period,
		AccountID: code.AccountID,
		Issuer:    issuer,
	}, nil
}

// Compile-time interface satisfaction check.
var _ ipc.AutofillHandler = (*AutoFillService)(nil)
