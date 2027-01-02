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
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// autofillMockPINBackend is a minimal PINBackend for autofill tests that verifies
// against a single valid PIN. Used by AppLockService, not by AutoFillService.
type autofillMockPINBackend struct {
	validPIN string
}

func (m *autofillMockPINBackend) SOPINSet() bool                  { return true }
func (m *autofillMockPINBackend) UserPINSet() bool                { return true }
func (m *autofillMockPINBackend) IsInitialized() bool             { return true }
func (m *autofillMockPINBackend) Strategy() qrdbsdk.PINStrategyID { return qrdbsdk.PINStrategySoftware }
func (m *autofillMockPINBackend) SetSOPIN(_, _ string) error      { return nil }
func (m *autofillMockPINBackend) SetUserPIN(_, _ string) error    { return nil }
func (m *autofillMockPINBackend) ChangeSOPIN(_, _ string) error   { return nil }
func (m *autofillMockPINBackend) ChangeUserPIN(_, _ string) error { return nil }
func (m *autofillMockPINBackend) VerifySOPIN(_ string) error      { return nil }
func (m *autofillMockPINBackend) ResetLockout(_ string) error     { return nil }
func (m *autofillMockPINBackend) SetMaxAttempts(_ int)            {}
func (m *autofillMockPINBackend) GetLockoutStatus() *qrdbsdk.PINLockoutStatus {
	return &qrdbsdk.PINLockoutStatus{}
}

func (m *autofillMockPINBackend) VerifyUserPIN(userPIN string) error {
	if userPIN == m.validPIN {
		return nil
	}
	return errors.New("pin: invalid user PIN")
}

// autofillMockBarrier is a minimal barrier implementation for autofill tests.
type autofillMockBarrier struct {
	unsealed bool
}

func (m *autofillMockBarrier) IsInitialized() bool          { return true }
func (m *autofillMockBarrier) IsUnsealed() bool             { return m.unsealed }
func (m *autofillMockBarrier) Unseal(_, _ string) error     { return nil }
func (m *autofillMockBarrier) Initialize(_, _ string) error { return nil }
func (m *autofillMockBarrier) Seal() error                  { m.unsealed = false; return nil }

// newTestAutoFillService creates a fully wired AutoFillService for testing.
// It populates the static password store with test entries and the OATH
// store with a test TOTP credential.
func newTestAutoFillService(t *testing.T) (*AutoFillService, *audit.QRDBStore) {
	t.Helper()

	// Static password store backed by in-memory storage.
	memBackend, err := xkms.NewMemoryBackend()
	require.NoError(t, err)
	pwStore := newTestPasswordStore(t, memBackend)

	// Add test passwords.
	require.NoError(t, pwStore.Add(&staticpw.StaticPassword{
		Name:     "GitHub",
		Password: "gh-secret-123",
		Username: "octocat",
		URL:      "https://github.com",
	}))
	require.NoError(t, pwStore.Add(&staticpw.StaticPassword{
		Name:     "GitLab",
		Password: "gl-secret-456",
		Username: "gluser",
		URL:      "https://gitlab.com",
	}))
	require.NoError(t, pwStore.Add(&staticpw.StaticPassword{
		Name:     "No URL Entry",
		Password: "nope",
		Username: "nourl",
	}))

	passwordSvc := NewStaticPasswordService(pwStore)

	// OATH store with a matching GitHub TOTP credential.
	oathStore := oath.NewMemoryStore()
	githubCred := &oath.Credential{
		ID:          "github:octocat",
		Name:        "GitHub (octocat)",
		Issuer:      "GitHub",
		AccountName: "octocat",
		Type:        oath.TypeTOTP,
		Algorithm:   oath.AlgorithmSHA256,
		Digits:      6,
		Period:      30,
	}
	// The secret lives in protected memory behind SetSecret (#210); it is no
	// longer a literal field.
	require.NoError(t, githubCred.SetSecret([]byte("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")))
	require.NoError(t, oathStore.Add(githubCred))
	oathSvc := NewOATHService(oathStore)

	// PIN service with a mock backend (for AppLockService).
	pinSvc := NewPINService()
	backend := &autofillMockPINBackend{validPIN: "123456"}
	pSvc := qrdbsdk.NewPINService(backend, slog.Default())
	pinSvc.SetPINService(pSvc)

	// App lock service starts unlocked.
	appLockSvc := NewAppLockService(pinSvc, &autofillMockBarrier{unsealed: true})

	// Audit store.
	auditStore, auditErr := audit.NewQRDBStore(xkms.NewQRDBAuditRingBuffer(100))
	require.NoError(t, auditErr)

	svc := NewAutoFillService(passwordSvc, oathSvc, appLockSvc, auditStore, slog.Default())
	svc.SetContext(context.Background())
	require.NoError(t, svc.SetEnabled(true))

	// Disable authentication by default for unit tests that don't
	// need the full CTAP2 flow.
	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = false
	require.NoError(t, svc.SetPolicy(policy))

	return svc, auditStore
}

// ---------------------------------------------------------------------------
// Constructor and lifecycle tests
// ---------------------------------------------------------------------------

func TestAutoFillService_New(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	assert.NotNil(t, svc)
	assert.False(t, svc.IsEnabled(), "must start disabled")
}

func TestAutoFillService_SetContext(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	svc.SetContext(context.Background())
	assert.NotNil(t, svc.ctx)
}

func TestAutoFillService_EnableDisable(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)

	require.NoError(t, svc.SetEnabled(true))
	assert.True(t, svc.IsEnabled())

	require.NoError(t, svc.SetEnabled(false))
	assert.False(t, svc.IsEnabled())
}

// ---------------------------------------------------------------------------
// Policy tests
// ---------------------------------------------------------------------------

func TestAutoFillService_SetPolicy(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)

	policy := xkms.DefaultAutoFillPolicy()
	policy.FillMode = xkms.FillModeAutoFill
	policy.MaxFillsPerMinute = 20

	err := svc.SetPolicy(policy)
	require.NoError(t, err)

	got := svc.GetPolicy()
	assert.Equal(t, xkms.FillModeAutoFill, got.FillMode)
	assert.Equal(t, 20, got.MaxFillsPerMinute)
}

func TestAutoFillService_SetPolicy_Nil(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	err := svc.SetPolicy(nil)
	assert.ErrorIs(t, err, ErrAutoFillNotConfigured)
}

func TestAutoFillService_SetPolicy_Invalid(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	policy := &xkms.AutoFillPolicy{
		FillMode: "bogus",
	}
	err := svc.SetPolicy(policy)
	assert.Error(t, err)
}

func TestAutoFillService_SetPolicy_DeniedByEnterprisePolicy(t *testing.T) {
	auditStore, err := audit.NewQRDBStore(xkms.NewQRDBAuditRingBuffer(100))
	require.NoError(t, err)
	svc := NewAutoFillService(nil, nil, nil, auditStore, nil)
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: true, UserCanConfigure: false})

	policy := xkms.DefaultAutoFillPolicy()
	err = svc.SetPolicy(policy)

	require.Error(t, err)
	var denied *PolicyDeniedError
	require.ErrorAs(t, err, &denied)
	assert.Equal(t, "user_can_configure_extension", denied.Field)
}

func TestAutoFillService_SetPolicy_SaveFails(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	before := xkms.DefaultAutoFillPolicy()
	before.MaxFillsPerMinute = 1
	require.NoError(t, svc.SetPolicy(before))
	saveErr := errors.New("disk full")
	svc.SetPolicyPersistFunc(func(*xkms.AutoFillPolicy) error { return saveErr })

	changed := xkms.DefaultAutoFillPolicy()
	changed.FillMode = xkms.FillModeAutoFill
	changed.MaxFillsPerMinute = 100
	require.ErrorIs(t, svc.SetPolicy(changed), saveErr)

	assert.Same(t, before, svc.GetPolicy())
	assert.True(t, svc.rateLimiter.Allow())
	assert.False(t, svc.rateLimiter.Allow(), "the old limit of one fill must stay in effect")
}

func TestApplyAutoFillPolicy_DoesNotSave(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	saves := 0
	svc.SetPolicyPersistFunc(func(*xkms.AutoFillPolicy) error { saves++; return nil })
	policy := xkms.DefaultAutoFillPolicy()

	require.NoError(t, ApplyAutoFillPolicy(svc, policy))
	assert.Same(t, policy, svc.GetPolicy())
	assert.Zero(t, saves)

	require.NoError(t, svc.SetPolicy(policy))
	assert.Equal(t, 1, saves)
}

func TestAutoFillService_SetPolicy_EnterpriseFieldsCannotBeWeakened(t *testing.T) {
	enterprise := &EnterpriseExtensionPolicy{
		Enabled:               true,
		UserCanConfigure:      true,
		RequireAuthentication: true,
		ForceAudit:            true,
		AllowedDomains:        []string{"one.example", "two.example"},
		BlockedDomains:        []string{"two.example"},
		MaxFillsPerMinute:     5,
	}
	tests := []struct {
		name    string
		change  func(p *xkms.AutoFillPolicy)
		wantErr error
	}{
		{"as strict", func(*xkms.AutoFillPolicy) {}, nil},
		{"stricter", func(p *xkms.AutoFillPolicy) {
			p.MaxFillsPerMinute = 2
			p.AllowedDomains = []string{"one.example"}
			p.BlockedDomains = []string{"three.example"}
		}, nil},
		{"no authentication", func(p *xkms.AutoFillPolicy) { p.RequireAuthentication = false }, ErrAutoFillPolicyEnforced},
		{"no audit", func(p *xkms.AutoFillPolicy) { p.AuditEnabled = false }, ErrAutoFillPolicyEnforced},
		{"higher limit", func(p *xkms.AutoFillPolicy) { p.MaxFillsPerMinute = 6 }, ErrAutoFillPolicyEnforced},
		{"no limit", func(p *xkms.AutoFillPolicy) { p.MaxFillsPerMinute = 0 }, ErrAutoFillPolicyEnforced},
		{"allows a blocked site", func(p *xkms.AutoFillPolicy) {
			p.AllowedDomains = []string{"two.example"}
		}, ErrAutoFillPolicyEnforced},
		{"allows a site that is not permitted", func(p *xkms.AutoFillPolicy) {
			p.AllowedDomains = []string{"one.example", "three.example"}
		}, ErrAutoFillPolicyEnforced},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := NewAutoFillService(nil, nil, nil, nil, nil)
			svc.SetEnterprisePolicy(enterprise)
			saved := false
			svc.SetPolicyPersistFunc(func(*xkms.AutoFillPolicy) error { saved = true; return nil })
			before := svc.GetPolicy()
			policy := xkms.DefaultAutoFillPolicy()
			policy.RequireAuthentication = true
			policy.AuditEnabled = true
			policy.MaxFillsPerMinute = 5
			tt.change(policy)

			err := svc.SetPolicy(policy)

			if tt.wantErr == nil {
				require.NoError(t, err)
				assert.Same(t, policy, svc.GetPolicy())
				assert.True(t, saved)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			assert.Same(t, before, svc.GetPolicy())
			assert.False(t, saved, "a refused policy must not be saved")
		})
	}
}

func TestAutoFillService_GetAutoFillPolicy(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	result := svc.GetAutoFillPolicy()
	assert.NotNil(t, result)
	assert.Equal(t, string(xkms.FillModeClickToFill), result.FillMode)
	assert.Equal(t, string(xkms.TOTPPolicyPrompt), result.TOTPPolicy)
	assert.True(t, result.RequireAuthentication)
}

// ---------------------------------------------------------------------------
// SearchCredentials tests
// ---------------------------------------------------------------------------

func TestAutoFillService_SearchCredentials_MatchingDomain(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	results, err := svc.SearchCredentials("github.com")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "octocat", results[0].Username)
	assert.True(t, results[0].HasTOTP, "should detect matching OATH TOTP")
	assert.Equal(t, "github:octocat", results[0].TOTPID)

	// Verify audit log was written.
	assert.Greater(t, mustCount(t, auditStore), 0)
}

func TestAutoFillService_SearchCredentials_NoMatch(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	results, err := svc.SearchCredentials("example.org")
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestAutoFillService_SearchCredentials_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.SearchCredentials("github.com")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_SearchCredentials_AppLocked(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.appLockSvc.LockForStartup()

	_, err := svc.SearchCredentials("github.com")
	assert.ErrorIs(t, err, ErrAutoFillAppLocked)
}

func TestAutoFillService_SearchCredentials_BlockedDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = false
	policy.BlockedDomains = []string{"github.com"}
	require.NoError(t, svc.SetPolicy(policy))

	_, err := svc.SearchCredentials("github.com")
	assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)
}

func TestAutoFillService_SearchCredentials_RateLimit(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Set a very restrictive rate limit.
	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = false
	policy.MaxFillsPerMinute = 1
	require.NoError(t, svc.SetPolicy(policy))

	// First call should succeed.
	_, err := svc.SearchCredentials("github.com")
	require.NoError(t, err)

	// Second call should be rate limited.
	_, err = svc.SearchCredentials("github.com")
	assert.ErrorIs(t, err, ErrAutoFillRateLimit)
}

// ---------------------------------------------------------------------------
// GetCredential tests (no CTAP2 auth)
// ---------------------------------------------------------------------------

func TestAutoFillService_GetCredential(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	// Look up the GitHub entry by listing first to get the generated ID.
	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	result, err := svc.GetCredential(githubID, "")
	require.NoError(t, err)
	assert.Equal(t, "octocat", result.Username)
	assert.Equal(t, "gh-secret-123", result.Password)
	assert.Nil(t, result.Assertion, "no assertion when auth disabled")
	assert.Greater(t, mustCount(t, auditStore), 0)
}

func TestAutoFillService_GetCredential_EmptyID(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	_, err := svc.GetCredential("", "")
	assert.ErrorIs(t, err, ErrAutoFillInvalidID)
}

func TestAutoFillService_GetCredential_NotFound(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	_, err := svc.GetCredential("nonexistent-id", "")
	assert.ErrorIs(t, err, ErrAutoFillNotFound)
}

func TestAutoFillService_GetCredential_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.GetCredential("any-id", "")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

// ---------------------------------------------------------------------------
// GetCredential tests (CTAP2 auth required)
// ---------------------------------------------------------------------------

func TestAutoFillService_GetCredential_AuthRequired_NoChallengeReturnsError(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = true
	require.NoError(t, svc.SetPolicy(policy))

	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	// No challenge provided when auth is required.
	_, err = svc.GetCredential(githubID, "")
	assert.ErrorIs(t, err, ErrAutoFillChallengeRequired)
}

func TestAutoFillService_GetCredential_AuthRequired_NoAuthenticatorReturnsError(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = true
	require.NoError(t, svc.SetPolicy(policy))

	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	// Challenge provided but no authenticator set.
	_, err = svc.GetCredential(githubID, "dGVzdC1jaGFsbGVuZ2U=")
	assert.ErrorIs(t, err, ErrAutoFillNotConfigured)
}

func TestAutoFillService_GetCredential_AuthRequired_InvalidChallengeEncoding(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = true
	require.NoError(t, svc.SetPolicy(policy))

	// Set a non-nil authenticator to get past the nil check.
	// The challenge decoding error should occur before GetAssertion is called.
	// We need a real authenticator to test this path, but since we just need
	// to get past ensureRegistered, let's use a real one with auto-approve.
	auth := createTestAuthenticatorForAutofill(t)
	svc.SetAuthenticator(auth)

	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	// Invalid base64 challenge.
	_, err = svc.GetCredential(githubID, "!!!invalid-base64!!!")
	assert.ErrorIs(t, err, ErrAutoFillAuthFailed)
}

// ---------------------------------------------------------------------------
// SetAuthenticator tests
// ---------------------------------------------------------------------------

func TestAutoFillService_SetAuthenticator(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	assert.Nil(t, svc.auth)

	auth := createTestAuthenticatorForAutofill(t)
	svc.SetAuthenticator(auth)
	assert.NotNil(t, svc.auth)
	assert.Equal(t, auth, svc.auth)
}

func TestAutoFillService_SetAuthenticator_ResetsRegistration(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)

	// Simulate existing registration state.
	svc.credID = []byte("old-cred")
	svc.verifier = &xkms.AssertionVerifier{}

	auth := createTestAuthenticatorForAutofill(t)
	svc.SetAuthenticator(auth)

	// Registration state should be cleared.
	assert.Nil(t, svc.verifier)
	assert.Nil(t, svc.credID)
}

// ---------------------------------------------------------------------------
// GetTOTPForDomain tests
// ---------------------------------------------------------------------------

func TestAutoFillService_GetTOTPForDomain(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	totp, err := svc.GetTOTPForDomain("github.com")
	require.NoError(t, err)
	assert.NotEmpty(t, totp.Code)
	assert.Equal(t, 30, totp.Period)
	assert.Equal(t, "github:octocat", totp.AccountID)
	assert.Equal(t, "GitHub", totp.Issuer)
	assert.Greater(t, mustCount(t, auditStore), 0)
}

func TestAutoFillService_GetTOTPForDomain_NoMatch(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.GetTOTPForDomain("unknown-domain.org")
	assert.ErrorIs(t, err, ErrAutoFillNotFound)
}

func TestAutoFillService_GetTOTPForDomain_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.GetTOTPForDomain("github.com")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_GetTOTPForDomain_NilOATHService(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.oathSvc = nil

	_, err := svc.GetTOTPForDomain("github.com")
	assert.ErrorIs(t, err, ErrAutoFillNotConfigured)
}

// ---------------------------------------------------------------------------
// GetTOTPByID tests
// ---------------------------------------------------------------------------

func TestAutoFillService_GetTOTPByID(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	totp, err := svc.GetTOTPByID("github:octocat")
	require.NoError(t, err)
	assert.NotEmpty(t, totp.Code)
	assert.Equal(t, "github:octocat", totp.AccountID)
	assert.Greater(t, mustCount(t, auditStore), 0)
}

func TestAutoFillService_GetTOTPByID_EmptyID(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.GetTOTPByID("")
	assert.ErrorIs(t, err, ErrAutoFillInvalidID)
}

func TestAutoFillService_GetTOTPByID_NotFound(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.GetTOTPByID("nonexistent")
	assert.Error(t, err)
}

func TestAutoFillService_GetTOTPByID_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.GetTOTPByID("github:octocat")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_GetTOTPByID_NilOATHService(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.oathSvc = nil

	_, err := svc.GetTOTPByID("github:octocat")
	assert.ErrorIs(t, err, ErrAutoFillNotConfigured)
}

// ---------------------------------------------------------------------------
// GetStatus tests
// ---------------------------------------------------------------------------

func TestAutoFillService_GetStatus(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	status := svc.GetStatus()
	assert.True(t, status.Available)
	assert.False(t, status.AppLocked)
	assert.True(t, status.ExtensionEnabled)
	assert.Equal(t, string(xkms.FillModeClickToFill), status.FillMode)
}

func TestAutoFillService_GetStatus_Locked(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.appLockSvc.LockForStartup()

	status := svc.GetStatus()
	assert.True(t, status.AppLocked)
}

func TestAutoFillService_GetStatus_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	status := svc.GetStatus()
	assert.False(t, status.ExtensionEnabled)
}

// ---------------------------------------------------------------------------
// IPC Handler tests
// ---------------------------------------------------------------------------

func TestAutoFillService_HandleAutofillSearch(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillSearch("github.com")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Len(t, result.Credentials, 1)
}

func TestAutoFillService_HandleAutofillGet(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	result, err := svc.HandleAutofillGet(githubID, "")
	require.NoError(t, err)
	require.NotNil(t, result.Fill)
	assert.Equal(t, "octocat", result.Fill.Username)
}

func TestAutoFillService_HandleAutofillTOTP(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillTOTP("github.com")
	require.NoError(t, err)
	require.NotNil(t, result.TOTP)
	assert.NotEmpty(t, result.TOTP.Code)
}

func TestAutoFillService_HandleAutofillTOTPByID(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillTOTPByID("github:octocat")
	require.NoError(t, err)
	require.NotNil(t, result.TOTP)
	assert.NotEmpty(t, result.TOTP.Code)
}

func TestAutoFillService_HandleAutofillStatus(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillStatus()
	require.NoError(t, err)
	require.NotNil(t, result.Status)
	assert.True(t, result.Status.ExtensionEnabled)
}

func TestAutoFillService_HandleAutofillPolicy(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillPolicy()
	require.NoError(t, err)
	require.NotNil(t, result.Policy)
	assert.Equal(t, string(xkms.FillModeClickToFill), result.Policy.FillMode)
}

// ---------------------------------------------------------------------------
// Helper function tests
// ---------------------------------------------------------------------------

func TestExtractDomainBase(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		expect string
	}{
		{"simple domain", "github.com", "github"},
		{"subdomain", "login.github.com", "login.github"},
		{"no TLD", "localhost", "localhost"},
		{"empty", "", ""},
		{"spaces", "  github.com  ", "github"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expect, extractDomainBase(tt.input))
		})
	}
}

// ---------------------------------------------------------------------------
// Interface satisfaction
// ---------------------------------------------------------------------------

func TestAutoFillService_ImplementsAutofillHandler(t *testing.T) {
	var _ ipc.AutofillHandler = (*AutoFillService)(nil)
}

// ---------------------------------------------------------------------------
// Test authenticator helper
// ---------------------------------------------------------------------------

// createTestAuthenticatorForAutofill creates a minimal in-memory authenticator
// with auto-approve user presence for testing the autofill CTAP2 flow.
func createTestAuthenticatorForAutofill(t *testing.T) *authenticator.Authenticator {
	t.Helper()

	store := authenticator.NewMemoryStorage()
	auth, err := authenticator.NewAuthenticator(&authenticator.Config{
		Storage:             store,
		AAGUID:              [16]byte{0x01, 0x02, 0x03, 0x04},
		EnableResidentKey:   true,
		EnablePIN:           false,
		UserPresenceHandler: authenticator.NewAutoGrantHandler(),
	})
	require.NoError(t, err)

	return auth
}

// ---------------------------------------------------------------------------
// GetRequireAuthentication / SetRequireAuthentication
// ---------------------------------------------------------------------------

func TestAutoFillService_GetRequireAuthentication_Default(t *testing.T) {
	// newTestAutoFillService sets RequireAuthentication=false for unit test isolation.
	svc, _ := newTestAutoFillService(t)
	assert.False(t, svc.GetRequireAuthentication())
}

func TestAutoFillService_GetRequireAuthentication_TrueDefault(t *testing.T) {
	// Verify that a fresh service with DefaultPolicy has RequireAuthentication=true.
	svc := NewAutoFillService(nil, nil, nil, nil, nil)
	assert.True(t, svc.GetRequireAuthentication())
}

func TestAutoFillService_SetRequireAuthentication_Enable(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	assert.False(t, svc.GetRequireAuthentication())

	err := svc.SetRequireAuthentication(true)
	require.NoError(t, err)
	assert.True(t, svc.GetRequireAuthentication())

	// Verify the policy object was updated, not replaced entirely.
	p := svc.GetPolicy()
	assert.True(t, p.RequireAuthentication)
	assert.Equal(t, xkms.FillModeClickToFill, p.FillMode, "other fields preserved")
}

func TestAutoFillService_SetRequireAuthentication_Toggle(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	// Starts disabled in test helper.
	assert.False(t, svc.GetRequireAuthentication())

	err := svc.SetRequireAuthentication(true)
	require.NoError(t, err)
	assert.True(t, svc.GetRequireAuthentication())

	err = svc.SetRequireAuthentication(false)
	require.NoError(t, err)
	assert.False(t, svc.GetRequireAuthentication())
}

func TestAutoFillService_SetRequireAuthentication_PersistCallback(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	var persisted *xkms.AutoFillPolicy
	svc.SetPolicyPersistFunc(func(policy *xkms.AutoFillPolicy) error {
		persisted = policy
		return nil
	})

	err := svc.SetRequireAuthentication(false)
	require.NoError(t, err)
	require.NotNil(t, persisted, "persist callback should have been called")
	assert.False(t, persisted.RequireAuthentication)
}

func TestAutoFillService_SetRequireAuthentication_PersistError(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	persistErr := errors.New("disk full")
	svc.SetPolicyPersistFunc(func(policy *xkms.AutoFillPolicy) error {
		return persistErr
	})

	err := svc.SetRequireAuthentication(false)
	assert.ErrorIs(t, err, persistErr)
	// Runtime value should still be updated even if persist fails --
	// the caller (frontend) handles the error and reverts the toggle.
	assert.False(t, svc.GetRequireAuthentication())
}

// ---------------------------------------------------------------------------
// Enterprise policy tests
// ---------------------------------------------------------------------------

func TestAutoFillService_EnterpriseDisableExtension(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Enterprise policy disables the extension entirely.
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled: false,
	})

	// User-level enabled=true was set by newTestAutoFillService, but
	// enterprise policy should override: checkPreconditions returns
	// ErrAutoFillDisabled when enterprise Enabled=false.
	_, err := svc.SearchCredentials("github.com")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)

	_, err = svc.GetCredential("any-id", "")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_EnterpriseForceAuth(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// User policy has RequireAuthentication=false (set by newTestAutoFillService).
	assert.False(t, svc.GetRequireAuthentication())

	// Enterprise forces authentication.
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:               true,
		RequireAuthentication: true,
	})

	// Look up a valid credential ID.
	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	var githubID string
	for _, e := range entries {
		if e.Name == "GitHub" {
			githubID = e.ID
			break
		}
	}
	require.NotEmpty(t, githubID)

	// GetCredential without a challenge should fail because enterprise
	// forces authentication even though the user policy has it disabled.
	_, err = svc.GetCredential(githubID, "")
	assert.ErrorIs(t, err, ErrAutoFillChallengeRequired)
}

func TestAutoFillService_EnterpriseDomainBlock(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Enterprise blocks "evil.com".
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:        true,
		BlockedDomains: []string{"evil.com"},
	})

	// Searching for a blocked domain returns ErrAutoFillDomainBlocked.
	_, err := svc.SearchCredentials("evil.com")
	assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)

	// Searching for a non-blocked domain still works (no match, but no error).
	results, err := svc.SearchCredentials("github.com")
	require.NoError(t, err)
	assert.Len(t, results, 1)
}

func TestAutoFillService_EnterpriseDomainAllow(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Enterprise allows only "corp.com".
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:        true,
		AllowedDomains: []string{"corp.com"},
	})

	// Searching for a domain not in the allow list returns ErrAutoFillDomainBlocked.
	_, err := svc.SearchCredentials("other.com")
	assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)

	// Searching for the allowed domain succeeds (no match but no policy error).
	results, err := svc.SearchCredentials("corp.com")
	require.NoError(t, err)
	assert.Empty(t, results, "no passwords match corp.com but no policy error")
}

func TestAutoFillService_EnterpriseForceAudit(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	// Disable audit in user policy.
	policy := xkms.DefaultAutoFillPolicy()
	policy.RequireAuthentication = false
	policy.AuditEnabled = false
	require.NoError(t, svc.SetPolicy(policy))

	// Enterprise forces audit.
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:    true,
		ForceAudit: true,
	})

	// Perform a search. Even with user audit disabled, enterprise ForceAudit
	// should cause an audit entry to be written.
	countBefore := mustCount(t, auditStore)
	_, err := svc.SearchCredentials("github.com")
	require.NoError(t, err)

	assert.Greater(t, mustCount(t, auditStore), countBefore,
		"audit store should have new entries from enterprise ForceAudit")
}

func TestAutoFillService_SetEnabledBlockedByEnterprise(t *testing.T) {
	svc := NewAutoFillService(nil, nil, nil, nil, nil)

	// Enterprise disables the extension. UserCanConfigure is set so this
	// test exercises the Enabled gate specifically, not the separate
	// UserCanConfigureExtension gate covered by
	// TestAutoFillService_SetEnabled_PolicyGate (#668).
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:          false,
		UserCanConfigure: true,
	})

	// Attempting to enable the extension should return ErrAutoFillPolicyEnforced.
	err := svc.SetEnabled(true)
	assert.ErrorIs(t, err, ErrAutoFillPolicyEnforced)
	assert.False(t, svc.IsEnabled(), "extension must remain disabled")

	// Disabling should still succeed (no policy conflict).
	err = svc.SetEnabled(false)
	require.NoError(t, err)
}

func TestAutoFillService_SetRequireAuthBlockedByEnterprise(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Enterprise requires authentication. UserCanConfigure is set so this
	// test exercises the RequireAuthentication gate specifically (#668).
	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{
		Enabled:               true,
		RequireAuthentication: true,
		UserCanConfigure:      true,
	})

	// Attempting to disable authentication should return ErrAutoFillPolicyEnforced.
	err := svc.SetRequireAuthentication(false)
	assert.ErrorIs(t, err, ErrAutoFillPolicyEnforced)

	// Enabling authentication should succeed (matches enterprise requirement).
	err = svc.SetRequireAuthentication(true)
	require.NoError(t, err)
	assert.True(t, svc.GetRequireAuthentication())
}

// ---------------------------------------------------------------------------
// SaveCredential tests
// ---------------------------------------------------------------------------

func TestAutoFillService_SaveCredential_Success(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	countBefore := mustCount(t, auditStore)
	result, err := svc.SaveCredential("newsite.com", "newuser", "newpass", "New Site")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Saved)
	assert.False(t, result.Exists)

	// Verify the credential was actually stored.
	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	found := false
	for _, e := range entries {
		if e.Username == "newuser" && e.URL == "https://newsite.com" {
			found = true
			assert.Equal(t, "New Site", e.Title)
			break
		}
	}
	assert.True(t, found, "saved credential should appear in password list")

	// Verify audit entry was written.
	assert.Greater(t, mustCount(t, auditStore), countBefore)
}

func TestAutoFillService_SaveCredential_DefaultTitle(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Empty title should fall back to domain.
	result, err := svc.SaveCredential("example.org", "user1", "pass1", "")
	require.NoError(t, err)
	assert.True(t, result.Saved)

	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)

	for _, e := range entries {
		if e.Username == "user1" && e.URL == "https://example.org" {
			assert.Equal(t, "example.org", e.Title)
			return
		}
	}
	t.Fatal("saved credential not found")
}

func TestAutoFillService_SaveCredential_DuplicateReturnsExists(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// The test helper already has github.com / octocat.
	result, err := svc.SaveCredential("github.com", "octocat", "newpass", "GitHub Again")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Exists, "should detect existing credential")
	assert.False(t, result.Saved)
}

func TestAutoFillService_SaveCredential_MissingDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.SaveCredential("", "user", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillSaveInvalidInput)
}

func TestAutoFillService_SaveCredential_MissingUsername(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.SaveCredential("example.com", "", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillSaveInvalidInput)
}

func TestAutoFillService_SaveCredential_MissingPassword(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.SaveCredential("example.com", "user", "", "title")
	assert.ErrorIs(t, err, ErrAutoFillSaveInvalidInput)
}

func TestAutoFillService_SaveCredential_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.SaveCredential("example.com", "user", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_SaveCredential_IgnoredDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// Ignore the domain first.
	_, err := svc.IgnoreDomain("blocked.com")
	require.NoError(t, err)

	// Attempting to save should fail with domain ignored error.
	_, err = svc.SaveCredential("blocked.com", "user", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillDomainIgnored)
}

func TestAutoFillService_SaveCredential_NilPasswordService(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.passwordSvc = nil

	_, err := svc.SaveCredential("example.com", "user", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillStoreNotConfigured)
}

// entriesOf returns the stored entries with the given username.
func entriesOf(t *testing.T, svc *AutoFillService, username string) []StaticPasswordEntry {
	t.Helper()
	entries, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)
	var found []StaticPasswordEntry
	for _, e := range entries {
		if e.Username == username {
			found = append(found, e)
		}
	}
	return found
}

func TestAutoFillService_SaveCredential_TwoUsernamesOnOneDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	for _, username := range []string{"alice", "bob"} {
		result, err := svc.SaveCredential("shop.example", username, "pw-"+username, "Sign in")
		require.NoError(t, err)
		assert.True(t, result.Saved)
	}

	for _, username := range []string{"alice", "bob"} {
		found := entriesOf(t, svc, username)
		require.Len(t, found, 1)
		assert.Equal(t, "pw-"+username, found[0].Password)
		assert.Equal(t, "shop.example ("+username+")", found[0].Name)
		assert.Equal(t, "Sign in", found[0].Title)
	}
}

func TestAutoFillService_SaveCredential_TwoDomainsWithOneTitle(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	for _, domain := range []string{"one.example", "two.test"} {
		result, err := svc.SaveCredential(domain, "alice", "pw-"+domain, "Sign in")
		require.NoError(t, err)
		assert.True(t, result.Saved)
	}

	found := entriesOf(t, svc, "alice")
	require.Len(t, found, 2)
	assert.ElementsMatch(t, []string{"https://one.example", "https://two.test"}, []string{found[0].URL, found[1].URL})
	assert.Equal(t, "Sign in", found[0].Title)
	assert.Equal(t, "Sign in", found[1].Title)
}

func TestAutoFillService_SaveCredential_NameTakenByUnrelatedEntry(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	for _, name := range []string{"Shop.example (alice)", "shop.example (alice) 2"} {
		require.NoError(t, svc.passwordSvc.store.Add(&staticpw.StaticPassword{Name: name, Password: "unrelated"}))
	}

	result, err := svc.SaveCredential("shop.example", "alice", "pw", "Shop")
	require.NoError(t, err)
	assert.True(t, result.Saved)

	found := entriesOf(t, svc, "alice")
	require.Len(t, found, 1)
	assert.Equal(t, "shop.example (alice) 3", found[0].Name)
}

func TestAutoFillService_SaveCredential_ExistingLoginIsReportedAndKept(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	before := entriesOf(t, svc, "octocat")
	require.Len(t, before, 1)

	same, err := svc.SaveCredential("github.com", "octocat", "gh-secret-123", "GitHub")
	require.NoError(t, err)
	assert.Equal(t, &ipc.AutofillResult{Exists: true}, same)

	different, err := svc.SaveCredential("github.com", "octocat", "changed", "GitHub")
	require.NoError(t, err)
	assert.Equal(t, &ipc.AutofillResult{Exists: true, PasswordDiffers: true,
		ExistingID: before[0].ID, ExistingVersion: before[0].UpdatedAt}, different)

	wire, err := json.Marshal(different)
	require.NoError(t, err)
	assert.NotContains(t, string(wire), "gh-secret-123")
	assert.Equal(t, before, entriesOf(t, svc, "octocat"), "a plain save must not change the entry")
}

func TestAutoFillService_SaveCredential_SeveralMatches(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	parent := &staticpw.StaticPassword{Name: "Parent", Username: "alice", Password: "parent", URL: "https://shop.example"}
	host := &staticpw.StaticPassword{Name: "Host", Username: "alice", Password: "host", URL: "https://login.shop.example"}
	second := &staticpw.StaticPassword{Name: "Second", Username: "alice", Password: "second", URL: "https://login.shop.example/other"}
	require.NoError(t, svc.passwordSvc.store.Add(parent))
	require.NoError(t, svc.passwordSvc.store.Add(host))

	for _, password := range []string{"changed", "parent"} {
		result, err := svc.SaveCredential("login.shop.example", "alice", password, "")
		require.NoError(t, err)
		assert.True(t, result.PasswordDiffers)
		assert.Equal(t, host.ID, result.ExistingID, "the entry of the same host is the one to update")
	}

	require.NoError(t, svc.passwordSvc.store.Add(second))
	for _, password := range []string{"host", "second"} {
		result, err := svc.SaveCredential("login.shop.example", "alice", password, "")
		require.NoError(t, err)
		assert.True(t, result.Exists)
		assert.False(t, result.PasswordDiffers)
	}
}

// TestAutoFillService_CredentialWrite_NamesTheRightLogin checks that a login
// which only fills on the submitted site, or has a user name in other case, is
// another login: an update of it is refused, and a save adds a new entry.
func TestAutoFillService_CredentialWrite_NamesTheRightLogin(t *testing.T) {
	tests := []struct {
		name     string
		entry    staticpw.StaticPassword
		domain   string
		username string
	}{
		{"parent domain", staticpw.StaticPassword{Username: "alice", URL: "https://example.com"}, "app.example.com", "alice"},
		{"sibling domain", staticpw.StaticPassword{Username: "alice", URL: "https://login.example.com"}, "app.example.com", "alice"},
		{"match pattern", staticpw.StaticPassword{Username: "alice", URL: "https://example.org",
			MatchPatterns: []string{"*.example.com"}}, "app.example.com", "alice"},
		{"case of the user name", staticpw.StaticPassword{Username: "Bob", URL: "https://example.com"}, "example.com", "bob"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)
			entry := tt.entry
			entry.Name, entry.Password = "Stored", "stored"
			require.NoError(t, svc.passwordSvc.store.Add(&entry))
			before, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			fills, err := svc.SearchCredentials(tt.domain)
			require.NoError(t, err)
			require.Len(t, fills, 1, "the entry still fills on the site")

			_, err = svc.UpdateCredential(entry.ID, entriesOf(t, svc, entry.Username)[0].UpdatedAt, tt.domain, tt.username, "new")
			assert.ErrorIs(t, err, ErrAutoFillNotFound)

			result, err := svc.SaveCredential(tt.domain, tt.username, "new", "")
			require.NoError(t, err)
			assert.Equal(t, &ipc.AutofillResult{Saved: true}, result)
			after, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			assert.Len(t, after, len(before)+1)
			assert.Subset(t, after, before)
		})
	}
}

func TestAutoFillService_IsLoginOf_Host(t *testing.T) {
	tests := []struct {
		url, domain string
		want        bool
	}{
		{"https://example.com", "example.com", true},
		{"https://Example.com:8443/login?x=1", "example.com", true},
		{"example.com/login", "EXAMPLE.com", true},
		{"http://[::1]:8080/", "[::1]", true},
		{"https://www.example.com", "example.com", false},
		{"https://example.com", "www.example.com", false},
		{"https://example.com@other.test", "example.com", false},
		{"", "", false},
		{"https://", "", false},
		{"http://%zz", "example.com", false},
	}
	for _, tt := range tests {
		entry := &StaticPasswordEntry{URL: tt.url, Username: "alice"}
		assert.Equal(t, tt.want, isLoginOf(entry, tt.domain, "alice"), "%q on %q", tt.url, tt.domain)
	}
}

func TestAutoFillService_SaveCredential_RateLimited(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.rateLimiter = xkms.NewAutoFillRateLimiter(1)

	_, err := svc.SaveCredential("one.example", "alice", "pw", "")
	require.NoError(t, err)
	_, err = svc.SaveCredential("two.test", "alice", "pw", "")
	assert.ErrorIs(t, err, ErrAutoFillRateLimit)
	assert.Len(t, entriesOf(t, svc, "alice"), 1)
}

// ---------------------------------------------------------------------------
// UpdateCredential tests
// ---------------------------------------------------------------------------

func TestAutoFillService_UpdateCredential_ChangesOnlyThePassword(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)
	expires := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, svc.passwordSvc.store.Add(&staticpw.StaticPassword{
		Name:          "Work login",
		Title:         "Work",
		Username:      "alice",
		Password:      "old",
		URL:           "https://work.example/login",
		MatchPatterns: []string{"*.work.example"},
		Notes:         "keep me",
		FolderPath:    "Office",
		ExpiresAt:     expires,
	}))
	before := entriesOf(t, svc, "alice")
	require.Len(t, before, 1)
	stored, err := svc.passwordSvc.store.Get(before[0].ID)
	require.NoError(t, err)
	want := *stored
	updates := func() int {
		logged, err := auditStore.Query(audit.QueryFilter{})
		require.NoError(t, err)
		n := 0
		for _, e := range logged {
			if e.Operation == opAutoFillUpdate {
				n++
				assert.Equal(t, "work.example", e.Details["domain"])
				assert.Equal(t, "alice", e.Details["username"])
			}
		}
		return n
	}
	require.Zero(t, updates())
	countBefore := mustCount(t, auditStore)

	result, err := svc.UpdateCredential(want.ID, before[0].UpdatedAt, "work.example", "alice", "new")
	require.NoError(t, err)
	assert.Equal(t, &ipc.AutofillResult{Updated: true}, result)

	require.Len(t, entriesOf(t, svc, "alice"), 1)
	got, err := svc.passwordSvc.store.Get(want.ID)
	require.NoError(t, err)
	assert.Equal(t, "new", got.Password)
	want.Password, want.UpdatedAt = got.Password, got.UpdatedAt
	assert.Equal(t, want, *got)
	assert.Equal(t, countBefore+1, mustCount(t, auditStore), "the update must be audited")
	assert.Equal(t, 1, updates(), "the event must be autofill_update")
}

func TestAutoFillService_UpdateCredential_Refused(t *testing.T) {
	tests := []struct {
		name     string
		prepare  func(t *testing.T, svc *AutoFillService)
		id       string // the stored entry's ID when empty
		domain   string
		username string
		password string
		want     error
		public   error
	}{
		{name: "other domain", domain: "gitlab.com", username: "octocat", password: "new",
			want: ErrAutoFillNotFound, public: ipc.ErrAutofillNotFound},
		{name: "other username", domain: "github.com", username: "gluser", password: "new",
			want: ErrAutoFillNotFound, public: ipc.ErrAutofillNotFound},
		{name: "unknown id", id: "unknown", domain: "github.com", username: "octocat", password: "new",
			want: ErrAutoFillNotFound, public: ipc.ErrAutofillNotFound},
		{name: "name instead of id", id: "GitHub", domain: "github.com", username: "octocat", password: "new",
			want: ErrAutoFillNotFound, public: ipc.ErrAutofillNotFound},
		{name: "no password", domain: "github.com", username: "octocat",
			want: ErrAutoFillSaveInvalidInput},
		{name: "ignored domain", domain: "github.com", username: "octocat", password: "new",
			prepare: func(t *testing.T, svc *AutoFillService) {
				_, err := svc.IgnoreDomain("github.com")
				require.NoError(t, err)
			},
			want: ErrAutoFillDomainIgnored, public: ipc.ErrAutofillDomainIgnored},
		{name: "rate limit", domain: "github.com", username: "octocat", password: "new",
			prepare: func(_ *testing.T, svc *AutoFillService) {
				svc.rateLimiter = xkms.NewAutoFillRateLimiter(1)
				svc.rateLimiter.Allow()
			},
			want: ErrAutoFillRateLimit, public: ipc.ErrAutofillRateLimited},
		{name: "app locked", domain: "github.com", username: "octocat", password: "new",
			prepare: func(t *testing.T, svc *AutoFillService) { svc.appLockSvc.LockForStartup() },
			want:    ErrAutoFillAppLocked, public: ipc.ErrAutofillLocked},
		{name: "disabled", domain: "github.com", username: "octocat", password: "new",
			prepare: func(t *testing.T, svc *AutoFillService) { require.NoError(t, svc.SetEnabled(false)) },
			want:    ErrAutoFillDisabled, public: ipc.ErrAutofillDisabled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)
			before := entriesOf(t, svc, "octocat")
			require.Len(t, before, 1)
			if tt.prepare != nil {
				tt.prepare(t, svc)
			}
			id := tt.id
			if id == "" {
				id = before[0].ID
			}

			_, err := svc.HandleAutofillUpdate(id, before[0].UpdatedAt, tt.domain, tt.username, tt.password)
			assert.ErrorIs(t, err, tt.want)
			if tt.public != nil {
				assert.ErrorIs(t, err, tt.public)
			}
			assert.Equal(t, before, entriesOf(t, svc, "octocat"))
		})
	}
}

// TestAutoFillService_CredentialWrite_FollowsDomainPolicy checks that a save and
// an update are refused for the domains that the search refuses.
func TestAutoFillService_CredentialWrite_FollowsDomainPolicy(t *testing.T) {
	userPolicy := func(change func(p *xkms.AutoFillPolicy)) func(*testing.T, *AutoFillService) {
		return func(t *testing.T, svc *AutoFillService) {
			policy := *svc.GetPolicy()
			change(&policy)
			require.NoError(t, svc.SetPolicy(&policy))
		}
	}
	tests := []struct {
		name    string
		prepare func(t *testing.T, svc *AutoFillService)
	}{
		{"blocked by the user", userPolicy(func(p *xkms.AutoFillPolicy) { p.BlockedDomains = []string{"github.com"} })},
		{"not allowed by the user", userPolicy(func(p *xkms.AutoFillPolicy) { p.AllowedDomains = []string{"corp.example"} })},
		{"blocked by the enterprise", func(_ *testing.T, svc *AutoFillService) {
			svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: true, BlockedDomains: []string{"github.com"}})
		}},
		{"not allowed by the enterprise", func(_ *testing.T, svc *AutoFillService) {
			svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: true, AllowedDomains: []string{"corp.example"}})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)
			before, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			octocat := entriesOf(t, svc, "octocat")[0]
			tt.prepare(t, svc)

			_, err = svc.SaveCredential("github.com", "new-user", "pw", "")
			assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)
			_, err = svc.UpdateCredential(octocat.ID, octocat.UpdatedAt, "github.com", "octocat", "new")
			assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)
			_, err = svc.CheckCredential("github.com", "octocat", "new")
			assert.ErrorIs(t, err, ErrAutoFillDomainBlocked)

			after, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			assert.ElementsMatch(t, before, after)
		})
	}
}

// writeCountingStore is a real store that counts the calls that change it.
type writeCountingStore struct {
	staticpw.Store
	writes int
}

func (s *writeCountingStore) Add(pw *staticpw.StaticPassword) error {
	s.writes++
	return s.Store.Add(pw)
}

func (s *writeCountingStore) Update(pw *staticpw.StaticPassword) error {
	s.writes++
	return s.Store.Update(pw)
}

func (s *writeCountingStore) Delete(idOrName string) error {
	s.writes++
	return s.Store.Delete(idOrName)
}

func TestAutoFillService_CheckCredential_ReportsAndWritesNothing(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)
	store := &writeCountingStore{Store: svc.passwordSvc.store}
	svc.passwordSvc.SetStore(store)
	before, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)
	octocat := entriesOf(t, svc, "octocat")[0]

	tests := []struct {
		name, domain, username, password string
		want                             *ipc.AutofillResult
	}{
		{"same password", "github.com", "octocat", "gh-secret-123",
			&ipc.AutofillResult{Exists: true, ExistingID: octocat.ID, ExistingVersion: octocat.UpdatedAt}},
		{"other password", "github.com", "octocat", "changed",
			&ipc.AutofillResult{Exists: true, PasswordDiffers: true, ExistingID: octocat.ID, ExistingVersion: octocat.UpdatedAt}},
		{"unknown user name", "github.com", "nobody", "pw", &ipc.AutofillResult{}},
		{"unknown site", "new.example", "octocat", "pw", &ipc.AutofillResult{}},
		{"related site", "app.github.com", "octocat", "pw", &ipc.AutofillResult{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			audited := mustCount(t, auditStore)
			result, err := svc.HandleAutofillCheck(tt.domain, tt.username, tt.password)
			require.NoError(t, err)
			assert.Equal(t, tt.want, result)
			wire, err := json.Marshal(result)
			require.NoError(t, err)
			assert.NotContains(t, string(wire), "gh-secret-123")
			assert.Equal(t, audited+1, mustCount(t, auditStore))
		})
	}
	after, err := svc.passwordSvc.ListPasswords()
	require.NoError(t, err)
	assert.ElementsMatch(t, before, after)
	assert.Zero(t, store.writes)

	// The result is what an update needs.
	offer, err := svc.CheckCredential("github.com", "octocat", "changed")
	require.NoError(t, err)
	_, err = svc.UpdateCredential(offer.ExistingID, offer.ExistingVersion, "github.com", "octocat", "changed")
	require.NoError(t, err)
	assert.Equal(t, 1, store.writes)
}

func TestAutoFillService_CheckCredential_Refused(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	_, err := svc.HandleAutofillCheck("github.com", "octocat", "")
	assert.ErrorIs(t, err, ErrAutoFillSaveInvalidInput)

	svc.rateLimiter = xkms.NewAutoFillRateLimiter(1)
	_, err = svc.HandleAutofillCheck("github.com", "octocat", "pw")
	require.NoError(t, err)
	_, err = svc.HandleAutofillCheck("github.com", "octocat", "pw")
	assert.ErrorIs(t, err, ipc.ErrAutofillRateLimited)
	svc.rateLimiter = xkms.NewAutoFillRateLimiter(10)

	_, err = svc.IgnoreDomain("github.com")
	require.NoError(t, err)
	_, err = svc.HandleAutofillCheck("github.com", "octocat", "pw")
	assert.ErrorIs(t, err, ipc.ErrAutofillDomainIgnored)

	svc.appLockSvc.LockForStartup()
	_, err = svc.HandleAutofillCheck("github.com", "octocat", "pw")
	assert.ErrorIs(t, err, ipc.ErrAutofillLocked)
}

// An audit that cannot be recorded leaves the store as it was.
func TestAutoFillService_CredentialWrite_AuditFails(t *testing.T) {
	for name, requireAudit := range map[string]func(*AutoFillService){
		"audit enabled": func(*AutoFillService) {},
		"audit forced": func(svc *AutoFillService) {
			policy := *svc.policy.Load()
			policy.AuditEnabled = false
			svc.policy.Store(&policy)
			svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: true, ForceAudit: true})
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)
			requireAudit(svc)
			auditErr := errors.New("audit backend unavailable")
			svc.auditStore = &failingAutofillAuditLogger{err: auditErr}
			before, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			octocat := entriesOf(t, svc, "octocat")[0]

			_, err = svc.SaveCredential("new.example", "alice", "pw", "")
			assert.ErrorIs(t, err, auditErr)
			_, err = svc.UpdateCredential(octocat.ID, octocat.UpdatedAt, "github.com", "octocat", "changed")
			assert.ErrorIs(t, err, auditErr)
			_, err = svc.CheckCredential("github.com", "octocat", "changed")
			assert.ErrorIs(t, err, auditErr)

			after, err := svc.passwordSvc.ListPasswords()
			require.NoError(t, err)
			assert.ElementsMatch(t, before, after)
		})
	}
}

// failingWriteStore is a real store that refuses every new or changed entry.
type failingWriteStore struct {
	staticpw.Store
	err error
}

func (s *failingWriteStore) Add(*staticpw.StaticPassword) error    { return s.err }
func (s *failingWriteStore) Update(*staticpw.StaticPassword) error { return s.err }

// A change that fails after its event was recorded is recorded as failed.
func TestAutoFillService_CredentialWrite_StoreFails(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)
	octocat := entriesOf(t, svc, "octocat")[0]
	storeErr := errors.New("store unavailable")
	svc.passwordSvc.SetStore(&failingWriteStore{Store: svc.passwordSvc.store, err: storeErr})

	before := mustCount(t, auditStore)
	_, err := svc.SaveCredential("new.example", "alice", "pw", "")
	assert.ErrorIs(t, err, storeErr)
	assert.Equal(t, before+2, mustCount(t, auditStore))
	_, err = svc.UpdateCredential(octocat.ID, octocat.UpdatedAt, "github.com", "octocat", "changed")
	assert.ErrorIs(t, err, storeErr)
	assert.Equal(t, before+4, mustCount(t, auditStore))

	failed := 0
	entries, err := auditStore.Query(audit.QueryFilter{})
	require.NoError(t, err)
	for _, e := range entries {
		if !e.Success && e.Error == storeErr.Error() {
			failed++
		}
	}
	assert.Equal(t, 2, failed)
}

func TestAutoFillService_UpdateCredential_ReadOnly(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	entry := &staticpw.StaticPassword{Name: "Managed", Username: "alice", Password: "old", URL: "https://work.example", ReadOnly: true}
	require.NoError(t, svc.passwordSvc.store.Add(entry))

	_, err := svc.HandleAutofillUpdate(entry.ID, entriesOf(t, svc, "alice")[0].UpdatedAt, "work.example", "alice", "new")
	assert.ErrorIs(t, err, ipc.ErrAutofillReadOnly)
	assert.Equal(t, "old", entriesOf(t, svc, "alice")[0].Password)
}

// TestAutoFillService_UpdateCredential_KeepsEditMadeMeanwhile edits the notes
// of the entry in the app after UpdateCredential has read it and before it
// writes it back: both the new password and the new notes must be stored.
func TestAutoFillService_UpdateCredential_KeepsEditMadeMeanwhile(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	offered := entriesOf(t, svc, "octocat")[0]
	id := offered.ID
	loadedByEdit := make(chan struct{})
	editNotes := func() error {
		loaded, err := svc.passwordSvc.GetPassword(id)
		close(loadedByEdit)
		for {
			if err != nil {
				return err
			}
			err = svc.passwordSvc.UpdatePassword(UpdatePasswordParams{
				ID: id, Name: loaded.Name, Username: loaded.Username, Password: loaded.Password,
				URL: loaded.URL, Notes: "edited in the app", FolderPath: loaded.FolderPath,
			}, loaded.UpdatedAt)
			if !errors.Is(err, errStaticPWEntryEdited) {
				return err
			}
			loaded, err = svc.passwordSvc.GetPassword(id)
		}
	}
	done := make(chan error, 1)
	svc.passwordSvc.SetStore(&changeBeforeUpdateStore{Store: svc.passwordSvc.store, change: func() {
		// The update has read the entry and is about to write it. Nothing else
		// uses the lock yet, so it is free only when the update does not hold it.
		unprotected := svc.passwordSvc.changeMu.TryLock()
		if unprotected {
			svc.passwordSvc.changeMu.Unlock()
		}
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			done <- editNotes()
		}()
		// The edit has read the entry as it was before the write. Without the
		// lock it also finishes first, and the write then loses it.
		<-loadedByEdit
		if unprotected {
			<-finished
		}
	}})

	_, err := svc.UpdateCredential(id, offered.UpdatedAt, "github.com", "octocat", "new")
	require.NoError(t, err)
	require.NoError(t, <-done)

	got, err := svc.passwordSvc.store.Get(id)
	require.NoError(t, err)
	assert.Equal(t, "new", got.Password)
	assert.Equal(t, "edited in the app", got.Notes)
}

// TestAutoFillService_UpdateCredential_ChangedSinceOffer checks that an update
// does not replace a password that was changed after the update was offered.
func TestAutoFillService_UpdateCredential_ChangedSinceOffer(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	offer, err := svc.SaveCredential("github.com", "octocat", "submitted", "")
	require.NoError(t, err)
	require.NotEmpty(t, offer.ExistingVersion)

	loaded, err := svc.passwordSvc.GetPassword(offer.ExistingID)
	require.NoError(t, err)
	require.NoError(t, svc.passwordSvc.UpdatePassword(UpdatePasswordParams{
		ID: loaded.ID, Name: loaded.Name, Username: loaded.Username, Password: "newer",
		URL: loaded.URL, FolderPath: loaded.FolderPath,
	}, loaded.UpdatedAt))
	before := entriesOf(t, svc, "octocat")

	_, err = svc.HandleAutofillUpdate(offer.ExistingID, offer.ExistingVersion, "github.com", "octocat", "submitted")
	assert.ErrorIs(t, err, ErrAutoFillChanged)
	assert.ErrorIs(t, err, ipc.ErrAutofillChanged)
	_, err = svc.HandleAutofillUpdate(offer.ExistingID, "not a version", "github.com", "octocat", "submitted")
	assert.ErrorIs(t, err, ErrAutoFillChanged)
	_, err = svc.HandleAutofillUpdate(offer.ExistingID, "", "github.com", "octocat", "submitted")
	assert.ErrorIs(t, err, ErrAutoFillVersionRequired)
	assert.Equal(t, before, entriesOf(t, svc, "octocat"))
	assert.Equal(t, "newer", before[0].Password)

	offer, err = svc.SaveCredential("github.com", "octocat", "submitted", "")
	require.NoError(t, err)
	result, err := svc.HandleAutofillUpdate(offer.ExistingID, offer.ExistingVersion, "github.com", "octocat", "submitted")
	require.NoError(t, err)
	assert.True(t, result.Updated)
	assert.Equal(t, "submitted", entriesOf(t, svc, "octocat")[0].Password)
}

// answeringPresenceHandler answers every user presence request with err.
type answeringPresenceHandler struct{ err error }

func (h answeringPresenceHandler) RequestUserPresence(
	context.Context, *authenticator.UserPresenceRequest,
) (*authenticator.UserPresenceResult, error) {
	return &authenticator.UserPresenceResult{Approved: h.err == nil}, h.err
}

func (h answeringPresenceHandler) RequestUserVerification(
	context.Context, *authenticator.UserVerificationRequest,
) (*authenticator.UserVerificationResult, error) {
	return &authenticator.UserVerificationResult{}, h.err
}

// TestAutoFillService_HandleAutofillGet_RefusalReason checks that a refused
// fill carries the ipc error whose text the browser extension shows.
func TestAutoFillService_HandleAutofillGet_RefusalReason(t *testing.T) {
	challenge := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, tt := range map[string]struct{ answer, want error }{
		"denied":    {authenticator.ErrUserPresenceDenied, ipc.ErrAutofillDenied},
		"timed out": {authenticator.ErrUserPresenceTimeout, ipc.ErrAutofillTimedOut},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)
			auth := createTestAuthenticatorForAutofill(t)
			svc.SetAuthenticator(auth)
			require.NoError(t, svc.SetRequireAuthentication(true))
			id := entriesOf(t, svc, "octocat")[0].ID
			_, err := svc.HandleAutofillGet(id, challenge)
			require.NoError(t, err)

			auth.SetUserPresenceHandler(answeringPresenceHandler{err: tt.answer})
			_, err = svc.HandleAutofillGet(id, challenge)
			assert.ErrorIs(t, err, tt.want)
			assert.ErrorIs(t, err, ErrAutoFillAuthFailed)
		})
	}

	t.Run("rate limited", func(t *testing.T) {
		svc, _ := newTestAutoFillService(t)
		id := entriesOf(t, svc, "octocat")[0].ID
		svc.rateLimiter = xkms.NewAutoFillRateLimiter(1)
		_, err := svc.HandleAutofillGet(id, "")
		require.NoError(t, err)
		_, err = svc.HandleAutofillGet(id, "")
		assert.ErrorIs(t, err, ipc.ErrAutofillRateLimited)
	})
}

// ---------------------------------------------------------------------------
// IgnoreDomain tests
// ---------------------------------------------------------------------------

func TestAutoFillService_IgnoreDomain_Success(t *testing.T) {
	svc, auditStore := newTestAutoFillService(t)

	countBefore := mustCount(t, auditStore)
	result, err := svc.IgnoreDomain("ignore-me.com")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Saved)

	// Verify the domain is now ignored.
	assert.True(t, svc.IsIgnoredDomain("ignore-me.com"))
	assert.Greater(t, mustCount(t, auditStore), countBefore)
}

func TestAutoFillService_IgnoreDomain_CaseInsensitive(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.IgnoreDomain("Example.COM")
	require.NoError(t, err)

	// Should match regardless of case.
	assert.True(t, svc.IsIgnoredDomain("example.com"))
	assert.True(t, svc.IsIgnoredDomain("EXAMPLE.COM"))
}

func TestAutoFillService_IgnoreDomain_EmptyDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.IgnoreDomain("")
	assert.Error(t, err)
}

func TestAutoFillService_IgnoreDomain_Disabled(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	require.NoError(t, svc.SetEnabled(false))

	_, err := svc.IgnoreDomain("example.com")
	assert.ErrorIs(t, err, ErrAutoFillDisabled)
}

func TestAutoFillService_IsIgnoredDomain_NotIgnored(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	assert.False(t, svc.IsIgnoredDomain("not-ignored.com"))
}

// ---------------------------------------------------------------------------
// IPC Handler delegation tests for save/ignore
// ---------------------------------------------------------------------------

func TestAutoFillService_HandleAutofillSave(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillSave("newdomain.com", "testuser", "testpass", "Test")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Saved)
}

func TestAutoFillService_HandleAutofillSave_InvalidInput(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.HandleAutofillSave("", "user", "pass", "title")
	assert.ErrorIs(t, err, ErrAutoFillSaveInvalidInput)
}

func TestAutoFillService_HandleAutofillIgnoreDomain(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillIgnoreDomain("skip.com")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Saved)
	assert.True(t, svc.IsIgnoredDomain("skip.com"))
}

func TestAutoFillService_HandleAutofillIgnoreDomain_Empty(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	_, err := svc.HandleAutofillIgnoreDomain("")
	assert.Error(t, err)
}

// TestAutoFillService_SearchCredentials_RecordsOpAutofillRequested verifies
// that every search — whether or not it is ultimately allowed — records
// audit.OpAutofillRequested, since it is logged unconditionally before
// checkPreconditions runs.
func TestAutoFillService_SearchCredentials_RecordsOpAutofillRequested(t *testing.T) {
	svc, store := newTestAutoFillService(t)

	_, err := svc.SearchCredentials("github.com")
	require.NoError(t, err)

	entries := mustQuery(t, store, audit.QueryFilter{Operation: audit.OpAutofillRequested})
	require.Len(t, entries, 1)
	assert.Equal(t, "github.com", entries[0].Details["domain"])
}

// TestAutoFillService_SearchCredentials_AppLocked_RecordsOpAutofillDenied
// verifies that a precondition failure records audit.OpAutofillDenied (not
// the per-feature OperationType) so every denial reason is queryable under
// one category.
func TestAutoFillService_SearchCredentials_AppLocked_RecordsOpAutofillDenied(t *testing.T) {
	svc, store := newTestAutoFillService(t)
	svc.appLockSvc.LockForStartup()

	_, err := svc.SearchCredentials("github.com")
	require.ErrorIs(t, err, ErrAutoFillAppLocked)

	entries := mustQuery(t, store, audit.QueryFilter{Operation: audit.OpAutofillDenied})
	require.Len(t, entries, 1)
	assert.Equal(t, true, entries[0].Details["denied"])
	assert.Equal(t, string(opAutoFillSearch), entries[0].Details["requested_op"])
}

// TestAutoFillService_SearchCredentials_AuditWriteFailureFailsRequest
// verifies the issue #688 policy: OpAutofillDenied is SeveritySecurity, so
// a failed audit write fails the request rather than silently let a denied
// autofill attempt go unaudited.
func TestAutoFillService_SearchCredentials_AuditWriteFailureFailsRequest(t *testing.T) {
	svc, _ := newTestAutoFillService(t)
	svc.appLockSvc.LockForStartup()
	svc.auditStore = &failingAutofillAuditLogger{err: errors.New("audit backend unavailable")}

	_, err := svc.SearchCredentials("github.com")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrAutoFillAppLocked, "the audit failure, not the original denial, must be reported")
}

// failingAutofillAuditLogger fails every write; used to exercise the
// issue #688 fail-closed path for SeveritySecurity autofill events.
type failingAutofillAuditLogger struct{ err error }

func (f *failingAutofillAuditLogger) Log(audit.Entry) error { return f.err }
func (f *failingAutofillAuditLogger) LogKeyOperation(audit.OperationType, string, string, bool, error, int64) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogCryptoOperation(audit.OperationType, string, string, string, string, bool, error, int64) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogConnectionEvent(audit.OperationType, string, string, map[string]any) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogServiceEvent(audit.OperationType, map[string]any) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogPINOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogTPMOperation(audit.OperationType, bool, error, map[string]any) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogPasswordStoreOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return f.err
}
func (f *failingAutofillAuditLogger) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return f.err
}

var _ audit.Logger = (*failingAutofillAuditLogger)(nil)

// ---------------------------------------------------------------------------
// UserCanConfigureExtension policy gate (#668).
// ---------------------------------------------------------------------------

func TestAutoFillService_SetEnabled_PolicyGate(t *testing.T) {
	tests := []struct {
		name    string
		policy  *EnterpriseExtensionPolicy
		wantErr bool
	}{
		{"no enterprise policy (personal mode) allows", nil, false},
		{"UserCanConfigure false denies", &EnterpriseExtensionPolicy{Enabled: true, UserCanConfigure: false}, true},
		{"UserCanConfigure true allows", &EnterpriseExtensionPolicy{Enabled: true, UserCanConfigure: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditStore, err := audit.NewQRDBStore(xkms.NewQRDBAuditRingBuffer(100))
			require.NoError(t, err)
			svc := NewAutoFillService(nil, nil, nil, auditStore, nil)
			svc.SetEnterprisePolicy(tt.policy)

			countBefore := mustCount(t, auditStore)
			err = svc.SetEnabled(true)

			if tt.wantErr {
				require.Error(t, err)
				var denied *PolicyDeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "user_can_configure_extension", denied.Field)
				assert.Greater(t, mustCount(t, auditStore), countBefore, "denial must be audited")
			} else {
				require.NoError(t, err)
				assert.True(t, svc.IsEnabled())
			}
		})
	}
}

// TestAutoFillService_IsEnabled_FollowsEnterprisePolicy covers the startup
// order: the user toggle is applied before the verified policy arrives, and a
// policy that disables the extension must win over it.
func TestAutoFillService_IsEnabled_FollowsEnterprisePolicy(t *testing.T) {
	auditStore, err := audit.NewQRDBStore(xkms.NewQRDBAuditRingBuffer(100))
	require.NoError(t, err)
	svc := NewAutoFillService(nil, nil, nil, auditStore, nil)
	require.NoError(t, svc.SetEnabled(true))

	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: false, UserCanConfigure: true})
	assert.False(t, svc.IsEnabled())
	assert.False(t, svc.GetStatus().ExtensionEnabled)

	svc.SetEnterprisePolicy(&EnterpriseExtensionPolicy{Enabled: true, UserCanConfigure: true})
	assert.True(t, svc.IsEnabled(), "the user toggle applies again once the policy allows it")
}

// TestAutoFillService_HandleAutofillFocus pins the current contract: an
// empty, non-error result. It exists so a change to this placeholder (the
// browser extension does not yet drive a focus event through it) shows up
// as a deliberate behavior change here rather than a silent drift the
// extension side discovers on its own.
func TestAutoFillService_HandleAutofillFocus(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	result, err := svc.HandleAutofillFocus()

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, &ipc.AutofillResult{}, result)
}
