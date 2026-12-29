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
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/qrscan"
)

// OATH service errors.
var (
	ErrOATHStoreNotSet     = errors.New("oath_service: store not configured")
	ErrOATHInvalidURI      = errors.New("oath_service: invalid otpauth URI")
	ErrOATHInvalidID       = errors.New("oath_service: invalid account ID")
	ErrOATHAccountNotFound = errors.New("oath_service: account not found")
	ErrOATHGenerateFailed  = errors.New("oath_service: code generation failed")
	ErrOATHQRNotFound      = errors.New("oath_service: no QR code found on screen")
	ErrOATHQRInvalidURI    = errors.New("oath_service: QR code does not contain a valid otpauth:// URI")
	ErrOATHQRScanFailed    = errors.New("oath_service: QR scan failed")
	ErrOATHMissingSecret   = errors.New("oath_service: secret key required")
)

// OATHAccount represents an OATH credential as exposed to the frontend.
type OATHAccount struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Issuer      string    `json:"issuer"`
	AccountName string    `json:"account_name"`
	Type        string    `json:"type"`
	Algorithm   string    `json:"algorithm"`
	Digits      int       `json:"digits"`
	Period      int       `json:"period"`
	Counter     uint64    `json:"counter"`
	CreatedAt   time.Time `json:"created_at"`
	BackendID   string    `json:"backend_id"`
}

// TOTPCode holds a generated TOTP code and its remaining validity.
type TOTPCode struct {
	Code      string `json:"code"`
	TimeLeft  int    `json:"time_left"`
	Period    int    `json:"period"`
	AccountID string `json:"account_id"`
}

// HOTPCode holds a generated HOTP code and the new counter value.
type HOTPCode struct {
	Code      string `json:"code"`
	Counter   uint64 `json:"counter"`
	AccountID string `json:"account_id"`
}

// QRScanResult contains the result of scanning for a QR code on screen.
type QRScanResult struct {
	URI          string `json:"uri"`
	DisplayIndex int    `json:"display_index"`
}

// OATHService exposes TOTP/HOTP operations to the frontend.
type OATHService struct {
	ctx      context.Context
	store    oath.Store
	auditLog atomic.Pointer[audit.Logger]

	// hotpMu makes reading a counter and saving the raised one a single step,
	// so two calls never give out the code of the same counter.
	hotpMu sync.Mutex
}

// NewOATHService creates a new OATHService. If store is nil, the service
// will return ErrOATHStoreNotSet for operations that require persistence.
func NewOATHService(store oath.Store) *OATHService {
	return &OATHService{
		store: store,
	}
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *OATHService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetStore replaces the OATH store. This is used for deferred initialization
// when the data directory is created after construction.
func (s *OATHService) SetStore(store oath.Store) {
	s.store = store
}

// SetAuditLogger sets the audit logger for security event logging.
func (s *OATHService) SetAuditLogger(l audit.Logger) {
	s.auditLog.Store(&l)
}

// logOATHEvent logs an OATH-related audit event. Every OATH operation is
// SeveritySecurity (it creates, deletes, or discloses a shared secret or a
// generated code), so the caller must propagate a non-nil return and fail
// the request rather than proceed unaudited.
func (s *OATHService) logOATHEvent(op audit.OperationType, success bool, err error, details map[string]any) error {
	p := s.auditLog.Load()
	if p == nil {
		return nil
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return (*p).Log(audit.Entry{
		Timestamp: time.Now(),
		Operation: op,
		Success:   success,
		Error:     errStr,
		Details:   details,
	})
}

// ListAccounts returns all OATH credentials in the store.
func (s *OATHService) ListAccounts() ([]OATHAccount, error) {
	if s.store == nil {
		return nil, ErrOATHStoreNotSet
	}
	creds, err := s.store.List()
	if err != nil {
		return nil, err
	}
	accounts := make([]OATHAccount, 0, len(creds))
	for _, c := range creds {
		accounts = append(accounts, credentialToAccount(c))
		c.Destroy()
	}
	return accounts, nil
}

// AddAccount parses an otpauth:// URI and adds the credential to the store.
func (s *OATHService) AddAccount(uri string) (*OATHAccount, error) {
	return s.addURI(uri, "")
}

// addURI parses an otpauth:// URI and adds the credential to the backend that
// backendID names; empty means the default backend.
func (s *OATHService) addURI(uri, backendID string) (*OATHAccount, error) {
	if s.store == nil {
		return nil, ErrOATHStoreNotSet
	}
	if uri == "" {
		return nil, ErrOATHInvalidURI
	}

	cred, err := oath.ParseURI(uri)
	if err != nil {
		return nil, err
	}
	defer cred.Destroy()
	cred.BackendID = backendID

	if err := s.store.Add(cred); err != nil {
		if auditErr := s.logOATHEvent(audit.OpOATHCredentialCreated, false, err, map[string]any{"issuer": cred.Issuer, "account": cred.AccountName}); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	acct := credentialToAccount(cred)
	if auditErr := s.logOATHEvent(audit.OpOATHCredentialCreated, true, nil, map[string]any{"issuer": cred.Issuer, "account": cred.AccountName}); auditErr != nil {
		return nil, auditErr
	}
	return &acct, nil
}

// DeleteAccount removes an OATH credential by ID.
func (s *OATHService) DeleteAccount(id string) error {
	if s.store == nil {
		return ErrOATHStoreNotSet
	}
	if id == "" {
		return ErrOATHInvalidID
	}
	err := s.store.Delete(id)
	if err != nil {
		if auditErr := s.logOATHEvent(audit.OpOATHCredentialDeleted, false, err, map[string]any{"account_id": id}); auditErr != nil {
			return auditErr
		}
		return err
	}
	return s.logOATHEvent(audit.OpOATHCredentialDeleted, true, nil, map[string]any{"account_id": id})
}

// GenerateTOTP generates a TOTP code for the given account.
func (s *OATHService) GenerateTOTP(id string) (*TOTPCode, error) {
	if s.store == nil {
		return nil, ErrOATHStoreNotSet
	}
	if id == "" {
		return nil, ErrOATHInvalidID
	}

	cred, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	defer cred.Destroy()

	if cred.Type != oath.TypeTOTP {
		return nil, ErrOATHGenerateFailed
	}

	gen, err := oath.NewGenerator(cred)
	if err != nil {
		return nil, err
	}

	code, err := gen.Generate()
	if err != nil {
		if auditErr := s.logOATHEvent(audit.OpOATHCodeGenerated, false, err, map[string]any{"account_id": id, "type": "totp"}); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	if auditErr := s.logOATHEvent(audit.OpOATHCodeGenerated, true, nil, map[string]any{"account_id": id, "type": "totp"}); auditErr != nil {
		return nil, auditErr
	}
	return &TOTPCode{
		Code:      code,
		TimeLeft:  gen.TimeRemaining(),
		Period:    cred.Period,
		AccountID: cred.ID,
	}, nil
}

// GenerateHOTP generates an HOTP code for the given account and increments
// the counter in the store.
func (s *OATHService) GenerateHOTP(id string) (*HOTPCode, error) {
	if s.store == nil {
		return nil, ErrOATHStoreNotSet
	}
	if id == "" {
		return nil, ErrOATHInvalidID
	}

	s.hotpMu.Lock()
	defer s.hotpMu.Unlock()

	cred, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	defer cred.Destroy()

	if cred.Type != oath.TypeHOTP {
		return nil, ErrOATHGenerateFailed
	}

	gen, err := oath.NewGenerator(cred)
	if err != nil {
		return nil, err
	}

	code, err := gen.Generate()
	if err != nil {
		if auditErr := s.logOATHEvent(audit.OpOATHCodeGenerated, false, err, map[string]any{"account_id": id, "type": "hotp"}); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	if useErr := s.store.UseCounter(cred); useErr != nil {
		return nil, useErr
	}

	if auditErr := s.logOATHEvent(audit.OpOATHCodeGenerated, true, nil, map[string]any{"account_id": id, "type": "hotp"}); auditErr != nil {
		return nil, auditErr
	}
	return &HOTPCode{
		Code:      code,
		Counter:   cred.Counter,
		AccountID: cred.ID,
	}, nil
}

// ScanQR captures the specified display and scans for an otpauth:// QR code.
// Use displayIndex -1 to scan all displays.
func (s *OATHService) ScanQR(displayIndex int) (*QRScanResult, error) {
	scanner := qrscan.NewScanner()
	results, err := scanner.ScanScreen(displayIndex)
	if err != nil {
		if errors.Is(err, qrscan.ErrNoQRCodeFound) {
			return nil, ErrOATHQRNotFound
		}
		if errors.Is(err, qrscan.ErrInvalidQRContent) {
			return nil, ErrOATHQRInvalidURI
		}
		return nil, &DetailError{Err: ErrOATHQRScanFailed, Detail: fmt.Sprintf(": %s", err.Error())}
	}
	if len(results) == 0 {
		return nil, ErrOATHQRNotFound
	}
	return &QRScanResult{
		URI:          results[0].URI,
		DisplayIndex: results[0].DisplayIndex,
	}, nil
}

// AddAccountManual creates and stores an OATH TOTP credential from manually
// entered parameters. This is the fallback when QR code scanning is unavailable.
// The algorithm is the TOTP default, SHA1. backendID names the backend that
// stores the account; empty means the default backend. The store refuses digits,
// a period or a backend that it does not support.
func (s *OATHService) AddAccountManual(accountName, issuer, secret string, digits, period int, backendID string) (*OATHAccount, error) {
	if s.store == nil {
		return nil, ErrOATHStoreNotSet
	}
	if secret == "" {
		return nil, ErrOATHMissingSecret
	}

	cred, err := oath.NewCredentialFromManualEntry(accountName, issuer, secret)
	if err != nil {
		return nil, err
	}
	defer cred.Destroy()
	cred.Digits = digits
	cred.Period = period
	cred.BackendID = backendID

	if err := s.store.Add(cred); err != nil {
		if auditErr := s.logOATHEvent(audit.OpOATHCredentialCreated, false, err, map[string]any{"issuer": issuer, "account": accountName}); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	acct := credentialToAccount(cred)
	if auditErr := s.logOATHEvent(audit.OpOATHCredentialCreated, true, nil, map[string]any{"issuer": issuer, "account": accountName}); auditErr != nil {
		return nil, auditErr
	}
	return &acct, nil
}

// AddAccountFromURI validates the URI scheme and adds the credential to the
// default backend.
func (s *OATHService) AddAccountFromURI(uri string) (*OATHAccount, error) {
	return s.AddScannedAccount(uri, "")
}

// AddScannedAccount validates the scheme of a URI from a QR code and adds the
// credential to the backend that backendID names; empty means the default
// backend.
func (s *OATHService) AddScannedAccount(uri, backendID string) (*OATHAccount, error) {
	if uri == "" {
		return nil, ErrOATHInvalidURI
	}
	if !strings.HasPrefix(strings.ToLower(uri), "otpauth://") {
		return nil, ErrOATHQRInvalidURI
	}
	return s.addURI(uri, backendID)
}

// credentialToAccount maps an oath.Credential to the frontend OATHAccount type.
func credentialToAccount(c *oath.Credential) OATHAccount {
	return OATHAccount{
		ID:          c.ID,
		Name:        c.Name,
		Issuer:      c.Issuer,
		AccountName: c.AccountName,
		Type:        c.Type,
		Algorithm:   c.Algorithm,
		Digits:      c.Digits,
		Period:      c.Period,
		Counter:     c.Counter,
		CreatedAt:   c.CreatedAt,
		BackendID:   c.BackendID,
	}
}
