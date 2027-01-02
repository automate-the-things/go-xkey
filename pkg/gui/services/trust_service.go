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
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"

	wailsruntime "github.com/automate-the-things/go-xkey/pkg/gui/wailsrt"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// TagBrowserExport is the tag used to mark certificates for browser trust
// bundle export.
const TagBrowserExport = "browser-export"

// browserBundleManifestFile is the sidecar manifest written alongside the
// PEM bundle to enable fast staleness detection.
const browserBundleManifestFile = "trust-bundle.manifest.json"

// osLabelFingerprintLen is the number of characters of a fingerprint in the
// label of a certificate in the OS trust store.
const osLabelFingerprintLen = 16

// bundleManifest records the fingerprints of certificates included in the
// most recent browser trust bundle export, along with the generation time.
type bundleManifest struct {
	Fingerprints []string  `json:"fingerprints"`
	GeneratedAt  time.Time `json:"generated_at"`
	CertCount    int       `json:"cert_count"`
}

// TrustService errors.
var (
	// ErrNilTrustStore indicates the trust store has not been initialized.
	ErrNilTrustStore = errors.New("trust: store not initialized")

	// ErrCertPurposeChanged indicates the purpose of a certificate is no
	// longer the one the caller was shown.
	ErrCertPurposeChanged = errors.New("trust: certificate purpose has changed")

	// ErrCertPurposeNotApplied indicates that a recorded purpose change is not
	// what the store holds.
	ErrCertPurposeNotApplied = errors.New("trust: certificate purpose was not changed")

	// ErrCertPurposeOutcomeUnknown indicates a recorded purpose change of a
	// certificate whose purpose was changed again since.
	ErrCertPurposeOutcomeUnknown = errors.New("trust: outcome of the certificate purpose change is not known")

	// ErrFingerprintTooShort indicates a fingerprint with fewer characters
	// than the label of a certificate in the OS trust store takes from it.
	ErrFingerprintTooShort = errors.New("trust: certificate fingerprint is too short")

	// ErrNoAuditLog indicates a change that has to be recorded, without an
	// audit log to record it in.
	ErrNoAuditLog = errors.New("trust: no audit log is set")

	// ErrImportCancelled indicates the user cancelled the import file dialog.
	ErrImportCancelled = errors.New("trust: import cancelled by user")

	// ErrTrustStrapUnsupportedMethod indicates the requested truststrap
	// bootstrap method is not recognized.
	ErrTrustStrapUnsupportedMethod = errors.New("trust: unsupported truststrap method")

	// ErrTrustStrapEmptyServer indicates the truststrap request was missing
	// the required server URL or address.
	ErrTrustStrapEmptyServer = errors.New("trust: truststrap server required")

	// ErrTrustStrapFetch indicates the truststrap bootstrapper failed to
	// retrieve a CA bundle from the remote server.
	ErrTrustStrapFetch = errors.New("trust: truststrap fetch failed")

	// ErrTrustStrapEmptyBundle indicates the bootstrapper returned a
	// successful response but the bundle was empty.
	ErrTrustStrapEmptyBundle = errors.New("trust: truststrap returned empty bundle")

	// ErrInvalidCertPurpose indicates the requested certificate purpose is
	// not one the trust store recognizes.
	ErrInvalidCertPurpose = errors.New("trust: invalid certificate purpose")
)

// TrustCertInfo is a JSON-friendly certificate representation for the frontend.
type TrustCertInfo struct {
	Fingerprint     string   `json:"fingerprint"`
	Subject         string   `json:"subject"`
	Issuer          string   `json:"issuer"`
	Algorithm       string   `json:"algorithm"`
	NotBefore       string   `json:"not_before"`
	NotAfter        string   `json:"not_after"`
	IsCA            bool     `json:"is_ca"`
	IsExpired       bool     `json:"is_expired"`
	Purpose         string   `json:"purpose"`
	Source          string   `json:"source"`
	Tags            []string `json:"tags"`
	SystemInstalled bool     `json:"system_installed"`
}

// BrowserBundleStatus describes the current state of the cached browser
// trust bundle on disk.
type BrowserBundleStatus struct {
	Exists        bool   `json:"exists"`
	Stale         bool   `json:"stale"`
	CertCount     int    `json:"cert_count"`
	LastGenerated string `json:"last_generated"`
	BundlePath    string `json:"bundle_path"`
}

// TrustService provides trust store operations for the GUI frontend.
type TrustService struct {
	ctx      context.Context
	log      *slog.Logger
	store    truststore.TrustStore
	elevator Elevator
	onMutate func() // called after trust store mutations (add/remove/import)

	auditLog atomic.Pointer[audit.Logger]

	// viewMu is held while update changes the store and while a reader takes
	// the purpose and the tags of the certificates. It is taken after the lock
	// of the store, so a reader never waits for a writer in another process.
	viewMu sync.Mutex

	// policy is the enterprise policy section whose UserCanManageTrustStore
	// field gates every mutating operation below. nil in personal mode.
	// See SetPolicy.
	policy atomic.Pointer[config.PolicySection]
}

// NewTrustService creates a new TrustService.
func NewTrustService(store truststore.TrustStore) *TrustService {
	return &TrustService{
		log:   slog.Default().With("component", "trust_service"),
		store: shareTrustStore(store),
	}
}

// SetContext stores the Wails application context needed for native
// file dialogs and other runtime operations.
func (s *TrustService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetStore replaces the trust store. This is used for deferred initialization
// when the data directory is created after construction. A purpose change that
// an earlier run left pending in the audit log is closed here; when that fails,
// the next change tries again and is refused until it succeeds.
func (s *TrustService) SetStore(store truststore.TrustStore) {
	s.store = shareTrustStore(store)
	if err := s.closeInterruptedPurposeChanges(); err != nil {
		s.log.Warn("pending purpose changes stay open in the audit log", "error", err)
	}
}

// SetAuditLogger sets the audit logger for security event logging.
func (s *TrustService) SetAuditLogger(l audit.Logger) {
	if l == nil {
		s.auditLog.Store(nil)
		return
	}
	s.auditLog.Store(&l)
}

// SetPolicy installs the enterprise policy section that gates every trust
// store mutation. The GUI calls this with config.DefaultPolicy() before SO
// login and the verified section afterward; see startupEnterprisePolicy and
// applyVerifiedEnterprisePolicy in pkg/gui/enterprise_policy.go.
func (s *TrustService) SetPolicy(pol *config.PolicySection) {
	s.policy.Store(pol)
}

// requireManageTrustStore returns a *PolicyDeniedError, and logs it, if
// enterprise policy's UserCanManageTrustStore is false. Every mutating
// TrustService method calls this first so the refusal and its audit event
// take the same shape everywhere in this file.
func (s *TrustService) requireManageTrustStore(operation string) error {
	pol := s.policy.Load()
	if pol == nil || pol.UserCanManageTrustStore {
		return nil
	}
	err := &PolicyDeniedError{Field: "user_can_manage_trust_store"}
	if p := s.auditLog.Load(); p != nil {
		if auditErr := (*p).Log(audit.Entry{
			Timestamp: time.Now(),
			Operation: audit.OpPolicyDenied,
			Success:   false,
			Error:     err.Error(),
			Details:   map[string]any{"operation": operation},
		}); auditErr != nil {
			return errors.Join(err, auditErr)
		}
	}
	return err
}

// SetOnMutate registers a callback that is invoked after trust store
// mutations (add, remove, import). Used by SecureBrowserService to
// trigger automatic browser certificate rebuilds.
func (s *TrustService) SetOnMutate(fn func()) {
	s.onMutate = fn
}

// notifyMutate calls the onMutate callback if registered.
func (s *TrustService) notifyMutate() {
	if s.onMutate != nil {
		s.onMutate()
	}
}

// SetElevator configures the privilege elevator used for operations
// that require root when the process is not running as root.
func (s *TrustService) SetElevator(e Elevator) {
	s.elevator = e
}

// ListCertificates returns all trusted certificates as JSON-friendly structs.
//
// The store is reloaded first. Its cache is populated once at construction, so
// without this the GUI would never see a certificate the CLI added — or one it
// removed — until the application restarted, and a freshly imported CA is
// exactly what a user adds and then expects to work.
//
// A failed reload is returned rather than swallowed. Serving the cache anyway
// would answer with a list that may no longer be true while looking exactly
// like one that is.
func (s *TrustService) ListCertificates() ([]TrustCertInfo, error) {
	if s.store == nil {
		return nil, nil
	}
	if err := s.store.Reload(); err != nil {
		return nil, err
	}
	certs, err := s.store.Certificates()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	infos := make([]TrustCertInfo, 0, len(certs))
	for _, cert := range certs {
		info := TrustCertInfo{
			Fingerprint: truststore.Fingerprint(cert),
			Subject:     cert.Subject.String(),
			Issuer:      cert.Issuer.String(),
			Algorithm:   cert.PublicKeyAlgorithm.String(),
			NotBefore:   cert.NotBefore.Format(time.RFC3339),
			NotAfter:    cert.NotAfter.Format(time.RFC3339),
			IsCA:        cert.IsCA,
			IsExpired:   now.After(cert.NotAfter),
		}

		meta, metaErr := s.store.Metadata(truststore.Fingerprint(cert))
		if metaErr == nil {
			info.Purpose = string(meta.Purpose)
			info.Source = meta.Source
			info.Tags = meta.Tags
			info.SystemInstalled = meta.SystemInstalled
		}

		infos = append(infos, info)
	}
	return infos, nil
}

// ListCertificatesByPurpose returns certificates matching the given purpose
// as JSON-friendly structs.
func (s *TrustService) ListCertificatesByPurpose(purpose string) ([]TrustCertInfo, error) {
	if s.store == nil {
		return nil, nil
	}
	// Reloaded for the same reason as ListCertificates: the cache is populated
	// once at construction and would otherwise never see another process's
	// changes.
	if err := s.store.Reload(); err != nil {
		return nil, err
	}

	certs, err := s.store.CertificatesByPurpose(truststore.CertPurpose(purpose))
	if err != nil {
		return nil, err
	}

	now := time.Now()
	infos := make([]TrustCertInfo, 0, len(certs))
	for _, cert := range certs {
		info := TrustCertInfo{
			Fingerprint: truststore.Fingerprint(cert),
			Subject:     cert.Subject.String(),
			Issuer:      cert.Issuer.String(),
			Algorithm:   cert.PublicKeyAlgorithm.String(),
			NotBefore:   cert.NotBefore.Format(time.RFC3339),
			NotAfter:    cert.NotAfter.Format(time.RFC3339),
			IsCA:        cert.IsCA,
			IsExpired:   now.After(cert.NotAfter),
		}

		meta, metaErr := s.store.Metadata(truststore.Fingerprint(cert))
		if metaErr == nil {
			info.Purpose = string(meta.Purpose)
			info.Source = meta.Source
			info.Tags = meta.Tags
			info.SystemInstalled = meta.SystemInstalled
		}

		infos = append(infos, info)
	}
	return infos, nil
}

// AddCertificatesPEM adds certificates from PEM data and returns the count added.
func (s *TrustService) AddCertificatesPEM(pemData string) (int, error) {
	if err := s.requireManageTrustStore("add_certificates_pem"); err != nil {
		return 0, err
	}
	if s.store == nil {
		return 0, nil
	}
	var n int
	err := s.update(func(store truststore.TrustStore) (addErr error) {
		n, addErr = store.AddPEM([]byte(pemData))
		return addErr
	})
	if err == nil && n > 0 {
		s.notifyMutate()
	}
	return n, err
}

// RemoveCertificate removes a certificate by fingerprint.
func (s *TrustService) RemoveCertificate(fingerprint string) error {
	if err := s.requireManageTrustStore("remove_certificate"); err != nil {
		return err
	}
	if s.store == nil {
		return nil
	}
	err := s.update(func(store truststore.TrustStore) error { return store.RemoveCertificate(fingerprint) })
	if err == nil {
		s.notifyMutate()
	}
	return err
}

// CertificateCount returns the number of trusted certificates.
//
// Reloaded like the list calls — a count taken from a stale cache disagrees
// with the list the user is looking at.
func (s *TrustService) CertificateCount() (int, error) {
	if s.store == nil {
		return 0, nil
	}
	if err := s.store.Reload(); err != nil {
		return 0, err
	}
	return s.store.Count()
}

// GetCertificatePEM returns a PEM-encoded string of the certificate
// matching the given fingerprint.
func (s *TrustService) GetCertificatePEM(fingerprint string) (string, error) {
	if s.store == nil {
		return "", ErrNilTrustStore
	}

	cert, err := s.findCertByFingerprint(fingerprint)
	if err != nil {
		return "", err
	}

	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}
	return string(pem.EncodeToMemory(block)), nil
}

// ImportCertificateFile opens a native file dialog for the user to select
// a certificate file (PEM or DER), reads it, and adds it to the trust store.
// Returns the number of certificates added. Returns 0, nil if the user
// cancels the dialog.
func (s *TrustService) ImportCertificateFile() (int, error) {
	if err := s.requireManageTrustStore("import_certificate_file"); err != nil {
		return 0, err
	}
	if s.store == nil {
		s.log.Warn("ImportCertificateFile: trust store not initialized")
		return 0, ErrNilTrustStore
	}
	if s.ctx == nil {
		s.log.Error("ImportCertificateFile: Wails context not set; cannot open file dialog")
		return 0, &MessageError{Msg: "trust: Wails context not initialized"}
	}

	s.log.Debug("ImportCertificateFile: opening native file dialog")
	filePath, err := wailsruntime.OpenFileDialog(s.ctx, wailsruntime.OpenDialogOptions{
		Title: "Import Certificate",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "Certificates", Pattern: "*.pem;*.crt;*.cer;*.der"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
	if err != nil {
		s.log.Error("ImportCertificateFile: OpenFileDialog failed", "error", err)
		return 0, &WrappedError{Msg: "open file dialog", Err: err}
	}

	// User cancelled the dialog.
	if filePath == "" {
		s.log.Debug("ImportCertificateFile: user cancelled the dialog")
		return 0, nil
	}
	return s.importCertificatePath(filePath)
}

// importCertificatePath adds the certificates in the file at filePath to the
// trust store and returns how many were added. A file holding a PEM
// "CERTIFICATE" block is parsed as PEM (every block is added); anything else
// is parsed as a single DER certificate.
func (s *TrustService) importCertificatePath(filePath string) (int, error) {
	s.log.Debug("ImportCertificateFile: reading selected file", "path", filePath)
	data, err := os.ReadFile(filePath) // #nosec G304 -- user-selected file via native dialog
	if err != nil {
		s.log.Error("ImportCertificateFile: file read failed", "path", filePath, "error", err)
		return 0, &WrappedError{Msg: fmt.Sprintf("read %s", filePath), Err: err}
	}

	// Detect PEM vs DER by checking for the PEM header.
	if strings.Contains(string(data), "BEGIN CERTIFICATE") {
		var n int
		addErr := s.update(func(store truststore.TrustStore) (err error) {
			n, err = store.AddPEM(data)
			return err
		})
		if addErr != nil {
			s.log.Error("ImportCertificateFile: AddPEM failed", "path", filePath, "error", addErr)
			return 0, &WrappedError{Msg: fmt.Sprintf("parse PEM from %s", filePath), Err: addErr}
		}
		if n > 0 {
			s.notifyMutate()
		}
		return n, nil
	}

	// Treat as DER-encoded certificate.
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		s.log.Error("ImportCertificateFile: DER parse failed", "path", filePath, "error", err)
		return 0, &WrappedError{Msg: fmt.Sprintf("parse DER from %s", filePath), Err: err}
	}

	if err := s.update(func(store truststore.TrustStore) error { return store.AddCertificate(cert) }); err != nil {
		s.log.Error("ImportCertificateFile: AddCertificate failed", "path", filePath, "error", err)
		return 0, &WrappedError{Msg: fmt.Sprintf("add certificate from %s", filePath), Err: err}
	}
	s.notifyMutate()
	return 1, nil
}

// TrustStrapImportRequest specifies the parameters for importing CA
// certificates via the go-truststrap bootstrap mechanisms. Only the fields
// relevant to the selected Method are consumed.
type TrustStrapImportRequest struct {
	// Method selects the bootstrap mechanism. One of: "dane", "noise",
	// "spki", or "direct".
	Method string `json:"method"`

	// Server is the server URL or address. For DANE, SPKI, and Direct this
	// must be a full URL (e.g. "https://kms.example.com:8443"). For Noise
	// this is a TCP host:port pair (e.g. "kms.example.com:8445").
	Server string `json:"server"`

	// BundlePath overrides the REST path for the CA bundle endpoint when
	// using DANE, SPKI, or Direct. Defaults to truststrap's built-in path
	// when empty.
	BundlePath string `json:"bundle_path"`

	// DNSServer overrides the system resolver for TLSA lookups. DANE only.
	DNSServer string `json:"dns_server"`

	// DNSOverTLS enables DNS-over-TLS when querying TLSA records. DANE only.
	DNSOverTLS bool `json:"dns_over_tls"`

	// ServerStaticKey is the hex-encoded 32-byte Curve25519 server public
	// key used by the Noise_NK handshake. Noise only.
	ServerStaticKey string `json:"server_static_key"`

	// SPKIPinSHA256 is the hex-encoded SHA-256 SPKI pin used to verify the
	// server certificate. SPKI only.
	SPKIPinSHA256 string `json:"spki_pin_sha256"`
}

// ImportFromTrustStrap fetches a CA bundle via the chosen go-truststrap
// bootstrap mechanism and imports the resulting certificates into the
// trust store. Returns the number of certificates added.
//
// Dispatch goes through xkms/pkg/trust/bootstrap — the single
// canonical trust-bootstrap library in the stack — so this method
// stays in sync with the same modes the xkmsctl CLI and the QuicBaaS
// SDK expose.
func (s *TrustService) ImportFromTrustStrap(req TrustStrapImportRequest) (int, error) {
	if err := s.requireManageTrustStore("import_from_truststrap"); err != nil {
		return 0, err
	}
	if s.store == nil {
		return 0, ErrNilTrustStore
	}
	if strings.TrimSpace(req.Server) == "" {
		return 0, ErrTrustStrapEmptyServer
	}

	cfg, err := s.buildBootstrapConfig(req)
	if err != nil {
		return 0, err
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	bundle, err := xkms.TrustBootstrapFetch(ctx, cfg)
	if err != nil {
		return 0, &SentinelCauseError{Sentinel: ErrTrustStrapFetch, Cause: err}
	}
	if bundle == nil || len(bundle.PEM) == 0 {
		return 0, ErrTrustStrapEmptyBundle
	}

	// File the bundle exactly as "xkey trust bootstrap" and "xkey trust
	// fetch" do: under bootstrap-ca, sourced to the server. Auto-classifying
	// it would let the server choose an attestation purpose (#1312).
	var result truststore.ImportResult
	err = s.update(func(store truststore.TrustStore) (importErr error) {
		result, importErr = store.ImportPEM(bundle.PEM, truststore.BootstrapImportOptions(cfg.ServerURL))
		return importErr
	})
	if err != nil {
		return 0, err
	}
	if result.Added > 0 {
		s.notifyMutate()
	}
	return result.Added, nil
}

// buildBootstrapConfig projects a UI-supplied TrustStrapImportRequest
// onto the canonical bootstrap.Config shape consumed by
// xkms/pkg/trust/bootstrap.Fetch. Bootstrapper-specific validation
// (key length, URL format, etc.) is delegated to the library.
func (s *TrustService) buildBootstrapConfig(req TrustStrapImportRequest) (xkms.TrustBootstrapConfig, error) {
	cfg := xkms.TrustBootstrapConfig{
		ServerURL:  req.Server,
		BundlePath: req.BundlePath,
		Logger:     s.log,
	}
	switch strings.ToLower(strings.TrimSpace(req.Method)) {
	case "dane":
		cfg.Mode = xkms.TrustBootstrapModeDANE
		cfg.DANE = &xkms.TrustBootstrapDANEConfig{
			DNSServer:  req.DNSServer,
			DNSOverTLS: req.DNSOverTLS,
		}
	case "noise":
		// For Noise the UI's Server field is already a host:port
		// pair (per TrustStrapImportRequest doc), so pass it as
		// the explicit Noise address.
		cfg.Mode = xkms.TrustBootstrapModeNoise
		cfg.Noise = &xkms.TrustBootstrapNoiseConfig{
			ServerAddr:      req.Server,
			ServerStaticKey: req.ServerStaticKey,
		}
	case "spki":
		cfg.Mode = xkms.TrustBootstrapModeSPKI
		cfg.SPKI = &xkms.TrustBootstrapSPKIConfig{
			Pin: req.SPKIPinSHA256,
		}
	case "direct":
		cfg.Mode = xkms.TrustBootstrapModeDirect
		cfg.Direct = &xkms.TrustBootstrapDirectConfig{}
	default:
		return xkms.TrustBootstrapConfig{}, &DetailError{Err: ErrTrustStrapUnsupportedMethod, Detail: fmt.Sprintf(": %q", req.Method)}
	}
	return cfg, nil
}

// ExportCertificatePEM returns the PEM-encoded certificate matching the
// given fingerprint. This is equivalent to GetCertificatePEM.
func (s *TrustService) ExportCertificatePEM(fingerprint string) (string, error) {
	return s.GetCertificatePEM(fingerprint)
}

// ExportCertificateDER returns the raw DER-encoded bytes of the certificate
// matching the given fingerprint.
func (s *TrustService) ExportCertificateDER(fingerprint string) ([]byte, error) {
	if s.store == nil {
		return nil, ErrNilTrustStore
	}

	cert, err := s.findCertByFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}

	return cert.Raw, nil
}

// SetBrowserExport toggles whether a certificate is exported to the browser
// trust bundle. When enabled is true the TagBrowserExport tag is added to
// the certificate metadata; when false the tag is removed.
func (s *TrustService) SetBrowserExport(fingerprint string, enabled bool) error {
	if err := s.requireManageTrustStore("set_browser_export"); err != nil {
		return err
	}
	if s.store == nil {
		return ErrNilTrustStore
	}

	return s.update(func(store truststore.TrustStore) error {
		meta, err := store.Metadata(fingerprint)
		if err != nil {
			return err
		}

		// Build new tags list, filtering out any existing browser-export tag.
		tags := make([]string, 0, len(meta.Tags)+1)
		for _, t := range meta.Tags {
			if t != TagBrowserExport {
				tags = append(tags, t)
			}
		}
		if enabled {
			tags = append(tags, TagBrowserExport)
		}

		return store.SetTags(fingerprint, tags)
	})
}

// SetCertificatePurpose changes the purpose a stored certificate is filed
// under, as "xkey trust classify" does. An unknown purpose returns
// ErrInvalidCertPurpose and an unknown fingerprint
// truststore.ErrCertificateNotFound.
//
// expected is the purpose the caller was shown and decided on. When the store
// holds another one, nothing changes and ErrCertPurposeChanged is returned.
//
// The change is recorded as pending before it is made, and then as committed or
// failed. When either record cannot be written the old purpose stays and no
// consumer is told; without an audit log ErrNoAuditLog is returned.
func (s *TrustService) SetCertificatePurpose(fingerprint, expected, purpose string) error {
	if err := s.requireManageTrustStore("set_certificate_purpose"); err != nil {
		return err
	}
	if s.store == nil {
		return ErrNilTrustStore
	}

	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	newPurpose, err := truststore.ParsePurpose(purpose)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrInvalidCertPurpose, Cause: err}
	}

	log := s.auditLogger()
	if log == nil {
		return ErrNoAuditLog
	}

	changed := false
	err = s.update(func(store truststore.TrustStore) (err error) {
		changed, err = changePurpose(store, log, fingerprint, expected, newPurpose)
		return err
	})
	if changed {
		s.notifyMutate()
	}
	return err
}

// The states of a purpose change in the audit log. A pending entry and its
// outcome carry the same change_id. The outcome is unknown when the process
// stopped before it recorded one and the purpose was changed again since.
const (
	purposeChangePending   = "pending"
	purposeChangeCommitted = "committed"
	purposeChangeFailed    = "failed"
	purposeChangeUnknown   = "unknown"
)

// changePurpose makes one recorded purpose change in store, whose lock the
// caller holds. It reports whether the store now holds the new purpose.
func changePurpose(store truststore.TrustStore, log audit.Logger, fingerprint, expected string, purpose truststore.CertPurpose) (bool, error) {
	if err := closePurposeChanges(store, log); err != nil {
		return false, err
	}
	meta, err := store.Metadata(fingerprint)
	if err != nil {
		return false, err
	}
	oldPurpose := meta.Purpose
	if string(oldPurpose) != expected {
		return false, ErrCertPurposeChanged
	}
	change := map[string]any{
		"change_id":   rand.Text(),
		"fingerprint": fingerprint,
		"old_purpose": string(oldPurpose),
		"new_purpose": string(purpose),
	}
	if err := auditPurposeChange(log, change, purposeChangePending, nil); err != nil {
		return false, err
	}
	if err := store.SetPurpose(fingerprint, purpose); err != nil {
		return false, errors.Join(err, auditPurposeChange(log, change, purposeChangeFailed, err))
	}
	if err := auditPurposeChange(log, change, purposeChangeCommitted, nil); err != nil {
		if undoErr := store.SetPurpose(fingerprint, oldPurpose); undoErr != nil {
			return true, errors.Join(err, undoErr)
		}
		return false, err
	}
	return true, nil
}

// auditPurposeChange records that change has reached state.
func auditPurposeChange(log audit.Logger, change map[string]any, state string, cause error) error {
	details := maps.Clone(change)
	details["state"] = state
	entry := audit.Entry{
		Timestamp: time.Now(),
		Operation: audit.OpTrustPurposeChanged,
		Success:   state == purposeChangeCommitted,
		Details:   details,
	}
	if cause != nil {
		entry.Error = cause.Error()
	}
	return log.Log(entry)
}

// openPurposeChanges returns the details of the pending changes in log that
// have no outcome, oldest first. A log that cannot be read back has none.
func openPurposeChanges(log audit.Logger) ([]map[string]any, error) {
	reader, ok := log.(audit.Store)
	if !ok {
		return nil, nil
	}
	entries, err := reader.Query(audit.QueryFilter{Operation: audit.OpTrustPurposeChanged})
	if err != nil {
		return nil, err
	}
	closed := make(map[any]bool)
	for _, entry := range entries {
		if entry.Details["state"] != purposeChangePending {
			closed[entry.Details["change_id"]] = true
		}
	}
	var open []map[string]any
	for _, entry := range entries {
		if entry.Details["state"] == purposeChangePending && !closed[entry.Details["change_id"]] {
			open = append(open, entry.Details)
		}
	}
	return open, nil
}

// closePurposeChanges records the outcome of every change that a stopped
// process left pending, from the purpose store really holds. The caller holds
// the store lock, so no such change is still running.
func closePurposeChanges(store truststore.TrustStore, log audit.Logger) error {
	open, err := openPurposeChanges(log)
	if err != nil {
		return err
	}
	for _, change := range open {
		fingerprint, _ := change["fingerprint"].(string)
		state, cause := purposeChangeCommitted, error(nil)
		meta, err := store.Metadata(fingerprint)
		switch {
		case errors.Is(err, truststore.ErrCertificateNotFound):
			state, cause = purposeChangeFailed, err
		case err != nil:
			return err
		case string(meta.Purpose) == change["new_purpose"]:
		case string(meta.Purpose) == change["old_purpose"]:
			state, cause = purposeChangeFailed, fmt.Errorf("%w: the store holds %q", ErrCertPurposeNotApplied, meta.Purpose)
		default:
			state, cause = purposeChangeUnknown, fmt.Errorf("%w: the store holds %q", ErrCertPurposeOutcomeUnknown, meta.Purpose)
		}
		if err := auditPurposeChange(log, change, state, cause); err != nil {
			return err
		}
	}
	return nil
}

// closeInterruptedPurposeChanges closes what an earlier run left pending. It
// waits for the store lock only when there is something to close.
func (s *TrustService) closeInterruptedPurposeChanges() error {
	log := s.auditLogger()
	if s.store == nil || log == nil {
		return nil
	}
	open, err := openPurposeChanges(log)
	if err != nil || len(open) == 0 {
		return err
	}
	return s.update(func(store truststore.TrustStore) error { return closePurposeChanges(store, log) })
}

// auditLogger returns the audit log, or nil when none is set.
func (s *TrustService) auditLogger() audit.Logger {
	if p := s.auditLog.Load(); p != nil {
		return *p
	}
	return nil
}

// shareTrustStore gives store the locked writes that the CLI uses too. The
// directory of a plain store is looked up here, once, when the store is set: a
// later change of the xkey home does not move the lock away from its files. A
// store that was opened with xkeytrust.Open brings its own directory.
func shareTrustStore(store truststore.TrustStore) truststore.TrustStore {
	if store == nil {
		return nil
	}
	var dir string
	if home, err := xhome.Resolve(); err == nil {
		dir = filepath.Join(home.DataDir(), "trust")
	}
	return xkeytrust.Share(store, dir)
}

// update runs fn on the reloaded store, apart from every other writer. fn
// changes only the store it gets: a write through s.store, or a call of
// bundleCertificates, would wait for ever.
func (s *TrustService) update(fn func(store truststore.TrustStore) error) error {
	return xkeytrust.Share(s.store, "").Update(func(store truststore.TrustStore) error {
		s.viewMu.Lock()
		defer s.viewMu.Unlock()
		return fn(store)
	})
}

// ExportBrowserTrustBundle writes all browser-exported certificates as a PEM
// bundle to the given path. Only a certificate that may anchor a TLS server
// chain qualifies: every bootstrap CA, and any other one that has the
// TagBrowserExport tag. Returns the number of certificates written. If no
// certificates qualify, an existing bundle and its manifest are removed.
func (s *TrustService) ExportBrowserTrustBundle(bundlePath string) (int, error) {
	certs, err := s.bundleCertificates()
	if err != nil {
		return 0, err
	}

	count := len(certs)
	dir := filepath.Dir(bundlePath)
	manifestPath := filepath.Join(dir, browserBundleManifestFile)

	if count == 0 {
		if err := removeIfExists(bundlePath); err != nil {
			return 0, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleExport, Cause: err}
		}
		if err := removeIfExists(manifestPath); err != nil {
			return 0, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleManifestWrite, Cause: err}
		}
		return 0, nil
	}

	var pemData []byte
	for _, cert := range certs {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleExport, Cause: err}
	}

	if err := fsutil.WriteFileAtomic(bundlePath, pemData, 0o600); err != nil {
		return 0, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleExport, Cause: err}
	}

	// Write manifest sidecar for staleness detection. The bundle itself is
	// already written and durable at this point; a manifest failure is
	// reported (not discarded) because it leaves staleness detection
	// checking a stale or absent manifest against the fresh bundle, but it
	// does not undo the export, so the count of exported certificates is
	// still returned alongside the error.
	manifest := bundleManifest{
		Fingerprints: sortedFingerprints(certs),
		GeneratedAt:  time.Now().UTC(),
		CertCount:    count,
	}
	manifestData, marshalErr := json.MarshalIndent(manifest, "", "  ")
	if marshalErr != nil {
		return count, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleManifestWrite, Cause: marshalErr}
	}
	if err := fsutil.WriteFileAtomic(manifestPath, manifestData, 0o600); err != nil {
		return count, &SentinelCauseError{Sentinel: ErrBrowserTrustBundleManifestWrite, Cause: err}
	}

	s.log.Info("exported browser trust bundle",
		"path", bundlePath,
		"certificates", count,
	)

	return count, nil
}

// GetBrowserBundleStatus returns the status of the cached browser trust
// bundle at the given path. It compares the manifest (if it exists) against
// the current set of export-eligible certificates to determine staleness.
func (s *TrustService) GetBrowserBundleStatus(bundlePath string) BrowserBundleStatus {
	status := BrowserBundleStatus{BundlePath: bundlePath}

	// Check if the PEM bundle exists on disk.
	info, err := os.Stat(bundlePath)
	if err != nil {
		return status
	}
	status.Exists = true
	status.LastGenerated = info.ModTime().Format(time.RFC3339)

	// Read the manifest sidecar.
	manifestPath := filepath.Join(filepath.Dir(bundlePath), browserBundleManifestFile)
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		// No manifest means we can't determine staleness; assume stale.
		status.Stale = true
		return status
	}

	var manifest bundleManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		status.Stale = true
		return status
	}
	status.CertCount = manifest.CertCount
	status.LastGenerated = manifest.GeneratedAt.Format(time.RFC3339)

	// Compare manifest fingerprints to current eligible certificates.
	currentFPs := s.eligibleFingerprints()
	if len(currentFPs) != len(manifest.Fingerprints) {
		status.Stale = true
		return status
	}

	manifestSet := make(map[string]struct{}, len(manifest.Fingerprints))
	for _, fp := range manifest.Fingerprints {
		manifestSet[fp] = struct{}{}
	}
	for _, fp := range currentFPs {
		if _, ok := manifestSet[fp]; !ok {
			status.Stale = true
			return status
		}
	}

	return status
}

// SeedEmbeddedRoots adds embedded root certificates to the trust store for
// the given purpose. Returns the number of new certificates added. The
// operation is idempotent; certificates already in the store are skipped.
func (s *TrustService) SeedEmbeddedRoots(purpose string) (int, error) {
	if err := s.requireManageTrustStore("seed_embedded_roots"); err != nil {
		return 0, err
	}
	if s.store == nil {
		return 0, nil
	}

	roots := truststore.LoadEmbeddedRoots(truststore.CertPurpose(purpose))
	if len(roots) == 0 {
		return 0, nil
	}

	added := 0
	err := s.update(func(store truststore.TrustStore) error {
		for _, root := range roots {
			err := store.AddCertificateWithOptions(root, &truststore.AddCertificateOptions{
				Purpose: truststore.CertPurpose(purpose),
				Source:  "embedded",
			})
			if errors.Is(err, truststore.ErrCertificateExists) {
				continue
			}
			if err != nil {
				return err
			}
			added++
		}
		return nil
	})
	if added > 0 {
		s.notifyMutate()
	}
	return added, err
}

// InstallToSystem installs a certificate to the OS trust store using
// privilege elevation via sudo. The password is used to authenticate the
// sudo session and is zeroed from memory after use.
func (s *TrustService) InstallToSystem(fingerprint string, password string) error {
	if err := s.requireManageTrustStore("install_to_system"); err != nil {
		return err
	}
	if s.store == nil {
		return ErrNilTrustStore
	}

	s.log.Debug("InstallToSystem started", "fingerprint", fingerprint)

	// Verify the certificate exists in our store before requesting
	// privilege elevation. Fail fast with a clear error.
	if _, err := s.findCertByFingerprint(fingerprint); err != nil {
		return err
	}

	// Use sudo to invoke the CLI trust install command which is
	// self-contained: it opens the trust store, finds the cert by
	// fingerprint, writes it to the OS cert dir, and runs the
	// update command.
	pwBuf, err := newSudoBufferFromString(password)
	if err != nil {
		return err
	}
	defer pwBuf.Destroy()
	elevator := NewSudoElevator(pwBuf)
	args := []string{"trust", "install", fingerprint}
	if _, err := elevator.Run(args, nil); err != nil {
		s.log.Debug("InstallToSystem failed",
			"fingerprint", fingerprint,
			"error", err)
		return err
	}

	s.log.Debug("InstallToSystem succeeded", "fingerprint", fingerprint)
	return s.store.SetSystemInstalled(fingerprint, true)
}

// RemoveFromSystem removes a certificate from the OS trust store using
// privilege elevation via sudo. The password is used to authenticate the
// sudo session and is zeroed from memory after use.
func (s *TrustService) RemoveFromSystem(fingerprint string, password string) error {
	if err := s.requireManageTrustStore("remove_from_system"); err != nil {
		return err
	}
	if s.store == nil {
		return ErrNilTrustStore
	}

	// Verify the certificate exists in our store before requesting
	// privilege elevation.
	exists, err := s.store.Contains(fingerprint)
	if err != nil {
		return err
	}
	if !exists {
		return truststore.ErrCertificateNotFound
	}

	// Use sudo to invoke the CLI trust uninstall command which is
	// self-contained: it removes the file from the OS cert dir
	// and runs the update command.
	pwBuf, err := newSudoBufferFromString(password)
	if err != nil {
		return err
	}
	defer pwBuf.Destroy()
	elevator := NewSudoElevator(pwBuf)
	args := []string{"trust", "uninstall", fingerprint}
	if _, err := elevator.Run(args, nil); err != nil {
		return err
	}

	return s.store.SetSystemInstalled(fingerprint, false)
}

// IsSystemInstalled checks if a certificate is installed in the OS trust store.
func (s *TrustService) IsSystemInstalled(fingerprint string) (bool, error) {
	if len(fingerprint) < osLabelFingerprintLen {
		return false, ErrFingerprintTooShort
	}
	if s.store == nil {
		return false, nil
	}
	label := "xkey-" + fingerprint[:osLabelFingerprintLen]

	osCertStore, err := truststore.NewOSCertStore()
	if err != nil {
		return false, err
	}

	return osCertStore.IsInstalled(label)
}

// AllCertificates returns all certificates from the trust store.
// Returns nil, ErrNilTrustStore if the trust store is not initialized.
func (s *TrustService) AllCertificates() ([]*x509.Certificate, error) {
	if s.store == nil {
		return nil, ErrNilTrustStore
	}
	return s.store.Certificates()
}

// tlsPurposes are the purposes that allow a certificate to anchor a TLS server
// chain.
var tlsPurposes = []truststore.CertPurpose{
	truststore.PurposeUserCA,
	truststore.PurposeBootstrapCA,
	truststore.PurposeGeneral,
}

// tlsAnchors returns the certificates whose purpose allows them to anchor a TLS
// server chain. A synced certificate is absent until the operator reclassifies
// it, and the attestation purposes are absent because they vouch for devices.
//
// The store is reloaded first, so a purpose another process changed counts.
func (s *TrustService) tlsAnchors() ([]*x509.Certificate, error) {
	if s.store == nil {
		return nil, ErrNilTrustStore
	}
	if err := s.store.Reload(); err != nil {
		return nil, err
	}
	var anchors []*x509.Certificate
	for _, purpose := range tlsPurposes {
		certs, err := s.store.CertificatesByPurpose(purpose)
		if err != nil {
			return nil, err
		}
		anchors = append(anchors, certs...)
	}
	return anchors, nil
}

// bundleCertificates returns the certificates that belong in the browser trust
// bundle: the bootstrap CAs, and the other TLS anchors tagged browser-export.
// The tag alone does not qualify a certificate, because the bundle anchors TLS
// server chains in the program that loads it.
//
// The store is reloaded first, and each certificate is judged by one metadata
// record: a change made meanwhile counts for its purpose and its tags, or for
// neither.
func (s *TrustService) bundleCertificates() ([]*x509.Certificate, error) {
	if s.store == nil {
		return nil, ErrNilTrustStore
	}
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	if err := s.store.Reload(); err != nil {
		return nil, err
	}
	held, err := s.store.Certificates()
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, cert := range held {
		meta, metaErr := s.store.Metadata(truststore.Fingerprint(cert))
		if metaErr != nil {
			continue
		}
		if meta.Purpose == truststore.PurposeBootstrapCA ||
			slices.Contains(tlsPurposes, meta.Purpose) && slices.Contains(meta.Tags, TagBrowserExport) {
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

// eligibleFingerprints returns the sorted fingerprints of the certificates
// that belong in the browser trust bundle, or nil if the store is unreadable.
func (s *TrustService) eligibleFingerprints() []string {
	certs, err := s.bundleCertificates()
	if err != nil {
		return nil
	}
	return sortedFingerprints(certs)
}

// sortedFingerprints returns the fingerprints of certs in sorted order.
func sortedFingerprints(certs []*x509.Certificate) []string {
	var fps []string
	for _, cert := range certs {
		fps = append(fps, truststore.Fingerprint(cert))
	}
	sort.Strings(fps)
	return fps
}

// removeIfExists removes a file. A file that is not there is no error.
func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// findCertByFingerprint iterates the store's certificates to find the one
// matching the given fingerprint.
func (s *TrustService) findCertByFingerprint(fingerprint string) (*x509.Certificate, error) {
	certs, err := s.store.Certificates()
	if err != nil {
		return nil, err
	}

	for _, cert := range certs {
		if truststore.Fingerprint(cert) == fingerprint {
			return cert, nil
		}
	}

	return nil, truststore.ErrCertificateNotFound
}
