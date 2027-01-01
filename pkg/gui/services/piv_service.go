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
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// PIV service errors.
var (
	ErrPIVInvalidSlot      = errors.New("piv_service: invalid slot identifier")
	ErrPIVInvalidAlgorithm = errors.New("piv_service: invalid algorithm")
	ErrPIVNoCertificate    = errors.New("piv_service: no certificate in slot")
	ErrPIVInvalidPEM       = errors.New("piv_service: invalid PEM data")
	ErrPIVInvalidSubject   = errors.New("piv_service: invalid CSR subject")
	ErrPIVClientNotSet     = errors.New("piv_service: server connection required for PIV operations")
	ErrPIVLocalUnavailable = errors.New("piv_service: local PIV storage not initialized")

	// ErrPIVTokenNotConnected indicates that a PKCS#11 token is chosen for PIV
	// and that no token is connected.
	ErrPIVTokenNotConnected = errors.New("piv_service: the PKCS#11 token chosen for PIV is not connected")

	// ErrPIVOtherToken indicates that the connected PKCS#11 token is not the
	// one chosen for PIV.
	ErrPIVOtherToken = errors.New("piv_service: another PKCS#11 token is connected than the one chosen for PIV")
)

// pkcs11XKMSBackend is the one name under which the xkms library knows the
// connected PKCS#11 token, whichever token that is.
const pkcs11XKMSBackend = "pkcs11"

// PKCS11Token names a token: a slot of a PKCS#11 module.
type PKCS11Token struct {
	LibraryPath string
	SlotID      uint
}

// SetPIVTokenLookup makes svc refuse operations on a chosen PKCS#11 token that
// is not the one of SetPIVRegisteredToken. libraryOf returns the module library
// of a backend ID whose registry entry does not state it, or "". It is called
// before svc is used. Like the two functions below it is no method, because the
// window binds the methods.
func SetPIVTokenLookup(svc *PIVService, libraryOf func(id string) string) {
	svc.tokenLibrary = libraryOf
}

// SetPIVRegisteredToken records the token that the xkms backend "pkcs11"
// belongs to, or that there is none if token is nil.
func SetPIVRegisteredToken(svc *PIVService, token *PKCS11Token) {
	if token != nil {
		recorded := *token
		token = &recorded
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	svc.registeredToken = token
}

// PIVRegisteredToken returns the token of the last SetPIVRegisteredToken, and
// whether there is one.
func PIVRegisteredToken(svc *PIVService) (PKCS11Token, bool) {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	if svc.registeredToken == nil {
		return PKCS11Token{}, false
	}
	return *svc.registeredToken, true
}

// PIVSlot describes a PIV slot and any certificate it holds.
type PIVSlot struct {
	Slot               string `json:"slot"`
	Name               string `json:"name"`
	Description        string `json:"description"`
	HasCert            bool   `json:"has_cert"`
	HasKey             bool   `json:"has_key"`
	Subject            string `json:"subject,omitempty"`
	Issuer             string `json:"issuer,omitempty"`
	Algorithm          string `json:"algorithm,omitempty"`
	KeySize            int    `json:"key_size,omitempty"`
	NotBefore          string `json:"not_before,omitempty"`
	NotAfter           string `json:"not_after,omitempty"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	Backend            string `json:"backend,omitempty"`
	BackendDisplayName string `json:"backend_display_name,omitempty"`
}

// PIVCertificate holds the details of a certificate in a PIV slot.
type PIVCertificate struct {
	Slot         string `json:"slot"`
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	SerialNumber string `json:"serial_number"`
	Algorithm    string `json:"algorithm"`
	KeySize      int    `json:"key_size"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	Fingerprint  string `json:"fingerprint"`
	PEM          string `json:"pem"`
}

// PIVGenerateKeyResult holds the result of a PIV key generation operation.
type PIVGenerateKeyResult struct {
	Slot      string `json:"slot"`
	Algorithm string `json:"algorithm"`
	KeySize   int    `json:"key_size"`
	Subject   string `json:"subject"`
	Message   string `json:"message"`
}

// CSRSubject holds X.509 distinguished name fields for CSR generation.
type CSRSubject struct {
	CommonName         string `json:"common_name"`
	Organization       string `json:"organization"`
	OrganizationalUnit string `json:"organizational_unit"`
	Country            string `json:"country"`
	State              string `json:"state"`
	Locality           string `json:"locality"`
}

// PIVGenerateOptions holds the parameters for advanced PIV key generation.
type PIVGenerateOptions struct {
	Slot         string `json:"slot"`
	Algorithm    string `json:"algorithm"`
	Subject      string `json:"subject"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	OutputFormat string `json:"output_format"` // "self-signed", "public-key", "csr", "ca-signed"
	ValidityDays int    `json:"validity_days"`
	CASource     string `json:"ca_source"` // "local" or "remote"
}

// PIVGenerateAdvancedResult holds the result of an advanced PIV key generation.
type PIVGenerateAdvancedResult struct {
	Slot         string `json:"slot"`
	Algorithm    string `json:"algorithm"`
	KeySize      int    `json:"key_size"`
	Subject      string `json:"subject"`
	Message      string `json:"message"`
	OutputFormat string `json:"output_format"`
	CertPEM      string `json:"cert_pem,omitempty"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	CSRPEM       string `json:"csr_pem,omitempty"`
	ChainPEM     string `json:"chain_pem,omitempty"`
}

// pivSlotMeta is a static table for the primary PIV slots.
var pivSlotMeta = []struct {
	Slot        string
	Name        string
	Description string
}{
	{"9a", "PIV Authentication", "Card and cardholder authentication"},
	{"9c", "Digital Signature", "Document signing and non-repudiation"},
	{"9d", "Key Management", "Key establishment and transport"},
	{"9e", "Card Authentication", "Card authentication without interaction"},
	{"f9", "Attestation", "Device attestation certificate"},
}

// pivSlotNameMap provides O(1) lookup of slot names from the pivSlotMeta table.
var pivSlotNameMap = func() map[string]string {
	m := make(map[string]string, len(pivSlotMeta))
	for _, meta := range pivSlotMeta {
		m[meta.Slot] = meta.Name
	}
	return m
}()

// validAlgorithms provides O(1) validation of PIV key generation algorithms.
var validAlgorithms = map[string]struct{}{
	"RSA2048": {},
	"RSA4096": {},
	"ECCP256": {},
	"ECCP384": {},
	"Ed25519": {},
}

// algorithmToLocalName maps GUI algorithm names to the lowercase names
// expected by the xkms PIV manager's key generators.
var algorithmToLocalName = map[string]string{
	"RSA2048": "rsa2048",
	"RSA4096": "rsa4096",
	"ECCP256": "ecdsap256",
	"ECCP384": "ecdsap384",
	"Ed25519": "ed25519",
}

// CCIDBackendNotifier is called when the active PIV backend changes,
// allowing the CCID bridge to update its default backend in lockstep.
type CCIDBackendNotifier func(backend string)

// PIVService exposes PIV certificate and key operations to the frontend.
// When a remote transport client is set, operations delegate to the remote
// server. Otherwise, operations fall back to the local PIV manager backed
// by file-based certificate storage.
type PIVService struct {
	ctx context.Context

	// mu guards client, backend, localBackend, chosenKind, chosenDevice,
	// chosenOnServer, registeredToken, localEnabled and localCAAvailable: the app
	// can connect to a server or a token, and the page can choose another backend,
	// while the IPC server reads them. It is not held during a call to a token
	// or a server.
	mu           sync.RWMutex
	client       transport.Client
	backend      string
	localBackend string
	// chosenKind is the name under which the xkms library knew localBackend when
	// it was chosen, or empty if the registry did not list it. The entry of a
	// token goes away with the token, and the choice does not.
	chosenKind string
	// chosenDevice is the token or TPM that localBackend named when it was chosen.
	chosenDevice deviceIdentity
	// chosenOnServer says that localBackend was chosen among the backends of a
	// server. A backend of this computer with the same ID was not chosen.
	chosenOnServer bool
	// registeredToken is the token that the xkms backend "pkcs11" belongs to, or
	// nil. It is not changed in place.
	registeredToken *PKCS11Token

	// tokens has the connections to the tokens. Without it, no token can be
	// shown to be the chosen one. tokenCertificates returns the certificate
	// store of the connection that a backend uses, or nil.
	tokens            *PKCS11Service
	tokenCertificates func(xkms.ServiceBackend) xkms.PIVCertificateStorage

	localEnabled     bool
	localCAAvailable bool
	ccidNotifier     CCIDBackendNotifier
	registry         backendregistry.Registry
	backendTypeFn    func(id string) string // resolves backend ID to xkms type (e.g., "softhsm" -> "pkcs11")

	// tokenLibrary is set by SetPIVTokenLookup. Without it, the chosen token is
	// not compared with registeredToken.
	tokenLibrary func(id string) string
}

// NewPIVService creates a new PIVService. The client parameter may be nil,
// in which case the service falls back to local PIV operations if the local
// PIV manager has been initialized. The backend parameter identifies the
// server-side backend to use for remote PIV operations.
func NewPIVService(client transport.Client, backend string, opts ...PIVServiceOption) *PIVService {
	s := &PIVService{
		client:       client,
		backend:      backend,
		localBackend: "software",
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// PIVServiceOption sets a part of a new PIVService that stays as it is.
type PIVServiceOption func(*PIVService)

// WithPKCS11Tokens gives the PIV service the connections to the tokens.
// certificates returns the certificate store that was opened on the same
// connection as the keys of a backend, or nil if there is none. A slot of a
// token cannot be used over IPC without this option.
func WithPKCS11Tokens(tokens *PKCS11Service, certificates func(xkms.ServiceBackend) xkms.PIVCertificateStorage) PIVServiceOption {
	return func(s *PIVService) {
		s.tokens, s.tokenCertificates = tokens, certificates
	}
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *PIVService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetClient sets the transport client for remote PIV operations.
func (s *PIVService) SetClient(client transport.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.client = client
}

// SetLocalEnabled enables or disables local PIV operations.
func (s *PIVService) SetLocalEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localEnabled = enabled
}

// SetLocalBackend configures the local backend name used when delegating
// to the xkms PIV manager.
func (s *PIVService) SetLocalBackend(backend string) {
	kind, device, remote := s.kindOf(backend), s.deviceOf(backend), s.isRemoteBackend(backend)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localBackend, s.chosenKind, s.chosenDevice, s.chosenOnServer = backend, kind, device, remote
}

// SetCCIDNotifier registers a callback that is invoked whenever the active
// PIV backend changes, keeping the CCID bridge in sync with the GUI selection.
func (s *PIVService) SetCCIDNotifier(fn CCIDBackendNotifier) {
	s.ccidNotifier = fn
}

// SetRegistry sets the backend registry for resolving backend display names.
func (s *PIVService) SetRegistry(registry backendregistry.Registry) {
	s.registry = registry
}

// SetBackendTypeFn sets a function that resolves a backend ID to its xkms
// backend type. This is used as a fallback when the registry doesn't contain
// the backend (e.g., auto-detected PKCS#11 modules from AdminService).
func (s *PIVService) SetBackendTypeFn(fn func(id string) string) {
	s.backendTypeFn = fn
}

// SetLocalCAAvailable sets whether a local CA is available for certificate signing.
func (s *PIVService) SetLocalCAAvailable(available bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localCAAvailable = available
}

// SetBackend switches the backend used for PIV operations at runtime.
// This updates both the remote and local backend names, allowing the
// frontend to change the active backend before performing operations.
// If a CCID notifier is registered, it is called to keep the CCID bridge
// in sync with the selected backend. While the app is connected to a server, the
// choice is one of the server's backends, and it stays that after a disconnect.
func (s *PIVService) SetBackend(backend string) {
	kind, device, remote := s.kindOf(backend), s.deviceOf(backend), s.isRemoteBackend(backend)
	s.mu.Lock()
	s.backend = backend
	s.localBackend, s.chosenKind, s.chosenDevice = backend, kind, device
	s.chosenOnServer = remote || s.client != nil
	s.mu.Unlock()
	// Outside the lock: the notifier may ask for the backend.
	if s.ccidNotifier != nil {
		s.ccidNotifier(backend)
	}
}

// GetBackend returns the name of the remote backend currently in use for
// PIV operations.
func (s *PIVService) GetBackend() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.backend
}

// remoteClient returns the client of the server that the app is connected to,
// or nil. The caller keeps it for the whole request: the app can disconnect at
// any time.
func (s *PIVService) remoteClient() transport.Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

// isLocalEnabled reports whether PIV operations on this computer are enabled.
func (s *PIVService) isLocalEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localEnabled
}

// localXKMSBackend returns the name under which the xkms library knows the
// backend of this computer that is chosen for PIV operations. It fails when
// that is a PKCS#11 token and not the connected one.
func (s *PIVService) localXKMSBackend() (string, error) {
	_, name, err := s.chosenXKMSBackend()
	return name, err
}

// chosenXKMSBackend is localXKMSBackend and also returns the ID that was
// chosen. The choice and the connected token are read together.
func (s *PIVService) chosenXKMSBackend() (id, name string, err error) {
	s.mu.RLock()
	chosen, registered := s.localBackend, s.registeredToken
	s.mu.RUnlock()
	name = s.resolveXKMSBackendName(chosen)
	if name == pkcs11XKMSBackend && s.tokenLibrary != nil {
		if err := s.checkChosenToken(chosen, registered); err != nil {
			return "", "", err
		}
	}
	return chosen, name, nil
}

// checkChosenToken fails unless registered is the token that the backend ID id
// names. The ID of a module names no slot: any slot of the module is accepted
// then. The bare name "pkcs11" names no token at all.
func (s *PIVService) checkChosenToken(id string, registered *PKCS11Token) error {
	var stated map[string]string
	configured := false
	if s.registry != nil {
		if entry, err := s.registry.Get(id); err == nil {
			stated, configured = entry.MetadataSnapshot(), true
		}
	}
	if id == pkcs11XKMSBackend && !configured {
		return nil
	}
	if registered == nil {
		return &WrappedError{Msg: "piv_service: token " + id, Err: ErrPIVTokenNotConnected}
	}
	library := stated["library_path"]
	if library == "" {
		library = s.tokenLibrary(id)
	}
	slot := stated[slotBackendMetadataKey]
	if library == registered.LibraryPath && (slot == "" || slot == strconv.FormatUint(uint64(registered.SlotID), 10)) {
		return nil
	}
	return &WrappedError{
		Msg: fmt.Sprintf("piv_service: token %s is chosen, slot %d of %s is connected", id, registered.SlotID, registered.LibraryPath),
		Err: ErrPIVOtherToken,
	}
}

// IsConnected reports whether the PIV service can perform operations,
// either through a remote transport client or via local storage.
func (s *PIVService) IsConnected() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client != nil || s.localEnabled
}

// GetCAAvailability returns which CA sources are available for certificate signing.
func (s *PIVService) GetCAAvailability() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]bool{
		"local":  s.localEnabled && s.localCAAvailable,
		"remote": s.client != nil,
	}
}

// GetSlots returns all primary PIV slots with their current certificate status.
func (s *PIVService) GetSlots() ([]PIVSlot, error) {
	if client := s.remoteClient(); client != nil {
		return s.getRemoteSlots(client)
	}
	if s.isLocalEnabled() {
		return s.getLocalSlots()
	}
	return nil, &WrappedError{Msg: "piv_service: no PIV backend, the slots are unknown", Err: ErrPIVClientNotSet}
}

// GetCertificate returns the certificate details for a given slot.
func (s *PIVService) GetCertificate(slot string) (*PIVCertificate, error) {
	if slot == "" {
		return nil, ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)

	if client := s.remoteClient(); client != nil {
		return s.getRemoteCertificate(client, slot)
	}
	if s.isLocalEnabled() {
		return s.getLocalCertificate(slot)
	}
	return nil, ErrPIVClientNotSet
}

// GenerateKey generates a new key pair in the specified PIV slot. A
// self-signed certificate is created and stored alongside the private key.
func (s *PIVService) GenerateKey(slot string, algorithm string) (*PIVGenerateKeyResult, error) {
	if slot == "" {
		return nil, ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)

	if _, ok := validAlgorithms[algorithm]; !ok {
		return nil, ErrPIVInvalidAlgorithm
	}

	if client := s.remoteClient(); client != nil {
		return s.generateRemoteKey(client, slot, algorithm)
	}
	if s.isLocalEnabled() {
		return s.generateLocalKey(slot, algorithm)
	}
	return nil, ErrPIVClientNotSet
}

// GenerateKeyAdvanced generates a PIV key with full control over output format,
// subject fields, validity, and CA source. This is the enhanced version of
// GenerateKey that supports all four output formats.
func (s *PIVService) GenerateKeyAdvanced(opts PIVGenerateOptions) (*PIVGenerateAdvancedResult, error) {
	if opts.Slot == "" {
		return nil, ErrPIVInvalidSlot
	}
	opts.Slot = strings.ToLower(opts.Slot)

	if _, ok := validAlgorithms[opts.Algorithm]; !ok {
		return nil, ErrPIVInvalidAlgorithm
	}

	// Map GUI algorithm to xkms name.
	localAlg, ok := algorithmToLocalName[opts.Algorithm]
	if !ok {
		return nil, ErrPIVInvalidAlgorithm
	}

	// Build the transport request.
	req := &transport.GeneratePIVKeyRequest{
		Slot:         opts.Slot,
		Algorithm:    localAlg,
		Subject:      opts.Subject,
		Organization: opts.Organization,
		Country:      opts.Country,
		OutputFormat: opts.OutputFormat,
		ValidityDays: opts.ValidityDays,
	}

	var resp *transport.GeneratePIVKeyResponse
	var err error

	client := s.remoteClient()
	switch {
	case client != nil && opts.CASource == "remote":
		// Remote mode: send to server, server handles everything.
		req.Backend = s.GetBackend()
		resp, err = client.GeneratePIVKey(s.ctx, req)
	case s.isLocalEnabled():
		// Local mode: use xkms in-process.
		if req.Backend, err = s.localXKMSBackend(); err != nil {
			return nil, err
		}
		req.Algorithm = localAlg
		resp, err = xkms.GeneratePIVKey(s.ctx, req)
	default:
		return nil, ErrPIVClientNotSet
	}

	if err != nil {
		slog.Error("PIV generate key failed", "slot", opts.Slot, "algorithm", opts.Algorithm, "error", err)
		if strings.Contains(err.Error(), "CKR_DEVICE_ERROR") {
			return nil, &WrappedError{Msg: "YubiKey device busy — close Yubico Authenticator or other apps using the YubiKey, then retry", Err: err}
		}
		return nil, err
	}

	// Build result from response.
	result := &PIVGenerateAdvancedResult{
		Slot:         opts.Slot,
		Algorithm:    opts.Algorithm,
		OutputFormat: opts.OutputFormat,
		CertPEM:      string(resp.Certificate),
		PublicKeyPEM: string(resp.PublicKey),
		CSRPEM:       string(resp.CSR),
		ChainPEM:     string(resp.ChainPEM),
	}

	// Extract metadata from certificate if present.
	if len(resp.Certificate) > 0 {
		if block, _ := pem.Decode(resp.Certificate); block != nil {
			if cert, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
				result.KeySize = certKeySize(cert)
				result.Subject = cert.Subject.String()
			}
		}
	}

	// Build user-friendly message.
	slotName := pivSlotNameMap[opts.Slot]
	if slotName == "" {
		slotName = "PIV Key " + opts.Slot
	}
	switch opts.OutputFormat {
	case "public-key":
		result.Message = fmt.Sprintf("Public key generated for slot %s (%s)", opts.Slot, slotName)
	case "csr":
		result.Message = fmt.Sprintf("CSR generated for slot %s (%s)", opts.Slot, slotName)
	case "ca-signed":
		result.Message = fmt.Sprintf("CA-signed certificate generated in slot %s (%s)", opts.Slot, slotName)
	default:
		result.Message = fmt.Sprintf("Key generated in slot %s using %s", opts.Slot, opts.Algorithm)
	}

	return result, nil
}

// ImportCertificate imports a PEM-encoded certificate into the specified slot.
func (s *PIVService) ImportCertificate(slot string, certPEM []byte) error {
	if slot == "" {
		return ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)
	if len(certPEM) == 0 {
		return ErrPIVInvalidPEM
	}

	if client := s.remoteClient(); client != nil {
		return client.ImportPIVCertificate(s.ctx, &transport.StorePIVCertificateRequest{
			Backend:     s.GetBackend(),
			Slot:        slot,
			Certificate: certPEM,
			Format:      "pem",
		})
	}
	if s.isLocalEnabled() {
		backend, err := s.localXKMSBackend()
		if err != nil {
			return err
		}
		return xkms.StorePIVCertificate(s.ctx, &transport.StorePIVCertificateRequest{
			Backend:     backend,
			Slot:        slot,
			Certificate: certPEM,
			Format:      "pem",
		})
	}
	return ErrPIVClientNotSet
}

// ExportCertificate exports the PEM-encoded certificate from the specified slot.
// ExportCertificate returns the PEM-encoded certificate as a string so that
// Wails serializes it as plain text rather than base64-encoding a []byte.
func (s *PIVService) ExportCertificate(slot string) (string, error) {
	if slot == "" {
		return "", ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)

	if client := s.remoteClient(); client != nil {
		resp, err := client.ExportPIVCertificate(s.ctx, &transport.GetPIVCertificateRequest{
			Backend: s.GetBackend(),
			Slot:    slot,
			Format:  "pem",
		})
		if err != nil {
			return "", certificateReadError(slot, err, true)
		}
		return string(resp.Certificate), nil
	}
	if s.isLocalEnabled() {
		backend, err := s.localXKMSBackend()
		if err != nil {
			return "", err
		}
		resp, err := xkms.ExportPIVCertificate(s.ctx, &transport.GetPIVCertificateRequest{
			Backend: backend,
			Slot:    slot,
			Format:  "pem",
		})
		if err != nil {
			return "", certificateReadError(slot, err, false)
		}
		return string(resp.Certificate), nil
	}
	return "", ErrPIVClientNotSet
}

// ExportPublicKey returns the PEM-encoded public key for a PIV slot as a
// string (so Wails serializes it as plain text, not a base64-encoded []byte).
// Unlike ExportCertificate, this works for slots that have a key but no
// certificate (e.g., public-key-only or CSR-only generation output).
func (s *PIVService) ExportPublicKey(slot string) (string, error) {
	if slot == "" {
		return "", ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)

	if s.isLocalEnabled() {
		backend, err := s.localXKMSBackend()
		if err != nil {
			return "", err
		}
		signer, err := pivslot.Signer(s.ctx, backend, xkms.PIVSlot(slot))
		switch {
		case errors.Is(err, pivslot.ErrKeyNotFound):
			return "", &MessageError{Msg: fmt.Sprintf("pivcert: no key found in slot %s", slot)}
		case errors.Is(err, xkms.ErrBackendKeyNotFound):
			// A token reports an empty slot this way, and other failures to
			// reach a key too, so the cause stays in the error.
			return "", &WrappedError{Msg: fmt.Sprintf("pivcert: no key found in slot %s", slot), Err: err}
		case err != nil:
			slog.Error("PIV export public key: key lookup failed", "slot", slot, "backend", backend, "error", err)
			return "", &WrappedError{Msg: fmt.Sprintf("pivcert: export public key for slot %s", slot), Err: err}
		}
		pubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			return "", &WrappedError{Msg: "pivcert: marshal public key", Err: err}
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})), nil
	}
	return "", ErrPIVClientNotSet
}

// GenerateCSR creates a Certificate Signing Request for the specified slot.
// GenerateCSR returns the PEM-encoded CSR as a string (Wails would base64-encode
// a []byte return, which breaks clipboard paste into standard PEM parsers).
func (s *PIVService) GenerateCSR(slot string, subject *CSRSubject) (string, error) {
	if slot == "" {
		return "", ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)
	if subject == nil || subject.CommonName == "" {
		return "", ErrPIVInvalidSubject
	}

	if client := s.remoteClient(); client != nil {
		resp, err := client.GeneratePIVCSR(s.ctx, &transport.GeneratePIVCSRRequest{
			Backend:            s.GetBackend(),
			Slot:               slot,
			Subject:            subject.CommonName,
			Organization:       subject.Organization,
			OrganizationalUnit: subject.OrganizationalUnit,
			Country:            subject.Country,
			State:              subject.State,
			Locality:           subject.Locality,
		})
		if err != nil {
			return "", err
		}
		return string(resp.CSR), nil
	}
	if s.isLocalEnabled() {
		if err := xkms.ValidatePIVSlot(xkms.PIVSlot(slot)); err != nil {
			return "", ErrPIVInvalidSlot
		}
		backend, err := s.localXKMSBackend()
		if err != nil {
			return "", err
		}
		signer, err := pivslot.Signer(s.ctx, backend, xkms.PIVSlot(slot))
		if err != nil {
			return "", err
		}
		csrPEM, err := pivslot.CreateCSR(signer, xkms.TrustedCASubject{
			CommonName:         subject.CommonName,
			Organization:       subject.Organization,
			OrganizationalUnit: subject.OrganizationalUnit,
			Country:            subject.Country,
			Province:           subject.State,
			Locality:           subject.Locality,
		}, nil)
		if err != nil {
			return "", err
		}
		return string(csrPEM), nil
	}
	return "", ErrPIVClientNotSet
}

// certificateAbsent reports whether a failed certificate delete means the slot
// simply held no certificate -- the expected case for a key-only slot, which
// must not block deleting the key.
//
// The question it answers used to be asked as
// strings.Contains(err.Error(), "not found"), which is a fail-open: a
// permission error, a backend path error or a missing BACKEND all contain that
// phrase, so any of them read as "no certificate, carry on" and
// DeleteCertificate reported success having deleted the key and left the
// certificate in place -- the opposite of its contract (#313, shape 4).
//
// Every local backend produces the real sentinel: pkg/pivcert/file wraps
// xkms.ErrPIVCertificateNotFound in a PIVStorageError, and the tpm2 backend
// maps storage.ErrNotFound onto the same sentinel. PIVStorageError implements
// Unwrap and Is, so errors.Is sees through it. That covers the local path and
// the embedded transport, which runs the same code in process.
//
// remoteMessage is the documented gap. A genuinely remote transport (REST,
// gRPC, QUIC, unix) carries the failure as text, and pkg/api/transport's
// ErrorCode vocabulary is about the CONNECTION -- NotConnected, Timeout,
// TLSHandshakeFailed -- with no code meaning "the resource was absent". So
// error identity does not survive the wire for this call and the caller cannot
// ask the typed question at all. Narrowing the remote arm here without a way
// to verify the wire text would risk refusing a legitimate key-only delete
// over a remote transport, so the loose test is kept for that case ONLY, and
// logged when it decides, rather than silently widened to every path.
func certificateAbsent(err error, remoteMessage bool) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, xkms.ErrPIVCertificateNotFound) {
		return true
	}
	if !remoteMessage {
		return false
	}
	// The sentinel's OWN rendered text, and nothing looser. The server puts the
	// error's message in the response body (pkg/api/rest/handlers_piv.go's
	// handlePIVError -> writeError), and a missing certificate renders as
	// "pivcert: ... : pivcert: certificate not found", so this matches the real
	// remote shape while "backend not found: tpm2", "key not found: piv-9a" and
	// a permission error naming a path do not.
	//
	// Anything else fails CLOSED: the caller reports the delete rather than
	// deleting the key and calling the slot empty. That is the right default
	// for a control whose contract is "the slot is now empty".
	return strings.Contains(err.Error(), xkms.ErrPIVCertificateNotFound.Error())
}

// certificateReadError returns ErrPIVNoCertificate if err says that the slot
// has no certificate. Any other failure keeps its cause: a slot that cannot be
// read is not an empty slot. remoteMessage is as in certificateAbsent.
func certificateReadError(slot string, err error, remoteMessage bool) error {
	if certificateAbsent(err, remoteMessage) {
		return ErrPIVNoCertificate
	}
	return &WrappedError{Msg: "piv_service: cannot read the certificate of slot " + slot, Err: err}
}

// keyListingFailure decides what DeleteCertificate returns when the key listing
// fails after the certificate step.
//
// Both the remote and the in-process path reach this with the same two facts
// and must answer identically, so they ask one function rather than repeating
// the decision (#313).
//
// It exists because the `certNotFound == false` branch used to `return nil`:
// the certificate was deleted, the key was never even INSPECTED, and the
// method -- whose contract is that the slot now holds neither -- reported
// success. A post-operation step whose error is discarded reports an unknown
// outcome as a good one.
func keyListingFailure(slot string, certNotFound bool, listErr error) error {
	if certNotFound {
		// BOTH causes, joined. Wrapping only ErrPIVNoCertificate would leave the
		// listing failure in the message and nowhere else, so a caller asking
		// errors.Is sees a benign "the slot held no certificate" and the fact
		// that the key was never inspected -- and may remain -- is lost. The
		// listing failure is the more actionable of the two and must survive
		// errors.Is as well.
		return &WrappedError{
			Msg: fmt.Sprintf("pivcert: delete slot %s: cert absent, key listing failed, "+
				"the key may remain", slot),
			Err: errors.Join(ErrPIVNoCertificate, listErr),
		}
	}
	return &WrappedError{
		Msg: fmt.Sprintf("pivcert: delete slot %s: certificate deleted but key listing failed, "+
			"the key may remain", slot),
		Err: listErr,
	}
}

// DeleteCertificate removes BOTH the certificate (if present) and the key
// material from the specified PIV slot. For key-only slots (created via the
// public-key or CSR output formats), the certificate deletion is a no-op
// but the underlying key is still removed so the slot becomes fully empty.
// On this computer pivslot chooses the key: a key that states another slot is
// never deleted, and when several keys fit, nothing is. An invalid slot is
// refused before anything is listed or deleted.
func (s *PIVService) DeleteCertificate(slot string) error {
	slot = strings.ToLower(slot)
	if err := xkms.ValidatePIVSlot(xkms.PIVSlot(slot)); err != nil {
		return &WrappedError{Msg: fmt.Sprintf("pivcert: delete slot %q", slot), Err: ErrPIVInvalidSlot}
	}

	if client := s.remoteClient(); client != nil {
		backend := s.GetBackend()
		certErr := client.DeletePIVCertificate(s.ctx, &transport.DeletePIVCertificateRequest{
			Backend: backend,
			Slot:    slot,
		})
		// A "certificate not found" error is expected for key-only slots and
		// must not block key deletion. Any other error is a real failure.
		// remoteMessage=true: this client may be a wire transport, where the
		// sentinel does not survive (see certificateAbsent).
		certNotFound := certificateAbsent(certErr, true)
		if certErr != nil && !certNotFound {
			slog.Error("PIV delete certificate failed", "slot", slot, "backend", backend, "error", certErr)
			return &WrappedError{Msg: fmt.Sprintf("pivcert: delete slot %s", slot), Err: certErr}
		}

		// Delete the underlying key too so the slot becomes fully empty (the
		// contract removes BOTH cert and key). The remote KeyInfo only exposes
		// KeyID, so match the software-backend "piv-<slot>" convention used by
		// key generation and ExportPublicKey.
		cn := "piv-" + slot
		listResp, listErr := client.ListKeys(s.ctx, backend)
		if listErr != nil {
			slog.Error("PIV delete: remote list keys failed", "slot", slot, "backend", backend, "error", listErr)
			return keyListingFailure(slot, certNotFound, listErr)
		}
		keyDeleted := false
		for _, k := range listResp.Keys {
			if !strings.EqualFold(k.KeyID, cn) {
				continue
			}
			if _, delErr := client.DeleteKey(s.ctx, backend, k.KeyID); delErr != nil {
				slog.Error("PIV delete key failed", "slot", slot, "keyID", k.KeyID, "error", delErr)
				return &WrappedError{Msg: fmt.Sprintf("pivcert: delete key for slot %s", slot), Err: delErr}
			}
			keyDeleted = true
			slog.Info("audit", "component", "audit",
				"operation", "piv_key_deleted", "success", true,
				"timestamp", time.Now().Format(time.RFC3339),
				"slot", slot, "backend", backend)
			break
		}
		// Nothing in the slot at all — report not found only when both cert
		// and key were absent.
		if certNotFound && !keyDeleted {
			return &WrappedError{Msg: fmt.Sprintf("pivcert: slot %s has neither certificate nor key", slot), Err: ErrPIVNoCertificate}
		}
		return nil
	}
	if s.isLocalEnabled() {
		backend, err := s.localXKMSBackend()
		if err != nil {
			return err
		}
		// The key is chosen before the certificate is deleted, so that a slot
		// whose key is not singled out keeps both. A failed listing is
		// reported after the certificate step (see keyListingFailure).
		key, keyErr := pivslot.KeyToDelete(s.ctx, backend, xkms.PIVSlot(slot))
		if errors.Is(keyErr, pivslot.ErrKeyAmbiguous) {
			slog.Error("PIV delete refused", "slot", slot, "backend", backend, "error", keyErr)
			return &WrappedError{Msg: fmt.Sprintf("pivcert: delete slot %s: nothing was deleted", slot), Err: keyErr}
		}
		certErr := xkms.DeletePIVCertificate(s.ctx, &transport.DeletePIVCertificateRequest{
			Backend: backend,
			Slot:    slot,
		})
		// A "certificate not found" error is expected for key-only slots and
		// must not block key deletion. Any other error is a real failure.
		// remoteMessage=false: this path calls xkms in process, so the
		// sentinel is always reachable and no text matching is warranted.
		certNotFound := certificateAbsent(certErr, false)
		if certErr != nil && !certNotFound {
			slog.Error("PIV delete certificate failed", "slot", slot, "backend", backend, "error", certErr)
			return &WrappedError{Msg: fmt.Sprintf("pivcert: delete slot %s", slot), Err: certErr}
		}

		// Now delete the underlying key from the key backend.
		if keyErr != nil && !errors.Is(keyErr, pivslot.ErrKeyNotFound) {
			slog.Error("PIV delete: list keys failed", "slot", slot, "backend", backend, "error", keyErr)
			return keyListingFailure(slot, certNotFound, keyErr)
		}
		if key != nil {
			if err := xkms.DeleteKey(s.ctx, key); err != nil {
				slog.Error("PIV delete key failed", "slot", slot, "cn", key.CN, "error", err)
				return &WrappedError{Msg: fmt.Sprintf("pivcert: delete key for slot %s", slot), Err: err}
			}
			slog.Info("audit", "component", "audit",
				"operation", "piv_key_deleted", "success", true,
				"timestamp", time.Now().Format(time.RFC3339),
				"slot", slot, "backend", backend)
		}
		// Nothing in the slot at all — report not found only when both cert
		// and key were absent.
		if certNotFound && key == nil {
			return &WrappedError{Msg: fmt.Sprintf("pivcert: slot %s has neither certificate nor key", slot), Err: ErrPIVNoCertificate}
		}
		return nil
	}
	return ErrPIVClientNotSet
}

// SelfSignExistingKey creates and stores a self-signed certificate using the
// existing key in the given PIV slot. Use this after a public-key-only or
// CSR-only generation to "graduate" the slot into a key+certificate state
// without regenerating the underlying key material.
func (s *PIVService) SelfSignExistingKey(slot, commonName string, validityDays int) (string, error) {
	if slot == "" {
		return "", ErrPIVInvalidSlot
	}
	slot = strings.ToLower(slot)
	if !s.isLocalEnabled() {
		return "", ErrPIVClientNotSet
	}
	backend, err := s.localXKMSBackend()
	if err != nil {
		return "", err
	}
	return xkms.SelfSignExistingPIVKey(s.ctx, backend, slot, commonName, validityDays)
}

// --- Remote operation methods ---

// getRemoteSlots fetches slot status from the remote server.
func (s *PIVService) getRemoteSlots(client transport.Client) ([]PIVSlot, error) {
	resp, err := client.ListPIVSlots(s.ctx, &transport.ListPIVSlotsRequest{
		Backend: s.GetBackend(),
	})
	if err != nil {
		return nil, err
	}
	return s.mapTransportSlots(resp), nil
}

// getRemoteCertificate fetches a certificate from the remote server.
func (s *PIVService) getRemoteCertificate(client transport.Client, slot string) (*PIVCertificate, error) {
	resp, err := client.GetPIVCertificate(s.ctx, &transport.GetPIVCertificateRequest{
		Backend: s.GetBackend(),
		Slot:    slot,
		Format:  "pem",
	})
	if err != nil {
		return nil, certificateReadError(slot, err, true)
	}
	return parseCertificateResponse(slot, resp.Certificate)
}

// generateRemoteKey generates a key pair on the remote server.
func (s *PIVService) generateRemoteKey(client transport.Client, slot, algorithm string) (*PIVGenerateKeyResult, error) {
	slotName, ok := pivSlotNameMap[slot]
	if !ok {
		slotName = "PIV Key " + slot
	}

	resp, err := client.GeneratePIVKey(s.ctx, &transport.GeneratePIVKeyRequest{
		Backend:   s.GetBackend(),
		Slot:      slot,
		Algorithm: algorithm,
		Subject:   slotName,
	})
	if err != nil {
		return nil, err
	}
	return buildKeyResult(slot, algorithm, resp.Certificate), nil
}

// --- Local operation methods ---

// getLocalSlots fetches slot status from the local PIV manager. Slots that
// cannot be read are an error and never empty slots: a key can be in use there.
// The connections are held, so that every slot is of the token that was chosen.
func (s *PIVService) getLocalSlots() ([]PIVSlot, error) {
	defer s.holdTokens()()
	backend, name, err := s.chosenXKMSBackend()
	if err != nil {
		return nil, err
	}
	resp, err := xkms.ListPIVSlots(s.ctx, &transport.ListPIVSlotsRequest{Backend: name})
	if errors.Is(err, xkms.ErrPIVInvalidCertificate) {
		// One damaged certificate fails the list of the store.
		slog.Warn("PIV slots are read one by one", "backend", backend, "error", err)
		resp, err = s.readSlotsOneByOne(name)
	}
	if err != nil {
		slog.Error("PIV getLocalSlots failed", "backend", backend, "error", err)
		return nil, &WrappedError{Msg: "piv_service: cannot read the PIV slots of " + backend, Err: err}
	}
	// Remap the backend field from xkms category name back to the
	// frontend-facing local backend ID so filtering works correctly.
	for i := range resp.Slots {
		resp.Slots[i].Backend = backend
	}
	return s.mapTransportSlots(resp), nil
}

// readSlotsOneByOne returns the status of each slot of the xkms backend name.
// A slot with a damaged certificate has a certificate without details. Any
// other failure is an error, as in getLocalSlots.
func (s *PIVService) readSlotsOneByOne(name string) (*transport.ListPIVSlotsResponse, error) {
	resp := &transport.ListPIVSlotsResponse{}
	for _, meta := range pivSlotMeta {
		status, err := s.readSlot(name, meta.Slot)
		if err != nil {
			return nil, err
		}
		resp.Slots = append(resp.Slots, status)
	}
	return resp, nil
}

// readSlot returns the status of one slot of the xkms backend name.
func (s *PIVService) readSlot(name, slot string) (transport.PIVSlotStatus, error) {
	status := transport.PIVSlotStatus{Slot: slot}
	resp, err := xkms.GetPIVCertificate(s.ctx, &transport.GetPIVCertificateRequest{
		Backend: name,
		Slot:    slot,
		Format:  "pem",
	})
	if certificateAbsent(err, false) {
		status.Algorithm, err = s.slotKeyAlgorithm(name, slot)
		return status, err
	}
	if err != nil && !errors.Is(err, xkms.ErrPIVInvalidCertificate) {
		return status, certificateReadError(slot, err, false)
	}

	status.HasCert = true
	if err != nil {
		return status, nil
	}
	cert, err := parseCertificateResponse(slot, resp.Certificate)
	if err != nil {
		slog.Warn("PIV certificate is damaged", "slot", slot, "error", err)
		return status, nil
	}
	status.Subject = cert.Subject
	status.Issuer = cert.Issuer
	status.Algorithm = cert.Algorithm
	status.KeySize = cert.KeySize
	status.NotAfter = cert.NotAfter
	status.Fingerprint = cert.Fingerprint
	return status, nil
}

// slotKeyAlgorithm returns the algorithm of the key in a slot of the xkms
// backend name, or "" if the slot has no key. "Key not found" alone does not
// say so: the SDK reports other failures to reach a key that way too.
func (s *PIVService) slotKeyAlgorithm(name, slot string) (string, error) {
	backend, err := xkms.GetBackend(name)
	if err != nil {
		return "", &WrappedError{Msg: "piv_service: cannot read the key of slot " + slot, Err: err}
	}
	signer, err := pivslot.BackendSigner(s.ctx, backend, xkms.PIVSlot(slot))
	switch {
	case err == nil:
		return publicKeyAlgorithmName(signer.Public()), nil
	case errors.Is(err, pivslot.ErrKeyNotFound):
		return "", nil
	case errors.Is(err, pivslot.ErrKeyAmbiguous):
		// Never an empty slot, also when "key not found" is joined to it.
	case errors.Is(err, xkms.ErrBackendKeyNotFound) && pivslot.StatesNoKey(backend, xkms.PIVSlot(slot)):
		return "", nil
	}
	return "", &WrappedError{Msg: "piv_service: cannot read the key of slot " + slot, Err: err}
}

// publicKeyAlgorithmName returns the name of the algorithm of a public key.
func publicKeyAlgorithmName(pub crypto.PublicKey) string {
	cert := &x509.Certificate{}
	switch pub.(type) {
	case *rsa.PublicKey:
		cert.PublicKeyAlgorithm = x509.RSA
	case *ecdsa.PublicKey:
		cert.PublicKeyAlgorithm = x509.ECDSA
	case ed25519.PublicKey:
		cert.PublicKeyAlgorithm = x509.Ed25519
	}
	return certAlgorithmName(cert)
}

// getLocalCertificate retrieves a certificate from the local PIV manager.
func (s *PIVService) getLocalCertificate(slot string) (*PIVCertificate, error) {
	backend, err := s.localXKMSBackend()
	if err != nil {
		return nil, err
	}
	resp, err := xkms.GetPIVCertificate(s.ctx, &transport.GetPIVCertificateRequest{
		Backend: backend,
		Slot:    slot,
		Format:  "pem",
	})
	if err != nil {
		return nil, certificateReadError(slot, err, false)
	}
	return parseCertificateResponse(slot, resp.Certificate)
}

// generateLocalKey generates a key pair using the local PIV manager.
func (s *PIVService) generateLocalKey(slot, algorithm string) (*PIVGenerateKeyResult, error) {
	slotName, ok := pivSlotNameMap[slot]
	if !ok {
		slotName = "PIV Key " + slot
	}

	// Translate the GUI algorithm name to the local PIV manager format.
	localAlg, ok := algorithmToLocalName[algorithm]
	if !ok {
		return nil, ErrPIVInvalidAlgorithm
	}

	backend, err := s.localXKMSBackend()
	if err != nil {
		return nil, err
	}
	resp, err := xkms.GeneratePIVKey(s.ctx, &transport.GeneratePIVKeyRequest{
		Backend:   backend,
		Slot:      slot,
		Algorithm: localAlg,
		Subject:   slotName,
	})
	if err != nil {
		slog.Error("PIV generate local key failed", "slot", slot, "algorithm", algorithm, "error", err)
		if strings.Contains(err.Error(), "CKR_DEVICE_ERROR") {
			return nil, &WrappedError{Msg: "YubiKey device busy — close Yubico Authenticator or other apps using the YubiKey, then retry", Err: err}
		}
		return nil, err
	}
	return buildKeyResult(slot, algorithm, resp.Certificate), nil
}

// --- Shared helpers ---

// mapTransportSlots converts a ListPIVSlotsResponse into the GUI slot model,
// merging certificate status from the response with static slot metadata.
func (s *PIVService) mapTransportSlots(resp *transport.ListPIVSlotsResponse) []PIVSlot {
	slotStatusMap := make(map[string]transport.PIVSlotStatus, len(resp.Slots))
	for _, status := range resp.Slots {
		slotStatusMap[status.Slot] = status
	}

	slots := make([]PIVSlot, 0, len(pivSlotMeta))
	for _, meta := range pivSlotMeta {
		slot := PIVSlot{
			Slot:        meta.Slot,
			Name:        meta.Name,
			Description: meta.Description,
			HasCert:     false,
		}

		if status, ok := slotStatusMap[meta.Slot]; ok {
			slot.HasCert = status.HasCert
			slot.HasKey = status.HasCert || status.Algorithm != ""
			slot.Subject = status.Subject
			slot.Issuer = status.Issuer
			slot.Algorithm = status.Algorithm
			slot.KeySize = status.KeySize
			slot.NotAfter = status.NotAfter
			slot.Fingerprint = status.Fingerprint
			slot.Backend = status.Backend
			slot.BackendDisplayName = s.resolveBackendDisplayName(status.Backend)
		}

		slots = append(slots, slot)
	}
	return slots
}

// resolveXKMSBackendName translates a backend registry ID to the xkms
// library backend name using the registry's category field. For example,
// "tpm2-default" resolves to "tpm2". When no registry is set or the ID
// is not found, falls back to the backend type resolver (which queries
// AdminService.ListBackends for auto-detected backends not in the registry).
// If all lookups fail, the raw ID is returned unchanged.
func (s *PIVService) resolveXKMSBackendName(registryID string) string {
	if s.registry != nil {
		if rb, err := s.registry.Get(registryID); err == nil {
			return string(rb.Category)
		}
	}
	if s.backendTypeFn != nil {
		if bt := s.backendTypeFn(registryID); bt != "" {
			return bt
		}
	}
	return registryID
}

// kindOf returns the category of the registry entry chosen, or that of the
// tokens if the ID has no entry but names a token.
func (s *PIVService) kindOf(chosen string) string {
	if s.registry == nil {
		return ""
	}
	if entry, err := s.registry.Get(chosen); err == nil {
		return string(entry.Category)
	}
	if s.tokenOf(chosen) != (tokenIdentity{}) {
		return string(backendregistry.CategoryPKCS11)
	}
	return ""
}

// isRemoteBackend reports whether the registry lists the backend ID as one on a
// server.
func (s *PIVService) isRemoteBackend(registryID string) bool {
	if s.registry == nil {
		return false
	}
	entry, err := s.registry.Get(registryID)
	return err == nil && entry.Location == backendregistry.LocationRemote
}

// slotBackend is the backend of this computer that is chosen for PIV: its ID,
// the name under which the xkms library knows it, and the device it named when
// it was chosen. keys is the backend that had the name when the request came. The
// request uses no other one, also if the name gets another backend.
type slotBackend struct {
	id, name string
	device   deviceIdentity
	keys     xkms.ServiceBackend
}

// slotKey is the key in a PIV slot of backend, and the name under which the
// backend lists it. It stays the same key when the slot gets another one.
type slotKey struct {
	backend slotBackend
	name    string
	signer  crypto.Signer
}

// holdTokens keeps the connections to the tokens as they are until release is
// called: a token that connects, disconnects or takes the place of another one
// waits. A request must not call it again before it has released.
func (s *PIVService) holdTokens() (release func()) {
	if s.tokens == nil {
		return func() {}
	}
	s.tokens.inUse.RLock()
	return s.tokens.inUse.RUnlock
}

// localSlotBackend returns the backend of this computer that is chosen for
// PIV, for a request about slot that names no backend. It fails if the choice
// is one on a server, also after the app disconnected from it, and without a
// choice, because xkms would use its default backend.
func (s *PIVService) localSlotBackend(slot string) (slotBackend, error) {
	s.mu.RLock()
	onServer, chosen := s.client != nil || s.chosenOnServer, s.localBackend
	kind, device := s.chosenKind, s.chosenDevice
	s.mu.RUnlock()
	if onServer || s.isRemoteBackend(chosen) {
		// Before the name is resolved, which can call the server.
		return slotBackend{}, &WrappedError{Msg: "piv_service: slot " + slot, Err: ipc.ErrPIVSelectionOnServer}
	}
	if kind == "" {
		kind = s.resolveXKMSBackendName(chosen)
	}
	backend := slotBackend{id: chosen, name: kind, device: device}
	err := ipc.ErrPIVNoBackend
	if backend.name != "" {
		if backend.keys, err = registeredSlotBackend(backend.name); err == nil {
			err = s.checkDevice(backend)
		}
	}
	if err != nil {
		return slotBackend{}, &WrappedError{Msg: "piv_service: slot " + slot, Err: err}
	}
	return backend, nil
}

// localSlotKey returns the key in slot of the backend of this computer that is
// chosen for PIV. pivslot decides which key that is; the backend must also list
// it, or one key with the same public key.
func (s *PIVService) localSlotKey(ctx context.Context, slot string) (slotKey, error) {
	backend, err := s.localSlotBackend(slot)
	if err != nil {
		return slotKey{}, err
	}
	var name string
	signer, err := pivslot.BackendSigner(ctx, backend.keys, xkms.PIVSlot(slot))
	if err == nil {
		name, err = listedSlotKeyID(ctx, backend.keys, slot, signer.Public())
	}
	if err != nil {
		return slotKey{}, &WrappedError{Msg: fmt.Sprintf("piv_service: key of slot %s on backend %s", slot, backend.name), Err: err}
	}
	return slotKey{backend: backend, name: name, signer: signer}, nil
}

// registeredSlotBackend returns the backend that xkms knows as name. xkms knows
// every token by one name, and every TPM by another.
func registeredSlotBackend(name string) (xkms.ServiceBackend, error) {
	registered, err := xkms.GetBackend(name)
	if err != nil {
		switch name {
		case string(backendregistry.CategoryPKCS11):
			// The app registers this name when it connects a token.
			return nil, &SentinelCauseError{Sentinel: ipc.ErrPIVTokenNotChosen, Cause: err}
		case string(backendregistry.CategoryTPM2):
			return nil, &SentinelCauseError{Sentinel: ipc.ErrPIVTPMNotChosen, Cause: err}
		}
		return nil, err
	}
	return registered, nil
}

// checkDevice returns an error if the keys of backend are those of a PKCS#11
// token or a TPM, and that one is not shown to be the one that was chosen and
// the one that still has the name.
func (s *PIVService) checkDevice(backend slotBackend) error {
	registered, err := registeredSlotBackend(backend.name)
	if err != nil {
		return err
	}
	switch backend.keys.Type() {
	case xkms.StorePKCS11:
		if registered != backend.keys {
			return ipc.ErrPIVTokenNotChosen
		}
		return s.checkToken(backend.keys, backend.device.token)
	case xkms.StoreTPM2:
		if registered != backend.keys {
			return ipc.ErrPIVTPMNotChosen
		}
		return s.checkTPM(backend)
	}
	return nil
}

// checkToken returns an error if chosen is not the token that registered uses,
// or is not connected. registered stays after its token is disconnected.
func (s *PIVService) checkToken(registered xkms.ServiceBackend, chosen tokenIdentity) error {
	if token, ok := connectedTokenOf(registered); !ok || token != chosen.connectedToken {
		return ipc.ErrPIVTokenNotChosen
	}
	present, err := s.presentToken(chosen.module, chosen.slot)
	if err != nil {
		return &SentinelCauseError{Sentinel: ipc.ErrPIVTokenNotChosen, Cause: err}
	}
	if chosen.serial == "" || present.Serial != chosen.serial || present.Label != chosen.label {
		return ipc.ErrPIVTokenNotChosen
	}
	return nil
}

// checkTPM returns an error if the keys of backend are not on the TPM device of
// the chosen backend, or on a TPM of another computer. The TPM that the app
// found itself has no registry entry and is chosen by the name of the backend, so
// only its address is checked.
func (s *PIVService) checkTPM(backend slotBackend) error {
	provider, ok := backend.keys.KeyProvider().(interface {
		TPM() xkms.TrustedPlatformModule
	})
	if !ok {
		return ipc.ErrPIVTPMNotChosen
	}
	tpm := provider.TPM()
	if tpm == nil || !isLocalTPM(tpm.Device()) {
		return ipc.ErrPIVTPMNotChosen
	}
	if backend.device.tpm == "" && backend.id == backend.name && !s.isRegistered(backend.id) {
		return nil
	}
	if tpm.Device() != backend.device.tpm {
		return ipc.ErrPIVTPMNotChosen
	}
	return nil
}

// isLocalTPM reports whether device is a TPM of this computer: the path of a
// device file or a local socket, or tcp:// with a loopback address. A host name
// is not an address, also "localhost": what it stands for can change.
func isLocalTPM(device string) bool {
	scheme, address, isURL := strings.Cut(device, "://")
	if !isURL {
		return device != ""
	}
	host, _, err := net.SplitHostPort(address)
	if scheme != "tcp" || err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// isRegistered reports whether the registry has an entry with the ID.
func (s *PIVService) isRegistered(registryID string) bool {
	if s.registry == nil {
		return false
	}
	_, err := s.registry.Get(registryID)
	return err == nil
}

// presentToken reads from the module which token is in slot now. It fails if
// the app has no connection to that slot.
func (s *PIVService) presentToken(module string, slot uint) (*xkms.PKCS11SlotInfo, error) {
	if s.tokens == nil {
		return nil, ErrPKCS11ServiceNotInitialized
	}
	manager := s.tokens.GetManager()
	if manager == nil {
		return nil, ErrPKCS11ServiceNotInitialized
	}
	if _, err := manager.GetConnection(module, slot); err != nil {
		return nil, err
	}
	slots, err := manager.RefreshSlots(module)
	if err != nil {
		return nil, err
	}
	for i := range slots {
		if slots[i].SlotID == slot && slots[i].TokenPresent {
			return &slots[i], nil
		}
	}
	return nil, ErrPKCS11SlotNotFound
}

// tokenCertificate returns the certificate that req asks for, read over the
// connection that the keys of backend use. xkms has the certificate store of a
// token apart from its keys, so the store under the name can be that of another
// token, and two tokens can have the same key with different certificates.
func (s *PIVService) tokenCertificate(backend slotBackend, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if s.tokenCertificates == nil {
		return nil, ipc.ErrPIVTokenNotChosen
	}
	store := s.tokenCertificates(backend.keys)
	if store == nil {
		return nil, ipc.ErrPIVTokenNotChosen
	}
	slot := xkms.PIVSlot(strings.ToLower(req.Slot))
	if xkms.ValidatePIVSlot(slot) != nil {
		return nil, xkms.ErrPIVInvalidSlot
	}
	format := xkms.PIVFormatPEM
	switch req.Format {
	case "pem", "PEM":
	case "der", "DER":
		format = xkms.PIVFormatDER
	default:
		return nil, xkms.ErrPIVInvalidFormat
	}
	data, err := store.Export(slot, format)
	if err != nil {
		return nil, err
	}
	return &transport.GetPIVCertificateResponse{Slot: req.Slot, Certificate: data, Format: req.Format}, nil
}

// checkDeviceCertificate returns an error if backend is a PKCS#11 token and the
// certificate pub belongs to does not match the token's key in slot.
func (s *PIVService) checkDeviceCertificate(ctx context.Context, backend slotBackend, slot string, pub crypto.PublicKey) error {
	if backend.keys.Type() != xkms.StorePKCS11 {
		return nil
	}
	signer, err := pivslot.BackendSigner(ctx, backend.keys, xkms.PIVSlot(strings.ToLower(slot)))
	if err != nil {
		return err
	}
	if !samePublicKey(signer.Public(), pub) {
		return ipc.ErrPIVTokenNotChosen
	}
	// The token can have been replaced since the certificate was read.
	return s.checkDevice(backend)
}

// connectedToken says which token a PKCS#11 backend is connected to.
type connectedToken struct {
	library, label string
	slot           uint
}

// tokenIdentity is the token in a slot of a PKCS#11 module. The serial number
// tells it from another token that is put in the same slot.
type tokenIdentity struct {
	connectedToken
	module, serial string
}

// deviceIdentity is the token, or the path of the TPM device, that a backend ID
// names. It is empty for a backend of another kind, and for a device that is not
// known.
type deviceIdentity struct {
	token tokenIdentity
	tpm   string
}

// deviceOf returns the device that the backend ID chosen names now.
func (s *PIVService) deviceOf(chosen string) deviceIdentity {
	return deviceIdentity{token: s.tokenOf(chosen), tpm: s.tpmDeviceOf(chosen)}
}

// tpmDeviceOf returns the path of the TPM device of the registry entry chosen.
// An entry that comes from the configuration file does not have it, so it is
// read there.
func (s *PIVService) tpmDeviceOf(chosen string) string {
	if s.registry == nil {
		return ""
	}
	entry, err := s.registry.Get(chosen)
	if err != nil || entry.Category != backendregistry.CategoryTPM2 || entry.Location != backendregistry.LocationLocal {
		return ""
	}
	if device, ok := entry.MetadataSnapshot()["device"]; ok {
		return cmp.Or(device, defaultTPMDevice) // as AdminService saves it
	}
	cfg, err := config.Load()
	if err != nil {
		return ""
	}
	for _, local := range cfg.Backends.Local {
		if local.ID == chosen && local.TPM2 != nil {
			return local.TPM2.Device
		}
	}
	return ""
}

// tokenOf returns the token that the backend ID chosen names, as the registry
// lists it now: the token in one slot of a module, or the only token of a
// module. It is empty if there is no such token, or more than one. The registry
// changes the slots of a module in one step, so the list has all of them. The metadata
// of an entry that is not of a slot can change at any time, so only entries with
// the ID of a slot are read.
func (s *PIVService) tokenOf(chosen string) tokenIdentity {
	if s.registry == nil {
		return tokenIdentity{}
	}
	var found tokenIdentity
	for _, entry := range s.registry.List() {
		if !strings.Contains(entry.ID, "-slot-") || !strings.HasPrefix(entry.ID, chosen) {
			continue
		}
		metadata := entry.MetadataSnapshot()
		slot, err := strconv.ParseUint(metadata[slotBackendMetadataKey], 10, 0)
		module := metadata["module_id"]
		if err != nil || entry.ID != slotBackendID(module, uint(slot)) {
			continue
		}
		token := tokenIdentity{
			connectedToken: connectedToken{
				library: metadata["library_path"], label: metadata["token_label"], slot: uint(slot),
			},
			module: module, serial: metadata["token_serial"],
		}
		if entry.ID == chosen {
			return token
		}
		if module != chosen || token.label == "" && token.serial == "" {
			continue // of another module, or not a token that can be used
		}
		if found != (tokenIdentity{}) {
			return tokenIdentity{}
		}
		found = token
	}
	return found
}

// connectedTokenOf reads the token from the configuration of the backend's key
// provider. The SDK does not export the type of that provider, so the fields
// are read by name; false if one is missing.
func connectedTokenOf(backend xkms.ServiceBackend) (connectedToken, bool) {
	provider := backend.KeyProvider()
	if provider == nil {
		return connectedToken{}, false
	}
	method := reflect.ValueOf(provider).MethodByName("Config")
	if !method.IsValid() || method.Type().NumIn() != 0 || method.Type().NumOut() != 1 {
		return connectedToken{}, false
	}
	cfg := reflect.Indirect(method.Call(nil)[0])
	if cfg.Kind() != reflect.Struct {
		return connectedToken{}, false
	}
	library, label, slot := cfg.FieldByName("Library"), cfg.FieldByName("TokenLabel"), reflect.Indirect(cfg.FieldByName("Slot"))
	if library.Kind() != reflect.String || label.Kind() != reflect.String || !slot.IsValid() || !slot.CanInt() || slot.Int() < 0 {
		return connectedToken{}, false
	}
	return connectedToken{library: library.String(), label: label.String(), slot: uint(slot.Int())}, true
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b)
}

// listedSlotKeyID returns the ID of the platform's own key that the backend
// lists with the public key pub, which is the key of slot. A key that states
// slot comes first, then one that states no slot and has the slot's key name,
// then one with a name of its own (see ownNameKeyID).
func listedSlotKeyID(ctx context.Context, backend xkms.ServiceBackend, slot string, pub crypto.PublicKey) (string, error) {
	listed, err := backend.ListKeys(ctx)
	if err != nil {
		return "", err
	}
	var inSlot, named []*xkms.KeyAttributes
	for _, attrs := range listed {
		switch {
		case attrs == nil || !xkms.ScopeIsSystem(attrs.TenantID):
		case strings.EqualFold(attrs.PIVSlot, slot):
			inSlot = append(inSlot, attrs)
		case attrs.PIVSlot == "" && attrs.CN == "piv-"+slot:
			named = append(named, attrs)
		}
	}
	for _, attrs := range append(inSlot, named...) {
		signer, err := backend.Signer(ctx, attrs)
		if err != nil {
			return "", err
		}
		if samePublicKey(signer.Public(), pub) {
			return attrs.CN, nil
		}
	}
	return ownNameKeyID(ctx, backend, listed, pub)
}

// ownNameKeyID returns the ID of the listed key with the public key pub when
// neither its slot nor its name says that it is the key of a slot. It must be
// the only listed key with pub, be the platform's own, state no slot, and have
// a name that no other listed key has, because xkms finds it by that name.
func ownNameKeyID(ctx context.Context, backend xkms.ServiceBackend, listed []*xkms.KeyAttributes, pub crypto.PublicKey) (string, error) {
	var match *xkms.KeyAttributes
	names := map[string]int{}
	for _, attrs := range listed {
		if attrs == nil {
			continue
		}
		names[attrs.CN]++
		if attrs.SymmetricAlgorithm != "" {
			continue // has no public key
		}
		signer, err := backend.Signer(ctx, attrs)
		if err != nil {
			// This key could have pub too.
			return "", &SentinelCauseError{Sentinel: ipc.ErrPIVKeyNotListed, Cause: err}
		}
		if !samePublicKey(signer.Public(), pub) {
			continue
		}
		if match != nil {
			return "", ipc.ErrPIVKeyNotListed
		}
		match = attrs
	}
	if match == nil || !xkms.ScopeIsSystem(match.TenantID) || match.PIVSlot != "" || names[match.CN] > 1 {
		return "", ipc.ErrPIVKeyNotListed
	}
	return match.CN, nil
}

// resolveBackendDisplayName looks up the display name for a backend ID from
// the registry. Returns an empty string if the registry is nil or the backend
// is not found.
func (s *PIVService) resolveBackendDisplayName(backendID string) string {
	if s.registry == nil || backendID == "" {
		return ""
	}
	rb, err := s.registry.Get(backendID)
	if err != nil {
		return ""
	}
	return rb.DisplayName
}

// parseCertificateResponse decodes a PEM certificate response into a PIVCertificate.
// Data that cannot be decoded is a certificate that cannot be read, and never
// ErrPIVNoCertificate: the slot is not empty.
func parseCertificateResponse(slot string, certData []byte) (*PIVCertificate, error) {
	block, _ := pem.Decode(certData)
	if block == nil {
		return nil, certificateReadError(slot, ErrPIVInvalidPEM, false)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, certificateReadError(slot, err, false)
	}

	fingerprint := sha256.Sum256(cert.Raw)

	return &PIVCertificate{
		Slot:         slot,
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		SerialNumber: cert.SerialNumber.Text(16),
		Algorithm:    certAlgorithmName(cert),
		KeySize:      certKeySize(cert),
		NotBefore:    cert.NotBefore.Format(time.RFC3339),
		NotAfter:     cert.NotAfter.Format(time.RFC3339),
		Fingerprint:  hex.EncodeToString(fingerprint[:]),
		PEM:          string(certData),
	}, nil
}

// buildKeyResult extracts metadata from a PEM certificate returned by a
// key generation operation and produces a PIVGenerateKeyResult.
func buildKeyResult(slot, algorithm string, certPEM []byte) *PIVGenerateKeyResult {
	var keySize int
	var subject string
	if len(certPEM) > 0 {
		block, _ := pem.Decode(certPEM)
		if block != nil {
			cert, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr == nil {
				keySize = certKeySize(cert)
				subject = cert.Subject.String()
			}
		}
	}
	return &PIVGenerateKeyResult{
		Slot:      slot,
		Algorithm: algorithm,
		KeySize:   keySize,
		Subject:   subject,
		Message:   fmt.Sprintf("Key generated in slot %s using %s", slot, algorithm),
	}
}

// certAlgorithmName returns the human-readable name for a certificate's public key algorithm.
func certAlgorithmName(cert *x509.Certificate) string {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		return "RSA"
	case x509.ECDSA:
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	default:
		return "Unknown"
	}
}

// certKeySize returns the key size in bits for a certificate's public key.
func certKeySize(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return pub.Curve.Params().BitSize
	case interface{ Size() int }:
		// RSA keys implement Size() returning bytes.
		return pub.Size() * 8
	default:
		if cert.PublicKeyAlgorithm == x509.Ed25519 {
			return 256
		}
		return 0
	}
}
