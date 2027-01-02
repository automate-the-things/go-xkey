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
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
)

// StorageType indicates where a sealed blob is physically stored.
type StorageType string

const (
	// StorageTypeDisk stores sealed blobs on the filesystem.
	StorageTypeDisk StorageType = "disk"

	// StorageTypeNVRAM is recorded on blobs that an older version sealed with
	// this choice. They are on the filesystem too, and no new blob gets it.
	StorageTypeNVRAM StorageType = "nvram"
)

// Seal service errors.
var (
	ErrSealTPMNotAvailable    = errors.New("seal_service: TPM not available")
	ErrSealNotSupported       = errors.New("seal_service: sealer does not support sealing")
	ErrSealCheckFailed        = errors.New("seal_service: the sealing check ended without an answer")
	ErrSealInvalidLabel       = errors.New("seal_service: label is required")
	ErrSealInvalidData        = errors.New("seal_service: data is required")
	ErrSealBlobNotFound       = errors.New("seal_service: sealed blob not found")
	ErrSealStorageFailed      = errors.New("seal_service: storage operation failed")
	ErrSealDecodeFailed       = errors.New("seal_service: base64 decode failed")
	ErrSealMarshalFailed      = errors.New("seal_service: JSON marshal failed")
	ErrSealUnmarshalFailed    = errors.New("seal_service: JSON unmarshal failed")
	ErrSealPasswordRequired   = errors.New("seal_service: password required for this blob")
	ErrSealPolicyMismatch     = errors.New("seal_service: password does not match")
	ErrSealStorageDirNotSet   = errors.New("seal_service: storage directory not configured")
	ErrSealStorageDirRelative = errors.New("seal_service: storage directory must be an absolute path")
	ErrSealBackendNotFound    = errors.New("seal_service: requested backend not registered")
	ErrSealPolicyRequiresTPM  = errors.New("seal_service: a TPM policy requires the tpm2 backend")
	ErrSealNoClient           = errors.New("seal_service: SDK client not available")
	ErrSealInvalidStorageType = errors.New("seal_service: unsupported storage type")

	// ErrSealBlobBackendIDMissing indicates a sealed blob record on disk has
	// no backend_id. Every blob written by this version sets it; a record
	// without one predates that and cannot be read.
	ErrSealBlobBackendIDMissing = errors.New("seal_service: sealed blob record has no backend_id")

	// ErrSealInvalidBlobID indicates a blob ID supplied by the frontend is
	// not a well-formed blob ID (see validateBlobID). Returned before the ID
	// is joined into a filesystem path by blobPath.
	ErrSealInvalidBlobID = errors.New("seal_service: invalid blob ID")

	// ErrSealStorageNotReady is returned while the data directory that holds
	// the sealed blobs is not open.
	ErrSealStorageNotReady = errors.New("seal_service: storage of sealed data is not open")

	// ErrSealObjectLeft is returned, with the object's name, when a sealed
	// object stays, or may stay, on the TPM after a failed seal or after its
	// record was deleted.
	ErrSealObjectLeft = errors.New("seal_service: sealed object left on the TPM")

	// errSealServerObject is the cause of an ErrSealObjectLeft for an object
	// on the TPM of a server: the server's API does not say whether it keeps
	// the object, and has no call that removes one.
	errSealServerObject = errors.New("seal_service: the removal of a sealed object on a server cannot be confirmed")

	// errSealRecordGone is the cause of an ErrSealObjectLeft for an object on
	// xKey's own TPM whose blob has no record. It does not match
	// ErrSealBlobNotFound, which means that there is nothing left to delete.
	errSealRecordGone = errors.New("seal_service: the record of the sealed blob is gone")
)

// maxBlobIDLength bounds the length of a blob ID. SealData generates IDs by
// hex-encoding 16 random bytes (32 characters); this cap leaves headroom
// for pre-existing on-disk blobs with hand-assigned, human-readable IDs
// (e.g. records migrated from an earlier version) while still rejecting
// pathological input before it reaches the filesystem.
const maxBlobIDLength = 128

// validateBlobID rejects blob IDs that are not a strict charset: ASCII
// letters, digits, hyphens, and underscores only. Every ID SealData
// generates (hex.EncodeToString of 16 random bytes) satisfies it, as does
// every hand-assigned ID found in on-disk blobs from earlier versions. Blob
// IDs arrive from the frontend and reach the filesystem via blobPath; every
// exported method that accepts one calls validateBlobID first, so path
// traversal segments and separators (e.g. "../../etc/passwd", "a/b", a
// leading ".") can never reach os.Stat, os.Remove, or os.ReadFile.
func validateBlobID(id string) error {
	if id == "" || len(id) > maxBlobIDLength {
		return ErrSealInvalidBlobID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c == '-' || c == '_':
		default:
			return ErrSealInvalidBlobID
		}
	}
	return nil
}

// Argon2id parameters for password hashing.
const (
	argon2Time    = 1
	argon2Memory  = 64 * 1024
	argon2Threads = 4
	argon2KeyLen  = 32
	argon2SaltLen = 16
)

// sealedObjectPrefix prefixes the name of the TPM sealed object each tpm2
// blob is sealed as. Every blob gets an object of its own, so each carries
// its own policy binding and can be deleted, with its assignment, on its own.
const sealedObjectPrefix = "xkey-sealed-"

// systemSealLabels identifies labels that belong to the "system" category.
// System blobs cannot be deleted from the Sealed Data UI.
// NOTE: user_pin is intentionally NOT in this list. It is managed via the
// Settings > Security > Auto-unlock toggle, but users may also delete it
// directly from the Sealed Data view, which disables auto-unlock.
var systemSealLabels = map[string]struct{}{
	"password_master_key":    {},
	"auto-unseal-passphrase": {},
	"barrier_password":       {},
}

// classifyCategory returns "system" for well-known internal labels, "user" otherwise.
func classifyCategory(label string) string {
	if _, ok := systemSealLabels[label]; ok {
		return "system"
	}
	return "user"
}

// sealerMetadata holds static metadata for known sealing backends.
type sealerMetadata struct {
	Label          string
	Description    string
	HardwareBacked bool
	SecurityLevel  xkms.SecurityLevel
}

// knownSealerMeta maps backend names to their display metadata.
// SecurityLevel values: 0=Low (software), 3=VeryHigh (TPM2)
var knownSealerMeta = map[string]sealerMetadata{
	string(xkms.BackendTypeTPM2): {
		Label:          "TPM 2.0",
		Description:    "Hardware-bound sealing using the Trusted Platform Module. Keys never leave the TPM chip.",
		HardwareBacked: true,
		SecurityLevel:  xkms.SecurityLevelVeryHigh,
	},
	string(xkms.BackendTypeSoftware): {
		Label:          "Software AES-256-GCM",
		Description:    "Software-based sealing with a filesystem-protected master key. No special hardware required.",
		HardwareBacked: false,
		SecurityLevel:  xkms.SecurityLevelLow,
	},
}

// SealerInfo describes an available sealing backend for the frontend.
type SealerInfo struct {
	ID             string            `json:"id"`
	Available      bool              `json:"available"`
	HardwareBacked bool              `json:"hardware_backed"`
	SecurityLevel  uint8             `json:"security_level"` // 0=Low, 1=Medium, 2=High, 3=VeryHigh
	Label          string            `json:"label"`
	Description    string            `json:"description"`
	IsDefault      bool              `json:"is_default"`
	Details        map[string]string `json:"details,omitempty"`
	Error          string            `json:"error,omitempty"` // why the check failed; Available is then false
}

// AvailableSealers returns the sealing backends that can seal and those whose
// check failed, sorted by label. A failed check is an entry that is not
// Available and holds its Error: Wails drops a result that comes with a Go
// error, and one failure must not hide the working backends. A missing client
// and a backend that is not registered or cannot seal are left out.
func (s *SealService) AvailableSealers() []SealerInfo {
	var infos []SealerInfo

	client, clientErr := s.getClient()
	if clientErr != nil {
		s.log.Debug("AvailableSealers: no client available", "error", clientErr)
		return infos
	}

	for name, meta := range knownSealerMeta {
		available, err := s.checkSealer(context.Background(), client, name)
		if err == nil && !available {
			continue
		}

		info := SealerInfo{
			ID:             name,
			Available:      available,
			IsDefault:      name == s.defaultBackend,
			Label:          meta.Label,
			Description:    meta.Description,
			HardwareBacked: meta.HardwareBacked,
			SecurityLevel:  uint8(meta.SecurityLevel),
			Details:        s.sealerDetails(name),
		}
		if err != nil {
			s.log.Warn("sealing backend check failed", "backend", name, "error", err)
			info.Error = err.Error()
		}
		infos = append(infos, info)
	}

	// Sort alphabetically by label for consistent UI ordering.
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].Label < infos[j].Label
	})

	return infos
}

// checkSealer asks client whether backend can seal. A backend that is not
// registered cannot, without an error. A check that panicked or gave no answer
// failed.
func (s *SealService) checkSealer(ctx context.Context, client xkms.Client, backend string) (canSeal bool, retErr error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in the sealing check", "backend", backend, "recover", r)
			canSeal, retErr = false, ErrSealCheckFailed
		}
	}()

	resp, err := client.CanSeal(ctx, backend)
	if errors.Is(err, xkms.ServiceErrBackendNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if resp == nil {
		return false, ErrSealCheckFailed
	}
	return resp.CanSeal, nil
}

// sealerDetails returns backend-specific display details for the given backend.
func (s *SealService) sealerDetails(backend string) map[string]string {
	details := make(map[string]string)
	switch backend {
	case string(xkms.BackendTypeSoftware):
		details["storage_dir"] = s.storageDir
	case string(xkms.BackendTypeTPM2):
		details["srk_handle"] = "0x81000002"
		details["storage_dir"] = s.storageDir
	}
	return details
}

// SealedBlobEntry is the frontend-facing representation of a sealed blob.
type SealedBlobEntry struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	SizeBytes int    `json:"size_bytes"`

	// TPMPolicy names the TPM policy the blob is bound to: "platform", a
	// named policy, or empty for none.
	TPMPolicy string `json:"tpm_policy"`

	// PasswordProtected reports whether unsealing takes a password.
	PasswordProtected bool `json:"password_protected"`

	CreatedAt   string `json:"created_at"`
	Category    string `json:"category"`
	BackendID   string `json:"backend_id"`   // which backend sealed this blob
	StorageType string `json:"storage_type"` // "disk" or "nvram"

	// local reports whether the blob was sealed by xKey's own backends, and
	// not by those of a server. The frontend does not get it.
	local bool
}

// SealRequest holds the parameters for a seal operation.
type SealRequest struct {
	Label string `json:"label"`
	Data  string `json:"data"` // base64-encoded plaintext

	// TPMPolicy names the TPM policy the blob is bound to (tpm2 backend
	// only): "platform" for the built-in platform policy, a named policy,
	// or empty for none.
	TPMPolicy string `json:"tpm_policy"`

	// Password, when set, is also required to unseal. On the tpm2 backend
	// it is the sealed object's TPM authorization value -- with a policy,
	// the policy's password branch, which unseals even after the PCRs
	// change -- and on other backends a software check.
	Password string `json:"password"`

	Backend     string `json:"backend"`      // "tpm2", "software", etc. Empty = default
	StorageType string `json:"storage_type"` // "disk", the only one accepted. Empty = "disk"
}

// sealedBlobStorage is the internal on-disk representation.
type sealedBlobStorage struct {
	ID          string           `json:"id"`
	Label       string           `json:"label"`
	SizeBytes   int              `json:"size_bytes"`
	TPMPolicy   string           `json:"tpm_policy,omitempty"`
	HasPassword bool             `json:"has_password,omitempty"`
	Password    string           `json:"password,omitempty"` // argon2id hash; set for non-TPM backends only
	Local       bool             `json:"local,omitempty"`    // sealed through xKey's own backends, not a server
	Category    string           `json:"category,omitempty"`
	BackendID   string           `json:"backend_id,omitempty"`   // backend registry ID that sealed this blob
	StorageType string           `json:"storage_type,omitempty"` // "disk" or "nvram"
	NVIndex     uint32           `json:"nv_index,omitempty"`     // NV RAM base index (when StorageType = "nvram")
	SealedData  *xkms.SealedData `json:"sealed_data"`
	CreatedAt   time.Time        `json:"created_at"`
}

// SealService exposes seal/unseal operations to the frontend via the
// go-xkms SDK transport.Client interface. All sealing operations are
// delegated to the SDK client, which handles backend routing.
//
// Backend selection priority (highest to lowest):
//  1. TPM2 -- hardware-bound keys, highest security
//  2. Software -- AES-256-GCM with filesystem-protected master key
//
// The default backend is auto-selected based on what is available.
type SealService struct {
	mu             sync.RWMutex
	ctx            context.Context
	log            *slog.Logger
	storageDir     string
	notReady       bool                       // the data directory is not open; see WithDataDirPending
	preMount       bool                       // preMountDir is set; see passphraseStore
	preMountDir    string                     // storageDir before the data directory was open
	preMountLeft   map[string]pendingDeletion // pending of the store in preMountDir
	tpmAccessor    *TPMAccessor               // kept for NV RAM operations
	tpmPolicies    *TPMPolicyService
	localClient    xkms.Client         // embedded local client (always available after init)
	clientFunc     func() xkms.Client  // remote server client provider
	defaultBackend string              // default backend name
	backend        xkms.StorageBackend // barrier-encrypted storage (nil = direct disk fallback)
	blobPrefix     string              // key prefix for backend storage (e.g. "sealed/")
	auditLog       atomic.Pointer[audit.Logger]

	// syncDir makes the removal of a file from a directory durable.
	syncDir func(dir string) error

	// pending holds, by blob ID, the deletions that took a record out of view
	// and did not finish, so that the next deletion of the blob can finish
	// them. mu guards it.
	pending map[string]pendingDeletion

	// policy is the enterprise policy section whose UserCanManageSealedData
	// field gates SealData and DeleteBlob. nil in personal mode. See
	// SetPolicy.
	policy atomic.Pointer[config.PolicySection]
}

// SealServiceOption configures a SealService.
type SealServiceOption func(*SealService)

// WithDataDirPending says that storageDir holds only what the auto-unseal of
// the encrypted volume needs before the data directory is open. Until
// OpenSealStorage or SetBackend names the storage in it, every other use of the
// sealed blobs returns ErrSealStorageNotReady. The auto-unseal keeps its blob
// in storageDir also after that; see passphraseStore.
func WithDataDirPending() SealServiceOption {
	return func(s *SealService) {
		s.notReady = true
		s.preMount = true
		s.preMountDir = s.storageDir
		s.preMountLeft = make(map[string]pendingDeletion)
	}
}

// passphraseStore returns the service that holds the sealed passphrase of the
// encrypted volume. The passphrase is read before the volume is mounted, so it
// stays in the directory this service was created with, whatever storage the
// other blobs moved to. It is sealed through the same clients, TPM and policy.
// Each call returns the same store with the present settings: the deletions that
// did not finish are kept from one call to the next. The caller deletes from it
// only while no other caller does.
func (s *SealService) passphraseStore() *SealService {
	if !s.preMount {
		return s
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	store := &SealService{
		ctx:            s.ctx,
		log:            s.log,
		storageDir:     s.preMountDir,
		tpmAccessor:    s.tpmAccessor,
		tpmPolicies:    s.tpmPolicies,
		localClient:    s.localClient,
		clientFunc:     s.clientFunc,
		defaultBackend: s.defaultBackend,
		syncDir:        s.syncDir,
		pending:        s.preMountLeft,
	}
	store.auditLog.Store(s.auditLog.Load())
	store.policy.Store(s.policy.Load())
	return store
}

// holds reports whether the store has a record of the blob id, also one that
// cannot be read, or a deletion of it that did not finish.
func (s *SealService) holds(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.pending[id]; ok {
		return true
	}
	_, err := s.loadBlobByID(id)
	return !errors.Is(err, ErrSealBlobNotFound)
}

// NewSealService creates a new SealService that stores sealed blobs in storageDir.
func NewSealService(storageDir string, opts ...SealServiceOption) *SealService {
	s := &SealService{
		log:            slog.Default().With("component", "seal_service"),
		storageDir:     storageDir,
		defaultBackend: string(xkms.BackendTypeTPM2),
		syncDir:        syncDirectory,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// requireReady returns ErrSealStorageNotReady until the data directory is
// open.
func (s *SealService) requireReady() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.notReady {
		return ErrSealStorageNotReady
	}
	return nil
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *SealService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetLocalClient sets the embedded local client for seal/unseal operations.
// The local client is always available after initialization and provides
// access to locally configured backends (software, TPM2, PKCS#11).
func (s *SealService) SetLocalClient(c xkms.Client) {
	s.localClient = c
}

// SetClientFunc sets the function used to obtain a remote SDK client for
// seal/unseal operations when connected to a remote xkmsd server.
func (s *SealService) SetClientFunc(fn func() xkms.Client) {
	s.clientFunc = fn
}

// getClient returns the best available SDK client. It prefers the remote
// server client (when connected) and falls back to the embedded local
// client. Returns ErrSealNoClient if neither is available.
func (s *SealService) getClient() (xkms.Client, error) {
	client, _, err := s.resolveClient()
	return client, err
}

// resolveClient returns the best available SDK client, as getClient does,
// and whether it is the embedded local client.
func (s *SealService) resolveClient() (xkms.Client, bool, error) {
	// Prefer remote server client when connected.
	if s.clientFunc != nil {
		if client := s.clientFunc(); client != nil {
			return client, false, nil
		}
	}
	// Fall back to embedded local client.
	if s.localClient != nil {
		return s.localClient, true, nil
	}
	return nil, false, ErrSealNoClient
}

// SetTPMAccessor sets the shared TPMAccessor used for serialized TPM access.
// The TPM accessor is kept for NV RAM operations but sealing operations
// are now routed through the SDK client.
func (s *SealService) SetTPMAccessor(a *TPMAccessor) {
	s.tpmAccessor = a
}

// SetTPMPolicyService sets the TPM policy service that records, in local
// mode, which named policy each local tpm2 blob is bound to.
func (s *SealService) SetTPMPolicyService(svc *TPMPolicyService) {
	s.tpmPolicies = svc
}

// SetBackend sets the storage backend used for blob persistence. When set,
// all blob I/O is routed through this backend (typically the barrier for
// transparent encryption). When nil, blobs are written directly to disk.
func (s *SealService) SetBackend(b xkms.StorageBackend, prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backend = b
	s.blobPrefix = prefix
	if b != nil {
		s.notReady = false
	}
}

// Backend returns the current storage backend, or nil if direct disk I/O is used.
func (s *SealService) Backend() xkms.StorageBackend {
	return s.backend
}

// SetAuditLogger sets the audit logger for security event logging.
func (s *SealService) SetAuditLogger(l audit.Logger) {
	s.auditLog.Store(&l)
}

// SetPolicy installs the enterprise policy section that gates SealData and
// DeleteBlob. The GUI calls this with config.DefaultPolicy() before SO
// login and the verified section afterward; see startupEnterprisePolicy and
// applyVerifiedEnterprisePolicy in pkg/gui/enterprise_policy.go.
func (s *SealService) SetPolicy(pol *config.PolicySection) {
	s.policy.Store(pol)
}

// requireManageSealedData returns a *PolicyDeniedError, and logs it, if
// enterprise policy's UserCanManageSealedData is false. The request is
// refused either way, but OpPolicyDenied is SeveritySecurity: if the audit
// write itself fails, that failure is joined onto the denial so the caller
// sees both.
func (s *SealService) requireManageSealedData(operation string) error {
	pol := s.policy.Load()
	if pol == nil || pol.UserCanManageSealedData {
		return nil
	}
	err := &PolicyDeniedError{Field: "user_can_manage_sealed_data"}
	if auditErr := s.logSealEvent(audit.OpPolicyDenied, false, err, map[string]any{"operation": operation}); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	return err
}

// logSealEvent logs a seal-related audit event. Seal, unseal, and blob
// deletion are all SeveritySecurity, so the caller must propagate a
// non-nil return and fail the request rather than proceed unaudited.
func (s *SealService) logSealEvent(op audit.OperationType, success bool, err error, details map[string]any) error {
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

// BestSealer returns the most secure available sealer, or nil if none available.
// It picks the sealer with the highest SecurityLevel; ties are broken
// alphabetically by ID for determinism. A backend whose check failed is left
// out.
func (s *SealService) BestSealer() *SealerInfo {
	var best *SealerInfo
	for _, info := range s.AvailableSealers() {
		if !info.Available {
			continue
		}
		if best == nil || info.SecurityLevel > best.SecurityLevel ||
			(info.SecurityLevel == best.SecurityLevel && info.ID < best.ID) {
			best = &info
		}
	}
	return best
}

// SetDefaultBackend sets the default backend used when SealRequest.Backend is empty.
// If backend is not a recognized seal-namespace backend ID (i.e. not in
// knownSealerMeta), auto-select the best available backend instead.
// This guards against callers passing raw barrier strategy names
// ("passphrase", "pkcs11") which do not exist as seal backends and would
// cause CanSeal to always return false.
func (s *SealService) SetDefaultBackend(backend string) {
	if _, ok := knownSealerMeta[backend]; !ok {
		s.autoSelectDefault()
		return
	}
	s.defaultBackend = backend
}

// AutoSelectDefault queries available backends via the SDK and selects
// the highest-security-level backend as the default.
func (s *SealService) AutoSelectDefault() {
	s.autoSelectDefault()
}

// autoSelectDefault picks the best available backend as the default.
// Priority is determined by SecurityLevel: VeryHigh (TPM2) > Low (Software).
func (s *SealService) autoSelectDefault() {
	client, err := s.getClient()
	if err != nil {
		return
	}

	type sealerWithLevel struct {
		name  string
		level xkms.SecurityLevel
	}
	var available []sealerWithLevel

	ctx := context.Background()
	for name, meta := range knownSealerMeta {
		resp, canErr := client.CanSeal(ctx, name)
		if canErr == nil && resp != nil && resp.CanSeal {
			available = append(available, sealerWithLevel{name: name, level: meta.SecurityLevel})
		}
	}

	if len(available) == 0 {
		return
	}

	// Sort by SecurityLevel descending, then by name for stability.
	sort.Slice(available, func(i, j int) bool {
		if available[i].level != available[j].level {
			return available[i].level > available[j].level
		}
		return available[i].name < available[j].name
	})

	s.defaultBackend = available[0].name
}

// DefaultBackend returns the current default backend name.
func (s *SealService) DefaultBackend() string {
	return s.defaultBackend
}

// OpenSealStorage moves the sealed blobs of s to dir, an absolute path in the
// data directory that the application has checked and opened, and makes them
// usable. It is no method of the service, so the frontend cannot call it.
func OpenSealStorage(s *SealService, dir string) error {
	return s.setStorageDir(dir)
}

// setStorageDir updates the storage directory to newDir. The new directory
// must be an absolute path. See OpenSealStorage.
func (s *SealService) setStorageDir(newDir string) error {
	if newDir == "" {
		return ErrSealStorageDirNotSet
	}
	if !filepath.IsAbs(newDir) {
		return ErrSealStorageDirRelative
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.storageDir = newDir
	if err := os.MkdirAll(newDir, 0700); err != nil {
		return err
	}
	s.notReady = false
	return nil
}

// StorageDir returns the current storage directory path.
func (s *SealService) StorageDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.storageDir
}

// CanSeal returns true if the default backend is available and supports sealing.
// A backend that is not registered is "not available", not an error. A missing
// client (ErrSealNoClient) and a check that failed, panicked or gave no answer
// are errors: nothing is known about the backend then.
func (s *SealService) CanSeal() (bool, error) {
	client, err := s.getClient()
	if err != nil {
		return false, err
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	return s.checkSealer(ctx, client, s.defaultBackend)
}

// blobWithTime pairs a frontend entry with its raw creation time for sorting.
type blobWithTime struct {
	entry     SealedBlobEntry
	createdAt time.Time
}

// ListBlobs returns all sealed blob entries sorted by creation time (newest first).
// When a storage backend is configured, blobs are read from the backend.
// Otherwise, blobs are read directly from the storage directory. No stored
// blobs is an empty list; storage that cannot be listed is an error matching
// ErrSealStorageFailed and its cause.
func (s *SealService) ListBlobs() (entries []SealedBlobEntry, retErr error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in ListBlobs", "recover", r)
			entries = []SealedBlobEntry{}
			retErr = &MessageError{Msg: fmt.Sprintf("seal_service: panic in ListBlobs: %v", r)}
		}
	}()

	if err := s.requireReady(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	if s.backend != nil {
		return s.listBlobsViaBackend(ctx)
	}

	return s.listBlobsDirect()
}

// listBlobsViaBackend lists blobs through the configured storage backend. A
// record that cannot be loaded is logged and left out; a failure to list the
// records at all is returned.
func (s *SealService) listBlobsViaBackend(ctx context.Context) ([]SealedBlobEntry, error) {
	keys, err := s.backend.List(ctx, s.blobPrefix)
	if errors.Is(err, xkms.ErrStorageNotFound) {
		return []SealedBlobEntry{}, nil
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
	}

	var items []blobWithTime
	for _, key := range keys {
		blob, loadErr := s.loadBlobByKey(ctx, key)
		if loadErr != nil {
			s.log.Warn("failed to load sealed blob", "key", key, "error", loadErr)
			continue
		}
		entry, entryErr := blobToEntry(blob)
		if entryErr != nil {
			s.log.Warn("skipping sealed blob record", "key", key, "error", entryErr)
			continue
		}
		items = append(items, blobWithTime{
			entry:     entry,
			createdAt: blob.CreatedAt,
		})
	}

	return sortAndCollectEntries(items), nil
}

// listBlobsDirect lists blobs by reading the storage directory directly. A
// directory that is not configured or does not exist holds no blobs, and is
// not created here. A record that cannot be loaded is logged and left out;
// any other failure is returned.
func (s *SealService) listBlobsDirect() ([]SealedBlobEntry, error) {
	if s.storageDir == "" {
		return []SealedBlobEntry{}, nil
	}
	if !filepath.IsAbs(s.storageDir) {
		return nil, &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: ErrSealStorageDirRelative}
	}

	dirEntries, err := os.ReadDir(s.storageDir)
	if errors.Is(err, os.ErrNotExist) {
		return []SealedBlobEntry{}, nil
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
	}

	var items []blobWithTime
	for _, de := range dirEntries {
		if de.IsDir() || filepath.Ext(de.Name()) != ".json" {
			continue
		}
		blob, loadErr := s.loadBlob(filepath.Join(s.storageDir, de.Name()))
		if loadErr != nil {
			s.log.Warn("failed to load sealed blob", "file", de.Name(), "error", loadErr)
			continue
		}
		entry, entryErr := blobToEntry(blob)
		if entryErr != nil {
			s.log.Warn("skipping sealed blob record", "file", de.Name(), "error", entryErr)
			continue
		}
		items = append(items, blobWithTime{
			entry:     entry,
			createdAt: blob.CreatedAt,
		})
	}

	return sortAndCollectEntries(items), nil
}

// blobToEntry converts an internal sealedBlobStorage to a frontend
// SealedBlobEntry. Returns ErrSealBlobBackendIDMissing if the record
// predates that field being required; such a record cannot be represented.
func blobToEntry(blob *sealedBlobStorage) (SealedBlobEntry, error) {
	if blob.BackendID == "" {
		return SealedBlobEntry{}, ErrSealBlobBackendIDMissing
	}
	category := blob.Category
	if category == "" {
		category = classifyCategory(blob.Label)
	}
	storageType := blob.StorageType
	if storageType == "" {
		storageType = string(StorageTypeDisk)
	}
	return SealedBlobEntry{
		ID:                blob.ID,
		Label:             blob.Label,
		SizeBytes:         blob.SizeBytes,
		TPMPolicy:         blob.TPMPolicy,
		PasswordProtected: blob.HasPassword,
		CreatedAt:         blob.CreatedAt.Format(time.RFC3339),
		Category:          category,
		BackendID:         blob.BackendID,
		StorageType:       storageType,
		local:             blob.Local,
	}, nil
}

// sortAndCollectEntries sorts blob entries newest-first and returns the slice.
func sortAndCollectEntries(items []blobWithTime) []SealedBlobEntry {
	sort.Slice(items, func(i, j int) bool {
		return items[i].createdAt.After(items[j].createdAt)
	})

	entries := make([]SealedBlobEntry, len(items))
	for i, item := range items {
		entries[i] = item.entry
	}

	return entries
}

// SealData seals the provided data using the resolved backend via the
// SDK client and stores the result as a blob. When a storage backend
// is configured, data is persisted through the barrier-encrypted backend.
// Otherwise, the blob is written directly to disk.
//
// On the tpm2 backend the blob is sealed as a TPM object of its own, bound
// to req.TPMPolicy and, when set, to req.Password; a blob sealed locally
// under a named policy is recorded against it, so the policy cannot be
// deleted while the blob exists.
func (s *SealService) SealData(req *SealRequest) (*SealedBlobEntry, error) {
	if err := s.requireReady(); err != nil {
		return nil, err
	}
	return s.sealData(req)
}

// sealData is SealData for a caller that may use the storage before the data
// directory is open: the auto-unseal of the encrypted volume.
func (s *SealService) sealData(req *SealRequest) (entry *SealedBlobEntry, retErr error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in SealData", "recover", r)
			entry = nil
			retErr = &MessageError{Msg: fmt.Sprintf("seal_service: panic in SealData: %v", r)}
		}
	}()

	if err := s.requireManageSealedData("seal_data"); err != nil {
		return nil, err
	}

	if req == nil || req.Label == "" {
		return nil, ErrSealInvalidLabel
	}
	if req.Data == "" {
		return nil, ErrSealInvalidData
	}

	plaintext, err := base64.StdEncoding.DecodeString(req.Data)
	if err != nil {
		return nil, ErrSealDecodeFailed
	}

	// Resolve storage type (default to "disk"). Any other is refused before
	// anything is sealed: nothing would store the blob there.
	storageType := req.StorageType
	switch StorageType(storageType) {
	case "":
		storageType = string(StorageTypeDisk)
	case StorageTypeDisk:
	default:
		return nil, ErrSealInvalidStorageType
	}

	// Resolve backend (default to configured backend).
	backend := req.Backend
	if backend == "" {
		backend = s.defaultBackend
	}
	isTPM := backend == string(xkms.BackendTypeTPM2)
	if req.TPMPolicy != "" && !isTPM {
		return nil, ErrSealPolicyRequiresTPM
	}

	// Generate a unique ID.
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, ErrSealStorageFailed
	}
	id := hex.EncodeToString(idBytes)

	client, local, err := s.resolveClient()
	if err != nil {
		return nil, ErrSealBackendNotFound
	}

	sdkReq := &transport.SealRequest{
		Backend:   backend,
		Data:      plaintext,
		TPMPolicy: req.TPMPolicy,
		// The GUI binding delivers the password as a string, which cannot be
		// wiped; the wire copy made here can be, and is.
		Password: []byte(req.Password),
	}
	defer sdkReq.Password.Wipe()
	objectName := ""
	if isTPM {
		objectName = sealedObjectPrefix + id
		sdkReq.KeyID = objectName
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	resp, err := client.Seal(ctx, sdkReq)
	if err != nil {
		s.log.Error("seal operation failed", "backend", backend, "error", err)
		// TPM-backed seal failures are also recorded under OpTPMSealFailed so
		// they surface in a TPM-scoped audit query, in addition to the
		// backend-agnostic OpSealData trail every strategy gets.
		if isTPM {
			if auditErr := s.logSealEvent(audit.OpTPMSealFailed, false, err, map[string]any{"label": req.Label}); auditErr != nil {
				return nil, auditErr
			}
		}
		if auditErr := s.logSealEvent(audit.OpSealData, false, err, map[string]any{"label": req.Label, "backend": backend}); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	if local && isNamedTPMPolicy(req.TPMPolicy) && s.tpmPolicies != nil {
		if err := s.tpmPolicies.assignLocal(ctx, xkms.TPMObjectKindSealed, objectName, req.TPMPolicy); err != nil {
			// An object the registry does not know would keep its policy
			// from ever being deleted safely, so it does not survive.
			s.mu.Lock()
			defer s.mu.Unlock()
			s.rememberPending(id, pendingDeletion{object: sealedObject{name: objectName}, confirmed: true})
			return nil, errors.Join(err, s.deleteLeftObject(ctx, id))
		}
	}

	// Map SDK response to SealedData for blob storage.
	sealed := &xkms.SealedData{
		Backend:    xkms.BackendType(resp.Backend),
		Ciphertext: resp.Ciphertext,
		Nonce:      resp.Nonce,
		Tag:        resp.Tag,
		TPMPublic:  resp.TPMPublic,
		TPMPrivate: resp.TPMPrivate,
		WrappedDEK: resp.WrappedDEK,
		KeyID:      resp.KeyID,
		Metadata:   resp.Metadata,
	}

	blob := &sealedBlobStorage{
		ID:          id,
		Label:       req.Label,
		SizeBytes:   len(plaintext),
		TPMPolicy:   req.TPMPolicy,
		HasPassword: req.Password != "",
		Local:       local,
		Category:    classifyCategory(req.Label),
		BackendID:   backend,
		StorageType: storageType,
		SealedData:  sealed,
		CreatedAt:   time.Now(),
	}

	// The TPM enforces a tpm2 blob's password itself; any other backend
	// gets a software check against an argon2id hash.
	if req.Password != "" && !isTPM {
		hash, hashErr := hashPassword(req.Password)
		if hashErr != nil {
			return nil, ErrSealStorageFailed
		}
		blob.Password = hash
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.saveBlob(blob); err != nil {
		// A canceled save must not cancel the clean-up as well.
		cleanCtx := context.WithoutCancel(ctx)
		var cleanErr error
		if local && isTPM {
			// Nothing would ever refer to the object again, and its
			// assignment would keep its policy from being deleted.
			cleanErr = s.discardUnsaved(cleanCtx, id)
		} else {
			cleanErr = s.discardUnsavedRecord(cleanCtx, id)
			if isTPM {
				object := sealedObject{name: objectName, uncertain: true}
				cleanErr = object.leftError(errors.Join(errSealServerObject, cleanErr))
			}
		}
		if cleanErr != nil {
			return nil, errors.Join(err, cleanErr)
		}
		return nil, err
	}

	result, entryErr := blobToEntry(blob)
	if entryErr != nil {
		return nil, entryErr
	}
	if auditErr := s.logSealEvent(audit.OpSealData, true, nil, map[string]any{"label": req.Label, "backend": backend}); auditErr != nil {
		return nil, auditErr
	}
	return &result, nil
}

// discardUnsaved cleans up after the save of a blob sealed on xKey's own TPM
// failed. The storage can report an error for a record it did store, so the
// record is removed before the TPM object. The object stays, and the error
// names it, when the record cannot be read or removed: a record is never
// left without its object. The record is removed also if there is no TPM
// policy service to remove the object with. What fails is tried again by the
// next deletion of the blob id. The caller holds s.mu.
func (s *SealService) discardUnsaved(ctx context.Context, id string) error {
	pending := pendingDeletion{
		object: sealedObject{name: sealedObjectPrefix + id},
		store:  s.recordStore(id),
	}
	record, err := pending.store.read(ctx)
	// A file that is not there is deleted too, for the flush of its directory.
	missingFile := pending.store.path != "" && errors.Is(err, ErrSealBlobNotFound)
	if err == nil || missingFile {
		err = pending.store.delete(ctx)
	}
	if err != nil && !errors.Is(err, ErrSealBlobNotFound) {
		if record == nil {
			record = standInRecord(id, true)
		}
		pending.record = record
		s.rememberPending(id, pending)
		return pending.leftError(err)
	}
	pending.confirmed = true
	s.rememberPending(id, pending)
	return s.deleteLeftObject(ctx, id)
}

// discardUnsavedRecord cleans up after the save of a blob without an object
// on xKey's own TPM failed: it removes the record the storage may have stored
// all the same. If that fails, the error names the record, and the next
// deletion of the blob id tries again. The caller holds s.mu.
func (s *SealService) discardUnsavedRecord(ctx context.Context, id string) error {
	err := s.deleteRecord(ctx, id)
	if err == nil || errors.Is(err, ErrSealBlobNotFound) {
		return nil
	}
	s.rememberPending(id, pendingDeletion{store: s.recordStore(id), record: standInRecord(id, false)})
	return &WrappedError{Msg: "seal_service: sealed blob record " + id + " may remain", Err: err}
}

// standInRecord is a record without data for a blob that was never saved, for
// recordStore.confirmRemoval if the storage cannot return the record it may
// have. object reports whether the blob has an object on xKey's own TPM.
func standInRecord(id string, object bool) []byte {
	blob := sealedBlobStorage{ID: id, Local: object}
	if object {
		blob.BackendID = string(xkms.BackendTypeTPM2)
	}
	// This value has nothing that json cannot encode, and a record that
	// cannot be decoded can be deleted too.
	record, _ := json.Marshal(blob)
	return record
}

// deleteObject removes a TPM object that no record refers to, with its policy
// assignment. If the object stays, the error names it.
func (s *SealService) deleteObject(ctx context.Context, object sealedObject) error {
	if s.tpmPolicies == nil {
		return object.leftError(ErrTPMPolicyUnavailable)
	}
	if err := s.tpmPolicies.deleteLocalObject(ctx, object.name); err != nil {
		return object.leftError(err)
	}
	return nil
}

// sealedObject is a sealed object on a TPM. uncertain marks one that may not
// exist: the record of its blob cannot be decoded or is gone, or the object is
// on a server.
type sealedObject struct {
	name      string
	uncertain bool
}

// leftError reports that the object was left on the TPM because of cause, or
// may have been if it is uncertain. The error matches ErrSealObjectLeft.
func (o sealedObject) leftError(cause error) error {
	sentinel := ErrSealObjectLeft
	if o.uncertain {
		sentinel = objectMayRemainError{}
	}
	return &SentinelCauseError{
		Sentinel: sentinel,
		Cause:    &WrappedError{Msg: o.name, Err: cause},
	}
}

// objectMayRemainError is ErrSealObjectLeft for an uncertain object: it
// matches it, but does not say that there is an object.
type objectMayRemainError struct{}

// Error implements the error interface.
func (objectMayRemainError) Error() string {
	return "seal_service: sealed object may remain on the TPM"
}

// Unwrap returns ErrSealObjectLeft.
func (objectMayRemainError) Unwrap() error {
	return ErrSealObjectLeft
}

// isNamedTPMPolicy reports whether policy names a policy created with the
// TPM policy service, rather than none or the built-in platform policy.
func isNamedTPMPolicy(policy string) bool {
	return policy != "" && policy != xkms.TPMPolicyPlatform
}

// UnsealData unseals a previously sealed blob and returns the data as base64.
// The password parameter is required for a blob sealed with a password (on
// the tpm2 backend, a blob bound to a policy may instead unseal through it).
func (s *SealService) UnsealData(id string, password string) (string, error) {
	if err := s.requireReady(); err != nil {
		return "", err
	}
	return s.unsealData(id, password)
}

// unsealData is UnsealData for the callers of sealData.
func (s *SealService) unsealData(id string, password string) (result string, retErr error) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in UnsealData", "recover", r)
			result = ""
			retErr = &MessageError{Msg: fmt.Sprintf("seal_service: panic in UnsealData: %v", r)}
		}
	}()

	if id == "" {
		return "", ErrSealBlobNotFound
	}
	if err := validateBlobID(id); err != nil {
		return "", err
	}

	s.mu.RLock()
	blob, err := s.loadBlobByID(id)
	s.mu.RUnlock()
	if err != nil {
		return "", err
	}

	// A non-TPM blob's password is checked here; the TPM checks a tpm2
	// blob's password, and with a policy a missing one means the policy
	// branch is tried instead.
	if blob.Password != "" {
		if password == "" {
			return "", ErrSealPasswordRequired
		}
		if !verifyPassword(password, blob.Password) {
			return "", ErrSealPolicyMismatch
		}
	}

	// Determine which backend sealed this data. Required: every blob written
	// by this version records its BackendID.
	if blob.BackendID == "" {
		return "", ErrSealBlobBackendIDMissing
	}
	backend := blob.BackendID

	client, err := s.getClient()
	if err != nil {
		return "", ErrSealBackendNotFound
	}

	sdkReq := &transport.UnsealRequest{
		Backend:    backend,
		KeyID:      blob.SealedData.KeyID,
		Ciphertext: blob.SealedData.Ciphertext,
		Nonce:      blob.SealedData.Nonce,
		Tag:        blob.SealedData.Tag,
		TPMPublic:  blob.SealedData.TPMPublic,
		TPMPrivate: blob.SealedData.TPMPrivate,
		WrappedDEK: blob.SealedData.WrappedDEK,
		Metadata:   blob.SealedData.Metadata,
	}
	if blob.BackendID == string(xkms.BackendTypeTPM2) {
		sdkReq.Password = []byte(password)
		defer sdkReq.Password.Wipe()
	}

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	resp, err := client.Unseal(ctx, sdkReq)
	if err != nil {
		s.log.Error("unseal operation failed", "backend", backend, "blob_id", id, "error", err)
		// TPM-backed unseal failures are also recorded under
		// OpTPMUnsealFailed so they surface in a TPM-scoped audit query, in
		// addition to the backend-agnostic OpUnsealData trail every
		// strategy gets.
		if backend == "tpm2" {
			if auditErr := s.logSealEvent(audit.OpTPMUnsealFailed, false, err, map[string]any{"blob_id": id}); auditErr != nil {
				return "", auditErr
			}
		}
		if auditErr := s.logSealEvent(audit.OpUnsealData, false, err, map[string]any{"blob_id": id}); auditErr != nil {
			return "", auditErr
		}
		return "", err
	}

	if auditErr := s.logSealEvent(audit.OpUnsealData, true, nil, map[string]any{"blob_id": id}); auditErr != nil {
		return "", auditErr
	}
	return base64.StdEncoding.EncodeToString(resp.Plaintext), nil
}

// DeleteBlob removes a sealed blob from storage, and then its TPM object if
// it was sealed on xKey's own TPM. If the record cannot be removed, the object
// stays with it and the blob can still be unsealed. If only the object cannot
// be removed, the error names it. A record that exists but cannot be read is
// kept, with its object, because it may name one; a record that can be read
// but not decoded is deleted, and if the object it may have had cannot be
// removed, the error names that.
func (s *SealService) DeleteBlob(id string) error {
	if err := s.requireReady(); err != nil {
		return err
	}
	_, err, auditErr := s.deleteBlob(id)
	if err != nil && auditErr != nil {
		return errors.Join(err, auditErr)
	}
	if err != nil {
		return err
	}
	return auditErr
}

// rollBackBlob deletes a blob that SealData returned and that nothing refers
// to yet. If the blob cannot be deleted, the error names it, or for a tpm2 blob
// its object, whose name contains the ID. A blob
// sealed on the TPM of a server always gives that error, because nothing says
// whether the server keeps the object.
func (s *SealService) rollBackBlob(entry *SealedBlobEntry) error {
	gone, err, auditErr := s.deleteBlob(entry.ID)
	if entry.BackendID == string(xkms.BackendTypeTPM2) && !errors.Is(err, ErrSealObjectLeft) {
		object := sealedObject{name: sealedObjectPrefix + entry.ID, uncertain: gone || !entry.local}
		switch {
		case !entry.local:
			err = object.leftError(errors.Join(errSealServerObject, err))
		case err != nil:
			err = object.leftError(err)
		}
	} else if !gone && !errors.Is(err, ErrSealObjectLeft) {
		err = &WrappedError{Msg: "seal_service: sealed blob " + entry.ID + " may remain", Err: err}
	}
	return errors.Join(err, auditErr)
}

// deleteBlob is DeleteBlob for the callers of sealData, with the state of the
// blob and the outcome of the audit kept apart: gone is that of deleteRecordAndObject, err is the error of
// the deletion, and auditErr that of its audit event.
func (s *SealService) deleteBlob(id string) (gone bool, err, auditErr error) {
	if err := s.requireManageSealedData("delete_blob"); err != nil {
		return false, err, nil
	}
	if id == "" {
		return true, ErrSealBlobNotFound, nil
	}
	if err := validateBlobID(id); err != nil {
		return true, err, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	gone, err = s.deleteRecordAndObject(ctx, id)
	auditErr = s.logSealEvent(audit.OpSealBlobDeleted, err == nil, err, map[string]any{"blob_id": id})
	return gone, err, auditErr
}

// deleteRecordAndObject removes the record of a sealed blob, and then the TPM
// object localObject reads from it. gone reports that storage has no record
// under id, whether or not there was one, and that none can come back. It is
// false while the storage reports an error for the deletion, for example that
// the directory of the file cannot be flushed, so that the caller tries again.
// An object that stays without its record is removed by the next call for the
// same id. The caller holds s.mu.
func (s *SealService) deleteRecordAndObject(ctx context.Context, id string) (gone bool, err error) {
	pending, err := s.confirmPending(ctx, id)
	if err != nil {
		return false, pending.leftError(err)
	}

	store := s.recordStore(id)
	record, err := store.read(ctx)
	if errors.Is(err, ErrSealBlobNotFound) && store.path != "" && store.path != pending.store.path {
		// The deletion that removed the file may not have made that durable.
		err = store.flushMissing()
	}
	if errors.Is(err, ErrSealBlobNotFound) {
		return true, s.deleteLeftObject(ctx, id)
	}
	if err != nil {
		return false, pending.leftError(err)
	}

	object := localObject(id, record)
	err = store.delete(ctx)
	if err != nil && !errors.Is(err, ErrSealBlobNotFound) {
		// The storage can report an error for a record it did remove. That
		// record can come back after a crash, so its object is kept until the
		// storage confirms the removal. A canceled deletion must not cancel
		// this check as well.
		_, readErr := store.read(context.WithoutCancel(ctx))
		if readErr == nil {
			return false, err
		}
		if !errors.Is(readErr, ErrSealBlobNotFound) {
			err = errors.Join(err, readErr)
		}
		unconfirmed := pendingDeletion{object: object, store: store, record: record}
		s.rememberPending(id, unconfirmed)
		return false, unconfirmed.leftError(err)
	}

	if object.name != "" {
		s.rememberPending(id, pendingDeletion{object: object, store: store, confirmed: true})
	} else if pending.object.name == "" {
		delete(s.pending, id)
		return true, nil
	}
	return true, s.deleteLeftObject(ctx, id)
}

// pendingDeletion is a deletion of a blob that took its record out of view
// but did not finish.
type pendingDeletion struct {
	object sealedObject // still to be removed; without a name if there is none
	store  recordStore  // where the record was, also if the service has another store now
	record []byte       // the record, for confirmRemoval

	// confirmed is set once store has reported the removal without an error.
	// Until then the record can come back after a crash, and needs its object.
	confirmed bool
}

// leftError is that of the object, or cause if there is no object.
func (p pendingDeletion) leftError(cause error) error {
	if p.object.name == "" {
		return cause
	}
	return p.object.leftError(cause)
}

// rememberPending keeps p for the next deletion of the blob id. The caller
// holds s.mu.
func (s *SealService) rememberPending(id string, p pendingDeletion) {
	if s.pending == nil {
		s.pending = make(map[string]pendingDeletion)
	}
	s.pending[id] = p
}

// confirmPending returns the unfinished deletion of the blob id, if there is
// one, after its own store has confirmed that the record is gone. The caller
// holds s.mu.
func (s *SealService) confirmPending(ctx context.Context, id string) (pendingDeletion, error) {
	pending, ok := s.pending[id]
	if !ok || pending.confirmed {
		return pending, nil
	}
	if err := pending.store.confirmRemoval(ctx, pending.record); err != nil {
		return pending, err
	}
	pending.confirmed, pending.record = true, nil
	s.pending[id] = pending
	return pending, nil
}

// deleteLeftObject removes the TPM object that a deletion of the blob id left
// after it removed the record. If this process knows of none, it returns
// ErrSealBlobNotFound, or names an object that is still assigned to a policy,
// for example after a restart. That one is only reported: a missing record
// does not prove that no other store has one. An object under the built-in
// platform policy has no assignment, so it is not found. The caller holds s.mu.
func (s *SealService) deleteLeftObject(ctx context.Context, id string) error {
	// Nothing refers to the object now, so a cancel comes too late.
	ctx = context.WithoutCancel(ctx)
	if pending, ok := s.pending[id]; ok {
		if pending.object.name == "" {
			delete(s.pending, id)
			return ErrSealBlobNotFound
		}
		if err := s.deleteObject(ctx, pending.object); err != nil {
			return err
		}
		delete(s.pending, id)
		return nil
	}

	if s.tpmPolicies == nil {
		return ErrSealBlobNotFound
	}
	// Shutdown can take the local service away at any time.
	local := s.tpmPolicies.Local()
	if local == nil {
		return ErrSealBlobNotFound
	}
	object := sealedObject{name: sealedObjectPrefix + id}
	_, err := local.TPMObjectPolicy(ctx, &transport.TPMObjectPolicyRequest{
		KeyID: object.name, Kind: xkms.TPMObjectKindSealed,
	})
	switch {
	case errors.Is(err, xkms.ErrTPMPolicyNotAssigned):
		return ErrSealBlobNotFound
	case err != nil:
		object.uncertain = true
		return object.leftError(err)
	}
	return object.leftError(errSealRecordGone)
}

// deleteRecord is recordStore.delete for the record of the blob id in the
// store the service uses now. The caller holds s.mu.
func (s *SealService) deleteRecord(ctx context.Context, id string) error {
	return s.recordStore(id).delete(ctx)
}

// recordStore is the place of one blob record: a key of a storage backend, or
// a file.
type recordStore struct {
	backend xkms.StorageBackend // nil for a file
	key     string
	path    string // empty for a backend
	syncDir func(dir string) error
}

// recordStore returns the place of the record of the blob id in the store the
// service uses now.
func (s *SealService) recordStore(id string) recordStore {
	if s.backend != nil {
		return recordStore{backend: s.backend, key: s.blobPrefix + id}
	}
	return recordStore{path: s.blobPath(id), syncDir: func(dir string) error { return s.syncDir(dir) }}
}

// read returns the encoded record, with the errors of loadBlob.
func (r recordStore) read(ctx context.Context) ([]byte, error) {
	if r.backend != nil {
		data, err := r.backend.Get(ctx, r.key)
		if err != nil {
			return nil, blobReadError(err, xkms.ErrStorageNotFound)
		}
		return data, nil
	}
	data, err := os.ReadFile(r.path)
	if err != nil {
		return nil, blobReadError(err, os.ErrNotExist)
	}
	return data, nil
}

// delete removes the record, with the errors of loadBlob. A file whose removal
// cannot be made durable is an error too, also if the file was already gone.
func (r recordStore) delete(ctx context.Context) error {
	if r.backend != nil {
		if err := r.backend.Delete(ctx, r.key); err != nil {
			return blobReadError(err, xkms.ErrStorageNotFound)
		}
		return nil
	}
	err := os.Remove(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return r.flushMissing()
	}
	if err != nil {
		return blobReadError(err, os.ErrNotExist)
	}
	if err := r.syncDir(filepath.Dir(r.path)); err != nil {
		return &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
	}
	return nil
}

// flushMissing makes the removal of a record file that is already gone
// durable: whoever removed it may not have flushed its directory, and until
// then a crash can bring it back. It returns ErrSealBlobNotFound, or the error
// of the flush. A directory that does not exist has no file to bring back.
func (r recordStore) flushMissing() error {
	err := r.syncDir(filepath.Dir(r.path))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
	}
	return ErrSealBlobNotFound
}

// confirmRemoval finishes a deletion that reported an error: it returns nil
// only after the store has confirmed that the record is gone. A backend that
// does not find a record says nothing about a crash, and it has no flush. So
// record is stored again and then deleted: if either fails, the record is there
// or can come back, and it is complete.
func (r recordStore) confirmRemoval(ctx context.Context, record []byte) error {
	if r.backend != nil {
		_, err := r.read(ctx)
		// A cancel must not leave the record there that this puts back.
		ctx = context.WithoutCancel(ctx)
		if errors.Is(err, ErrSealBlobNotFound) {
			err = r.backend.Put(ctx, r.key, record)
			if err != nil {
				err = &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
			}
		}
		if err != nil {
			return err
		}
		if err := r.backend.Delete(ctx, r.key); err != nil {
			// Also "not found" is no confirmation here.
			return &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
		}
		return nil
	}
	if err := r.delete(ctx); err != nil && !errors.Is(err, ErrSealBlobNotFound) {
		return err
	}
	return nil
}

// syncDirectory flushes dir to disk, so that a file removed from it does not
// come back after a crash.
func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// localObject returns the TPM sealed object of the blob id, sealed on xKey's
// own TPM, or one without a name for any other blob. A record that cannot be
// decoded does not say whether it has an object, so the result is the object
// it would have, marked as uncertain.
func localObject(id string, record []byte) sealedObject {
	object := sealedObject{name: sealedObjectPrefix + id}
	blob, err := decodeBlob(record)
	switch {
	case err != nil:
		object.uncertain = true
	case !blob.Local || blob.BackendID != string(xkms.BackendTypeTPM2):
		return sealedObject{}
	}
	return object
}

// ensureStorageDir creates the storage directory if it doesn't exist.
// Returns an error if storageDir is empty or not an absolute path.
func (s *SealService) ensureStorageDir() error {
	if s.storageDir == "" {
		return ErrSealStorageDirNotSet
	}
	if !filepath.IsAbs(s.storageDir) {
		return ErrSealStorageDirRelative
	}
	return os.MkdirAll(s.storageDir, 0700)
}

// blobPath returns the file path for a sealed blob.
func (s *SealService) blobPath(id string) string {
	return filepath.Join(s.storageDir, id+".sealed.json")
}

// saveBlob persists a sealed blob. When a storage backend is configured,
// data is written through the backend (barrier-encrypted). Otherwise,
// the blob is written directly to disk as JSON.
func (s *SealService) saveBlob(blob *sealedBlobStorage) error {
	data, err := json.Marshal(blob)
	if err != nil {
		return ErrSealMarshalFailed
	}

	if s.backend != nil {
		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		if putErr := s.backend.Put(ctx, s.blobPrefix+blob.ID, data); putErr != nil {
			return ErrSealStorageFailed
		}
		return nil
	}

	if err := s.ensureStorageDir(); err != nil {
		s.log.Error("failed to create seal storage directory",
			"dir", s.storageDir, "error", err)
		return ErrSealStorageFailed
	}

	path := s.blobPath(blob.ID)
	if err := fsutil.WriteFileAtomic(path, data, 0600); err != nil {
		return ErrSealStorageFailed
	}

	return nil
}

// loadBlob reads a sealed blob from a file path. A file that does not exist
// is ErrSealBlobNotFound; any other read error matches ErrSealStorageFailed
// and its cause.
func (s *SealService) loadBlob(path string) (*sealedBlobStorage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, blobReadError(err, os.ErrNotExist)
	}
	return decodeBlob(data)
}

// loadBlobByKey reads a sealed blob from the storage backend, with the
// errors of loadBlob.
func (s *SealService) loadBlobByKey(ctx context.Context, key string) (*sealedBlobStorage, error) {
	data, err := s.backend.Get(ctx, key)
	if err != nil {
		return nil, blobReadError(err, xkms.ErrStorageNotFound)
	}
	return decodeBlob(data)
}

// loadBlobByID finds and loads a sealed blob by its ID, with the errors of
// loadBlob.
func (s *SealService) loadBlobByID(id string) (*sealedBlobStorage, error) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return s.readBlob(ctx, id)
}

// readBlob is loadBlobByID with the caller's context.
func (s *SealService) readBlob(ctx context.Context, id string) (*sealedBlobStorage, error) {
	if s.backend != nil {
		return s.loadBlobByKey(ctx, s.blobPrefix+id)
	}
	return s.loadBlob(s.blobPath(id))
}

// blobReadError maps the error of reading or deleting a blob record: missing, the
// storage's own "does not exist" error, becomes ErrSealBlobNotFound, and
// anything else ErrSealStorageFailed with err as its cause.
func blobReadError(err, missing error) error {
	if errors.Is(err, missing) {
		return ErrSealBlobNotFound
	}
	return &SentinelCauseError{Sentinel: ErrSealStorageFailed, Cause: err}
}

// decodeBlob decodes a blob record. The decoder's own error can quote the
// record, so it is not kept.
func decodeBlob(data []byte) (*sealedBlobStorage, error) {
	var blob sealedBlobStorage
	if err := json.Unmarshal(data, &blob); err != nil {
		return nil, ErrSealUnmarshalFailed
	}
	return &blob, nil
}

// ---------------------------------------------------------------------------
// Password hashing helpers
// ---------------------------------------------------------------------------

// hashPassword creates an argon2id hash of the password with a random salt.
// Format: hex(salt) + ":" + hex(hash).
func hashPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", ErrSealStorageFailed
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(hash), nil
}

// verifyPassword compares a plaintext password against a stored argon2id hash.
func verifyPassword(password, stored string) bool {
	parts := splitPasswordHash(stored)
	if parts == nil {
		return false
	}

	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	expectedHash, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}

	computedHash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return subtle.ConstantTimeCompare(expectedHash, computedHash) == 1
}

// splitPasswordHash splits a "salt:hash" string into its components.
func splitPasswordHash(stored string) []string {
	for i := 0; i < len(stored); i++ {
		if stored[i] == ':' {
			return []string{stored[:i], stored[i+1:]}
		}
	}
	return nil
}
