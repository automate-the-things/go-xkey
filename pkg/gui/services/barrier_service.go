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
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// barrierSubdir is the subdirectory under configDir for barrier storage.
// Used as the fallback when no explicit dataDir is configured.
const barrierSubdir = "barrier"

// barrierRootKeyPath is the storage key for the sealed root key blob.
const barrierRootKeyPath = "barrier/root_key"

// barrierPINBindingKey is the key of the BarrierPINBinding record. It is in
// the barrier's own store, not in the base backend that holds
// barrierRootKeyPath.
const barrierPINBindingKey = "barrier/pin_binding"

// The two values a BarrierPINBinding record can hold, byte for byte.
const (
	barrierPINBindingUserPINRecord     = `{"version":1,"binding":"user-pin"}`
	barrierPINBindingOwnPasswordRecord = `{"version":1,"binding":"own-password"}`
)

// BarrierPINBinding says whether the barrier's password is the user PIN. The
// barrier records it in its own store; the record holds no credential.
type BarrierPINBinding int

const (
	// BarrierPINBindingAbsent: the barrier has no record.
	BarrierPINBindingAbsent BarrierPINBinding = iota
	// BarrierPINBindingUserPIN: the barrier's password is the user PIN.
	BarrierPINBindingUserPIN
	// BarrierPINBindingOwnPassword: the barrier has a password of its own.
	BarrierPINBindingOwnPassword
)

// strategyLabels maps strategy IDs to human-readable labels for the frontend.
var strategyLabels = map[xkms.StrategyID]string{
	xkms.StrategyPassphrase: "Passphrase (AES-256-GCM)",
	xkms.StrategyTPM2:       "TPM 2.0 Hardware",
}

// BarrierStrategyInfo describes a seal strategy's availability for the frontend.
type BarrierStrategyInfo struct {
	ID             string `json:"id"`
	Available      bool   `json:"available"`
	HardwareBacked bool   `json:"hardware_backed"`
	Label          string `json:"label"`
}

// BaseBackendFactory creates the storage backend used underneath the barrier.
// The storageDir parameter is the barrier subdirectory path.
type BaseBackendFactory func(storageDir string) (xkms.StorageBackend, error)

// BarrierService wraps the seal.Barrier for GUI integration, providing
// cross-platform encrypted storage with automatic strategy selection.
type BarrierService struct {
	// txMu serializes Seal with a credential transaction that spans several
	// barrier calls (PINService.ChangeUserPIN: re-seal, PIN update, rollback),
	// so the barrier cannot seal between the re-seal and its rollback. Taken
	// before mu.
	txMu sync.Mutex
	// sealWait, when set, runs when Seal waits for a credential transaction.
	sealWait func()

	mu      sync.Mutex
	ctx     context.Context
	log     *slog.Logger
	barrier *xkms.Barrier
	// barrierBackend wraps barrier so it satisfies storage.Backend (which now
	// requires PutIfAbsent). Cached so a single instance — and thus a single
	// mutex — guards check-then-write across all callers in this process.
	barrierBackend *xkms.BarrierBackend
	// baseBackend is the storage the barrier encrypts into; a failed
	// binding pass (bindStores) closes it when the barrier is dropped.
	baseBackend xkms.StorageBackend
	// bound reports that a binding pass (the post-unseal hook or
	// CompleteAutoUnseal) has claimed the current barrier: downstream
	// stores hold its BarrierBackend, so it is never dropped again by a
	// later pass. It resets when a fresh barrier is built or dropped.
	bound     bool
	configDir string
	dataDir   string
	// dataDirFn, when set, finds the storage directory on each use instead of
	// dataDir. Only NewBarrierService sets it.
	dataDirFn     func() (string, error)
	baseBackendFn BaseBackendFactory

	// loginStoreClosed, when set, runs a function while the login store in the
	// storage directory is closed. See SetLoginStoreGuard.
	loginStoreClosed func(func() error) error

	// tpmSealerFn is called to obtain a TPM2 sealer when probing strategies.
	// If nil, TPM2 strategy is unavailable.
	tpmSealerFn func() xkms.Sealer

	// externalStrategyFn is called to obtain a pkcs11 or cloud KMS
	// (aws_kms/gcp_kms/azure_kv/vault) sealing strategy when assembleStrategy
	// needs one. If nil, those strategies are unavailable: BarrierService has
	// no HSM or cloud backend wiring of its own -- the caller (xkey's
	// headless `extension serve` or a future GUI flow) builds the backend
	// from its own configuration and injects the assembled strategy here, the
	// same pattern SetTPMSealerFunc uses for TPM2 (go-xkms#757).
	externalStrategyFn func(strategyID string) (xkms.SealingStrategy, error)

	// postUnsealHook is called after a successful Unseal() to allow the
	// application to initialize services that depend on the barrier backend
	// (e.g., FIDO2 storage, OATH, static passwords). Called outside the
	// mutex to allow re-entrant access to BarrierService methods.
	postUnsealHook func() error

	// sealStateHook is called after every successful Seal, Unseal and
	// Initialize, outside the mutex, so the application can follow the
	// barrier's seal state (e.g. start or stop the IPC listener).
	sealStateHook func()

	// auditLog stores the audit logger for security event logging.
	auditLog atomic.Pointer[audit.Logger]

	// lastStrategy records the strategy used during the most recent
	// Initialize or Unseal so that GetSealInfo can display the actual
	// strategy even when the barrier object is nil (sealed between sessions).
	lastStrategy string
}

// NewBarrierService creates a new BarrierService. By default, encrypted data
// is stored under configDir/barrier/. Call SetDataDir to override the storage
// location (e.g., ~/.xkey/data/) so that all data is transparently encrypted
// in a dedicated data directory. The barrier is not initialized until
// Initialize or Unseal is called.
//
// With resolveDataDir (at most one) the service finds its storage directory
// with that function on each use, for good: a directory that is not usable now
// can be later. While it fails, Initialize and Unseal return its error, and no
// other directory is searched for a root key. It is an argument here because
// Wails binds every exported service method to the frontend.
func NewBarrierService(configDir string, log *slog.Logger, resolveDataDir ...func() (string, error)) *BarrierService {
	s := &BarrierService{
		configDir: configDir,
		log:       log.With("component", "barrier_service"),
	}
	for _, resolve := range resolveDataDir {
		s.dataDirFn = resolve
	}
	return s
}

// SetContext is the Wails lifecycle hook that provides the application context.
func (s *BarrierService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetDataDir overrides the default barrier storage directory. When set,
// encrypted data is stored in dataDir instead of configDir/barrier/. It
// changes nothing in a service that finds its directory with a function
// (NewBarrierService): the frontend can call this method.
func (s *BarrierService) SetDataDir(dir string) {
	if s.dataDirFn != nil {
		s.log.Warn("barrier: data directory not changed, the application finds it", "dir", dir)
		return
	}
	s.dataDir = dir
}

// SetTPMSealerFunc sets the function used to obtain a TPM2 sealer. When the
// function returns a non-nil sealer, TPM2 strategy becomes available.
func (s *BarrierService) SetTPMSealerFunc(fn func() xkms.Sealer) {
	s.tpmSealerFn = fn
}

// SetExternalStrategyFunc sets the function used to obtain a pkcs11 or cloud
// KMS sealing strategy (aws_kms, gcp_kms, azure_kv, or vault, identified by
// strategyID) when Initialize or Unseal is called with one of those strategy
// IDs. When nil (the default), those strategies are unavailable and
// assembleStrategy reports ErrBarrierStrategyUnavailable.
func (s *BarrierService) SetExternalStrategyFunc(fn func(strategyID string) (xkms.SealingStrategy, error)) {
	s.mu.Lock()
	s.externalStrategyFn = fn
	s.mu.Unlock()
}

// SetBaseBackendFactory sets the function used to create the base storage backend.
// When nil (the default), filestorage.New is used. Override with a LUKS backend
// factory when LUKS is the selected storage type.
func (s *BarrierService) SetBaseBackendFactory(fn BaseBackendFactory) {
	s.baseBackendFn = fn
}

// SetLoginStoreGuard registers the function that runs another one while the
// login store of this process is closed. The barrier's storage is made under
// it, because the login store is moved out of the way for that.
func (s *BarrierService) SetLoginStoreGuard(fn func(func() error) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loginStoreClosed = fn
}

// SetPostUnsealHook registers a callback that runs after every successful
// Unseal(). The hook is invoked outside the service mutex so the callback
// may safely call BarrierService methods (e.g. GetBackend, IsUnsealed).
// A hook error after Unseal seals and drops the barrier and fails the
// unseal or Initialize with ErrBarrierPostUnsealFailed, so a retry (an
// Unseal of the stored root key) runs the hook again.
func (s *BarrierService) SetPostUnsealHook(fn func() error) {
	s.mu.Lock()
	s.postUnsealHook = fn
	s.mu.Unlock()
}

// SetSealStateHook registers fn to run after every successful seal-state
// change: Seal, Unseal (including a re-unseal in place) and Initialize. fn
// runs outside the service mutex and may call back into the service.
func (s *BarrierService) SetSealStateHook(fn func()) {
	s.mu.Lock()
	s.sealStateHook = fn
	s.mu.Unlock()
}

// notifySealState runs the seal-state hook, if one is registered. The caller
// must not hold s.mu.
func (s *BarrierService) notifySealState() {
	s.mu.Lock()
	hook := s.sealStateHook
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// SetLastStrategy records the barrier strategy from persisted config so
// that GetSealInfo can display the correct strategy before the barrier
// is unsealed in the current session.
func (s *BarrierService) SetLastStrategy(strategy string) {
	s.mu.Lock()
	s.lastStrategy = strategy
	s.mu.Unlock()
}

// SetAuditLogger sets the audit logger for security event logging.
func (s *BarrierService) SetAuditLogger(l audit.Logger) {
	s.auditLog.Store(&l)
}

// logBarrierEvent logs a barrier-related audit event. Every barrier
// operation is SeveritySecurity, so the caller must propagate a non-nil
// return and fail the request rather than proceed unaudited.
func (s *BarrierService) logBarrierEvent(op audit.OperationType, success bool, err error, details map[string]any) error {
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

// barrierAuditErr logs a barrier-related audit event and reports the
// error the caller should return: the audit write failure if
// logBarrierEvent returned one (a SeveritySecurity write failure must
// fail the request), otherwise origErr so the operation's own failure
// reason is preserved.
func (s *BarrierService) barrierAuditErr(op audit.OperationType, success bool, origErr error, details map[string]any) error {
	if auditErr := s.logBarrierEvent(op, success, origErr, details); auditErr != nil {
		return auditErr
	}
	return origErr
}

// IsInitialized returns true if the barrier root key exists in storage.
// This indicates that Initialize() was called and completed successfully.
// A barrier can be initialized but sealed (not yet unlocked with the
// correct password). Just having the storage directory is not sufficient;
// the root key must exist for the barrier to be considered initialized. A
// barrier that is open has one, also while its storage cannot be read.
func (s *BarrierService) IsInitialized() bool {
	return s.checkInitialized() != "" || s.IsUnsealed()
}

// ProbeStrategies returns a list of sealing strategies with their current
// availability. Passphrase is always available. TPM2 is available only when
// tpmSealerFn returns a non-nil sealer.
func (s *BarrierService) ProbeStrategies() []BarrierStrategyInfo {
	return s.probeStrategiesUnlocked()
}

// BestStrategy returns the best available strategy according to the default
// preference order. Hardware-backed strategies are preferred over passphrase.
func (s *BarrierService) BestStrategy() (*BarrierStrategyInfo, error) {
	return s.bestStrategyUnlocked()
}

// Initialize creates a new barrier with a fresh root key. The barrier data
// is stored under the directory returned by barrierDir() using a file
// storage backend.
//
// The strategyID parameter specifies which sealing strategy to use (e.g.,
// "passphrase", "tpm2"). This must be explicitly chosen by the caller — no
// auto-detection or fallback is performed.
//
// A password is required when the strategy is passphrase.
// After initialization the barrier transitions to the unsealed state.
func (s *BarrierService) Initialize(password, strategyID string) (err error) {
	s.mu.Lock()
	// NOTE: mu is manually unlocked before the post-unseal hook (same
	// pattern as Unseal) to allow re-entrant BarrierService calls.
	// All early returns must unlock explicitly.
	unlocked := false
	defer func() {
		if !unlocked {
			s.mu.Unlock()
		}
	}()

	// Fall back to the best available strategy when none is specified.
	if strategyID == "" {
		best, err := s.bestStrategyUnlocked()
		if err != nil {
			return &ErrBarrierStrategyUnavailable{Strategy: ""}
		}
		strategyID = best.ID
	}

	storageDir, err := s.barrierDir()
	if err != nil {
		s.log.Error("barrier: data directory unavailable", "error", err)
		return err
	}
	s.log.Info("barrier: Initialize called",
		slog.String("storage_dir", storageDir),
		slog.String("strategy", strategyID),
		slog.Bool("has_password", password != ""))

	// UX-only preflight: surface ErrBarrierAlreadyInit early so the GUI can
	// show a friendly message before any strategy/password work. This check
	// is advisory — the authoritative guard against concurrent initializers
	// is the atomic PutIfAbsent compare-and-set inside barrier.Initialize,
	// which returns ErrAlreadyInitialized to the race loser.
	if _, err := os.Stat(storageDir); err == nil {
		if err := s.makeStorage(storageDir); err != nil {
			s.log.Error("barrier: data directory refused", "error", err)
			return err
		}
		base, err := s.createBaseBackend(storageDir)
		if err != nil {
			s.log.Error("barrier: createBaseBackend failed (existing dir check)", "error", err)
			return err
		}
		exists, err := base.Exists(context.Background(), barrierRootKeyPath)
		if err != nil {
			s.log.Error("barrier: root key existence check failed", "error", err)
			if closeErr := base.Close(); closeErr != nil {
				s.log.Warn("barrier: failed to close base backend after existence check failure", "error", closeErr)
			}
			return err
		}
		if exists {
			if closeErr := base.Close(); closeErr != nil {
				s.log.Warn("barrier: failed to close base backend after already-initialized check", "error", closeErr)
			}
			return ErrBarrierAlreadyInit
		}
		if closeErr := base.Close(); closeErr != nil {
			s.log.Warn("barrier: failed to close base backend after existing-dir preflight", "error", closeErr)
		}
	}

	// Validate password for the passphrase strategy: a missing password is
	// caught here before the deferred-passphrase strategy errors deeper in
	// the barrier.
	if strategyID == string(xkms.StrategyPassphrase) && password == "" {
		s.log.Error("barrier: passphrase strategy requires password but none provided")
		return ErrBarrierPasswordRequired
	}

	// Create the storage directory with restrictive permissions.
	if err := os.MkdirAll(storageDir, 0700); err != nil {
		s.log.Error("barrier: failed to create storage directory",
			"path", storageDir, "error", err)
		return err
	}

	strategy, stratErr := s.assembleStrategy(strategyID)
	if stratErr != nil {
		s.log.Error("barrier: strategy unavailable",
			"strategy", strategyID, "error", stratErr)
		return stratErr
	}

	base, err := s.createBaseBackend(storageDir)
	if err != nil {
		s.log.Error("barrier: createBaseBackend failed", "error", err)
		return err
	}

	barrier, bErr := xkms.NewBarrier(s.log, base, xkms.BarrierConfig{
		RootKeyPath:     barrierRootKeyPath,
		PreferenceOrder: []xkms.StrategyID{strategy.ID()},
	}, strategy)
	if bErr != nil {
		closeErr := base.Close()
		s.log.Error("barrier: NewBarrier failed", "error", bErr)
		return errors.Join(bErr, closeErr)
	}

	ctx := s.context()
	// CredentialsFor, not NewCredentials: strategyID may be hardware-backed
	// (TPM2), in which case password is legitimately empty and must reach the
	// strategy as the zero Credentials rather than tripping NewCredentials'
	// "refuses empty input" guard. The password string itself is a Go string
	// and cannot be wiped either way, so CredentialsFor's simplicity costs no
	// additional exposure here.
	creds, credErr := xkms.CredentialsFor(ctx, []byte(password))
	if credErr != nil {
		closeErr := base.Close()
		s.log.Error("barrier: CredentialsFor failed", "error", credErr)
		return errors.Join(credErr, closeErr)
	}
	defer func() {
		if creds.Secret != nil {
			err = errors.Join(err, creds.Secret.Destroy())
		}
	}()

	if initErr := barrier.Initialize(ctx, creds); initErr != nil {
		if errors.Is(initErr, qrdbsdk.ErrAlreadyInitialized) {
			// Another process made the barrier after the preflight above.
			initErr = &SentinelCauseError{Sentinel: ErrBarrierAlreadyInit, Cause: initErr}
		}
		closeErr := base.Close()
		s.log.Error("barrier: barrier.Initialize failed",
			"strategy", strategyID, "error", initErr)
		if auditErr := s.logBarrierEvent(audit.OpBarrierInitialized, false, initErr, map[string]any{"strategy": strategyID}); auditErr != nil {
			return errors.Join(auditErr, initErr, closeErr)
		}
		return errors.Join(initErr, closeErr)
	}

	s.barrier = barrier
	s.barrierBackend = xkms.NewBarrierBackend(barrier)
	s.baseBackend = base
	s.bound = false
	s.lastStrategy = strategyID
	hook := s.postUnsealHook
	s.log.Info("barrier initialized", slog.String("strategy", strategyID))
	auditErr := s.logBarrierEvent(audit.OpBarrierInitialized, true, nil, map[string]any{"strategy": strategyID})
	unlocked = true
	s.mu.Unlock()
	if auditErr != nil {
		s.notifySealState()
		return auditErr
	}

	// Run the post-unseal hook outside the mutex. Initialize leaves the
	// barrier in the unsealed state, so barrier-dependent services (data
	// directory, PIN, FIDO2, etc.) can be initialized immediately.
	// A hook failure (e.g. the durable audit sink did not open) seals the
	// barrier again, as in Unseal: the root key stays, so the next Unseal
	// rebuilds the barrier and reruns the hook.
	if hook != nil {
		if err := s.bindStores(barrier, base, "post-init hook", hook); err != nil {
			return err
		}
	}
	s.notifySealState()
	return nil
}

// Unseal loads an existing barrier from disk and transitions it to the
// unsealed state. Returns ErrBarrierNotInitialized if the barrier directory
// does not exist. After a successful unseal, the post-unseal hook (if set)
// is invoked to initialize barrier-dependent services.
//
// The strategyID parameter specifies which sealing strategy was used to
// initialize the barrier. This must match the strategy persisted in config
// — no auto-detection or fallback is performed.
func (s *BarrierService) Unseal(password, strategyID string) (err error) {
	s.mu.Lock()

	// Re-unseal in place when this process already holds the barrier and
	// merely sealed it (the app-lock path). The downstream stores wired by
	// the post-unseal hook hold a BarrierBackend wrapping THIS object, and
	// the hook runs at most once per process, so constructing a replacement
	// barrier here would leave every one of them bound to the sealed object
	// with no route back. Unsealing the existing object restores them all
	// and reuses the open base backend instead of opening a second one.
	//
	// This runs before strategyID is resolved because the strategy is not an
	// input here: the barrier reads it from the sealed root key blob and
	// looks it up in its own registry. Resolving a "best available" strategy
	// first would let a TPM-capable machine pick a different ID than the one
	// the barrier was sealed with and fall through to the rebuild below,
	// stranding every store for the sake of an argument that is not used.
	if s.barrier != nil && s.barrier.IsSealed() {
		// CredentialsFor: see the Initialize comment above — the active
		// strategy may be hardware-backed and password may be empty.
		ctx := s.context()
		creds, credErr := xkms.CredentialsFor(ctx, []byte(password))
		if credErr != nil {
			s.mu.Unlock()
			return s.barrierAuditErr(audit.OpBarrierUnsealed, false, credErr, map[string]any{"strategy": s.lastStrategy})
		}
		defer func() {
			if creds.Secret != nil {
				err = errors.Join(err, creds.Secret.Destroy())
			}
		}()

		if err := s.barrier.Unseal(ctx, creds); err != nil {
			s.mu.Unlock()
			return s.barrierAuditErr(audit.OpBarrierUnsealed, false, err, map[string]any{"strategy": s.lastStrategy})
		}
		s.log.Info("barrier re-unsealed in place", slog.String("strategy", s.lastStrategy))
		auditErr := s.logBarrierEvent(audit.OpBarrierUnsealed, true, nil, map[string]any{"strategy": s.lastStrategy})
		s.mu.Unlock()
		s.notifySealState()
		return auditErr
	}

	// When the frontend calls Unseal with only a password, strategyID
	// may be empty. Fall back to the best available strategy so the
	// manual unseal dialog works without passing a strategy explicitly.
	if strategyID == "" {
		best, err := s.bestStrategyUnlocked()
		if err != nil {
			s.mu.Unlock()
			return &ErrBarrierStrategyUnavailable{Strategy: ""}
		}
		strategyID = best.ID
	}

	storageDir, err := s.findRootKey()
	if err != nil {
		s.mu.Unlock()
		s.log.Error("barrier: root key state unknown", "error", err)
		return err
	}
	if storageDir == "" {
		// Barrier root key does not exist — initialize a new barrier instead
		// of returning an error. This handles the case where the config says
		// the barrier is initialized but the root key was never created
		// (e.g., wizard failed mid-flight). The user is providing their
		// password now, so we can create the barrier transparently.
		s.log.Warn("barrier: root key not found, initializing new barrier",
			"strategy", strategyID)
		s.mu.Unlock()
		return s.Initialize(password, strategyID)
	}

	// The barrier is already open in this process and stores may hold its
	// backend. A second barrier object over the same storage would take over
	// the seal state and leave those stores readable after Seal, so check the
	// credential against the open barrier and keep it.
	if s.barrier != nil {
		barrier, base := s.barrier, s.baseBackend
		verifyErr := s.verifyLiveCredential(password)
		details := map[string]any{"strategy": string(barrier.ActiveStrategy())}
		auditErr := s.barrierAuditErr(audit.OpBarrierUnsealed, verifyErr == nil, verifyErr, details)
		hook, bound := s.postUnsealHook, s.bound
		s.mu.Unlock()
		if auditErr != nil {
			return auditErr
		}
		// An earlier pass stopped before it bound the stores.
		if hook != nil && !bound {
			return s.bindStores(barrier, base, "post-unseal hook", hook)
		}
		return nil
	}

	strategy, stratErr := s.assembleStrategy(strategyID)
	if stratErr != nil {
		s.log.Error("barrier: strategy unavailable for unseal",
			"strategy", strategyID, "error", stratErr)
		s.mu.Unlock()
		return stratErr
	}

	base, err := s.createBaseBackend(storageDir)
	if err != nil {
		s.mu.Unlock()
		return err
	}

	barrier, bErr := xkms.NewBarrier(s.log, base, xkms.BarrierConfig{
		RootKeyPath:     barrierRootKeyPath,
		PreferenceOrder: []xkms.StrategyID{strategy.ID()},
	}, strategy)
	if bErr != nil {
		closeErr := base.Close()
		s.mu.Unlock()
		return errors.Join(bErr, closeErr)
	}

	ctx := s.context()
	// CredentialsFor: see the Initialize comment above — the active strategy
	// may be hardware-backed and password may be empty.
	creds, credErr := xkms.CredentialsFor(ctx, []byte(password))
	if credErr != nil {
		closeErr := base.Close()
		s.mu.Unlock()
		return errors.Join(s.barrierAuditErr(audit.OpBarrierUnsealed, false, credErr, map[string]any{"strategy": strategyID}), closeErr)
	}
	defer func() {
		if creds.Secret != nil {
			err = errors.Join(err, creds.Secret.Destroy())
		}
	}()

	if err := barrier.Unseal(ctx, creds); err != nil {
		closeErr := base.Close()
		s.mu.Unlock()
		return errors.Join(s.barrierAuditErr(audit.OpBarrierUnsealed, false, err, map[string]any{"strategy": strategyID}), closeErr)
	}

	s.barrier = barrier
	s.barrierBackend = xkms.NewBarrierBackend(barrier)
	s.baseBackend = base
	s.bound = false
	s.lastStrategy = strategyID
	hook := s.postUnsealHook
	s.log.Info("barrier unsealed", slog.String("strategy", strategyID))
	auditErr := s.logBarrierEvent(audit.OpBarrierUnsealed, true, nil, map[string]any{"strategy": strategyID})
	s.mu.Unlock()
	if auditErr != nil {
		s.notifySealState()
		return auditErr
	}

	// Run the post-unseal hook outside the mutex to allow re-entrant
	// calls to BarrierService methods (e.g. GetBackend, IsUnsealed).
	if hook != nil {
		if err := s.bindStores(barrier, base, "post-unseal hook", hook); err != nil {
			return err
		}
	}
	s.notifySealState()
	return nil
}

// verifyLiveCredential checks password against the open barrier without
// changing its state. The caller must hold s.mu.
func (s *BarrierService) verifyLiveCredential(password string) (err error) {
	ctx := s.context()
	creds, err := xkms.CredentialsFor(ctx, []byte(password))
	if err != nil {
		return err
	}
	defer func() {
		if creds.Secret != nil {
			err = errors.Join(err, creds.Secret.Destroy())
		}
	}()
	return s.barrier.VerifyCredentials(ctx, creds)
}

// holdsBarrier reports whether this process holds a barrier object, open or
// sealed, over storage that still has its root key or cannot be asked for it.
func (s *BarrierService) holdsBarrier() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.barrier == nil {
		return false
	}
	dir, err := s.findRootKey()
	return err != nil || dir != ""
}

// persistedStrategy returns the strategy that the stored root key was sealed
// with, or "" when it cannot be read.
func (s *BarrierService) persistedStrategy() string {
	strategy, err := s.storedStrategy()
	if err != nil {
		return ""
	}
	return strategy
}

// storedStrategy returns the strategy that the stored root key was sealed
// with. One that cannot be read is ErrBarrierStrategyUnavailable with the
// cause.
func (s *BarrierService) storedStrategy() (string, error) {
	blob, err := s.sealedRootKey()
	var sealed struct {
		Strategy string `json:"strategy"`
	}
	if err == nil {
		err = json.Unmarshal(blob, &sealed)
	}
	if err == nil && sealed.Strategy == "" {
		err = errors.New("the stored root key names no strategy")
	}
	if err != nil {
		return "", &SentinelCauseError{Sentinel: &ErrBarrierStrategyUnavailable{Strategy: "unknown"}, Cause: err}
	}
	return sealed.Strategy, nil
}

// sealedRootKey reads the stored root key, which is still sealed, from the
// barrier of this service or, when it has none yet, from its directory.
func (s *BarrierService) sealedRootKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := s.context()
	if s.barrier != nil {
		return s.barrier.ExportSealedBlob(ctx)
	}
	dir, err := s.barrierDir()
	if err != nil {
		return nil, err
	}
	base, err := s.createBaseBackend(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := base.Close(); closeErr != nil {
			s.log.Warn("barrier: failed to close base backend after strategy lookup", "error", closeErr)
		}
	}()
	// Reading the stored strategy needs no strategy of its own; the
	// constructor asks for one.
	strategy := xkms.NewSoftwareSealStrategy()
	barrier, err := xkms.NewBarrier(s.log, base, xkms.BarrierConfig{
		RootKeyPath:     barrierRootKeyPath,
		PreferenceOrder: []xkms.StrategyID{strategy.ID()},
	}, strategy)
	if err != nil {
		return nil, err
	}
	return barrier.ExportSealedBlob(ctx)
}

// fallbackMarkPath names the file that records a barrier made with another
// strategy than the operator asked for. It lies next to the barrier storage.
// It is empty, and names no file, while that storage has no usable directory.
func (s *BarrierService) fallbackMarkPath() string {
	dir, err := s.barrierDir()
	if err != nil {
		return ""
	}
	return dir + ".fallback"
}

// markFallback records that setup itself made the barrier with another
// strategy than the one asked for, so that a later run opens it as it is.
func (s *BarrierService) markFallback() error {
	return os.WriteFile(s.fallbackMarkPath(), nil, 0600)
}

// madeByFallback reports whether markFallback was called for this storage, in
// this process or an earlier one.
func (s *BarrierService) madeByFallback() bool {
	_, err := os.Stat(s.fallbackMarkPath())
	return err == nil
}

// Seal transitions the barrier to the sealed state, zeroing the data
// encryption key. Returns ErrBarrierNotInitialized if the barrier has
// not been created.
//
// The barrier_sealed event is written before the barrier is closed, because
// the audit trail can be kept behind this barrier. An event that cannot be
// stored does not keep the barrier open: its error is returned after the
// close. When the close reports an error, a second barrier_sealed event with
// Success false follows the first one. The returned error holds the error of
// the close and that of each event that was not stored.
func (s *BarrierService) Seal() error {
	if !s.txMu.TryLock() {
		if wait := s.sealWait; wait != nil {
			wait()
		}
		s.txMu.Lock()
	}
	defer s.txMu.Unlock()

	s.mu.Lock()
	if s.barrier == nil {
		s.mu.Unlock()
		return ErrBarrierNotInitialized
	}
	auditErr := s.logBarrierEvent(audit.OpBarrierSealed, true, nil, nil)
	if err := s.barrier.Seal(); err != nil {
		err = errors.Join(err, auditErr, s.logBarrierEvent(audit.OpBarrierSealed, false, err, nil))
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()

	s.notifySealState()
	return auditErr
}

// CompleteAutoUnseal runs the start-up work for a barrier that was unsealed
// without its post-unseal hook (the auto-unseal at application start), with
// the hook's contract: the work binds downstream stores to the barrier, and
// if it fails the barrier is sealed and dropped with its base backend, so a
// later manual Unseal rebuilds it and runs the post-unseal work again.
//
// The teardown is safe only on a barrier no store was bound to before the
// work ran, so the work claims the barrier first: a barrier already claimed
// by the post-unseal hook or an earlier pass returns ErrBarrierAlreadyBound
// without running start, and a missing or sealed barrier returns
// ErrBarrierNotInitialized or ErrBarrierSealed.
//
// It is a function, not a BarrierService method, because Wails binds every
// exported service method to the frontend; only the App's start-up runs it.
func CompleteAutoUnseal(s *BarrierService, start func() error) error {
	s.mu.Lock()
	barrier, base := s.barrier, s.baseBackend
	switch {
	case barrier == nil:
		s.mu.Unlock()
		return ErrBarrierNotInitialized
	case barrier.IsSealed():
		s.mu.Unlock()
		return ErrBarrierSealed
	}
	s.mu.Unlock()
	return s.bindStores(barrier, base, "start-up after auto-unseal", start)
}

// bindStores claims barrier for one binding pass and runs work, which binds
// downstream stores to it, outside the mutex so work may call back into the
// service. The claim fails with ErrBarrierAlreadyBound when the barrier was
// replaced or an earlier pass already bound stores to it: dropping such a
// barrier would strand those stores on a dead object (see Unseal). A failed
// pass seals and drops the barrier and closes base; only the stores that
// pass bound hold the dropped object, and the next full Unseal rebinds them.
func (s *BarrierService) bindStores(barrier *xkms.Barrier, base xkms.StorageBackend, what string, work func() error) error {
	s.mu.Lock()
	if s.barrier != barrier || s.bound {
		s.mu.Unlock()
		return ErrBarrierAlreadyBound
	}
	s.bound = true
	s.mu.Unlock()

	workErr := work()
	if workErr == nil {
		return nil
	}
	s.log.Error(what+" failed - sealing the barrier again", "error", workErr)
	s.mu.Lock()
	var sealErr error
	if s.barrier == barrier {
		if !barrier.IsSealed() {
			sealErr = barrier.Seal()
		}
		s.barrier = nil
		s.barrierBackend = nil
		s.baseBackend = nil
		s.bound = false
	}
	var closeErr error
	if base != nil {
		closeErr = base.Close()
	}
	s.mu.Unlock()
	s.notifySealState()
	return &SentinelCauseError{Sentinel: ErrBarrierPostUnsealFailed, Cause: errors.Join(workErr, sealErr, closeErr)}
}

// ChangePassword re-wraps the barrier root key under newPassword after
// go-qrdb checks currentPassword, and records that the barrier has a password
// of its own. The barrier must be initialized and unsealed. A barrier that no
// password wraps (TPM2, PKCS#11, a cloud KMS) is refused by go-qrdb and stays
// as it was.
//
// A binding record that cannot be read stops the change with
// ErrBarrierBindingUnreadable before currentPassword is tried. On a barrier
// bound to the user PIN, a currentPassword that does not open it is
// ErrBarrierCredentialNotVerified, and a newPassword equal to currentPassword
// is ErrBarrierPasswordUnchanged. When the record cannot be written, the
// re-wrap is undone and the change fails.
func (s *BarrierService) ChangePassword(currentPassword, newPassword string) error {
	// Seal waits until the root key and the record agree.
	defer s.beginCredentialTx()()

	binding, err := s.pinBinding()
	if err != nil {
		return s.barrierAuditErr(audit.OpBarrierPasswordChanged, false, err, nil)
	}
	// The PIN would still open the barrier, which the new record would deny.
	if binding == BarrierPINBindingUserPIN && currentPassword != "" && currentPassword == newPassword {
		return s.barrierAuditErr(audit.OpBarrierPasswordChanged, false, ErrBarrierPasswordUnchanged, nil)
	}

	committed, err := s.changePassword(currentPassword, newPassword)
	if !committed {
		// go-qrdb refuses an empty password before it checks one.
		if binding == BarrierPINBindingUserPIN && (currentPassword == "" || isBarrierCredentialMismatch(err)) {
			return &SentinelCauseError{Sentinel: ErrBarrierCredentialNotVerified, Cause: err}
		}
		return err
	}
	if binding == BarrierPINBindingOwnPassword {
		return err
	}
	if writeErr := s.writePINBinding(BarrierPINBindingOwnPassword); writeErr != nil {
		s.log.Error("barrier: binding record not written, undoing the password change", "error", writeErr)
		err = errors.Join(err, writeErr, s.undoPasswordChange(currentPassword, newPassword, binding))
		return errors.Join(err, s.logBarrierEvent(audit.OpBarrierPasswordChanged, false, err, nil))
	}
	return err
}

// ErrBarrierPasswordUnchanged is returned when a password change on a barrier
// bound to the user PIN names the current password as the new one.
var ErrBarrierPasswordUnchanged = errors.New("barrier_service: the new password is the current password")

// ErrBarrierRecordStale is returned when the barrier password and the record of
// the user PIN may no longer agree, because the record could not be written.
var ErrBarrierRecordStale = errors.New("barrier_service: the record of the user PIN may not match the barrier password")

// undoPasswordChange re-wraps the root key from newPassword back to
// currentPassword and puts the binding record back to binding, since a write
// that failed may still have stored its value. A record that cannot be put back
// is ErrBarrierRecordStale. When the barrier stays on newPassword, the record
// of a password of its own is tried once more instead. The caller holds the
// credential transaction.
func (s *BarrierService) undoPasswordChange(currentPassword, newPassword string, binding BarrierPINBinding) error {
	committed, err := s.rewrapRootKey(newPassword, currentPassword, map[string]any{"undo": true})
	if !committed {
		s.log.Error("barrier: password change not undone", "error", err)
		return errors.Join(ErrBarrierResealFailed, err,
			s.staleRecord(s.writePINBinding(BarrierPINBindingOwnPassword)))
	}
	if got, readErr := s.pinBinding(); readErr == nil && got == binding {
		return err
	}
	var restoreErr error
	if binding == BarrierPINBindingAbsent {
		restoreErr = s.GetBackend().Delete(s.context(), barrierPINBindingKey)
	} else {
		restoreErr = s.writePINBinding(binding)
	}
	return errors.Join(err, s.staleRecord(restoreErr))
}

// staleRecord logs that writeErr may have left the binding record behind the
// barrier password, and joins ErrBarrierRecordStale to it. A nil writeErr
// gives nil.
func (s *BarrierService) staleRecord(writeErr error) error {
	if writeErr == nil {
		return nil
	}
	s.log.Error("barrier: stale binding record, it may not match the barrier password",
		"record", barrierPINBindingKey, "error", writeErr)
	return errors.Join(ErrBarrierRecordStale, writeErr)
}

// changePassword is ChangePassword that also reports whether the new
// password was committed, so a caller can tell a failed re-wrap from an
// audit or cleanup error that follows a committed one.
func (s *BarrierService) changePassword(currentPassword, newPassword string) (committed bool, err error) {
	return s.rewrapRootKey(currentPassword, newPassword, nil)
}

// rewrapRootKey does the work of changePassword. Its audit events carry
// details, so the undo of a change does not read as a change.
func (s *BarrierService) rewrapRootKey(currentPassword, newPassword string, details map[string]any) (committed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.barrier == nil {
		return false, ErrBarrierNotInitialized
	}

	ctx := s.context()
	// CredentialsFor, not NewCredentials: an empty password becomes the zero
	// Credentials, which go-qrdb refuses with its own error, as it refuses a
	// barrier that no password wraps (see ChangePassword).
	// go-qrdb checks the current credentials before it re-wraps the root key.
	current, credErr := xkms.CredentialsFor(ctx, []byte(currentPassword))
	if credErr != nil {
		return false, s.barrierAuditErr(audit.OpBarrierPasswordChanged, false, credErr, details)
	}
	defer func() {
		if current.Secret != nil {
			err = errors.Join(err, current.Secret.Destroy())
		}
	}()
	creds, credErr := xkms.CredentialsFor(ctx, []byte(newPassword))
	if credErr != nil {
		return false, s.barrierAuditErr(audit.OpBarrierPasswordChanged, false, credErr, details)
	}
	defer func() {
		if creds.Secret != nil {
			err = errors.Join(err, creds.Secret.Destroy())
		}
	}()

	if err := s.barrier.ChangePassword(ctx, current, creds); err != nil {
		return false, s.barrierAuditErr(audit.OpBarrierPasswordChanged, false, err, details)
	}

	if auditErr := s.logBarrierEvent(audit.OpBarrierPasswordChanged, true, nil, details); auditErr != nil {
		return true, auditErr
	}
	s.log.Info("barrier password changed")
	return true, nil
}

// beginCredentialTx holds off Seal until the returned function runs, so a
// caller can re-wrap the root key, update the credential it mirrors and roll
// the re-wrap back without the barrier sealing in between.
func (s *BarrierService) beginCredentialTx() (end func()) {
	s.txMu.Lock()
	return s.txMu.Unlock
}

// Status returns the current barrier status. If the barrier has not been
// initialized, a zero-value BarrierStatus is returned.
func (s *BarrierService) Status() *xkms.BarrierStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.barrier == nil {
		return &xkms.BarrierStatus{Sealed: true}
	}
	return s.barrier.Status()
}

// IsUnsealed reports whether the barrier is in the unsealed state.
// Returns false if the barrier has not been initialized.
func (s *BarrierService) IsUnsealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.barrier == nil {
		return false
	}
	return !s.barrier.IsSealed()
}

// IsSealed reports whether this process holds a barrier that is currently
// sealed. Unlike IsInitialized it never touches storage, so it is cheap
// enough to call from a seal-state hook. A process that holds no barrier
// (storage without one, or a barrier not yet opened) is not sealed.
func (s *BarrierService) IsSealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.barrier != nil && s.barrier.IsSealed()
}

// GetBarrier returns the underlying barrier for callers that need its direct
// Encrypt/Decrypt rather than the KV-store view GetBackend provides -- sealing
// a value that must stay embedded in another record instead of becoming its
// own storage entry, e.g. the phone pairing file's Noise static private key
// (#42). Returns nil if the barrier has not been initialized; callers must
// check for a nil *xkms.Barrier before handing it to an interface parameter,
// or the typed nil will not compare equal to a nil interface.
func (s *BarrierService) GetBarrier() *xkms.Barrier {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.barrier
}

// GetBackend returns the barrier as a storage.Backend for use by other
// services that need encrypted storage. Returns nil if the barrier has
// not been initialized or unsealed.
func (s *BarrierService) GetBackend() xkms.StorageBackend {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.barrier == nil {
		return nil
	}
	if s.barrierBackend == nil {
		s.barrierBackend = xkms.NewBarrierBackend(s.barrier)
	}
	return s.barrierBackend
}

// ReadBarrierPINBinding reads the binding record from store, the store of an
// unsealed barrier (GetBackend). A missing record is BarrierPINBindingAbsent.
// Any other read error, and any value but the two WriteBarrierPINBinding
// writes, is ErrBarrierBindingUnreadable; the returned binding then means
// nothing.
func ReadBarrierPINBinding(ctx context.Context, store xkms.StorageBackend) (BarrierPINBinding, error) {
	value, err := store.Get(ctx, barrierPINBindingKey)
	if errors.Is(err, xkms.ErrStorageNotFound) {
		return BarrierPINBindingAbsent, nil
	}
	if err != nil {
		return BarrierPINBindingAbsent, &SentinelCauseError{Sentinel: ErrBarrierBindingUnreadable, Cause: err}
	}
	switch string(value) {
	case barrierPINBindingUserPINRecord:
		return BarrierPINBindingUserPIN, nil
	case barrierPINBindingOwnPasswordRecord:
		return BarrierPINBindingOwnPassword, nil
	default:
		return BarrierPINBindingAbsent, &SentinelCauseError{Sentinel: ErrBarrierBindingUnreadable, Cause: xkms.ErrStorageInvalidData}
	}
}

// WriteBarrierPINBinding writes the binding record to store, the store of an
// unsealed barrier (GetBackend), in place of any record there. Only
// BarrierPINBindingUserPIN and BarrierPINBindingOwnPassword can be written;
// another binding is xkms.ErrStorageInvalidData.
func WriteBarrierPINBinding(ctx context.Context, store xkms.StorageBackend, binding BarrierPINBinding) error {
	switch binding {
	case BarrierPINBindingUserPIN:
		return store.Put(ctx, barrierPINBindingKey, []byte(barrierPINBindingUserPINRecord))
	case BarrierPINBindingOwnPassword:
		return store.Put(ctx, barrierPINBindingKey, []byte(barrierPINBindingOwnPasswordRecord))
	default:
		return xkms.ErrStorageInvalidData
	}
}

// pinBinding reads the binding record of the barrier this service holds.
// With no barrier it is BarrierPINBindingAbsent; a sealed barrier's record is
// ErrBarrierBindingUnreadable. Like writePINBinding it is unexported because
// Wails binds every exported service method to the frontend.
func (s *BarrierService) pinBinding() (BarrierPINBinding, error) {
	store := s.GetBackend()
	if store == nil {
		return BarrierPINBindingAbsent, nil
	}
	return ReadBarrierPINBinding(s.context(), store)
}

// writePINBinding writes the binding record of the barrier this service
// holds. With no barrier it returns ErrBarrierNotInitialized.
func (s *BarrierService) writePINBinding(binding BarrierPINBinding) error {
	store := s.GetBackend()
	if store == nil {
		return ErrBarrierNotInitialized
	}
	return WriteBarrierPINBinding(s.context(), store, binding)
}

// storageDir returns the directory used for barrier encrypted data storage.
// If dataDir has been set via SetDataDir, it is returned. Otherwise, the
// default configDir/barrier/ path is used.
func (s *BarrierService) storageDir() string {
	if s.dataDir != "" {
		return s.dataDir
	}
	return filepath.Join(s.configDir, barrierSubdir)
}

// barrierDir returns the directory for barrier storage: the one dataDirFn
// finds when it is set, and else storageDir().
func (s *BarrierService) barrierDir() (string, error) {
	if s.dataDirFn != nil {
		return s.dataDirFn()
	}
	return s.storageDir(), nil
}

// findRootKey probes barrierDir() for an existing root key. It returns the
// directory where the root key was found, an empty string if there is none,
// or the error of a directory that cannot be used. The caller holds s.mu.
func (s *BarrierService) findRootKey() (string, error) {
	dir, err := s.barrierDir()
	if err != nil {
		return "", err
	}
	found, err := s.probeRootKey(dir)
	if err != nil || !found {
		return "", err
	}
	return dir, nil
}

// lookUpRootKey is findRootKey for a caller that does not hold s.mu.
func (s *BarrierService) lookUpRootKey() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findRootKey()
}

// rootKeyAbsent reports whether it is certain that no root key exists. While
// the directory or its storage cannot be read, that is not known.
func (s *BarrierService) rootKeyAbsent() bool {
	dir, err := s.lookUpRootKey()
	return err == nil && dir == ""
}

// rootKeyStateError returns why it cannot be found out whether a root key
// exists, or nil when that is known. An open barrier has one.
func (s *BarrierService) rootKeyStateError() error {
	if s.IsUnsealed() {
		return nil
	}
	_, err := s.lookUpRootKey()
	return err
}

// checkInitialized returns the directory where the root key was found, or an
// empty string if there is none or the directory cannot be used. This method
// must be called without holding s.mu.
func (s *BarrierService) checkInitialized() string {
	dir, err := s.lookUpRootKey()
	if err != nil {
		s.log.Warn("barrier: root key state unknown", "error", err)
	}
	return dir
}

// probeRootKey checks whether the barrier root key exists in the given
// directory by creating a temporary storage backend and querying for the
// key. It returns false when the directory does not exist or the key is not
// found, and the error of a backend that cannot be opened or asked: the key
// can exist then. The caller holds s.mu.
func (s *BarrierService) probeRootKey(dir string) (bool, error) {
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	base, err := s.createBaseBackend(dir)
	if err != nil {
		// The file engine refuses a directory that holds only files of
		// others, as plain storage has them: no barrier was made there. Any
		// other error, a lock held elsewhere among them, proves nothing.
		if xhome.IsForeignDirError(err) && holdsNoEngineData(dir) {
			return false, nil
		}
		// A barrier of this process, sealed or not, keeps its storage open,
		// and Pebble opens a directory once.
		if s.baseBackend != nil && strings.HasSuffix(err.Error(), ownLockErrorText) {
			return s.baseBackend.Exists(context.Background(), barrierRootKeyPath)
		}
		return false, err
	}
	defer func() {
		if closeErr := base.Close(); closeErr != nil {
			s.log.Warn("barrier: failed to close base backend after root key probe", "dir", dir, "error", closeErr)
		}
	}()

	return base.Exists(context.Background(), barrierRootKeyPath)
}

// engineFilePrefix starts the names of the go-qrdb file engine's own files.
// engineLockFile is the one that a refused open leaves behind.
const (
	engineFilePrefix = ".qrdb-"
	engineLockFile   = ".qrdb-file-lock"
)

// ownLockErrorText ends the error of Pebble for a directory that this process
// has open already. It has no type or sentinel of its own; without a match the
// state is unknown.
const ownLockErrorText = "lock held by current process"

// checkStorage returns the error for a data directory that the storage engine
// refuses for the entries in it, and changes nothing. Setup calls it before it
// touches the TPM.
func (s *BarrierService) checkStorage() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, err := s.barrierDir()
	if err != nil {
		return nil // prepareStorage reports it
	}
	return xhome.CheckStorage(dir, s.engineOpener(dir))
}

// engineOpener returns a function that opens the storage engine on dir, which
// makes its storage there, and closes it again. The caller holds s.mu.
func (s *BarrierService) engineOpener(dir string) func() error {
	return func() error {
		base, err := s.createBaseBackend(dir)
		if err != nil {
			return err
		}
		return base.Close()
	}
}

// prepareStorage makes the barrier's storage in the data directory, also when
// the login store is there, and returns the error for a directory with other
// entries in it. Setup calls it before it writes a PIN.
func (s *BarrierService) prepareStorage() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, err := s.barrierDir()
	if err != nil {
		return err
	}
	return s.makeStorage(dir)
}

// makeStorage is prepareStorage for the directory dir. A failure of the
// storage engine that is not about the entries of dir is left to the caller's
// own use of it: a barrier of this process, for one, can have it open. The
// caller holds s.mu.
func (s *BarrierService) makeStorage(dir string) error {
	open := s.engineOpener(dir)
	moved := func() error { return xhome.MakeStorage(dir, open) }

	err := open()
	if !xhome.IsForeignDirError(err) {
		return nil
	}
	if s.loginStoreClosed != nil {
		return s.loginStoreClosed(moved)
	}
	return moved()
}

// holdsNoEngineData reports whether it is certain that dir has files, but none
// of the go-qrdb file engine: neither its own files, nor its record
// directories (two hex digits), nor a root key stored under its plain name.
func holdsNoEngineData(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	others := false
	for _, entry := range entries {
		name := entry.Name()
		if name == engineLockFile {
			continue
		}
		if _, err := hex.DecodeString(name); strings.HasPrefix(name, engineFilePrefix) || (len(name) == 2 && err == nil) {
			return false
		}
		others = true
	}
	_, err = os.Lstat(filepath.Join(dir, barrierRootKeyPath))
	return others && errors.Is(err, os.ErrNotExist)
}

// assembleStrategy builds the single sealing strategy matching strategyID.
// No fallback strategies are included — if the selected strategy is
// unavailable, the caller must surface the error.
func (s *BarrierService) assembleStrategy(strategyID string) (xkms.SealingStrategy, error) {
	switch xkms.StrategyID(strategyID) {
	case xkms.StrategyTPM2:
		if s.tpmSealerFn == nil {
			return nil, &ErrBarrierStrategyUnavailable{Strategy: strategyID}
		}
		sealer := s.tpmSealerFn()
		if sealer == nil || !sealer.CanSeal() {
			return nil, &ErrBarrierStrategyUnavailable{Strategy: strategyID}
		}
		return xkms.NewTPM2Strategy(sealer, nil), nil
	case xkms.StrategyPassphrase:
		return xkms.NewSoftwareSealStrategy(), nil
	case xkms.StrategyPKCS11, xkms.StrategyAWSKMS, xkms.StrategyGCPKMS, xkms.StrategyAzureKV, xkms.StrategyVault:
		if s.externalStrategyFn == nil {
			return nil, &ErrBarrierStrategyUnavailable{Strategy: strategyID}
		}
		strategy, err := s.externalStrategyFn(strategyID)
		if err != nil {
			return nil, err
		}
		if strategy == nil {
			return nil, &ErrBarrierStrategyUnavailable{Strategy: strategyID}
		}
		return strategy, nil
	default:
		return nil, &ErrBarrierStrategyUnavailable{Strategy: strategyID}
	}
}

// createBaseBackend creates the base storage backend for the barrier.
// Uses the registered factory if set, otherwise defaults to the go-qrdb file
// engine, which stores each key under a hashed path inside storageDir.
func (s *BarrierService) createBaseBackend(storageDir string) (xkms.StorageBackend, error) {
	if s.baseBackendFn != nil {
		return s.baseBackendFn(storageDir)
	}
	return xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: storageDir})
}

// BarrierSealInfo describes the barrier's seal state for the frontend.
type BarrierSealInfo struct {
	Initialized    bool   `json:"initialized"`
	Sealed         bool   `json:"sealed"`
	Strategy       string `json:"strategy"`
	StrategyLabel  string `json:"strategy_label"`
	HardwareBacked bool   `json:"hardware_backed"`
	// DataDir is the directory of the go-qrdb file engine holding the barrier.
	DataDir string `json:"data_dir"`
	// RootKeyEntry is the engine entry that holds the sealed root key; it is
	// not a file below DataDir.
	RootKeyEntry string `json:"root_key_entry"`
	// ProbeErr is the error that kept the root key from being looked up. When
	// it is set, Initialized is false but the key can exist. It stays in the
	// process.
	ProbeErr error `json:"-"`
}

// GetSealInfo returns a snapshot of the barrier's seal state for display
// on the Sealed Data page. It checks whether the barrier directory and
// root key exist (initialized), whether the barrier is sealed or unsealed,
// and what strategy is active.
func (s *BarrierService) GetSealInfo() *BarrierSealInfo {
	s.mu.Lock()
	defer s.mu.Unlock()

	var found bool
	dir, err := s.barrierDir()
	if err == nil {
		found, err = s.probeRootKey(dir)
	}
	if err != nil {
		s.log.Warn("barrier: root key state unknown", "error", err)
	}

	info := &BarrierSealInfo{
		Initialized:  found,
		DataDir:      dir,
		RootKeyEntry: barrierRootKeyPath,
		ProbeErr:     err,
	}

	// If the barrier object is live, pull strategy details from it.
	switch {
	case s.barrier != nil:
		status := s.barrier.Status()
		info.Sealed = status.Sealed
		info.HardwareBacked = status.HardwareBacked
		info.Strategy = string(status.Strategy)
		if label, ok := strategyLabels[status.Strategy]; ok {
			info.StrategyLabel = label
		} else {
			info.StrategyLabel = string(status.Strategy)
		}
	case info.Initialized:
		// Barrier exists on disk but has not been unsealed in this session.
		info.Sealed = true
		// Use the strategy from the last Initialize/Unseal if available,
		// otherwise fall back to probing available strategies.
		if s.lastStrategy != "" {
			sid := xkms.StrategyID(s.lastStrategy)
			info.Strategy = s.lastStrategy
			if label, ok := strategyLabels[sid]; ok {
				info.StrategyLabel = label
			} else {
				info.StrategyLabel = s.lastStrategy
			}
			// Check hardware-backed from the probed strategies list.
			for _, p := range s.probeStrategiesUnlocked() {
				if p.ID == s.lastStrategy {
					info.HardwareBacked = p.HardwareBacked
					break
				}
			}
		} else {
			best, err := s.bestStrategyUnlocked()
			if err == nil {
				info.Strategy = best.ID
				info.HardwareBacked = best.HardwareBacked
				info.StrategyLabel = best.Label
			}
		}
	case err != nil:
		// A barrier that cannot be looked for is not shown as open.
		info.Sealed = true
	}

	return info
}

// bestStrategyUnlocked returns the best strategy without acquiring the mutex.
// Callers must hold s.mu.
func (s *BarrierService) bestStrategyUnlocked() (*BarrierStrategyInfo, error) {
	// The seal layer no longer exposes an implicit DefaultPreferenceOrder.
	// This GUI helper recommends an available HARDWARE-backed strategy first,
	// otherwise the first available passphrase strategy — derived from each
	// strategy's own HardwareBacked metadata, not a library default.
	probed := s.probeStrategiesUnlocked()
	var fallback *BarrierStrategyInfo
	for i := range probed {
		if !probed[i].Available {
			continue
		}
		if probed[i].HardwareBacked {
			return &probed[i], nil
		}
		if fallback == nil {
			fallback = &probed[i]
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, xkms.ErrNoAvailableSealStrategy
}

// probeStrategiesUnlocked is the non-locking version of ProbeStrategies.
func (s *BarrierService) probeStrategiesUnlocked() []BarrierStrategyInfo {
	strategies := []BarrierStrategyInfo{
		{
			ID:             string(xkms.StrategyPassphrase),
			Available:      true,
			HardwareBacked: false,
			Label:          strategyLabels[xkms.StrategyPassphrase],
		},
	}
	if s.tpmSealerFn != nil {
		sealer := s.tpmSealerFn()
		// Check both non-nil AND CanSeal() to match the inner barrier's
		// TPM2Strategy.Available() check. Without CanSeal(), the service
		// may report TPM2 as "best" (skipping password guard) while the
		// barrier internally falls to Passphrase with an empty password.
		available := sealer != nil && sealer.CanSeal()
		strategies = append(strategies, BarrierStrategyInfo{
			ID:             string(xkms.StrategyTPM2),
			Available:      available,
			HardwareBacked: true,
			Label:          strategyLabels[xkms.StrategyTPM2],
		})
	}
	return strategies
}

// context returns the service context, falling back to context.Background
// when no context has been set via the Wails lifecycle.
func (s *BarrierService) context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
