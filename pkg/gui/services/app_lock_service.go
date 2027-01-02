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
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
)

// Subsystem names reported by UnlockVerified. They are the vocabulary an
// operator sees, so they read as prose rather than as identifiers.
const (
	// SubsystemAppLock is the global app-level lock this service owns.
	SubsystemAppLock = "app lock"

	// SubsystemBarrier is the storage barrier the unlock may unseal.
	SubsystemBarrier = "barrier"
)

// UnlockOutcome describes the effect of an unlock attempt: the subsystems it
// released, and the subsystems still locked afterwards.
//
// It exists because "the unlock call returned" and "something was unlocked"
// are different facts, and reporting the first as the second is a fail-open:
// an automated flow proceeds on a false premise and fails much later in an
// unrelated subsystem. A caller must treat a non-empty StillLocked, or an
// empty Unlocked, as a failure.
type UnlockOutcome struct {
	// Unlocked names the subsystems this attempt released.
	Unlocked []string

	// StillLocked names the subsystems locked after the attempt.
	StillLocked []string
}

// lockSnapshot records the state of every subsystem the app lock governs at
// one instant, so an unlock can be reported as a transition rather than as a
// return code.
type lockSnapshot struct {
	appLocked      bool
	barrierPresent bool
	barrierSealed  bool
}

// AppLockStatus is the frontend-facing representation of the global
// app-level lock state.
type AppLockStatus struct {
	IsLocked         bool `json:"is_locked"`
	AutoLockMinutes  int  `json:"auto_lock_minutes"`
	LockOnScreenLock bool `json:"lock_on_screen_lock"`
}

// unsealFailedBeforeTheCredential reports whether an Unseal error means the
// configured seal strategy could not be assembled or resolved, so the unseal
// stopped before the password was ever tested.
//
// It exists because that fault arrives in TWO shapes and matching only one
// leaves the reported bug in place for the other:
//
//   - go-qrdb's registry sentinels, when the strategy is not registered in the
//     seal registry ("qrdb/seal: requested strategy not registered"); and
//   - the GUI's own *ErrBarrierStrategyUnavailable, which BarrierService.Unseal
//     returns from assembleStrategy when tpmSealerFn is nil or the sealer says
//     CanSeal() is false. That type carries no wrapped cause, so errors.Is
//     against the qrdb sentinels does NOT see it -- it needs errors.As.
//
// Keeping both in one predicate is what stops the two from drifting apart
// again; callers ask this question, never the individual sentinels.
func unsealFailedBeforeTheCredential(err error) bool {
	var strategyUnavailable *ErrBarrierStrategyUnavailable
	if errors.As(err, &strategyUnavailable) {
		return true
	}
	return errors.Is(err, qrdbsdk.ErrStrategyNotFound) ||
		errors.Is(err, qrdbsdk.ErrStrategyMismatch)
}

// barrierUnsealer is the subset of BarrierService that AppLockService
// needs for the seal-aware unlock path. Using an interface here allows
// test doubles without embedding the full BarrierService.
type barrierUnsealer interface {
	IsInitialized() bool
	IsUnsealed() bool
	Initialize(password, strategyID string) error
	Unseal(password, strategyID string) error
	Seal() error
}

// barrierStateError reports a barrier of which it cannot be found out whether
// it exists. IsInitialized is false then, which must not count as no barrier.
func (s *AppLockService) barrierStateError() error {
	b, ok := s.barrierSvc.(interface{ rootKeyStateError() error })
	if !ok {
		return nil
	}
	if err := b.rootKeyStateError(); err != nil {
		s.log.Error("app lock: barrier state unknown", "error", err)
		return &SentinelCauseError{Sentinel: ErrAppLockBarrierUnknown, Cause: err}
	}
	return nil
}

// AppLockService manages a global app-level lock with PIN-based unlock.
// When locked, the frontend prevents access to sensitive operations.
// When unlocked, the user has full access until the inactivity timer fires.
//
// Locking seals the barrier. A lock that only blanked the interface would
// leave the data encryption key resident in the process, so it protected
// nothing, and it left Unlock choosing between two different secrets: the
// barrier credential while the barrier was sealed, and the PIN service's
// credential once it was not. That choice is what made the same keystrokes
// succeed at startup and fail after an inactivity lock. Sealing on lock
// makes the lock mean what it says and, as a consequence, routes every
// unlock through the credential the startup unlock uses.
//
// On startup the service is locked and the barrier is sealed, so Unlock
// delegates to BarrierService.Unseal (which fires the post-unseal hook to
// initialize data-dependent services). The PIN path remains for
// installations that have no barrier at all.
type AppLockService struct {
	ctx              context.Context
	log              *slog.Logger
	locked           atomic.Bool
	autoLockMinutes  atomic.Int32
	lockOnScreenLock atomic.Bool
	autoLockTimer    *time.Timer
	autoLockMu       sync.Mutex
	autoLockStopped  bool // guarded by autoLockMu; set once by StopAutoLock
	emitFunc         func(string, any)
	pinSvc           *PINService
	barrierSvc       barrierUnsealer
	barrierStrategy  string

	// transitionMu serializes Lock, Unlock and AutoUnlock so the locked flag
	// and the barrier's seal state always change together. Without it a lock
	// in progress is observable as "locked" while the barrier is still open,
	// which sends a concurrent unlock down the PIN path — the exact route
	// this service exists to keep closed — and lets that unlock clear the
	// flag while the lock is still sealing.
	transitionMu sync.Mutex

	// emitMu orders notifications so front ends observe transitions in the
	// order they happened. It is acquired while transitionMu is still held
	// and released after the listener returns, so a slow listener delays
	// later notifications without stalling the state transitions themselves.
	emitMu sync.Mutex

	// lockStateHook runs after every lock transition, once both transitionMu
	// and emitMu are released, so the application can follow the lock state
	// (e.g. start or stop the IPC listener).
	lockStateHook atomic.Pointer[func()]

	// autoLockUnit is the real-time duration of one "minute" of the
	// inactivity timeout, in nanoseconds. It exists so a test can drive the
	// actual time.AfterFunc path — the one that fires in production —
	// instead of calling a lock method the timer does not use. It is atomic
	// because the timer arms from whichever goroutine last recorded
	// activity. Zero means one minute.
	autoLockUnit atomic.Int64

	// attempts is the app lock's own unlock-attempt budget: up to
	// AppLockPINMaxAttempts credential rejections before Unlock refuses
	// outright, persisted outside the barrier (see app_lock_attempts.go) so
	// it is enforced on every branch Unlock takes — including the one
	// branch (a sealed barrier) whose own PIN-backend counter is
	// unreadable until the very credential it protects succeeds. It
	// defaults to an in-memory-only counter until SetDataDir wires a
	// persisted one.
	attempts atomic.Pointer[appLockAttemptCounter]

	// unlockPreparer runs before an unlock evaluates a credential; see
	// SetUnlockPreparer.
	unlockPreparer atomic.Pointer[func() error]
}

// NewAppLockService creates a new AppLockService that starts in the
// unlocked state with a default 15-minute inactivity timeout and
// lock-on-screen-lock enabled. The caller is responsible for locking
// the service on returning-user startup paths; first-run (wizard) paths
// leave the service unlocked because the user authenticates during setup.
func NewAppLockService(pinSvc *PINService, barrierSvc barrierUnsealer) *AppLockService {
	svc := &AppLockService{
		log:        slog.Default().With("component", "app_lock"),
		pinSvc:     pinSvc,
		barrierSvc: barrierSvc,
	}
	svc.locked.Store(false)
	svc.autoLockMinutes.Store(15)
	svc.lockOnScreenLock.Store(true)
	svc.autoLockUnit.Store(int64(time.Minute))
	svc.attempts.Store(newAppLockAttemptCounter(""))
	return svc
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *AppLockService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetEmitFunc sets the Wails event emitter for lock/unlock notifications.
func (s *AppLockService) SetEmitFunc(fn func(string, any)) {
	s.emitFunc = fn
}

// SetLockStateHook registers fn to run after every lock transition: Lock,
// Unlock (including a barrier-only unseal), AutoUnlock and LockForStartup.
// fn runs with no service lock held. A nil fn clears the hook.
func (s *AppLockService) SetLockStateHook(fn func()) {
	if fn == nil {
		s.lockStateHook.Store(nil)
		return
	}
	s.lockStateHook.Store(&fn)
}

// notifyLockState runs the lock-state hook, if one is registered.
func (s *AppLockService) notifyLockState() {
	if hook := s.lockStateHook.Load(); hook != nil {
		(*hook)()
	}
}

// SetBarrierStrategy sets the barrier strategy ID used for unseal operations.
// This must be set before the first Unlock call when barrier-based
// authentication is active.
func (s *AppLockService) SetBarrierStrategy(strategyID string) {
	s.barrierStrategy = strategyID
}

// SetDataDir configures the directory where the app lock's own
// unlock-attempt budget persists (<dataDir>/pin/unlock_attempts), OUTSIDE
// the barrier so a wrong PIN is still counted while the barrier is sealed.
//
// It should be called once, as soon as the data directory is resolved, from
// the same startup path that wires PINService and BarrierService (App's
// data-dir initialization; the headless daemon's runExtensionServe). An
// AppLockService that never has this called keeps the budget in memory
// only, for the life of the process — the state every test in this package
// that does not call SetDataDir relies on.
//
// A call with the directory already in use keeps the counter, so everyone
// that holds it goes on sharing its mutex.
func (s *AppLockService) SetDataDir(dataDir string) {
	next := newAppLockAttemptCounter(dataDir)
	if cur := s.attempts.Load(); cur != nil && cur.path != "" && cur.path == next.path {
		return
	}
	s.attempts.Store(next)
}

// SetUnlockPreparer registers fn to run at the start of every unlock that is
// going to evaluate a credential, before the unlock asks for the barrier's
// state and before it reads the attempt budget. fn connects what the unlock
// depends on; an error refuses the unlock, and no attempt is charged. It runs
// with the lock transition held, so it must not lock or unlock svc.
//
// It is a function, not a method of AppLockService: Wails binds every
// exported method of the service to the window.
func SetUnlockPreparer(svc *AppLockService, fn func() error) {
	svc.unlockPreparer.Store(&fn)
}

// prepareUnlock runs the unlock preparer, if one is registered.
func (s *AppLockService) prepareUnlock() error {
	prepare := s.unlockPreparer.Load()
	if prepare == nil {
		return nil
	}
	if err := (*prepare)(); err != nil {
		s.log.Error("app unlock: refused - the credential was not checked", "error", err)
		return err
	}
	return nil
}

// ResetAttempts clears the app lock's own unlock-attempt budget back to
// AppLockPINMaxAttempts. Call it after a Security Officer authorizes a
// reset (PINService.ResetLockout, PINService.SetUserPIN both call it
// automatically when an AppLockService is wired), so an operator blocked by
// the budget is not also stuck restarting the daemon.
func (s *AppLockService) ResetAttempts() error {
	if err := s.attemptCounter().recordSuccess(); err != nil {
		s.log.Warn("app lock: failed to reset unlock attempt counter", "error", err)
		return err
	}
	s.log.Info("app lock: unlock attempt counter reset")
	return nil
}

// attemptCounter returns the current unlock-attempt counter. It never
// returns nil: NewAppLockService always stores one, and this guards the
// zero-value AppLockService{} a test might construct directly.
func (s *AppLockService) attemptCounter() *appLockAttemptCounter {
	if c := s.attempts.Load(); c != nil {
		return c
	}
	return newAppLockAttemptCounter("")
}

// evaluateCredential runs verify — a barrier unseal or a PIN verification —
// against the app lock's own unlock-attempt budget: a count kept outside
// the barrier, in addition to whatever counter the PIN backend or hardware
// strategy keeps. That other counter is not always reachable: the software
// PIN backend keeps none of its own, and the branch that most needs a
// budget — a sealed barrier — has its credential live behind the very
// barrier the unlock is trying to open, so nothing behind it can be
// consulted until the correct PIN has already been supplied (#272).
//
// verify performs the actual check: nil means the credential was correct,
// any other error means it was rejected or never evaluated. isFault
// classifies that error: true means the credential was never evaluated at
// all (a strategy fault, corrupt storage, ErrPINNotSet) and must not spend
// a budget attempt; false means it was evaluated and rejected, which does.
func (s *AppLockService) evaluateCredential(verify func() error, isFault func(error) bool) error {
	counter := s.attemptCounter()

	blocked, remaining, err := counter.blocked()
	if err != nil {
		s.log.Error("app unlock: attempt counter unavailable - refusing", "error", err)
		return &SentinelCauseError{Sentinel: ErrAppLockAttemptsUnavailable, Cause: err}
	}
	if blocked {
		s.log.Warn("app unlock: refused - unlock attempt budget exhausted")
		return &AppLockAttemptsError{Cause: ErrAppLockPINBlocked, Remaining: remaining}
	}

	verifyErr := verify()
	if verifyErr == nil {
		if resetErr := counter.recordSuccess(); resetErr != nil {
			s.log.Warn("app unlock: failed to reset attempt counter after success", "error", resetErr)
		}
		return nil
	}
	if isFault(verifyErr) {
		return verifyErr
	}

	remaining, recErr := counter.recordFailure()
	if recErr != nil {
		s.log.Error("app unlock: failed to persist attempt counter", "error", recErr)
		return verifyErr
	}
	s.log.Warn("app unlock: credential rejected", "remaining_attempts", remaining)
	return &AppLockAttemptsError{Cause: verifyErr, Remaining: remaining}
}

// verifyUserPIN evaluates pin through PINService, counted against the app
// lock's own unlock-attempt budget. qrdbsdk.ErrPINNotSet (the PIN store has
// nothing to check against) and ErrPINServiceNotConfigured (there is no PIN
// store) are faults, never a rejection.
func (s *AppLockService) verifyUserPIN(pin string) error {
	return s.evaluateCredential(
		func() error { return s.pinSvc.VerifyUserPIN(pin) },
		func(err error) bool {
			return errors.Is(err, qrdbsdk.ErrPINNotSet) || errors.Is(err, ErrPINServiceNotConfigured)
		},
	)
}

// SetAutoLockMinutes configures the auto-lock inactivity timeout.
// A value of 0 disables auto-locking. If the app is currently unlocked,
// the timer is reset with the new duration.
func (s *AppLockService) SetAutoLockMinutes(minutes int) {
	s.autoLockMinutes.Store(int32(minutes))
	if !s.locked.Load() {
		s.resetAutoLockTimer()
	}
}

// SetLockOnScreenLock configures whether the app should lock when the
// OS screen lock is activated.
func (s *AppLockService) SetLockOnScreenLock(enabled bool) {
	s.lockOnScreenLock.Store(enabled)
}

// LockForStartup transitions the app to the locked state during startup
// before the frontend is loaded. No event is emitted; the frontend will
// read the initial lock state via GetStatus on mount.
func (s *AppLockService) LockForStartup() {
	s.transitionMu.Lock()
	s.stopAutoLockTimer()
	s.locked.Store(true)
	s.transitionMu.Unlock()

	s.log.Info("app locked for startup")
	s.notifyLockState()
}

// Lock sets the app to the locked state. Returns ErrAppLockAlreadyLocked
// if the app is already locked. The app is locked also when the seal of the
// barrier returns an error; see sealBarrier for what that error says.
func (s *AppLockService) Lock() error {
	s.transitionMu.Lock()
	if s.locked.Load() {
		s.transitionMu.Unlock()
		return ErrAppLockAlreadyLocked
	}
	s.stopAutoLockTimer()
	sealErr := s.sealBarrier()
	// The flag flips only once the barrier is closed, so the app is never
	// observable as locked while its data encryption key is still resident.
	s.locked.Store(true)
	// Claim the notification slot before releasing the state lock so
	// notifications cannot overtake one another, then release the state lock
	// so the listener does not stall the next transition.
	s.emitMu.Lock()
	s.transitionMu.Unlock()

	s.log.Info("app locked", "barrier_sealed", !errors.Is(sealErr, ErrAppLockBarrierSealFailed))
	if s.emitFunc != nil {
		s.emitFunc("app:locked", nil)
	}
	s.emitMu.Unlock()

	s.notifyLockState()
	return sealErr
}

// sealBarrier seals the barrier so a locked app no longer holds the data
// encryption key. It reports nil when there is nothing to seal: no barrier
// is wired, the barrier was never initialized, or it is already sealed.
// ErrAppLockBarrierSealFailed means that the barrier is still open. When the
// barrier is closed and only a part of the seal failed, such as the write of
// its audit event, the error of Seal is returned as it is.
func (s *AppLockService) sealBarrier() error {
	if s.barrierSvc == nil {
		return nil
	}
	if !s.barrierSvc.IsInitialized() || !s.barrierSvc.IsUnsealed() {
		return nil
	}
	if err := s.barrierSvc.Seal(); err != nil {
		if !s.barrierSvc.IsUnsealed() {
			s.log.Error("app lock: barrier sealed with an error", "error", err)
			return err
		}
		s.log.Error("app lock: barrier seal failed", "error", err)
		return &SentinelCauseError{Sentinel: ErrAppLockBarrierSealFailed, Cause: err}
	}
	s.log.Debug("app lock: barrier sealed")
	return nil
}

// Unlock converges the app on the fully unlocked state: the app lock open
// and, on an installation that has one, the barrier unsealed. It is the only
// credential-bearing entry point the front ends have, so it has to leave
// nothing it governs locked — opening one half and returning strands the
// other with no way back short of restarting the daemon.
//
// When a barrier is configured and sealed — which is every locked state on an
// installation that has one, because Lock seals it — the credential is the
// barrier password. The first unseal of a process also fires the post-unseal
// hook that initializes data-dependent services; later unlocks reopen the
// barrier the stores are already bound to and skip it. When there is no
// barrier at all, verification is delegated to PINService.
//
// An app lock that is already open is not an error and never short-circuits
// the barrier. The two halves are held independently — the barrier can be
// sealed on its own, and the barrier is the half that gates credential
// storage — so an unlock that saw an open app lock and returned left the
// operator's PIN doing nothing at all.
//
// An unlock with nothing left to converge succeeds without spending a
// credential check: there is no lock for the PIN to open, and a backend that
// counts attempts must not be walked toward its lockout by a no-op.
func (s *AppLockService) Unlock(pin string) error {
	if pin == "" {
		return ErrAppLockPINRequired
	}

	err := s.unlock(pin)
	s.notifyLockState()
	return err
}

// unlock performs Unlock's transition under transitionMu.
func (s *AppLockService) unlock(pin string) error {
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()

	locked := s.locked.Load()
	if locked {
		// First: what it connects decides whether the barrier can be read.
		if err := s.prepareUnlock(); err != nil {
			return err
		}
	}
	if err := s.barrierStateError(); err != nil {
		return err
	}
	if locked {
		return s.releaseAppLock(pin)
	}
	if !s.barrierIsSealed() {
		return nil
	}
	if err := s.prepareUnlock(); err != nil {
		return err
	}

	s.log.Info("app unlock: app lock is already open, unsealing the barrier that stayed sealed")
	if err := s.unsealBarrier(pin); err != nil {
		return err
	}
	// The app is open and now so is the barrier, so the inactivity timer that
	// will re-seal it has to be running again.
	s.resetAutoLockTimer()
	s.log.Info("barrier unsealed with the app lock already open")
	return nil
}

// releaseAppLock performs the locked -> unlocked transition, choosing the
// credential the current barrier state calls for. The caller holds
// transitionMu and has established that the app lock is engaged.
func (s *AppLockService) releaseAppLock(pin string) error {
	// Determine barrier state:
	// - barrierConfigured: barrier service is wired
	// - barrierInitialized: barrier storage directory exists (Initialize was called)
	// - barrierSealed: barrier is initialized but not yet unlocked with password
	barrierConfigured := s.barrierSvc != nil
	barrierInitialized := barrierConfigured && s.barrierSvc.IsInitialized()
	barrierSealed := barrierInitialized && !s.barrierSvc.IsUnsealed()

	s.log.Debug("app unlock attempt",
		"barrier_configured", barrierConfigured,
		"barrier_initialized", barrierInitialized,
		"barrier_sealed", barrierSealed,
		"pin_service_configured", s.pinSvc != nil)

	switch {
	case barrierConfigured && !barrierInitialized:
		// Barrier is configured but the root key is missing — typically
		// because the wizard's barrier init failed (e.g. TPM provisioning
		// error) while the PIN was still persisted to the software backend.
		// Verify the PIN first; on success, initialize the barrier with
		// the same PIN so subsequent unlocks take the unseal path. We do
		// NOT auto-initialize without verifying the PIN: that would create
		// a new empty barrier with whatever string the user typed.
		s.log.Warn("app unlock: barrier not initialized, verifying PIN to recover")
		if s.pinSvc == nil {
			s.log.Error("app unlock: PIN service not configured")
			return ErrAppLockSetupIncomplete
		}
		if err := s.verifyUserPIN(pin); err != nil {
			if errors.Is(err, qrdbsdk.ErrPINNotSet) {
				s.log.Error("app unlock: user PIN not set - setup incomplete",
					"barrier_configured", barrierConfigured,
					"barrier_initialized", barrierInitialized)
				return ErrAppLockSetupIncomplete
			}
			s.log.Warn("app unlock: PIN verification failed", "error", err)
			return err
		}
		// PIN is correct. Try to initialize the barrier with this PIN so
		// future restarts take the unseal path. A barrier failure here
		// does not fail the unlock — the user is authenticated, and a
		// degraded state is better than locking them out — but a failed
		// post-init hook does, as on unseal. The post-init hook
		// (when registered) wires barrier-dependent stores.
		initErr := s.barrierSvc.Initialize(pin, s.barrierStrategy)
		switch {
		case errors.Is(initErr, ErrBarrierPostUnsealFailed):
			// The barrier exists but its services (the durable audit sink
			// among them) did not start: stay locked, as on unseal.
			s.log.Error("app unlock: barrier initialized but its services failed to start - staying locked",
				"strategy", s.barrierStrategy, "error", initErr)
			return &SentinelCauseError{Sentinel: ErrAppLockPostUnsealFailed, Cause: initErr}
		case errors.Is(initErr, ErrBarrierAlreadyInit):
			// A barrier is there after all, and it is sealed.
			s.log.Error("app unlock: the barrier appeared during the unlock - staying locked")
			return &SentinelCauseError{Sentinel: ErrAppLockBarrierUnknown, Cause: initErr}
		case initErr != nil:
			if err := s.barrierStateError(); err != nil {
				return err
			}
			// Going on without a barrier needs a storage that has none.
			if s.barrierSvc.IsInitialized() && !s.barrierSvc.IsUnsealed() {
				s.log.Error("app unlock: a sealed barrier is there after a failed initialization - staying locked",
					"strategy", s.barrierStrategy, "error", initErr)
				return &SentinelCauseError{Sentinel: ErrAppLockBarrierUnknown, Cause: initErr}
			}
			s.log.Warn("app unlock: barrier initialization with PIN failed (continuing without barrier)",
				"strategy", s.barrierStrategy, "error", initErr)
		default:
			s.log.Info("app unlock: barrier initialized with verified PIN",
				"strategy", s.barrierStrategy)
		}
	case barrierSealed:
		// Barrier is sealed: PIN is the barrier password.
		s.log.Debug("app unlock: using barrier unseal path")
		if err := s.unsealBarrier(pin); err != nil {
			return err
		}
	default:
		// Barrier already unsealed or not configured: verify via PINService.
		s.log.Debug("app unlock: using PIN verification path")
		if s.pinSvc == nil {
			s.log.Error("app unlock: PIN service not configured")
			return ErrAppLockPINInvalid
		}
		// Ask the backend rather than pre-checking whether a PIN is
		// "set". A backend that cannot verify says so with ErrPINNotSet
		// without touching the hardware, which still yields the clearer
		// setup-incomplete message. Pre-checking would instead refuse a
		// TPM whose SRK is provisioned but whose auth this session has not
		// yet confirmed — a credential the backend can in fact check.
		if err := s.verifyUserPIN(pin); err != nil {
			if errors.Is(err, qrdbsdk.ErrPINNotSet) {
				s.log.Error("app unlock: user PIN not set - setup incomplete",
					"barrier_configured", barrierConfigured,
					"barrier_initialized", barrierInitialized)
				return ErrAppLockSetupIncomplete
			}
			s.log.Warn("app unlock: PIN verification failed", "error", err)
			return err
		}
	}

	s.locked.Store(false)
	s.resetAutoLockTimer()
	s.log.Info("app unlocked")

	return nil
}

// barrierIsSealed reports whether a barrier exists and is currently closed.
// A barrier that was never initialized is absent rather than sealed, so there
// is nothing for an unlock to converge — the recovery that initializes one
// from a verified PIN belongs to the app-lock transition, not here.
func (s *AppLockService) barrierIsSealed() bool {
	snap := s.snapshot()
	return snap.barrierPresent && snap.barrierSealed
}

// unsealBarrier opens the sealed barrier with the supplied credential and
// reports the failures that never reached the credential as themselves. The
// caller holds transitionMu and has established that the barrier is sealed.
//
// Not every unseal failure is a bad PIN. Two of them never reach the
// credential at all, so reporting "invalid PIN" states a fact that was never
// established — and invites the operator to retry a PIN that is correct
// (#510).
func (s *AppLockService) unsealBarrier(pin string) error {
	return s.evaluateCredential(
		func() error {
			err := s.barrierSvc.Unseal(pin, s.barrierStrategy)
			if err == nil {
				return nil
			}
			switch {
			case errors.Is(err, qrdbsdk.ErrCorruptRootKey):
				// The stored root key would not parse. No PIN repairs that, and
				// the rest of the stack already calls it data loss.
				s.log.Error("app unlock: barrier root key is corrupt - the PIN was not checked",
					"strategy", s.barrierStrategy, "error", err)
				return ErrAppLockStorageCorrupt
			case errors.Is(err, ErrBarrierPostUnsealFailed):
				s.log.Error("app unlock: barrier unsealed but its services failed to start - staying locked",
					"strategy", s.barrierStrategy, "error", err)
				return &SentinelCauseError{Sentinel: ErrAppLockPostUnsealFailed, Cause: err}
			case unsealFailedBeforeTheCredential(err):
				s.log.Error("app unlock: barrier seal strategy unavailable - the PIN was not checked",
					"strategy", s.barrierStrategy, "error", err)
				return ErrAppLockUnsealUnavailable
			}
			if stateErr := s.barrierStateError(); stateErr != nil {
				return stateErr
			}
			s.log.Warn("app unlock: barrier unseal failed", "error", err)
			return ErrAppLockPINInvalid
		},
		func(err error) bool {
			return errors.Is(err, ErrAppLockStorageCorrupt) || errors.Is(err, ErrAppLockUnsealUnavailable) ||
				errors.Is(err, ErrAppLockPostUnsealFailed) || errors.Is(err, ErrAppLockBarrierUnknown)
		},
	)
}

// snapshot observes the current state of every subsystem the app lock
// governs. A barrier that was never initialized is not "locked": it does not
// exist yet, so it is reported as absent rather than as a lock the PIN failed
// to open. A barrier in an unknown state is reported as sealed.
func (s *AppLockService) snapshot() lockSnapshot {
	snap := lockSnapshot{appLocked: s.locked.Load()}
	if s.barrierStateError() != nil {
		snap.barrierPresent = true
		snap.barrierSealed = true
	} else if s.barrierSvc != nil && s.barrierSvc.IsInitialized() {
		snap.barrierPresent = true
		snap.barrierSealed = !s.barrierSvc.IsUnsealed()
	}
	return snap
}

// UnlockVerified performs Unlock and then verifies the resulting state,
// reporting exactly which subsystems it released and which remained locked.
//
// Unlock's error return is not sufficient on its own: the PIN may be valid
// for one subsystem and not open another, in which case the honest report is
// the name of what it did unlock, not a blanket success.
func (s *AppLockService) UnlockVerified(pin string) (*UnlockOutcome, error) {
	before := s.snapshot()
	err := s.Unlock(pin)
	after := s.snapshot()

	outcome := &UnlockOutcome{}
	if before.appLocked && !after.appLocked {
		outcome.Unlocked = append(outcome.Unlocked, SubsystemAppLock)
	}
	if after.appLocked {
		outcome.StillLocked = append(outcome.StillLocked, SubsystemAppLock)
	}
	if before.barrierSealed && after.barrierPresent && !after.barrierSealed {
		outcome.Unlocked = append(outcome.Unlocked, SubsystemBarrier)
	}
	if after.barrierPresent && after.barrierSealed {
		outcome.StillLocked = append(outcome.StillLocked, SubsystemBarrier)
	}

	return outcome, err
}

// HandleUnlock implements the unlock IPC verb for every front end that
// exposes it (the GUI bridge, the headless daemon, the browser extension
// native host). Rendering the outcome here keeps one truthful report rather
// than one per transport.
//
// Success means the daemon ended with nothing it governs locked, which is
// what the caller asked for and what it will act on. It is therefore reported
// for an unlock that had nothing left to do as well as for one that released
// both halves; Unlocked names the halves that actually changed, so a caller
// that needs the distinction still has it. Anything the PIN left locked is a
// failure regardless of what else it opened.
func (s *AppLockService) HandleUnlock(pin string) *ipc.UnlockResult {
	outcome, err := s.UnlockVerified(pin)
	result := &ipc.UnlockResult{
		Unlocked:    outcome.Unlocked,
		StillLocked: outcome.StillLocked,
	}

	// A credential rejection, or a refusal because the budget was already
	// exhausted, carries the app lock's own attempts remaining. Reporting
	// it in band — not only in the error string — lets a scripted caller
	// act on the count without parsing prose.
	var attemptsErr *AppLockAttemptsError
	if errors.As(err, &attemptsErr) {
		remaining := attemptsErr.Remaining
		result.RemainingAttempts = &remaining
	}

	switch {
	case err != nil:
		result.Error = err.Error()
	case len(outcome.StillLocked) > 0:
		result.Error = "still locked: " + strings.Join(outcome.StillLocked, ", ")
	case len(outcome.Unlocked) == 0:
		result.Success = true
		s.log.Info("unlock via IPC had nothing to unlock")
	default:
		result.Success = true
		s.log.Info("app unlocked via IPC", "unlocked", strings.Join(outcome.Unlocked, ", "))
	}

	return result
}

// AutoUnlock transitions the app to the unlocked state without PIN
// verification. This is called from the auto-unseal startup path
// where the barrier was unsealed automatically. No event is emitted
// because the app was never visibly locked to the user.
func (s *AppLockService) AutoUnlock() {
	s.transitionMu.Lock()
	s.locked.Store(false)
	s.resetAutoLockTimer()
	s.emitMu.Lock()
	s.transitionMu.Unlock()

	s.log.Info("app auto-unlocked")
	if s.emitFunc != nil {
		s.emitFunc("app:unlocked", nil)
	}
	s.emitMu.Unlock()

	s.notifyLockState()
}

// IsLocked returns whether the app is currently locked.
func (s *AppLockService) IsLocked() bool {
	return s.locked.Load()
}

// RecordActivity resets the inactivity timer. Call this on any user
// interaction to extend the auto-lock window. This is a no-op when
// the app is locked.
func (s *AppLockService) RecordActivity() {
	if !s.locked.Load() {
		s.resetAutoLockTimer()
	}
}

// GetStatus returns the current app lock status.
func (s *AppLockService) GetStatus() *AppLockStatus {
	return &AppLockStatus{
		IsLocked:         s.locked.Load(),
		AutoLockMinutes:  int(s.autoLockMinutes.Load()),
		LockOnScreenLock: s.lockOnScreenLock.Load(),
	}
}

// resetAutoLockTimer stops any existing timer and starts a new one.
func (s *AppLockService) resetAutoLockTimer() {
	mins := s.autoLockMinutes.Load()
	if mins <= 0 {
		s.stopAutoLockTimer()
		return
	}

	s.autoLockMu.Lock()
	defer s.autoLockMu.Unlock()

	if s.autoLockStopped {
		return
	}
	if s.autoLockTimer != nil {
		s.autoLockTimer.Stop()
	}

	unit := time.Duration(s.autoLockUnit.Load())
	if unit <= 0 {
		unit = time.Minute
	}

	s.autoLockTimer = time.AfterFunc(time.Duration(mins)*unit, func() {
		s.autoLockNow(mins)
	})
}

// autoLockNow is the body the inactivity timer runs when it fires. It is a
// named method so a regression test can exercise the inactivity lock through
// the same code the timer executes. After StopAutoLock it does nothing, so a
// timer that fired just before the stop does not lock a service that ended.
func (s *AppLockService) autoLockNow(mins int32) {
	s.autoLockMu.Lock()
	stopped := s.autoLockStopped
	s.autoLockMu.Unlock()
	if stopped {
		return
	}

	switch err := s.Lock(); {
	case err == nil:
		s.log.Info("app auto-locked after inactivity", "minutes", mins)
	case errors.Is(err, ErrAppLockAlreadyLocked):
		// Raced with a manual lock; nothing to report.
	default:
		// The app IS locked; only the seal failed. Report it rather than
		// dropping the event, which would hide the weaker lock.
		s.log.Warn("app auto-locked after inactivity, barrier not sealed",
			"minutes", mins, "error", err)
	}
}

// StopAutoLock ends the inactivity timer of svc for good: call it when the
// process or command that owns svc shuts down. No later unlock, activity or
// timeout change starts the timer again. It does not change the lock state,
// and calling it more than once is safe.
//
// It is a function, not a method of AppLockService: Wails binds every
// exported method of the service to the window.
func StopAutoLock(svc *AppLockService) {
	svc.autoLockMu.Lock()
	svc.autoLockStopped = true
	svc.autoLockMu.Unlock()
	svc.stopAutoLockTimer()
}

// stopAutoLockTimer cancels the auto-lock timer.
func (s *AppLockService) stopAutoLockTimer() {
	s.autoLockMu.Lock()
	defer s.autoLockMu.Unlock()
	if s.autoLockTimer != nil {
		s.autoLockTimer.Stop()
		s.autoLockTimer = nil
	}
}
