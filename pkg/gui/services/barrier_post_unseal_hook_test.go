package services

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTestAuditSink = errors.New("test: audit sink unavailable")

// sealedBarrierAfterRestart initializes and seals a barrier in dir and
// returns a fresh service over it, as a restarted process sees it.
func sealedBarrierAfterRestart(t *testing.T, password string) *BarrierService {
	t.Helper()
	dir := t.TempDir()
	svc := NewBarrierService(dir, slog.Default())
	svc.SetContext(context.Background())
	require.NoError(t, svc.Initialize(password, "passphrase"))
	require.NoError(t, svc.Seal())

	restarted := NewBarrierService(dir, slog.Default())
	restarted.SetContext(context.Background())
	return restarted
}

func TestBarrierService_ManualUnsealFailsWhenPostUnsealHookFails(t *testing.T) {
	const password = "barrier-credential"
	svc := sealedBarrierAfterRestart(t, password)

	hookErr := errTestAuditSink
	calls := 0
	svc.SetPostUnsealHook(func() error {
		calls++
		return hookErr
	})

	err := svc.Unseal(password, "passphrase")
	require.ErrorIs(t, err, errTestAuditSink)
	assert.False(t, svc.IsUnsealed(), "a failed post-unseal hook must leave the barrier unavailable")

	hookErr = nil
	require.NoError(t, svc.Unseal(password, "passphrase"))
	assert.Equal(t, 2, calls, "a retry after a failed hook must run the hook again")
	assert.True(t, svc.IsUnsealed())
}

func TestAppLockService_UnlockStaysLockedWhenPostUnsealHookFails(t *testing.T) {
	const pin = "my-password"
	svc := sealedBarrierAfterRestart(t, pin)

	hookErr := errTestAuditSink
	svc.SetPostUnsealHook(func() error { return hookErr })

	appLock := NewAppLockService(NewPINService(), svc)
	appLock.SetBarrierStrategy("passphrase")
	appLock.SetContext(context.Background())
	appLock.LockForStartup()

	err := appLock.Unlock(pin)
	require.ErrorIs(t, err, errTestAuditSink)
	assert.NotErrorIs(t, err, ErrAppLockPINInvalid, "a hook failure is not a wrong PIN")
	assert.True(t, appLock.IsLocked(), "the app lock must stay closed when the post-unseal hook fails")
	assert.False(t, svc.IsUnsealed())

	hookErr = nil
	require.NoError(t, appLock.Unlock(pin))
	assert.False(t, appLock.IsLocked())
	assert.True(t, svc.IsUnsealed())
}

// TestBarrierService_InitializeFailsWhenPostUnsealHookFails: Initialize runs
// the same hook as Unseal, so a hook failure (the durable audit sink did not
// open) fails it and leaves the barrier locked; the next Unseal reruns it.
func TestBarrierService_InitializeFailsWhenPostUnsealHookFails(t *testing.T) {
	const password = "barrier-credential"
	svc := NewBarrierService(t.TempDir(), slog.Default())
	svc.SetContext(context.Background())

	hookErr := errTestAuditSink
	calls := 0
	svc.SetPostUnsealHook(func() error {
		calls++
		return hookErr
	})

	err := svc.Initialize(password, "passphrase")
	require.ErrorIs(t, err, errTestAuditSink)
	require.ErrorIs(t, err, ErrBarrierPostUnsealFailed)
	assert.False(t, svc.IsUnsealed(), "a failed post-init hook must leave the barrier unavailable")
	assert.True(t, svc.IsInitialized(), "the root key stays, so the next unlock unseals it")

	hookErr = nil
	require.NoError(t, svc.Unseal(password, "passphrase"))
	assert.Equal(t, 2, calls, "a retry after a failed hook must run the hook again")
	assert.True(t, svc.IsUnsealed())
}

// TestBarrierService_UnsealMissingRootFailsWhenPostUnsealHookFails: Unseal
// without a root key falls back to Initialize, which must report the hook
// failure instead of returning an unsealed barrier.
func TestBarrierService_UnsealMissingRootFailsWhenPostUnsealHookFails(t *testing.T) {
	svc := NewBarrierService(t.TempDir(), slog.Default())
	svc.SetContext(context.Background())
	svc.SetPostUnsealHook(func() error { return errTestAuditSink })

	err := svc.Unseal("barrier-credential", "passphrase")
	require.ErrorIs(t, err, errTestAuditSink)
	require.ErrorIs(t, err, ErrBarrierPostUnsealFailed)
	assert.False(t, svc.IsUnsealed())
}

// validPINService returns a PIN service that accepts every PIN.
func validPINService() *PINService {
	svc := NewPINService()
	svc.SetPINService(qrdbsdk.NewPINService(&mockPINBackend{
		strategy:      qrdbsdk.PINStrategySoftware,
		soPINSet:      true,
		userPINSet:    true,
		initialized:   true,
		lockoutStatus: &qrdbsdk.PINLockoutStatus{MaxAttempts: 5},
	}, slog.Default()))
	return svc
}

// While it is not known whether a barrier exists, the right PIN does not open
// the app: the error is reported, no attempt is spent, and the PIN opens the
// app and the barrier when the storage can be read again.
func TestAppLockService_BarrierStateUnknownStaysLocked(t *testing.T) {
	const pin = "user-pin"
	fault := errors.New("storage fault")
	for name, tc := range map[string]struct {
		initialized bool
		goodProbes  int // calls of the storage that work before it fails
	}{
		"before the unlock":              {initialized: true},
		"during the unseal":              {initialized: true, goodProbes: 2},
		"while a barrier is initialized": {},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.initialized {
				require.NoError(t, NewBarrierService(dir, slog.Default()).Initialize(pin, "passphrase"))
			}
			barrierSvc := NewBarrierService(dir, slog.Default())
			calls := 0
			barrierSvc.SetBaseBackendFactory(func(path string) (xkms.StorageBackend, error) {
				if calls++; calls > tc.goodProbes {
					return nil, fault
				}
				return xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: path})
			})
			appLock := NewAppLockService(validPINService(), barrierSvc)
			appLock.SetDataDir(t.TempDir())
			appLock.SetBarrierStrategy("passphrase")
			appLock.LockForStartup()
			_, before, err := appLock.attemptCounter().blocked()
			require.NoError(t, err)

			err = appLock.Unlock(pin)
			require.ErrorIs(t, err, ErrAppLockBarrierUnknown)
			assert.ErrorIs(t, err, fault)
			assert.True(t, appLock.IsLocked())
			_, after, err := appLock.attemptCounter().blocked()
			require.NoError(t, err)
			assert.Equal(t, before, after, "no attempt is spent")

			barrierSvc.SetBaseBackendFactory(nil)
			require.NoError(t, appLock.Unlock(pin))
			assert.False(t, appLock.IsLocked())
			assert.True(t, barrierSvc.IsUnsealed())
		})
	}
}

// An app lock that is open does not hide a barrier in an unknown state.
func TestAppLockService_OpenAppLockReportsTheUnknownBarrier(t *testing.T) {
	fault := errors.New("storage fault")
	dir := t.TempDir()
	require.NoError(t, NewBarrierService(dir, slog.Default()).Initialize("user-pin", "passphrase"))
	barrierSvc := NewBarrierService(dir, slog.Default())
	barrierSvc.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, fault })

	appLock := NewAppLockService(validPINService(), barrierSvc)
	assert.ErrorIs(t, appLock.Unlock("user-pin"), ErrAppLockBarrierUnknown)
	outcome, err := appLock.UnlockVerified("user-pin")
	assert.ErrorIs(t, err, ErrAppLockBarrierUnknown)
	assert.Equal(t, []string{SubsystemBarrier}, outcome.StillLocked)
}

// lateBarrier is a barrier that another process makes during the unlock.
type lateBarrier struct{}

func (lateBarrier) IsInitialized() bool             { return false }
func (lateBarrier) IsUnsealed() bool                { return false }
func (lateBarrier) Initialize(string, string) error { return ErrBarrierAlreadyInit }
func (lateBarrier) Unseal(string, string) error     { return nil }
func (lateBarrier) Seal() error                     { return nil }

func TestAppLockService_BarrierMadeDuringTheUnlockStaysLocked(t *testing.T) {
	appLock := NewAppLockService(validPINService(), lateBarrier{})
	appLock.LockForStartup()

	assert.ErrorIs(t, appLock.Unlock("user-pin"), ErrBarrierAlreadyInit)
	assert.True(t, appLock.IsLocked())
}

// Another process makes the barrier after the unlock found none: the app stays
// locked at each point where that can happen, and the PIN of that barrier
// opens it afterwards.
// watchedBarrier tells when the unlock starts to initialize the barrier.
type watchedBarrier struct {
	*BarrierService
	onInitialize func()
}

func (b *watchedBarrier) Initialize(password, strategyID string) error {
	b.onInitialize()
	return b.BarrierService.Initialize(password, strategyID)
}

func TestAppLockService_BarrierOfAnotherProcessStaysLocked(t *testing.T) {
	const pin = "user-pin"
	fault := errors.New("storage fault")
	for name, tc := range map[string]struct {
		openErr error // of the storage that the barrier is written to
		auditor audit.Logger
	}{
		"the insert is refused":                      {},
		"the insert is refused and the audit fails":  {auditor: &failingBarrierAuditLogger{err: errors.New("audit fault")}},
		"the storage fails before the insert is run": {openErr: fault},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			barrierSvc := NewBarrierService(dir, slog.Default())
			if tc.auditor != nil {
				barrierSvc.SetAuditLogger(tc.auditor)
			}
			open := func(path string) (xkms.StorageBackend, error) {
				return xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: path})
			}
			initializing, made := false, false
			barrierSvc.SetBaseBackendFactory(func(path string) (xkms.StorageBackend, error) {
				// The barrier directory is new, so the check at the begin of
				// Initialize is over when it opens the storage.
				if initializing && !made {
					made = true
					require.NoError(t, NewBarrierService(dir, slog.Default()).Initialize(pin, "passphrase"))
					if tc.openErr != nil {
						return nil, tc.openErr
					}
				}
				return open(path)
			})
			appLock := NewAppLockService(validPINService(), &watchedBarrier{
				BarrierService: barrierSvc, onInitialize: func() { initializing = true }})
			appLock.SetDataDir(t.TempDir())
			appLock.SetBarrierStrategy("passphrase")
			appLock.LockForStartup()

			err := appLock.Unlock(pin)
			require.True(t, made, "the other process made its barrier")
			require.ErrorIs(t, err, ErrAppLockBarrierUnknown)
			if tc.openErr != nil {
				assert.ErrorIs(t, err, tc.openErr)
			} else {
				assert.ErrorIs(t, err, ErrBarrierAlreadyInit)
			}
			assert.True(t, appLock.IsLocked())
			assert.False(t, barrierSvc.IsUnsealed())

			barrierSvc.SetBaseBackendFactory(nil)
			barrierSvc.SetAuditLogger(&failingBarrierAuditLogger{}) // without an error it accepts each event
			require.NoError(t, appLock.Unlock(pin))
			assert.False(t, appLock.IsLocked())
			assert.True(t, barrierSvc.IsUnsealed())
		})
	}
}

// TestAppLockService_InitRecoveryStaysLockedWhenPostUnsealHookFails: the
// unlock that initializes a missing barrier with the verified PIN must stay
// locked when the post-init hook fails, not unlock with in-memory audit.
func TestAppLockService_InitRecoveryStaysLockedWhenPostUnsealHookFails(t *testing.T) {
	const pin = "user-pin"
	pinSvc := NewPINService()
	pinSvc.SetContext(context.Background())
	pinSvc.SetPINService(qrdbsdk.NewPINService(&mockPINBackend{
		strategy:      qrdbsdk.PINStrategySoftware,
		soPINSet:      true,
		userPINSet:    true,
		initialized:   true,
		lockoutStatus: &qrdbsdk.PINLockoutStatus{MaxAttempts: 5},
	}, slog.Default()))

	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	barrierSvc.SetContext(context.Background())
	hookErr := errTestAuditSink
	barrierSvc.SetPostUnsealHook(func() error { return hookErr })

	appLock := NewAppLockService(pinSvc, barrierSvc)
	appLock.SetBarrierStrategy("passphrase")
	appLock.SetContext(context.Background())
	appLock.LockForStartup()

	err := appLock.Unlock(pin)
	require.ErrorIs(t, err, errTestAuditSink)
	require.ErrorIs(t, err, ErrAppLockPostUnsealFailed)
	assert.True(t, appLock.IsLocked(), "the app lock must stay closed when the post-init hook fails")
	assert.False(t, barrierSvc.IsUnsealed())

	hookErr = nil
	require.NoError(t, appLock.Unlock(pin))
	assert.False(t, appLock.IsLocked())
	assert.True(t, barrierSvc.IsUnsealed())
}
