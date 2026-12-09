package services

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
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
