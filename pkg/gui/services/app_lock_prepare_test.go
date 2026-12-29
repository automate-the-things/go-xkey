package services

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errNotPrepared = errors.New("not prepared")

// A failed preparer refuses the unlock on both ways to a credential: nothing
// is unsealed and no attempt is charged.
func TestAppLockService_Unlock_PreparerErrorChargesNothing(t *testing.T) {
	for name, locked := range map[string]bool{"app locked": true, "only the barrier sealed": false} {
		t.Run(name, func(t *testing.T) {
			barrier := &mockBarrierService{initialized: true, sealed: true}
			svc := NewAppLockService(nil, barrier)
			svc.locked.Store(locked)
			t.Cleanup(svc.stopAutoLockTimer)
			ready := false
			SetUnlockPreparer(svc, func() error {
				if !ready {
					return errNotPrepared
				}
				return nil
			})

			require.ErrorIs(t, svc.Unlock("1234"), errNotPrepared)
			assert.False(t, barrier.unsealCalled)
			assert.Equal(t, locked, svc.IsLocked())
			_, remaining, err := svc.attemptCounter().blocked()
			require.NoError(t, err)
			assert.Equal(t, AppLockPINMaxAttempts, remaining)

			ready = true
			require.NoError(t, svc.Unlock("1234"))
			assert.True(t, barrier.unsealCalled)
			assert.False(t, svc.IsLocked())
		})
	}
}

// Without a PIN store no PIN was checked, so none is counted as wrong.
// The unlock of a locked app is prepared before the barrier is looked at: a
// barrier that cannot be read does not hide the reason.
func TestAppLockService_Unlock_PreparesBeforeTheBarrierIsRead(t *testing.T) {
	barrier := NewBarrierService(t.TempDir(), slog.Default())
	barrier.SetBaseBackendFactory(func(string) (xkms.StorageBackend, error) { return nil, errors.New("storage fault") })
	svc := NewAppLockService(validPINService(), barrier)
	svc.LockForStartup()
	prepared := errNotPrepared
	SetUnlockPreparer(svc, func() error { return prepared })

	err := svc.Unlock("user-pin")
	require.ErrorIs(t, err, errNotPrepared)
	require.NotErrorIs(t, err, ErrAppLockBarrierUnknown)

	prepared = nil
	require.ErrorIs(t, svc.Unlock("user-pin"), ErrAppLockBarrierUnknown)
	assert.True(t, svc.IsLocked())
}

func TestAppLockService_Unlock_NoPINStoreChargesNothing(t *testing.T) {
	svc := NewAppLockService(NewPINService(), &mockBarrierService{})
	svc.LockForStartup()

	require.ErrorIs(t, svc.Unlock("1234"), ErrPINServiceNotConfigured)

	_, remaining, err := svc.attemptCounter().blocked()
	require.NoError(t, err)
	assert.Equal(t, AppLockPINMaxAttempts, remaining)
	assert.True(t, svc.IsLocked())
}

// The counter of a directory is kept when the same directory is set again,
// and replaced by the counter of another one.
func TestAppLockService_SetDataDir_KeepsTheCounterInUse(t *testing.T) {
	svc := NewAppLockService(nil, nil)
	dir := t.TempDir()
	svc.SetDataDir(dir)
	counter := svc.attemptCounter()

	svc.SetDataDir(dir)
	assert.Same(t, counter, svc.attemptCounter())

	other := t.TempDir()
	path := filepath.Join(other, appLockAttemptsSubdir, appLockAttemptsFileName)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(`{"remaining":0}`), 0o600))
	svc.SetDataDir(other)
	blocked, _, err := svc.attemptCounter().blocked()
	require.NoError(t, err)
	assert.True(t, blocked)
}
