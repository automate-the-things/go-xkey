// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cmd

import (
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/ipc"
)

// captureServeAppLock returns a function that gives the app lock of the last
// `extension serve` run. Install it before the first run of a test starts, and
// call the returned function only after the last run returned.
func captureServeAppLock(t *testing.T) func() *services.AppLockService {
	t.Helper()
	var last atomic.Pointer[services.AppLockService]
	create := newServeAppLock
	newServeAppLock = func(pinSvc *services.PINService, barrierSvc *services.BarrierService) *services.AppLockService {
		svc := create(pinSvc, barrierSvc)
		last.Store(svc)
		return svc
	}
	t.Cleanup(func() { newServeAppLock = create })
	return func() *services.AppLockService {
		svc := last.Load()
		require.NotNil(t, svc, "serve created no app lock")
		return svc
	}
}

// autoLockTimerRuns reports whether svc holds an inactivity timer. The field
// is read by reflection: an accessor method would be bound to the GUI window.
func autoLockTimerRuns(svc *services.AppLockService) bool {
	return !reflect.ValueOf(svc).Elem().FieldByName("autoLockTimer").IsNil()
}

// requireAutoLockEnded fails if svc has an inactivity timer, or starts one on
// new activity.
func requireAutoLockEnded(t *testing.T, svc *services.AppLockService) {
	t.Helper()
	require.False(t, svc.IsLocked(), "a locked service has no timer to look for")
	assert.False(t, autoLockTimerRuns(svc), "serve left its inactivity timer running")
	svc.RecordActivity()
	assert.False(t, autoLockTimerRuns(svc), "activity after serve started the timer again")
}

// TestAutoLockTimerRuns_SeesAnArmedTimer proves the check the tests below
// rely on tells an armed timer from a stopped one.
func TestAutoLockTimerRuns_SeesAnArmedTimer(t *testing.T) {
	svc := services.NewAppLockService(services.NewPINService(), nil)
	t.Cleanup(func() { services.StopAutoLock(svc) })

	svc.SetAutoLockMinutes(15)
	assert.True(t, autoLockTimerRuns(svc))
	services.StopAutoLock(svc)
	assert.False(t, autoLockTimerRuns(svc))
}

// TestExtensionServe_LeavesNoAutoLockTimer proves the inactivity timer ends
// with the command, after a clean stop and after a refused start.
func TestExtensionServe_LeavesNoAutoLockTimer(t *testing.T) {
	t.Run("clean stop", func(t *testing.T) {
		isolateServeHome(t)
		appLock := captureServeAppLock(t)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")

		client, stop := startServe(t, serveRunCmd(t, socketPath, true), socketPath)
		requireLockState(t, client, ipc.ActionUnlocked)
		stop()

		requireAutoLockEnded(t, appLock())
	})

	t.Run("refused after the timer started", func(t *testing.T) {
		isolateServeHome(t)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")
		appLock := captureServeAppLock(t)
		startServe(t, serveRunCmd(t, socketPath, true), socketPath)

		err := serveRunCmd(t, socketPath, true).Execute()
		require.ErrorIs(t, err, ipc.ErrSocketInUse)

		requireAutoLockEnded(t, appLock())
	})

	t.Run("refused before the timer started", func(t *testing.T) {
		dataDir := isolateServeHome(t)
		c704cOccupy(t, filepath.Join(dataDir, "pin"))
		appLock := captureServeAppLock(t)
		socketPath := filepath.Join(privateTempDir(t), "serve.sock")

		err := serveRunCmd(t, socketPath, true).Execute()
		require.ErrorIs(t, err, ErrServePINManagerInitFailed)

		requireAutoLockEnded(t, appLock())
	})
}
