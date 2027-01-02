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

//go:build linux

package services

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/uhid"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/virtualdevice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Test audit logger for FIDO2 device service tests
// ---------------------------------------------------------------------------

type testDeviceAuditLogger struct {
	entries []audit.Entry
}

func (l *testDeviceAuditLogger) Log(e audit.Entry) error {
	l.entries = append(l.entries, e)
	return nil
}
func (l *testDeviceAuditLogger) LogKeyOperation(op audit.OperationType, backend, keyID string, success bool, err error, durationMs int64) error {
	l.Log(audit.Entry{Operation: op, Backend: backend, KeyID: keyID, Success: success})
	return nil
}
func (l *testDeviceAuditLogger) LogCryptoOperation(op audit.OperationType, backend, keyID, deviceID, deviceName string, success bool, err error, durationMs int64) error {
	l.Log(audit.Entry{Operation: op, Backend: backend, KeyID: keyID, DeviceID: deviceID, DeviceName: deviceName, Success: success})
	return nil
}
func (l *testDeviceAuditLogger) LogConnectionEvent(op audit.OperationType, deviceID, deviceName string, details map[string]any) error {
	l.Log(audit.Entry{Operation: op, DeviceID: deviceID, DeviceName: deviceName, Details: details})
	return nil
}
func (l *testDeviceAuditLogger) LogServiceEvent(op audit.OperationType, details map[string]any) error {
	l.Log(audit.Entry{Operation: op, Success: true, Details: details})
	return nil
}
func (l *testDeviceAuditLogger) LogPINOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return nil
}
func (l *testDeviceAuditLogger) LogTPMOperation(audit.OperationType, bool, error, map[string]any) error {
	return nil
}
func (l *testDeviceAuditLogger) LogPasswordStoreOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return nil
}
func (l *testDeviceAuditLogger) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return nil
}

// ---------------------------------------------------------------------------
// NewFIDO2DeviceService
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_NewWithLogger(t *testing.T) {
	logger := slog.Default()
	svc := NewFIDO2DeviceService(logger)
	require.NotNil(t, svc)
	assert.False(t, svc.IsRunning())
}

func TestFIDO2DeviceService_NewWithNilLogger(t *testing.T) {
	// nil logger is valid - used for nop logging.
	svc := NewFIDO2DeviceService(nil)
	require.NotNil(t, svc)
	assert.Nil(t, svc.log)
}

// ---------------------------------------------------------------------------
// SetContext
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_SetContext(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

func TestFIDO2DeviceService_SetContext_WithValue(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	type ctxKey string
	ctx := context.WithValue(context.Background(), ctxKey("test"), "value")
	svc.SetContext(ctx)
	assert.Equal(t, "value", svc.ctx.Value(ctxKey("test")))
}

// ---------------------------------------------------------------------------
// SetEmitFunc
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_SetEmitFunc(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.emitFunc)

	called := false
	svc.SetEmitFunc(func(eventType string, data any) {
		called = true
	})
	assert.NotNil(t, svc.emitFunc)

	// Verify the function is wired correctly.
	svc.emitFunc("test", nil)
	assert.True(t, called)
}

func TestFIDO2DeviceService_SetEmitFunc_Nil(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetEmitFunc(nil)
	assert.Nil(t, svc.emitFunc)
}

// ---------------------------------------------------------------------------
// SetLastError
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_SetLastError(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	svc.SetLastError("something went wrong")
	val := svc.lastError.Load()
	require.NotNil(t, val)
	assert.Equal(t, "something went wrong", val.(string))
}

func TestFIDO2DeviceService_SetLastError_Empty(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	// Set a non-empty error then clear it.
	svc.SetLastError("initial error")
	svc.SetLastError("")
	val := svc.lastError.Load()
	require.NotNil(t, val)
	assert.Equal(t, "", val.(string))
}

// ---------------------------------------------------------------------------
// SetAuditLogger
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_SetAuditLogger(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.auditLogger)

	logger := &testDeviceAuditLogger{}
	svc.SetAuditLogger(logger)
	assert.Equal(t, logger, svc.auditLogger)
}

func TestFIDO2DeviceService_SetAuditLogger_Nil(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetAuditLogger(nil)
	assert.Nil(t, svc.auditLogger)
}

// ---------------------------------------------------------------------------
// SetElevator / FixUHIDPermissions
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_SetElevator(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.elevator)

	elev := &mockElevator{available: true}
	svc.SetElevator(elev)
	assert.Equal(t, elev, svc.elevator)
}

func TestFIDO2DeviceService_FixUHIDPermissions_NoElevator(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	err := svc.FixUHIDPermissions()
	require.ErrorIs(t, err, ErrElevationRequired)
}

func TestFIDO2DeviceService_FixUHIDPermissions_ElevatorUnavailable(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetElevator(&mockElevator{available: false})

	err := svc.FixUHIDPermissions()
	require.ErrorIs(t, err, ErrElevationRequired)
}

func TestFIDO2DeviceService_FixUHIDPermissions_Success(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	elev := &mockElevator{available: true, output: []byte("udev rule installed")}
	svc.SetElevator(elev)

	err := svc.FixUHIDPermissions()
	require.NoError(t, err)
	assert.Equal(t, []string{"uhid", "setup"}, elev.lastArgs)
	assert.Equal(t, 1, elev.callCount)
}

func TestFIDO2DeviceService_FixUHIDPermissions_RunFails(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	runErr := errors.New("pkexec: authorization failed")
	svc.SetElevator(&mockElevator{available: true, err: runErr})

	err := svc.FixUHIDPermissions()
	require.Error(t, err)
	require.ErrorIs(t, err, ErrFIDO2UHIDSetupFailed)
	assert.Contains(t, err.Error(), "authorization failed")
}

// ---------------------------------------------------------------------------
// IsRunning
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_IsRunning_Default(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.False(t, svc.IsRunning())
}

func TestFIDO2DeviceService_IsRunning_AfterManualSet(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true)
	assert.True(t, svc.IsRunning())
	svc.running.Store(false)
	assert.False(t, svc.IsRunning())
}

// ---------------------------------------------------------------------------
// GetStatus
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_GetStatus_NotRunning_NoError(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	status := svc.GetStatus()

	require.NotNil(t, status)
	assert.False(t, status.Running)
	assert.Empty(t, status.DeviceName)
	assert.Empty(t, status.VendorID)
	assert.Empty(t, status.ProductID)
	assert.False(t, status.HasPending)
	assert.Empty(t, status.Reason)
	assert.False(t, status.AuthenticatorAvailable)
}

// The status carries the passkey notice while the device runs and while it does
// not, and its JSON has the field only when there is a notice.
func TestFIDO2DeviceStatus_PasskeyNotice(t *testing.T) {
	for _, running := range []bool{false, true} {
		svc := NewFIDO2DeviceService(slog.Default())
		svc.running.Store(running)
		fields := func() map[string]any {
			raw, err := json.Marshal(svc.GetStatus())
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(raw, &got))
			return got
		}
		assert.NotContains(t, fields(), "passkey_notice", "running=%v", running)

		SetFIDO2PasskeyNotice(svc, "session only")
		assert.Equal(t, "session only", fields()["passkey_notice"], "running=%v", running)

		SetFIDO2PasskeyNotice(svc, "")
		assert.NotContains(t, fields(), "passkey_notice", "running=%v", running)
	}
	assert.NotPanics(t, func() { SetFIDO2PasskeyNotice(nil, "session only") })
}

func TestFIDO2DeviceService_GetStatus_NotRunning_WithError(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetLastError("UHID not available")

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.Running)
	// No authenticator set, so reason is passed through unchanged.
	assert.Equal(t, "UHID not available", status.Reason)
	assert.False(t, status.AuthenticatorAvailable)
}

func TestFIDO2DeviceService_GetStatus_NotRunning_EmptyError(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetLastError("")

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.Running)
	assert.Empty(t, status.Reason)
}

func TestFIDO2DeviceService_GetStatus_Running_NoSocketHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true)

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.True(t, status.Running)
	assert.NotEmpty(t, status.DeviceName)
	assert.NotEmpty(t, status.VendorID)
	assert.NotEmpty(t, status.ProductID)
	assert.False(t, status.HasPending)
}

func TestFIDO2DeviceService_GetStatus_Running_WithSocketHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true)

	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.True(t, status.Running)
	assert.False(t, status.HasPending)
}

func TestFIDO2DeviceService_GetStatus_AuthenticatorAvailable_WithAuth(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	cfg := authenticator.DefaultConfig()
	cfg.UserPresenceHandler = authenticator.NewAutoGrantHandler()
	cfg.Storage = authenticator.NewMemoryStorage()
	auth, err := authenticator.NewAuthenticator(cfg)
	require.NoError(t, err)
	defer auth.Close()

	svc.SetAuthenticator(auth)

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.True(t, status.AuthenticatorAvailable)
}

func TestFIDO2DeviceService_GetStatus_AuthenticatorAvailable_WithoutAuth(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.AuthenticatorAvailable)
}

func TestFIDO2DeviceService_GetStatus_UHIDFailure_WithAuthenticator_RewritesReason(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	cfg := authenticator.DefaultConfig()
	cfg.UserPresenceHandler = authenticator.NewAutoGrantHandler()
	cfg.Storage = authenticator.NewMemoryStorage()
	auth, err := authenticator.NewAuthenticator(cfg)
	require.NoError(t, err)
	defer auth.Close()

	svc.SetAuthenticator(auth)
	svc.SetLastError("UHID not available: open /dev/uhid: permission denied")

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.Running)
	assert.True(t, status.AuthenticatorAvailable)
	assert.Equal(t, "USB HID bridge unavailable \u2014 WebAuthn works via browser extension IPC", status.Reason)
}

func TestFIDO2DeviceService_GetStatus_UHIDFailure_WithoutAuthenticator_RawReason(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	svc.SetLastError("UHID not available: open /dev/uhid: permission denied")

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.Running)
	assert.False(t, status.AuthenticatorAvailable)
	assert.Equal(t, "UHID not available: open /dev/uhid: permission denied", status.Reason)
}

func TestFIDO2DeviceService_GetStatus_NonUHIDFailure_WithAuthenticator_RawReason(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	cfg := authenticator.DefaultConfig()
	cfg.UserPresenceHandler = authenticator.NewAutoGrantHandler()
	cfg.Storage = authenticator.NewMemoryStorage()
	auth, err := authenticator.NewAuthenticator(cfg)
	require.NoError(t, err)
	defer auth.Close()

	svc.SetAuthenticator(auth)
	svc.SetLastError("failed to create virtual device: some other error")

	status := svc.GetStatus()
	require.NotNil(t, status)
	assert.False(t, status.Running)
	assert.True(t, status.AuthenticatorAvailable)
	// Non-UHID errors are passed through unchanged even with authenticator set.
	assert.Equal(t, "failed to create virtual device: some other error", status.Reason)
}

// ---------------------------------------------------------------------------
// Start error paths
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_Start_AlreadyRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true)

	err := svc.Start(authenticator.NewMemoryStorage(), nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrFIDO2DeviceAlreadyRunning))
}

func TestFIDO2DeviceService_Start_NilStorage(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	err := svc.Start(nil, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrFIDO2StorageRequired))

	// Verify the last error was stored.
	val := svc.lastError.Load()
	require.NotNil(t, val)
	assert.Contains(t, val.(string), "storage is required")
}

// ---------------------------------------------------------------------------
// Stop error paths
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_Stop_NotRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	err := svc.Stop()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrFIDO2DeviceNotRunning))
}

// ---------------------------------------------------------------------------
// ApproveTouchRequest
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_ApproveTouchRequest_NilSocketHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.presenceHandler())

	result := svc.ApproveTouchRequest()
	assert.False(t, result)
}

func TestFIDO2DeviceService_ApproveTouchRequest_NoPending(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	result := svc.ApproveTouchRequest()
	assert.False(t, result)
}

func TestFIDO2DeviceService_ApproveTouchRequest_EmitsEvent(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	var emittedType string
	var emittedData any
	svc.SetEmitFunc(func(eventType string, data any) {
		emittedType = eventType
		emittedData = data
	})

	// No pending request means no event emitted.
	result := svc.ApproveTouchRequest()
	assert.False(t, result)
	assert.Empty(t, emittedType)
	assert.Nil(t, emittedData)
}

// approvalLogHook runs hook when ApproveTouchRequest logs its attempt, which
// is after it looked for a pending request and before it approves one.
type approvalLogHook struct {
	slog.Handler
	hook func()
}

func (h *approvalLogHook) Enabled(context.Context, slog.Level) bool { return true }

func (h *approvalLogHook) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "ApproveTouchRequest: attempting approval" {
		h.hook()
	}
	return nil
}

// promptSignal signals each touch prompt, raised once a request is pending.
type promptSignal chan struct{}

func (p promptSignal) NotifyTouchRequired(*notify.TouchRequest) error {
	p <- struct{}{}
	return nil
}

func (p promptSignal) Close() error { return nil }

// TestFIDO2DeviceService_ApproveTouchRequest_OnlyTheRequestSeen approves a
// waiting request, and does not approve one published after the request it saw
// was answered.
func TestFIDO2DeviceService_ApproveTouchRequest_OnlyTheRequestSeen(t *testing.T) {
	for _, tt := range []struct {
		name     string
		replaced bool
	}{
		{name: "still waiting"},
		{name: "replaced by another request", replaced: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prompts := make(promptSignal, 1)
			handler := presence.NewSocketHandler(prompts, slog.Default())
			request := func() <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := handler.RequestUserPresence(context.Background(), &authenticator.UserPresenceRequest{
						Operation: "register",
						RPID:      "example.com",
						Timeout:   time.Hour,
					})
					done <- err
				}()
				<-prompts
				return done
			}

			first := request()
			var second <-chan error
			hooked := false
			svc := NewFIDO2DeviceService(slog.New(&approvalLogHook{hook: func() {
				hooked = true
				if tt.replaced {
					assert.True(t, handler.Deny())
					second = request()
				}
			}}))
			svc.socketHandler.Store(handler)

			assert.Equal(t, !tt.replaced, svc.ApproveTouchRequest())
			require.True(t, hooked, "the approval attempt was not logged")
			if !tt.replaced {
				require.NoError(t, <-first)
				return
			}
			require.ErrorIs(t, <-first, authenticator.ErrUserPresenceDenied)
			require.True(t, svc.HasPendingTouch(), "the later request must still wait")
			require.True(t, svc.DenyTouchRequest())
			require.ErrorIs(t, <-second, authenticator.ErrUserPresenceDenied)
		})
	}
}

// ---------------------------------------------------------------------------
// DenyTouchRequest
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_DenyTouchRequest_NilSocketHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.presenceHandler())

	result := svc.DenyTouchRequest()
	assert.False(t, result)
}

func TestFIDO2DeviceService_DenyTouchRequest_NoPending(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	result := svc.DenyTouchRequest()
	assert.False(t, result)
}

func TestFIDO2DeviceService_DenyTouchRequest_EmitsEvent(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	var emittedType string
	svc.SetEmitFunc(func(eventType string, data any) {
		emittedType = eventType
	})

	// No pending request means no event emitted.
	result := svc.DenyTouchRequest()
	assert.False(t, result)
	assert.Empty(t, emittedType)
}

// ---------------------------------------------------------------------------
// HasPendingTouch
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_HasPendingTouch_NilSocketHandler(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.False(t, svc.HasPendingTouch())
}

func TestFIDO2DeviceService_HasPendingTouch_NoPending(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	handler := presence.NewSocketHandler(nil, slog.Default())
	svc.socketHandler.Store(handler)

	assert.False(t, svc.HasPendingTouch())
}

// ---------------------------------------------------------------------------
// emit (private helper)
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_Emit_NilEmitFunc(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.emitFunc)

	// Should not panic.
	svc.emit("test:event", map[string]string{"key": "value"})
}

func TestFIDO2DeviceService_Emit_WithEmitFunc(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	var capturedType string
	var capturedData any
	svc.SetEmitFunc(func(eventType string, data any) {
		capturedType = eventType
		capturedData = data
	})

	payload := map[string]string{"key": "value"}
	svc.emit("test:event", payload)

	assert.Equal(t, "test:event", capturedType)
	assert.Equal(t, payload, capturedData)
}

// ---------------------------------------------------------------------------
// cleanup (private helper)
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_Cleanup_NilDevices(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	assert.Nil(t, svc.uhidDev)
	assert.Nil(t, svc.device)

	// Should not panic when both are nil.
	svc.cleanup()
	assert.Nil(t, svc.uhidDev)
	assert.Nil(t, svc.device)
}

// ---------------------------------------------------------------------------
// Error sentinel values
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_ErrorSentinels(t *testing.T) {
	assert.NotNil(t, ErrFIDO2DeviceAlreadyRunning)
	assert.NotNil(t, ErrFIDO2DeviceNotRunning)
	assert.NotNil(t, ErrFIDO2UHIDNotAvailable)
	assert.NotNil(t, ErrFIDO2StorageRequired)

	assert.Contains(t, ErrFIDO2DeviceAlreadyRunning.Error(), "already running")
	assert.Contains(t, ErrFIDO2DeviceNotRunning.Error(), "not running")
	assert.Contains(t, ErrFIDO2UHIDNotAvailable.Error(), "UHID not available")
	assert.Contains(t, ErrFIDO2StorageRequired.Error(), "storage is required")
}

// ---------------------------------------------------------------------------
// FIDO2DeviceStatus struct
// ---------------------------------------------------------------------------

func TestFIDO2DeviceStatus_Fields(t *testing.T) {
	status := &FIDO2DeviceStatus{
		Running:                true,
		DeviceName:             "xKey Authenticator",
		VendorID:               "0x1234",
		ProductID:              "0x5678",
		HasPending:             true,
		AuthenticatorAvailable: true,
		Reason:                 "",
	}
	assert.True(t, status.Running)
	assert.Equal(t, "xKey Authenticator", status.DeviceName)
	assert.Equal(t, "0x1234", status.VendorID)
	assert.Equal(t, "0x5678", status.ProductID)
	assert.True(t, status.HasPending)
	assert.True(t, status.AuthenticatorAvailable)
	assert.Empty(t, status.Reason)
}

func TestFIDO2DeviceStatus_NotRunning_WithReason(t *testing.T) {
	status := &FIDO2DeviceStatus{
		Running: false,
		Reason:  "UHID device file not accessible",
	}
	assert.False(t, status.Running)
	assert.Empty(t, status.DeviceName)
	assert.Equal(t, "UHID device file not accessible", status.Reason)
}

// ---------------------------------------------------------------------------
// Start + Stop lifecycle (unit-level, no real UHID)
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_GetStatus_AfterNilStorageStart(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	// Start with nil storage to trigger error path.
	_ = svc.Start(nil, nil)

	// Status should reflect not running and show last error.
	status := svc.GetStatus()
	assert.False(t, status.Running)
	assert.NotEmpty(t, status.Reason)
}

// ---------------------------------------------------------------------------
// Double Start / Double Stop
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_DoubleStart_ReturnsAlreadyRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true) // Simulate running state.

	err := svc.Start(authenticator.NewMemoryStorage(), nil)
	assert.True(t, errors.Is(err, ErrFIDO2DeviceAlreadyRunning))
}

func TestFIDO2DeviceService_DoubleStop_ReturnsNotRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	err := svc.Stop()
	assert.True(t, errors.Is(err, ErrFIDO2DeviceNotRunning))

	// Second call should also return same error.
	err = svc.Stop()
	assert.True(t, errors.Is(err, ErrFIDO2DeviceNotRunning))
}

// ---------------------------------------------------------------------------
// GetStatus with last error cleared
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_GetStatus_ErrorClearedAfterRestart(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	svc.SetLastError("some error")
	status := svc.GetStatus()
	assert.Equal(t, "some error", status.Reason)

	// Clear the error.
	svc.SetLastError("")
	status = svc.GetStatus()
	assert.Empty(t, status.Reason)
}

// ---------------------------------------------------------------------------
// Concurrent access safety
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_ConcurrentIsRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			svc.running.Store(true)
			svc.IsRunning()
			svc.running.Store(false)
		}
	}()

	for i := 0; i < 100; i++ {
		svc.IsRunning()
		svc.GetStatus()
	}

	<-done
}

func TestFIDO2DeviceService_ConcurrentSetLastError(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			svc.SetLastError("error from goroutine 1")
		}
	}()

	for i := 0; i < 100; i++ {
		svc.SetLastError("error from goroutine 2")
	}

	<-done

	// Value should be one of the two.
	val := svc.lastError.Load()
	require.NotNil(t, val)
	reason := val.(string)
	assert.True(t,
		reason == "error from goroutine 1" || reason == "error from goroutine 2",
		"unexpected reason: %s", reason)
}

func TestFIDO2DeviceService_ConcurrentGetStatus(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	svc.SetLastError("test error")

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			status := svc.GetStatus()
			assert.NotNil(t, status)
		}
	}()

	for i := 0; i < 100; i++ {
		status := svc.GetStatus()
		assert.NotNil(t, status)
	}

	<-done
}

// ---------------------------------------------------------------------------
// Audit logger integration
// ---------------------------------------------------------------------------

func TestFIDO2DeviceService_Stop_WithAuditLogger_NotRunning(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	logger := &testDeviceAuditLogger{}
	svc.SetAuditLogger(logger)

	// Stop when not running does not trigger audit log.
	err := svc.Stop()
	assert.Error(t, err)
	assert.Empty(t, logger.entries)
}

// ---------------------------------------------------------------------------
// Stop / Start lifecycle race safety (issue #1256)
//
// Wails dispatches bound method calls on separate goroutines, so two
// concurrent Stop calls -- or a toggle racing app shutdown -- can both
// observe a stale "running" check. These tests prime the service into a
// running state directly (the same seam the DoubleStart/DoubleStop tests
// above use) rather than going through a real Start, because a real Start
// opens /dev/uhid and would create a kernel-level HID device, which unit
// tests must never do.
// ---------------------------------------------------------------------------

// newRunningFIDO2DeviceService returns a service primed into the running
// state without going through Start, so Stop has a live stopCh to close.
func newRunningFIDO2DeviceService(t *testing.T) *FIDO2DeviceService {
	t.Helper()
	svc := NewFIDO2DeviceService(slog.Default())
	svc.running.Store(true)
	svc.stopCh = make(chan struct{})
	return svc
}

func TestFIDO2DeviceService_Stop_ConcurrentCalls_ExactlyOneSucceeds(t *testing.T) {
	svc := newRunningFIDO2DeviceService(t)

	const callers = 20
	results := make([]error, callers)

	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i] = svc.Stop()
		}(i)
	}
	wg.Wait()

	var successes, alreadyStopped int
	for _, err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrFIDO2DeviceNotRunning):
			alreadyStopped++
		default:
			t.Errorf("unexpected error from Stop: %v", err)
		}
	}

	assert.Equal(t, 1, successes, "exactly one concurrent Stop call must succeed")
	assert.Equal(t, callers-1, alreadyStopped, "every other concurrent Stop call must report not-running")
	assert.False(t, svc.IsRunning())
}

func TestFIDO2DeviceService_Stop_ClosesDeviceExactlyOnce(t *testing.T) {
	device, err := virtualdevice.NewNativeVirtualDevice(&virtualdevice.NativeVirtualDeviceConfig{
		Storage: authenticator.NewMemoryStorage(),
	})
	require.NoError(t, err)

	svc := newRunningFIDO2DeviceService(t)
	svc.device = device

	err = svc.Stop()
	require.NoError(t, err)

	// Stop clears the field once it has closed the device, so cleanup's
	// nil check skips it and the device is never closed a second time.
	assert.Nil(t, svc.device)

	// Calling cleanup again (as would happen if a future change re-added a
	// redundant call) must be a safe no-op against the already-nil field.
	assert.NotPanics(t, func() { svc.cleanup() })
	assert.Nil(t, svc.device)
}

func TestFIDO2DeviceService_Stop_ConcurrentCalls_ClosesDeviceExactlyOnce(t *testing.T) {
	device, err := virtualdevice.NewNativeVirtualDevice(&virtualdevice.NativeVirtualDeviceConfig{
		Storage: authenticator.NewMemoryStorage(),
	})
	require.NoError(t, err)

	svc := newRunningFIDO2DeviceService(t)
	svc.device = device

	const callers = 20
	results := make([]error, callers)

	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i] = svc.Stop()
		}(i)
	}
	wg.Wait()

	var successes int
	for _, err := range results {
		if err == nil {
			successes++
		} else {
			assert.ErrorIs(t, err, ErrFIDO2DeviceNotRunning)
		}
	}

	assert.Equal(t, 1, successes, "exactly one concurrent Stop call must succeed")
	assert.Nil(t, svc.device, "the device must be cleared after the winning Stop call")
}

func TestFIDO2DeviceService_Start_ConcurrentCalls_WhenRunning_AllFail(t *testing.T) {
	svc := NewFIDO2DeviceService(slog.Default())
	// Prime the running gate directly, mirroring how Stop is tested above,
	// so concurrent Start calls exercise the CompareAndSwap gate without
	// any of them reaching the real device/UHID creation path.
	svc.running.Store(true)

	const callers = 20
	results := make([]error, callers)

	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i] = svc.Start(authenticator.NewMemoryStorage(), nil)
		}(i)
	}
	wg.Wait()

	for _, err := range results {
		assert.ErrorIs(t, err, ErrFIDO2DeviceAlreadyRunning)
	}

	// No caller should have gotten far enough to allocate any lifecycle state.
	assert.Nil(t, svc.device)
	assert.Nil(t, svc.uhidDev)
	assert.Nil(t, svc.stopCh)
	assert.True(t, svc.IsRunning())
}

// streamingUHID stands in for /dev/uhid: the host sends CTAPHID_INIT without
// pause, and answered receives a value when a response comes back.
type streamingUHID struct {
	createErr error
	answered  chan struct{}
	closed    atomic.Bool
	lateUse   atomic.Bool
}

func (d *streamingUHID) SetReadTimeout(time.Duration)    {}
func (d *streamingUHID) Create(*uhid.CreateConfig) error { return d.createErr }

func (d *streamingUHID) ReadOutput() ([]byte, error) {
	if d.closed.Load() {
		d.lateUse.Store(true)
	}
	time.Sleep(10 * time.Microsecond)
	packet := make([]byte, uhid.HIDReportSize)
	// Broadcast channel, CTAPHID_INIT, 8-byte nonce.
	copy(packet, []byte{0xff, 0xff, 0xff, 0xff, 0x86, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8})
	return packet, nil
}

func (d *streamingUHID) WriteInput([]byte) error {
	if d.closed.Load() {
		d.lateUse.Store(true)
	}
	select {
	case d.answered <- struct{}{}:
	default:
	}
	return nil
}

func (d *streamingUHID) Close() error {
	d.closed.Store(true)
	return nil
}

// useUHID makes Start open dev instead of /dev/uhid for the rest of the test.
func useUHID(t *testing.T, open func() (uhidDevice, error)) {
	t.Helper()
	orig := openUHID
	openUHID = open
	t.Cleanup(func() { openUHID = orig })
}

// TestFIDO2Device_StopWhileStreaming stops the device while packets flow in
// both directions. Run it with the race detector.
func TestFIDO2Device_StopWhileStreaming(t *testing.T) {
	var dev *streamingUHID
	useUHID(t, func() (uhidDevice, error) { return dev, nil })
	svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))

	for round := range 100 {
		dev = &streamingUHID{answered: make(chan struct{}, 1)}
		require.NoError(t, svc.Start(authenticator.NewMemoryStorage(), nil))
		select {
		case <-dev.answered:
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: no response came back", round)
		}
		require.NoError(t, svc.Stop())
		require.False(t, dev.lateUse.Load(), "round %d: the bridge used the UHID device after Stop closed it", round)
		require.True(t, dev.closed.Load())
		require.Nil(t, svc.device)
		require.Nil(t, svc.uhidDev)
	}
}

// TestFIDO2Device_StopRightAfterStart stops before the bridge has moved a
// packet: Stop must still wait for the bridge goroutines.
func TestFIDO2Device_StopRightAfterStart(t *testing.T) {
	var dev *streamingUHID
	useUHID(t, func() (uhidDevice, error) { return dev, nil })
	svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))

	for round := range 100 {
		dev = &streamingUHID{answered: make(chan struct{}, 1)}
		require.NoError(t, svc.Start(authenticator.NewMemoryStorage(), nil))
		require.NoError(t, svc.Stop())
		require.False(t, dev.lateUse.Load(), "round %d: the bridge used the UHID device after Stop closed it", round)
	}
}

func TestFIDO2Device_StartUHIDFailures(t *testing.T) {
	cause := errors.New("no such device")

	t.Run("open", func(t *testing.T) {
		useUHID(t, func() (uhidDevice, error) { return nil, cause })
		svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))
		err := svc.Start(authenticator.NewMemoryStorage(), nil)
		require.ErrorIs(t, err, ErrFIDO2UHIDNotAvailable)
		require.ErrorIs(t, err, cause)
		assert.False(t, svc.IsRunning())
		assert.Nil(t, svc.device)
	})

	t.Run("create", func(t *testing.T) {
		dev := &streamingUHID{createErr: cause}
		useUHID(t, func() (uhidDevice, error) { return dev, nil })
		svc := NewFIDO2DeviceService(slog.New(slog.DiscardHandler))
		err := svc.Start(authenticator.NewMemoryStorage(), nil)
		require.ErrorContains(t, err, cause.Error())
		assert.False(t, svc.IsRunning())
		assert.True(t, dev.closed.Load())
		assert.Nil(t, svc.device)
	})
}
