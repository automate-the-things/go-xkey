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
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/presence"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/uhid"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/virtualdevice"
)

// FIDO2 device service errors.
var (
	// ErrFIDO2DeviceAlreadyRunning indicates the virtual FIDO2 device is already running.
	ErrFIDO2DeviceAlreadyRunning = errors.New("fido2_device_service: device already running")

	// ErrFIDO2DeviceNotRunning indicates the virtual FIDO2 device is not running.
	ErrFIDO2DeviceNotRunning = errors.New("fido2_device_service: device not running")

	// ErrFIDO2UHIDNotAvailable indicates the UHID kernel interface is unavailable.
	ErrFIDO2UHIDNotAvailable = errors.New("fido2_device_service: UHID not available")

	// ErrFIDO2StorageRequired indicates that FIDO2 credential storage must be provided.
	ErrFIDO2StorageRequired = errors.New("fido2_device_service: FIDO2 storage is required")

	// ErrFIDO2UHIDSetupFailed indicates that the privileged UHID setup operation failed.
	ErrFIDO2UHIDSetupFailed = errors.New("fido2_device_service: UHID setup failed")
)

// uhidReadTimeout is the polling interval for UHID read operations. This allows
// the bridge goroutines to periodically check the stop channel rather than
// blocking indefinitely on kernel reads.
const uhidReadTimeout = 10 * time.Millisecond

// uhidReasonPrefix is the prefix used in lastError when UHID specifically fails.
// This distinguishes UHID failures from authenticator configuration failures.
const uhidReasonPrefix = "UHID not available"

// uhidDevice is the part of uhid.Device the service uses.
type uhidDevice interface {
	SetReadTimeout(timeout time.Duration)
	Create(cfg *uhid.CreateConfig) error
	ReadOutput() ([]byte, error)
	WriteInput(data []byte) error
	Close() error
}

// openUHID opens the UHID kernel interface, replaceable in tests.
var openUHID = func() (uhidDevice, error) { return uhid.Open() }

// FIDO2DeviceStatus describes the current state of the virtual FIDO2 HID device.
type FIDO2DeviceStatus struct {
	Running                bool   `json:"running"`
	DeviceName             string `json:"device_name"`
	VendorID               string `json:"vendor_id"`
	ProductID              string `json:"product_id"`
	HasPending             bool   `json:"has_pending_touch"`
	Reason                 string `json:"reason,omitempty"`
	RawReason              string `json:"raw_reason,omitempty"`
	AuthenticatorAvailable bool   `json:"authenticator_available"` // Authenticator works via IPC even when UHID unavailable
	// PasskeyNotice says which passkeys made in the app are lost when it closes,
	// or that the app cannot tell. Empty when passkeys last.
	PasskeyNotice string `json:"passkey_notice,omitempty"`
}

// FIDO2DeviceService manages the lifecycle of a UHID virtual FIDO2 device that
// bridges browser HID commands to the native Go FIDO2 authenticator. It creates
// a kernel-level HID device via /dev/uhid, routes HID packets between the host
// and the authenticator, and exposes user presence approval/denial to the GUI.
//
// All exported methods are safe for concurrent use.
type FIDO2DeviceService struct {
	ctx           context.Context
	log           *slog.Logger
	device        *virtualdevice.NativeVirtualDevice
	uhidDev       uhidDevice
	socketHandler atomic.Pointer[presence.SocketHandler]
	emitFunc      func(eventType string, data any)
	auditMu       sync.Mutex   // guards auditLogger and the creation of socketHandler
	auditLogger   audit.Logger // guarded by auditMu
	externalAuth  *authenticator.Authenticator
	elevator      Elevator

	// priorUPHandler is the user presence handler the shared authenticator had
	// before Start installed the SocketHandler. Stop puts it back. Guarded by
	// the same running/Start/Stop sequencing as the rest of the bridge state.
	priorUPHandler authenticator.UserPresenceHandler
	running        atomic.Bool
	lastError      atomic.Value // stores string
	passkeyNotice  atomic.Value // stores string
	stopCh         chan struct{}
	bridgeWg       sync.WaitGroup

	// lifecycleMu serializes Start and Stop so that at most one lifecycle
	// transition runs at a time. Wails dispatches bound method calls on
	// separate goroutines, so a toggle in the UI can race app shutdown (or
	// itself): without this, two callers could both observe the running
	// gate favorably and interleave, double-closing stopCh or tearing down
	// a device that a concurrent Start had already replaced (#1256). It
	// also guards direct reads of device/uhidDev outside the bridge loop,
	// which cleanup() clears without any synchronization of its own.
	lifecycleMu sync.Mutex
}

// NewFIDO2DeviceService creates a new FIDO2DeviceService.
func NewFIDO2DeviceService(log *slog.Logger) *FIDO2DeviceService {
	return &FIDO2DeviceService{
		log: log,
	}
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *FIDO2DeviceService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetEmitFunc wires the Wails event emission function so the service can push
// events such as fido2:touch_resolved to the frontend.
func (s *FIDO2DeviceService) SetEmitFunc(fn func(eventType string, data any)) {
	s.emitFunc = fn
}

// SetLastError records a human-readable reason explaining why the FIDO2
// device is not running. This is surfaced by GetStatus in the Reason field.
func (s *FIDO2DeviceService) SetLastError(reason string) {
	s.lastError.Store(reason)
}

// SetFIDO2PasskeyNotice records the statement GetStatus carries about how
// long passkeys last; an empty notice clears it. It is a function and not a
// method because every exported method of the service is bound to the
// frontend, which must not set the statement.
func SetFIDO2PasskeyNotice(s *FIDO2DeviceService, notice string) {
	if s != nil {
		s.passkeyNotice.Store(notice)
	}
}

// SetAuditLogger sets the audit logger for device lifecycle events and for the
// touch prompt, also if the prompt exists already.
func (s *FIDO2DeviceService) SetAuditLogger(l audit.Logger) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.auditLogger = l
	if handler := s.presenceHandler(); handler != nil {
		handler.SetAuditLogger(l)
	}
}

// logServiceEvent records a lifecycle event of the device, if an audit logger
// is set.
func (s *FIDO2DeviceService) logServiceEvent(op audit.OperationType, details map[string]any) error {
	s.auditMu.Lock()
	logger := s.auditLogger
	s.auditMu.Unlock()
	if logger == nil {
		return nil
	}
	return logger.LogServiceEvent(op, details)
}

// SetAuthenticator sets an external authenticator instance to be used by the
// virtual device. When set, Start() passes this authenticator to the
// NativeVirtualDevice instead of letting it create a new one.
func (s *FIDO2DeviceService) SetAuthenticator(auth *authenticator.Authenticator) {
	s.externalAuth = auth
}

// SetElevator sets the privilege escalation helper for UHID permission fixes.
func (s *FIDO2DeviceService) SetElevator(e Elevator) {
	s.elevator = e
}

// GetRequireUserPresence returns whether the authenticator requires physical
// touch for user presence. Returns true if the authenticator is unavailable.
func (s *FIDO2DeviceService) GetRequireUserPresence() bool {
	if s.externalAuth == nil {
		return true
	}
	return s.externalAuth.Config().RequireUserPresence
}

// SetRequireUserPresence configures whether the authenticator requires
// physical touch. This delegates to the shared authenticator instance.
func (s *FIDO2DeviceService) SetRequireUserPresence(required bool) {
	if s.externalAuth != nil {
		s.externalAuth.SetRequireUserPresence(required)
		s.log.Info("FIDO2 require user presence changed", "required", required)
	}
}

// GetUserIntentCheck returns whether the authenticator shows a confirmation
// dialog before entering PIN flow on GetAssertion.
func (s *FIDO2DeviceService) GetUserIntentCheck() bool {
	if s.externalAuth == nil {
		return false
	}
	return s.externalAuth.Config().EnableUserIntentCheck
}

// SetUserIntentCheck configures whether the authenticator shows a user intent
// dialog before entering PIN flow. This delegates to the shared authenticator.
func (s *FIDO2DeviceService) SetUserIntentCheck(enabled bool) {
	if s.externalAuth != nil {
		s.externalAuth.SetEnableUserIntentCheck(enabled)
		s.log.Info("FIDO2 user intent check changed", "enabled", enabled)
	}
}

// AttachPresenceHandler installs the GUI touch prompt as the shared
// authenticator's user presence handler for the lifetime of the session, rather
// than the lifetime of the virtual device.
//
// Without this the GUI never configures a handler at all, so the authenticator
// runs on the library default — AutoGrantHandler — until Start swaps in the
// SocketHandler, and Stop faithfully restores that default afterwards. The
// browser-extension and autofill paths share this authenticator, so in both
// windows their user presence is approved with no user involved. Installing the
// prompt once, up front, removes the windows and makes Stop's restore a no-op.
//
// The handler is created once so that ApproveTouchRequest and DenyTouchRequest
// keep addressing the request that is actually pending.
func (s *FIDO2DeviceService) AttachPresenceHandler(notifier notify.Notifier) {
	handler := s.ensurePresenceHandler(notifier)

	if s.externalAuth == nil {
		return
	}
	if s.externalAuth.UserPresenceHandler() == authenticator.UserPresenceHandler(handler) {
		return
	}

	// The displaced handler is deliberately not kept for restoration: this
	// prompt is the session's presence channel, and what it replaces is the
	// auto-grant default there is no reason to go back to.
	s.externalAuth.SetUserPresenceHandler(handler)
	s.log.Info("wired SocketHandler to shared authenticator for user presence")
}

// ensurePresenceHandler returns the service's SocketHandler, creating it on
// first use. Start and AttachPresenceHandler can run on different goroutines —
// Wails dispatches bound method calls — so creation is a compare-and-swap and
// every caller ends up with the same instance.
func (s *FIDO2DeviceService) ensurePresenceHandler(notifier notify.Notifier) *presence.SocketHandler {
	if handler := s.socketHandler.Load(); handler != nil {
		return handler
	}

	// Under the lock SetAuditLogger takes, so a logger set meanwhile reaches
	// either the field read here or the stored handler.
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if handler := s.socketHandler.Load(); handler != nil {
		return handler
	}

	// The only error is the function's own, and this one returns none.
	candidate, _ := presence.NewSocketHandlerWith(func(h *presence.SocketHandler) (notify.Notifier, error) {
		return &touchNameNotifier{next: notifier, handler: h, emit: s.emit}, nil
	}, s.log)
	candidate.SetAuditLogger(s.auditLogger)

	// Emit fido2:touch_resolved on every resolution (approve, deny, timeout)
	// so the frontend clears the pending TouchButton state. Without this,
	// a timeout leaves the button pulsing indefinitely.
	candidate.SetOnResolved(func(request string, order uint64, approved bool) {
		s.emit(string(events.EventFIDO2TouchResolved), events.TouchResolvedPayload{
			Request:  request,
			Order:    order,
			Approved: approved,
		})
		// Do NOT hide the window after touch approval. The user may be on
		// multiple monitors and wants xkey to remain visible. The browser
		// will regain focus naturally once the FIDO2 ceremony completes.
	})

	s.socketHandler.Store(candidate)
	return candidate
}

// touchNameNotifier tells the frontend the name of the request behind each
// touch prompt, just before the prompt itself, so that the dialog's answer can
// name the request it was shown for.
type touchNameNotifier struct {
	next    notify.Notifier // may be nil
	handler *presence.SocketHandler
	emit    func(eventType string, data any)
}

// NotifyTouchRequired emits fido2:touch_request and passes the prompt on. The
// event carries the name together with what the dialog shows, so the dialog
// never pairs the name of one request with the text of another.
func (n *touchNameNotifier) NotifyTouchRequired(req *notify.TouchRequest) error {
	name, order := n.handler.OrderedRequestFor(req)
	n.emit("fido2:touch_request", events.TouchRequestPayload{
		Request:   name,
		Order:     order,
		Operation: req.Operation,
		RPID:      req.RPID,
		RPName:    req.RPName,
		UserName:  req.UserName,
	})
	if n.next == nil {
		return nil
	}
	return n.next.NotifyTouchRequired(req)
}

// Close closes the wrapped notifier.
func (n *touchNameNotifier) Close() error {
	if n.next == nil {
		return nil
	}
	return n.next.Close()
}

// presenceHandler returns the GUI touch prompt, or nil when none has been
// created yet.
func (s *FIDO2DeviceService) presenceHandler() *presence.SocketHandler {
	return s.socketHandler.Load()
}

// Start creates the SocketHandler, NativeVirtualDevice, and UHID device, then
// starts the bridge loop that routes HID packets between the host and the
// authenticator. The storage parameter provides credential persistence and
// the notifier dispatches user presence notifications.
//
// Start holds lifecycleMu for its entire duration, the same as Stop, and
// reserves the running state with a compare-and-swap before doing any work
// so that two concurrent Start calls cannot both pass the "already running"
// check and race to install a device and uhidDev. Every failure path below
// puts the reservation back before returning.
func (s *FIDO2DeviceService) Start(storage authenticator.StatefulCredentialStorage, notifier notify.Notifier) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	if !s.running.CompareAndSwap(false, true) {
		return ErrFIDO2DeviceAlreadyRunning
	}

	if storage == nil {
		s.running.Store(false)
		s.lastError.Store(ErrFIDO2StorageRequired.Error())
		return ErrFIDO2StorageRequired
	}

	// Reuse the session's touch prompt when AttachPresenceHandler already
	// created it, so approvals keep reaching the request that is pending.
	socketHandler := s.ensurePresenceHandler(notifier)

	// Wire the SocketHandler to the shared authenticator so that USB HID
	// touch prompts are routed to the GUI dialog instead of being
	// auto-approved by the default AutoGrantHandler. When the prompt was
	// already attached for the session, this captures that same handler and
	// Stop's restore below is a no-op.
	if s.externalAuth != nil {
		s.priorUPHandler = s.externalAuth.SetUserPresenceHandler(socketHandler)
		s.log.Info("wired SocketHandler to shared authenticator for user presence")
	}

	// Build the native virtual device configuration.
	deviceCfg := &virtualdevice.NativeVirtualDeviceConfig{
		Storage:                    storage,
		EnablePIN:                  true,
		EnableResidentKey:          true,
		EnableCredentialManagement: true,
		EnableHMACSecret:           true,
		RequireUserPresence:        true,
		EnableUserIntentCheck:      false,
		Manufacturer:               "xKey",
		Product:                    uhid.AuthenticatorDeviceName,
		SerialNumber:               "XKEY001",
		UserPresenceHandler:        socketHandler,
		Logger:                     s.log,
	}

	// If an external authenticator was provided, pass it to the device so it
	// is shared with other consumers (e.g., browser extension autofill).
	if s.externalAuth != nil {
		deviceCfg.Authenticator = s.externalAuth
	}

	// Create the native virtual device.
	device, err := virtualdevice.NewNativeVirtualDevice(deviceCfg)
	if err != nil {
		s.running.Store(false)
		reason := fmt.Sprintf("failed to create virtual device: %v", err)
		s.lastError.Store(reason)
		return &MessageError{Msg: fmt.Sprintf("fido2_device_service: %s", reason)}
	}
	s.device = device

	// Register a callback to emit an event when a credential is created via
	// the CTAP2 MakeCredential flow (e.g., browser WebAuthn registration).
	// This allows the frontend to auto-refresh the credential list.
	device.Authenticator().SetOnCredentialCreated(func(cred *authenticator.StoredCredential) {
		s.emit("fido2:credential_created", map[string]string{
			"relying_party_id":  cred.RPID,
			"relying_party":     cred.RPName,
			"user_name":         cred.UserName,
			"user_display_name": cred.UserDisplayName,
		})
		s.log.Info("FIDO2 credential created",
			slog.String("rp_id", cred.RPID),
			slog.String("user", cred.UserName))
	})
	// Open the UHID kernel interface.
	uhidDev, err := openUHID()
	if err != nil {
		s.running.Store(false)
		closeErr := s.device.Close()
		s.device = nil
		if closeErr != nil {
			s.log.Warn("failed to close virtual device after UHID open failure",
				slog.String("error", closeErr.Error()))
		}
		reason := fmt.Sprintf("UHID not available: %v", err)
		s.lastError.Store(reason)
		return &SentinelCauseError{Sentinel: ErrFIDO2UHIDNotAvailable, Cause: err}
	}
	s.uhidDev = uhidDev

	// Enable polling with a read timeout so bridge goroutines can check the
	// stop channel instead of blocking indefinitely on kernel reads.
	s.uhidDev.SetReadTimeout(uhidReadTimeout)

	// Create the UHID virtual HID device.
	createCfg := uhid.DefaultCreateConfig()
	createCfg.Name = uhid.AuthenticatorDeviceName
	createCfg.Uniq = "XKEY001"
	if err := s.uhidDev.Create(createCfg); err != nil {
		s.cleanup()
		s.running.Store(false)
		reason := fmt.Sprintf("failed to create UHID device: %v", err)
		s.lastError.Store(reason)
		return &MessageError{Msg: fmt.Sprintf("fido2_device_service: %s", reason)}
	}

	s.stopCh = make(chan struct{})
	s.lastError.Store("")

	s.startBridge()

	s.log.Info("FIDO2 virtual device started",
		slog.String("device", uhid.AuthenticatorDeviceName),
		slog.String("serial", "XKEY001"))

	if err := s.logServiceEvent(audit.OpServiceStarted, map[string]any{
		"service": "fido2_virtual_device",
		"device":  uhid.AuthenticatorDeviceName,
	}); err != nil {
		return err
	}

	return nil
}

// Stop tears down the bridge loop, closes the UHID device, and releases
// the native virtual device. The virtual device is closed first to unblock
// the response-reader goroutine (which blocks on device.Read -> respChan),
// then we wait for both bridge goroutines to exit.
//
// Stop holds lifecycleMu for its entire duration, the same as Start. Wails
// dispatches bound method calls on separate goroutines, so two concurrent
// Stop calls -- or a toggle racing app shutdown -- must not both observe
// the running gate favorably: exactly one caller closes stopCh and closes
// the device; every other caller sees the gate already flipped and returns
// ErrFIDO2DeviceNotRunning without touching any shared state.
func (s *FIDO2DeviceService) Stop() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	if !s.running.CompareAndSwap(true, false) {
		return ErrFIDO2DeviceNotRunning
	}

	close(s.stopCh)

	// Close the virtual device BEFORE waiting for goroutines. Goroutine 2
	// blocks on device.Read() which waits on respChan; closing the device
	// closes respChan, unblocking the read and allowing the goroutine to exit.
	// Without this, bridgeWg.Wait() deadlocks against cleanup(). The close
	// error, if any, is reported once the rest of teardown has run rather
	// than dropped.
	var deviceCloseErr error
	if s.device != nil {
		deviceCloseErr = s.device.Close()
		if deviceCloseErr != nil {
			s.log.Warn("failed to close virtual FIDO2 device", "error", deviceCloseErr)
		}
	}

	s.bridgeWg.Wait()

	// Drop the device only now that no bridge goroutine uses it, and before
	// cleanup(), which nil-checks, so the device is never closed twice.
	s.device = nil
	s.cleanup()

	// Put back the handler the shared authenticator had before Start, so the
	// SocketHandler is not left waiting on a UHID bridge that no longer exists.
	//
	// Installing an AutoGrantHandler here instead would be a security change
	// applied to every other consumer of this authenticator: the browser
	// extension autofill path shares this instance, so toggling the virtual
	// device off in the UI would silently leave that path auto-approving user
	// presence for the rest of the session.
	if s.externalAuth != nil && s.priorUPHandler != nil {
		s.externalAuth.SetUserPresenceHandler(s.priorUPHandler)
		s.priorUPHandler = nil
		s.log.Info("restored the shared authenticator's previous user presence handler")
	}

	s.log.Info("FIDO2 virtual device stopped")

	if err := s.logServiceEvent(audit.OpServiceStopped, map[string]any{
		"service": "fido2_virtual_device",
	}); err != nil {
		return errors.Join(deviceCloseErr, err)
	}

	return deviceCloseErr
}

// IsRunning reports whether the virtual FIDO2 device bridge is active.
func (s *FIDO2DeviceService) IsRunning() bool {
	return s.running.Load()
}

// IsAuthenticatorPINSet reports whether the underlying FIDO2 authenticator
// has a PIN configured. Returns false if the device is not running or the
// authenticator is unavailable.
func (s *FIDO2DeviceService) IsAuthenticatorPINSet() bool {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	if !s.running.Load() || s.device == nil {
		return false
	}
	auth := s.device.Authenticator()
	if auth == nil {
		return false
	}
	return auth.IsPINSet()
}

// GetStatus returns the current status of the virtual FIDO2 device.
func (s *FIDO2DeviceService) GetStatus() *FIDO2DeviceStatus {
	status := &FIDO2DeviceStatus{
		Running:                s.running.Load(),
		AuthenticatorAvailable: s.externalAuth != nil,
	}
	if notice, ok := s.passkeyNotice.Load().(string); ok {
		status.PasskeyNotice = notice
	}

	if status.Running {
		status.DeviceName = uhid.AuthenticatorDeviceName
		status.VendorID = fmt.Sprintf("0x%04X", virtualdevice.NativeVirtualDeviceVendorID)
		status.ProductID = fmt.Sprintf("0x%04X", virtualdevice.NativeVirtualDeviceProductID)
		if handler := s.presenceHandler(); handler != nil {
			status.HasPending = handler.HasPending()
		}
	} else if v := s.lastError.Load(); v != nil {
		if reason, ok := v.(string); ok && reason != "" {
			// Always preserve the original error text so the frontend can
			// detect specific failure conditions (e.g., UHID permission denied).
			status.RawReason = reason

			// Distinguish UHID-specific failures from authenticator failures.
			// When the authenticator is configured but UHID is unavailable,
			// the authenticator still works via the browser extension IPC.
			if status.AuthenticatorAvailable && strings.HasPrefix(reason, uhidReasonPrefix) {
				status.Reason = "USB HID bridge unavailable \u2014 WebAuthn works via browser extension IPC"
			} else {
				status.Reason = reason
			}
		}
	}

	return status
}

// FixUHIDPermissions uses the privilege elevator to create a udev rule granting
// the "input" group access to /dev/uhid and ensures the uhid kernel module is
// loaded at boot. This delegates to the "xkey uhid setup" CLI command which
// runs with elevated privileges via pkexec or sudo.
func (s *FIDO2DeviceService) FixUHIDPermissions() error {
	if s.elevator == nil || !s.elevator.IsAvailable() {
		return ErrElevationRequired
	}

	output, err := s.elevator.Run([]string{"uhid", "setup"}, nil)
	if err != nil {
		s.log.Error("UHID permission fix failed", "error", err, "output", string(output))
		return &SentinelCauseError{Sentinel: ErrFIDO2UHIDSetupFailed, Cause: err}
	}
	s.log.Info("UHID permissions fixed via udev rule", "output", string(output))
	return nil
}

// ApproveTouchRequest approves a pending user presence request. Returns true
// if a pending request was claimed and approved, false otherwise. The
// onResolved callback on the SocketHandler emits fido2:touch_resolved and
// hides the window --- no manual emit here.
//
// A caller that answers a prompt should use ApproveTouchRequestByName instead,
// so that a prompt left open cannot approve a later request.
func (s *FIDO2DeviceService) ApproveTouchRequest() bool {
	approved, err := ApprovePendingTouch(s)
	if err != nil {
		s.log.Error("touch approval failed", slog.String("error", err.Error()))
	}
	return approved
}

// ApprovePendingTouch is ApproveTouchRequest for callers that report why an
// approval failed: the error is set when it could not be recorded. It is a
// function because Wails binds every exported method of the service.
func ApprovePendingTouch(s *FIDO2DeviceService) (bool, error) {
	handler := s.presenceHandler()
	if handler == nil {
		s.log.Debug("ApproveTouchRequest: no presence handler attached")
		return false, nil
	}
	// Approve the request seen here, not whichever one is pending later.
	return s.ApproveTouchRequestByName(handler.PendingRequest())
}

// ApproveTouchRequestByName approves the request with the name that
// fido2:touch_request carried, and no other. Returns false if that request was
// answered, expired or replaced, and an error if the approval could not be
// recorded, in which case the request fails.
func (s *FIDO2DeviceService) ApproveTouchRequestByName(request string) (bool, error) {
	handler := s.presenceHandler()
	if handler == nil {
		return false, nil
	}
	s.log.Debug("ApproveTouchRequest: attempting approval",
		slog.Bool("has_pending", request != ""))

	approved, err := handler.ApproveRequest(request)
	s.log.Debug("ApproveTouchRequest: result",
		slog.Bool("approved", approved))
	return approved, err
}

// DenyTouchRequest denies a pending user presence request. Returns true if a
// pending request was claimed and denied, false otherwise. The onResolved
// callback on the SocketHandler emits fido2:touch_resolved.
func (s *FIDO2DeviceService) DenyTouchRequest() bool {
	handler := s.presenceHandler()
	if handler == nil {
		return false
	}
	return handler.Deny()
}

// DenyTouchRequestByName denies the named request, with the same rules as
// ApproveTouchRequestByName.
func (s *FIDO2DeviceService) DenyTouchRequestByName(request string) (bool, error) {
	handler := s.presenceHandler()
	if handler == nil {
		return false, nil
	}
	return handler.DenyRequest(request)
}

// HasPendingTouch reports whether a user presence request is currently
// awaiting approval or denial.
func (s *FIDO2DeviceService) HasPendingTouch() bool {
	handler := s.presenceHandler()
	if handler == nil {
		return false
	}
	return handler.HasPending()
}

// startBridge starts two goroutines that shuttle HID packets between the UHID
// kernel device and the native virtual authenticator. The first goroutine
// reads host-to-device output reports from UHID and writes them into the
// authenticator. The second reads device-to-host responses from the
// authenticator and writes them back to UHID as input reports.
//
// Both goroutines use polling with timeouts so they periodically check the
// stop channel and exit cleanly when Stop is called.
//
// startBridge itself must run on the goroutine of Start, not on one of its
// own: bridgeWg counts both goroutines before Start returns, so a Stop that
// follows at once waits for them.
func (s *FIDO2DeviceService) startBridge() {
	s.bridgeWg.Add(2)

	// Goroutine 1: UHID -> Authenticator (host sends HID commands)
	go func() {
		defer s.bridgeWg.Done()
		for {
			select {
			case <-s.stopCh:
				return
			default:
			}

			packet, err := s.uhidDev.ReadOutput()
			if err != nil {
				// Timeouts are expected during polling; loop back to
				// check the stop channel and try again.
				if errors.Is(err, uhid.ErrTimeout) {
					continue
				}
				if s.running.Load() {
					s.log.Debug("UHID read error", slog.String("error", err.Error()))
				}
				continue
			}
			if _, writeErr := s.device.Write(packet); writeErr != nil {
				s.log.Debug("device write error", slog.String("error", writeErr.Error()))
			}
		}
	}()

	// Goroutine 2: Authenticator -> UHID (device sends HID responses)
	go func() {
		defer s.bridgeWg.Done()
		for {
			select {
			case <-s.stopCh:
				return
			default:
			}

			buf := make([]byte, uhid.HIDReportSize)
			n, err := s.device.Read(buf)
			if err != nil {
				if s.running.Load() {
					s.log.Debug("device read error", slog.String("error", err.Error()))
				}
				return
			}
			if writeErr := s.uhidDev.WriteInput(buf[:n]); writeErr != nil {
				s.log.Debug("UHID write error", slog.String("error", writeErr.Error()))
			}
		}
	}()
}

// cleanup releases the UHID device and native virtual device resources. It
// is only ever called by Start (on a setup failure) or Stop, both of which
// hold lifecycleMu for their entire duration, so cleanup never races a
// concurrent reader or writer of these fields. Stop clears s.device itself
// before calling cleanup, once the close has already unblocked the bridge
// goroutines, so cleanup's nil check skips it there and each device is
// closed exactly once.
func (s *FIDO2DeviceService) cleanup() {
	if s.uhidDev != nil {
		if err := s.uhidDev.Close(); err != nil {
			s.log.Warn("failed to close UHID device", slog.String("error", err.Error()))
		}
		s.uhidDev = nil
	}

	if s.device != nil {
		if err := s.device.Close(); err != nil {
			s.log.Warn("failed to close virtual device", slog.String("error", err.Error()))
		}
		s.device = nil
	}
}

// emit sends an event to the frontend via the Wails emit function.
func (s *FIDO2DeviceService) emit(eventType string, data any) {
	if s.emitFunc != nil {
		s.emitFunc(eventType, data)
	}
}
