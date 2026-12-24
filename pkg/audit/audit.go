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

// Package audit provides audit logging for xkey security-relevant operations.
package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// OperationType defines the type of operation being logged.
type OperationType string

const (
	// Key operations.
	OpKeyCreated  OperationType = "key_created"
	OpKeyDeleted  OperationType = "key_deleted"
	OpKeyAccessed OperationType = "key_accessed"
	OpKeyAttested OperationType = "key_attested"

	// Cryptographic operations.
	OpSignRequest    OperationType = "sign_request"
	OpVerifyRequest  OperationType = "verify_request"
	OpEncryptRequest OperationType = "encrypt_request"
	OpDecryptRequest OperationType = "decrypt_request"
	OpDeriveKey      OperationType = "derive_key"

	// Connection operations.
	OpConnectionEstablished OperationType = "connection_established"
	OpConnectionClosed      OperationType = "connection_closed"
	OpPairingApproved       OperationType = "pairing_approved"
	OpPairingDenied         OperationType = "pairing_denied"

	// Device attestation.
	OpDeviceAttested OperationType = "device_attested"

	// Service operations.
	OpServiceStarted OperationType = "service_started"
	OpServiceStopped OperationType = "service_stopped"

	// Policy.
	OpPolicyDenied OperationType = "policy_denied"

	// FIDO2 operations.
	OpFIDO2CredentialCreated  OperationType = "fido2_credential_created"
	OpFIDO2CredentialDeleted  OperationType = "fido2_credential_deleted"
	OpFIDO2CredentialAccessed OperationType = "fido2_credential_accessed"

	// FIDO2 RP policy operations.
	OpFIDO2RPPolicySet      OperationType = "fido2.rp_policy.set"
	OpFIDO2RPPolicyDeleted  OperationType = "fido2.rp_policy.deleted"
	OpFIDO2RPPolicyAccessed OperationType = "fido2.rp_policy.accessed"

	// Import/export/rotate operations.
	OpKeyImported OperationType = "key_imported"
	OpKeyExported OperationType = "key_exported"
	OpKeyRotated  OperationType = "key_rotated"

	// PIN operations.
	OpPINVerified   OperationType = "pin_verified"
	OpPINFailed     OperationType = "pin_failed"
	OpPINChanged    OperationType = "pin_changed"
	OpPINLocked     OperationType = "pin_locked"
	OpSOPINVerified OperationType = "so_pin_verified"
	OpSOPINFailed   OperationType = "so_pin_failed"
	OpSOPINChanged  OperationType = "so_pin_changed"
	OpPINSeeded     OperationType = "pin_seeded"

	// TPM operations.
	OpTPMProvisioned      OperationType = "tpm_provisioned"
	OpTPMAuthFailed       OperationType = "tpm_auth_failed"
	OpTPMHierarchyChanged OperationType = "tpm_hierarchy_changed"
	OpTPMSealFailed       OperationType = "tpm_seal_failed"
	OpTPMUnsealFailed     OperationType = "tpm_unseal_failed"
	OpTPMReset            OperationType = "tpm_reset"

	// Password store operations (autofill/browser extension).
	OpPasswordStoreUnlocked OperationType = "password_store_unlocked"
	OpPasswordStoreLocked   OperationType = "password_store_locked"
	OpPasswordAccessed      OperationType = "password_accessed"
	OpPasswordCreated       OperationType = "password_created"
	OpPasswordDeleted       OperationType = "password_deleted"
	OpPasswordUpdated       OperationType = "password_updated"
	OpAutofillRequested     OperationType = "autofill_requested"
	OpAutofillDenied        OperationType = "autofill_denied"

	// Personal password vault factor operations: enrolling, rotating or
	// removing an unlock factor, and recovering with the recovery code.
	OpPasswordVaultFactorEnrolled OperationType = "password_vault_factor_enrolled"
	OpPasswordVaultFactorRotated  OperationType = "password_vault_factor_rotated"
	OpPasswordVaultFactorRemoved  OperationType = "password_vault_factor_removed"
	OpPasswordVaultRecovered      OperationType = "password_vault_recovered"

	// User presence operations.
	//
	// OpTouchEventReceived was removed (issue #688): SocketHandler
	// (xkey/pkg/presence/socket.go) reports a touch gesture
	// through the Requested/Confirmed/TimedOut/Cancelled lifecycle below,
	// never as a separate raw "touch received" signal, so there was no call
	// site to emit it from anywhere in the codebase. If a lower-level touch
	// sensor signal is audited later, add the event back alongside it.
	OpUserPresenceRequested OperationType = "user_presence_requested"
	OpUserPresenceConfirmed OperationType = "user_presence_confirmed"
	OpUserPresenceTimedOut  OperationType = "user_presence_timed_out"
	OpUserPresenceCancelled OperationType = "user_presence_cancelled"

	// Browser extension / native messaging operations.
	OpExtensionHandshake    OperationType = "extension_handshake"
	OpExtensionIdentityOK   OperationType = "extension_identity_ok"
	OpExtensionRejected     OperationType = "extension_rejected"
	OpExtensionRelay        OperationType = "extension_relay"
	OpExtensionDisconnected OperationType = "extension_disconnected"

	// Pairing verification operations.
	OpPairingStarted       OperationType = "pairing_started"
	OpPairingCompleted     OperationType = "pairing_completed"
	OpPairingFailed        OperationType = "pairing_failed"
	OpPairingUnpaired      OperationType = "pairing_unpaired"
	OpPairingIdentityOK    OperationType = "pairing_identity_ok"
	OpPairingIdentityFail  OperationType = "pairing_identity_fail"
	OpPairingRateLimited   OperationType = "pairing_rate_limited"
	OpPairingManifest      OperationType = "pairing_manifest"
	OpPairingStateMigrated OperationType = "pairing_state_migrated"

	// OATH operations.
	//
	// OpOATHCredentialAccessed, OpOATHCredentialUpdated, OpOATHCodeValidated
	// and OpOATHCodeInvalid were removed (issue #688): OATHService exposes
	// list/add/delete and TOTP/HOTP code generation (which read a credential
	// as a side effect, audited under OpOATHCodeGenerated) — there is no
	// standalone "view/export a credential", "edit a credential", or
	// "validate a submitted code" operation anywhere in the codebase for
	// them to describe. Add the event back alongside the operation if one
	// is added later.
	OpOATHCredentialCreated OperationType = "oath_credential_created"
	OpOATHCredentialDeleted OperationType = "oath_credential_deleted"
	OpOATHCodeGenerated     OperationType = "oath_code_generated"

	// IPC operations.
	OpIPCMessageDispatched OperationType = "ipc_message_dispatched"
	OpIPCMessageFailed     OperationType = "ipc_message_failed"

	// SecretService (D-Bus) operations.
	OpSecretServiceSessionOpened     OperationType = "secretservice_session_opened"
	OpSecretServiceSessionClosed     OperationType = "secretservice_session_closed"
	OpSecretServiceSearch            OperationType = "secretservice_search"
	OpSecretServiceSecretAccessed    OperationType = "secretservice_secret_accessed"
	OpSecretServiceUnlock            OperationType = "secretservice_unlock"
	OpSecretServiceLock              OperationType = "secretservice_lock"
	OpSecretServiceItemCreated       OperationType = "secretservice_item_created"
	OpSecretServiceItemDeleted       OperationType = "secretservice_item_deleted"
	OpSecretServiceCollectionCreated OperationType = "secretservice_collection_created"
	OpSecretServiceCollectionDeleted OperationType = "secretservice_collection_deleted"

	// Barrier operations.
	OpBarrierInitialized     OperationType = "barrier_initialized"
	OpBarrierUnsealed        OperationType = "barrier_unsealed"
	OpBarrierSealed          OperationType = "barrier_sealed"
	OpBarrierPasswordChanged OperationType = "barrier_password_changed"

	// Seal operations.
	OpSealData        OperationType = "seal_data"
	OpUnsealData      OperationType = "unseal_data"
	OpSealBlobDeleted OperationType = "seal_blob_deleted"

	// Configuration operations.
	OpConfigUpdated OperationType = "config_updated"

	// Sync operations.
	//
	// OpSyncApplied records a paired device writing into this host's stores
	// through remote.sync* (trust store, OATH, passwords). It is a security
	// event: it is how a peer changes local data, so it is never
	// informational.
	OpSyncApplied OperationType = "sync_applied"
)

// Entry represents an audit log entry.
type Entry struct {
	Timestamp  time.Time
	Operation  OperationType
	Backend    string
	KeyID      string
	DeviceID   string
	DeviceName string
	Success    bool
	Error      string
	DurationMs int64
	Details    map[string]any
}

// Logger is the audit logger interface. Every method returns an error per
// the go-xkms audit write-failure policy (docs/audit-log/engineering.md):
// for a SeveritySecurity operation (see OperationType.Severity), a failed
// underlying write is returned as *ErrAuditWriteFailed and the caller must
// propagate it to fail the operation that produced the event; for a
// SeverityInformational operation, the failure is logged and counted in a
// metric, and the method returns nil so the caller proceeds.
type Logger interface {
	Log(entry Entry) error
	LogKeyOperation(op OperationType, backend, keyID string, success bool, err error, durationMs int64) error
	LogCryptoOperation(op OperationType, backend, keyID, deviceID, deviceName string, success bool, err error, durationMs int64) error
	LogConnectionEvent(op OperationType, deviceID, deviceName string, details map[string]any) error
	LogServiceEvent(op OperationType, details map[string]any) error
	LogPINOperation(op OperationType, backend string, success bool, err error, details map[string]any) error
	LogTPMOperation(op OperationType, success bool, err error, details map[string]any) error
	LogPasswordStoreOperation(op OperationType, source string, success bool, err error, details map[string]any) error
	LogUserPresenceEvent(op OperationType, source string, success bool, details map[string]any) error
}

// DetailRequestID is the key in Entry.Details of the id that the records of one
// user presence request share.
const DetailRequestID = "request_id"

// SlogLogger wraps slog for audit logging.
//
// The refusal of a touch corrects a confirmation that may already be in the log,
// so a refusal that could not be written is kept, and is written before the next
// record of any kind. Each SlogLogger keeps its own refusals, so all producers of
// records for one log must share one SlogLogger. A refusal is kept in memory only:
// one that is outstanding when the process ends is lost, and the log still ends
// with the confirmation.
type SlogLogger struct {
	logger *slog.Logger

	mu       sync.Mutex // orders the records and guards refusals
	refusals []Entry    // could not be written, oldest first
}

// NewSlogLogger creates a new audit logger using slog. The handler of logger
// should write through a LineWriter: without one, a record that follows an
// incomplete write continues the cut line, and neither can be read.
func NewSlogLogger(logger *slog.Logger) *SlogLogger {
	return &SlogLogger{
		logger: logger.With("component", "audit"),
	}
}

// userPresenceOps are the operations of a user presence request. SlogLogger
// writes them or returns an error; it never drops one silently.
var userPresenceOps = map[OperationType]bool{
	OpUserPresenceRequested: true,
	OpUserPresenceConfirmed: true,
	OpUserPresenceTimedOut:  true,
	OpUserPresenceCancelled: true,
}

// AcknowledgingHandler is a slog.Handler whose Handle method returns nil only
// for a record that it wrote, whatever the level of the record is. The JSON and
// text handlers of slog keep to this without the interface. A handler of any
// other type must implement it to receive user presence records, and so must
// the handlers that its WithAttrs and WithGroup methods return.
type AcknowledgingHandler interface {
	slog.Handler
	// AcknowledgesWrites reports whether the handler keeps to this contract.
	// A handler that wraps others returns false if one of them does not.
	AcknowledgesWrites() bool
}

// Log writes an audit entry. A user presence entry goes only to a handler that
// acknowledges its writes (see AcknowledgingHandler), and is then written
// whatever the level of that handler is. If the handler is of another kind, or
// could not write the entry, Log returns *ErrAuditWriteFailed. Every other entry
// is an ordinary log line: it follows the level, and its own write is not checked.
//
// While a refusal that an earlier call could not write is still outstanding, no
// entry is written: Log returns *ErrAuditWriteFailed for a SeveritySecurity
// operation, and counts the failure of a SeverityInformational one.
func (l *SlogLogger) Log(e Entry) error {
	return handleWriteFailure(l.logger, e.Operation, l.write(e))
}

// slogRecord returns the level and the attributes of the log line for e.
func slogRecord(e Entry) (slog.Level, []any) {
	attrs := []any{
		"operation", string(e.Operation),
		"success", e.Success,
		"timestamp", e.Timestamp.Format(time.RFC3339Nano),
	}
	if e.Backend != "" {
		attrs = append(attrs, "backend", e.Backend)
	}
	if e.KeyID != "" {
		attrs = append(attrs, "keyId", e.KeyID)
	}
	if e.DeviceID != "" {
		attrs = append(attrs, "deviceId", e.DeviceID)
	}
	if e.DeviceName != "" {
		attrs = append(attrs, "deviceName", e.DeviceName)
	}
	if e.Error != "" {
		attrs = append(attrs, "error", e.Error)
	}
	if e.DurationMs > 0 {
		attrs = append(attrs, "durationMs", e.DurationMs)
	}
	for k, v := range e.Details {
		attrs = append(attrs, k, v)
	}

	if !e.Success {
		return slog.LevelWarn, attrs
	}
	return slog.LevelInfo, attrs
}

// write writes e after the refusals that earlier calls could not write. If it
// returns an error, e is not known to be written.
func (l *SlogLogger) write(e Entry) error {
	// The logger checks the level and discards the handler's error, so a user
	// presence record goes to the handler directly.
	handler := l.logger.Handler()
	isPresence := userPresenceOps[e.Operation]
	if isPresence && !acknowledgesWrites(handler) {
		return errWriteNotAcknowledged
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := slices.ContainsFunc(l.refusals, func(r Entry) bool { return sameRefusal(r, e) })
	for len(l.refusals) > 0 {
		if err := writePresence(handler, l.refusals[0]); err != nil {
			l.keepRefusal(e, kept)
			return fmt.Errorf("audit: record refused until the outstanding refusal is written: %w", err)
		}
		l.refusals = l.refusals[1:]
	}
	if kept {
		// e is a repeat of a refusal that the loop has just written.
		return nil
	}
	if !isPresence {
		level, attrs := slogRecord(e)
		l.logger.Log(context.Background(), level, "audit", attrs...)
		return nil
	}
	err := writePresence(handler, e)
	if err != nil {
		l.keepRefusal(e, kept)
	}
	return err
}

// keepRefusal keeps e for the next call of write if it is the refusal of a
// touch and not kept yet. Callers hold l.mu.
func (l *SlogLogger) keepRefusal(e Entry, kept bool) {
	if kept || e.Operation != OpUserPresenceCancelled {
		return
	}
	// The caller may change its map, and the values in it, after Log returned.
	e.Details, _ = cloneDetail(e.Details).(map[string]any)
	l.refusals = append(l.refusals, e)
}

// writePresence passes e to handler, whatever its level is.
func writePresence(handler slog.Handler, e Entry) error {
	level, attrs := slogRecord(e)
	record := slog.NewRecord(time.Now(), level, "audit", 0)
	record.Add(attrs...)
	return handler.Handle(context.Background(), record)
}

// sameRefusal reports whether a and b refuse the same user presence request. An
// entry without a request id is never the same as another one.
func sameRefusal(a, b Entry) bool {
	id := requestID(a.Details)
	return id != "" && a.Operation == b.Operation && id == requestID(b.Details)
}

// requestID returns the id of the user presence request that details name, or "".
func requestID(details map[string]any) string {
	id, _ := details[DetailRequestID].(string)
	return id
}

// LineWriter passes the lines of a log to another writer and keeps each line
// apart from an incomplete one before it. When the other writer took only a part
// of a line, for example on a full disk, LineWriter ends that line before it
// writes anything else, and fails every write until that succeeds. The cut line
// stays in the log, alone.
type LineWriter struct {
	mu  sync.Mutex
	w   io.Writer
	cut bool // the last byte that w took does not end a line
}

// NewLineWriter returns a LineWriter that writes to w. Nothing else should write
// to w, and each call of Write should pass whole lines, as slog handlers do.
func NewLineWriter(w io.Writer) *LineWriter {
	return &LineWriter{w: w}
}

// Write writes p to the underlying writer, after the end of a cut line if there
// is one.
func (l *LineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cut {
		if _, err := l.write([]byte{'\n'}); err != nil {
			return 0, fmt.Errorf("audit: write refused until the cut log line is ended: %w", err)
		}
	}
	return l.write(p)
}

// write writes p and notes whether the log now ends in the middle of a line.
// Callers hold l.mu.
func (l *LineWriter) write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if n > 0 {
		l.cut = p[n-1] != '\n'
	}
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// errWriteNotAcknowledged is the cause of an *ErrAuditWriteFailed for a record
// that was not passed to the log handler, because a nil error from that handler
// does not show that the record was written.
var errWriteNotAcknowledged = errors.New("audit: the log handler does not acknowledge its writes")

// acknowledgesWrites reports whether a nil error from the Handle method of h
// means that the record was written. That h is enabled for the level does not
// show it: a handler that samples, or that passes the record on, may drop the
// record and return nil.
func acknowledgesWrites(h slog.Handler) bool {
	switch h := h.(type) {
	case *slog.JSONHandler, *slog.TextHandler:
		return true
	case AcknowledgingHandler:
		return h.AcknowledgesWrites()
	default:
		return false
	}
}

// LogKeyOperation logs a key-related operation.
func (l *SlogLogger) LogKeyOperation(op OperationType, backend, keyID string, success bool, err error, durationMs int64) error {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return l.Log(Entry{
		Timestamp:  time.Now(),
		Operation:  op,
		Backend:    backend,
		KeyID:      keyID,
		Success:    success,
		Error:      errStr,
		DurationMs: durationMs,
	})
}

// LogCryptoOperation logs a cryptographic operation.
func (l *SlogLogger) LogCryptoOperation(op OperationType, backend, keyID, deviceID, deviceName string, success bool, err error, durationMs int64) error {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return l.Log(Entry{
		Timestamp:  time.Now(),
		Operation:  op,
		Backend:    backend,
		KeyID:      keyID,
		DeviceID:   deviceID,
		DeviceName: deviceName,
		Success:    success,
		Error:      errStr,
		DurationMs: durationMs,
	})
}

// LogConnectionEvent logs a connection-related event.
func (l *SlogLogger) LogConnectionEvent(op OperationType, deviceID, deviceName string, details map[string]any) error {
	return l.Log(Entry{
		Timestamp:  time.Now(),
		Operation:  op,
		DeviceID:   deviceID,
		DeviceName: deviceName,
		Success:    true,
		Details:    details,
	})
}

// LogServiceEvent logs a service lifecycle event.
func (l *SlogLogger) LogServiceEvent(op OperationType, details map[string]any) error {
	return l.Log(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Success:   true,
		Details:   details,
	})
}

// LogPINOperation logs a PIN-related operation (verify, change, lock).
func (l *SlogLogger) LogPINOperation(op OperationType, backend string, success bool, err error, details map[string]any) error {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return l.Log(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Backend:   backend,
		Success:   success,
		Error:     errStr,
		Details:   details,
	})
}

// LogTPMOperation logs a TPM-related operation (provision, auth, seal).
func (l *SlogLogger) LogTPMOperation(op OperationType, success bool, err error, details map[string]any) error {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return l.Log(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Backend:   "tpm2",
		Success:   success,
		Error:     errStr,
		Details:   details,
	})
}

// LogPasswordStoreOperation logs a password store operation (unlock, access, autofill).
func (l *SlogLogger) LogPasswordStoreOperation(op OperationType, source string, success bool, err error, details map[string]any) error {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	if details == nil {
		details = make(map[string]any)
	}
	details["source"] = source
	return l.Log(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Success:   success,
		Error:     errStr,
		Details:   details,
	})
}

// LogUserPresenceEvent logs a user presence/touch event.
func (l *SlogLogger) LogUserPresenceEvent(op OperationType, source string, success bool, details map[string]any) error {
	if details == nil {
		details = make(map[string]any)
	}
	details["source"] = source
	return l.Log(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Success:   success,
		Details:   details,
	})
}
