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

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNewSlogLogger(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	auditLogger := NewSlogLogger(logger)
	if auditLogger == nil {
		t.Fatal("expected non-nil SlogLogger")
	}
	if auditLogger.logger == nil {
		t.Fatal("expected non-nil internal logger")
	}
}

func TestSlogLogger_Log_Success(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	entry := Entry{
		Timestamp:  time.Date(2025, 2, 6, 12, 0, 0, 0, time.UTC),
		Operation:  OpSignRequest,
		Backend:    "tpm2",
		KeyID:      "test-key-123",
		DeviceID:   "device-abc",
		DeviceName: "Test Phone",
		Success:    true,
		DurationMs: 150,
		Details: map[string]any{
			"algorithm": "ES256",
		},
	}

	auditLogger.Log(entry)

	output := buf.String()
	if !strings.Contains(output, "audit") {
		t.Errorf("expected 'audit' in output, got: %s", output)
	}
	if !strings.Contains(output, "sign_request") {
		t.Errorf("expected 'sign_request' in output, got: %s", output)
	}
	if !strings.Contains(output, "tpm2") {
		t.Errorf("expected 'tpm2' in output, got: %s", output)
	}
	if !strings.Contains(output, "test-key-123") {
		t.Errorf("expected 'test-key-123' in output, got: %s", output)
	}
	if !strings.Contains(output, "device-abc") {
		t.Errorf("expected 'device-abc' in output, got: %s", output)
	}
	if !strings.Contains(output, "Test Phone") {
		t.Errorf("expected 'Test Phone' in output, got: %s", output)
	}
	if !strings.Contains(output, "INFO") {
		t.Errorf("expected INFO level for success, got: %s", output)
	}
}

func TestSlogLogger_Log_Failure(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	entry := Entry{
		Timestamp: time.Now(),
		Operation: OpDecryptRequest,
		Backend:   "software",
		KeyID:     "key-456",
		Success:   false,
		Error:     "decryption failed: invalid ciphertext",
	}

	auditLogger.Log(entry)

	output := buf.String()
	if !strings.Contains(output, "WARN") {
		t.Errorf("expected WARN level for failure, got: %s", output)
	}
	if !strings.Contains(output, "decryption failed") {
		t.Errorf("expected error message in output, got: %s", output)
	}
	if !strings.Contains(output, "decrypt_request") {
		t.Errorf("expected 'decrypt_request' in output, got: %s", output)
	}
}

func TestSlogLogger_Log_MinimalEntry(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	entry := Entry{
		Timestamp: time.Now(),
		Operation: OpServiceStarted,
		Success:   true,
	}

	auditLogger.Log(entry)

	output := buf.String()
	if !strings.Contains(output, "service_started") {
		t.Errorf("expected 'service_started' in output, got: %s", output)
	}
	// Verify optional fields are not present when empty
	if strings.Contains(output, "backend=") && !strings.Contains(output, "backend=\"\"") {
		t.Errorf("expected no backend field in output, got: %s", output)
	}
}

func TestSlogLogger_LogKeyOperation(t *testing.T) {
	testCases := []struct {
		name       string
		op         OperationType
		backend    string
		keyID      string
		success    bool
		err        error
		durationMs int64
		expectWarn bool
	}{
		{
			name:       "successful key creation",
			op:         OpKeyCreated,
			backend:    "tpm2",
			keyID:      "new-key-1",
			success:    true,
			err:        nil,
			durationMs: 250,
			expectWarn: false,
		},
		{
			name:       "failed key deletion",
			op:         OpKeyDeleted,
			backend:    "software",
			keyID:      "key-to-delete",
			success:    false,
			err:        errors.New("key not found"),
			durationMs: 10,
			expectWarn: true,
		},
		{
			name:       "key attestation",
			op:         OpKeyAttested,
			backend:    "phone",
			keyID:      "attested-key",
			success:    true,
			err:        nil,
			durationMs: 500,
			expectWarn: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			auditLogger := NewSlogLogger(logger)

			auditLogger.LogKeyOperation(tc.op, tc.backend, tc.keyID, tc.success, tc.err, tc.durationMs)

			output := buf.String()
			if !strings.Contains(output, string(tc.op)) {
				t.Errorf("expected operation '%s' in output, got: %s", tc.op, output)
			}
			if !strings.Contains(output, tc.backend) {
				t.Errorf("expected backend '%s' in output, got: %s", tc.backend, output)
			}
			if !strings.Contains(output, tc.keyID) {
				t.Errorf("expected keyID '%s' in output, got: %s", tc.keyID, output)
			}
			if tc.expectWarn && !strings.Contains(output, "WARN") {
				t.Errorf("expected WARN level, got: %s", output)
			}
			if !tc.expectWarn && !strings.Contains(output, "INFO") {
				t.Errorf("expected INFO level, got: %s", output)
			}
			if tc.err != nil && !strings.Contains(output, tc.err.Error()) {
				t.Errorf("expected error '%s' in output, got: %s", tc.err.Error(), output)
			}
		})
	}
}

func TestSlogLogger_LogCryptoOperation(t *testing.T) {
	testCases := []struct {
		name       string
		op         OperationType
		backend    string
		keyID      string
		deviceID   string
		deviceName string
		success    bool
		err        error
		durationMs int64
		expectWarn bool
	}{
		{
			name:       "successful sign request",
			op:         OpSignRequest,
			backend:    "tpm2",
			keyID:      "signing-key",
			deviceID:   "phone-123",
			deviceName: "Pixel 8",
			success:    true,
			err:        nil,
			durationMs: 120,
			expectWarn: false,
		},
		{
			name:       "failed decrypt request",
			op:         OpDecryptRequest,
			backend:    "software",
			keyID:      "decrypt-key",
			deviceID:   "phone-456",
			deviceName: "Samsung S24",
			success:    false,
			err:        errors.New("invalid ciphertext"),
			durationMs: 50,
			expectWarn: true,
		},
		{
			name:       "device attestation",
			op:         OpDeviceAttested,
			backend:    "phone",
			keyID:      "",
			deviceID:   "phone-789",
			deviceName: "OnePlus 12",
			success:    true,
			err:        nil,
			durationMs: 300,
			expectWarn: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			auditLogger := NewSlogLogger(logger)

			auditLogger.LogCryptoOperation(tc.op, tc.backend, tc.keyID, tc.deviceID, tc.deviceName, tc.success, tc.err, tc.durationMs)

			output := buf.String()
			if !strings.Contains(output, string(tc.op)) {
				t.Errorf("expected operation '%s' in output, got: %s", tc.op, output)
			}
			if tc.deviceID != "" && !strings.Contains(output, tc.deviceID) {
				t.Errorf("expected deviceID '%s' in output, got: %s", tc.deviceID, output)
			}
			if tc.deviceName != "" && !strings.Contains(output, tc.deviceName) {
				t.Errorf("expected deviceName '%s' in output, got: %s", tc.deviceName, output)
			}
			if tc.expectWarn && !strings.Contains(output, "WARN") {
				t.Errorf("expected WARN level, got: %s", output)
			}
		})
	}
}

func TestSlogLogger_LogConnectionEvent(t *testing.T) {
	testCases := []struct {
		name       string
		op         OperationType
		deviceID   string
		deviceName string
		details    map[string]any
	}{
		{
			name:       "connection established",
			op:         OpConnectionEstablished,
			deviceID:   "phone-123",
			deviceName: "Pixel 8 Pro",
			details: map[string]any{
				"protocol": "BLE",
				"mtu":      247,
			},
		},
		{
			name:       "connection closed",
			op:         OpConnectionClosed,
			deviceID:   "phone-123",
			deviceName: "Pixel 8 Pro",
			details:    nil,
		},
		{
			name:       "pairing approved",
			op:         OpPairingApproved,
			deviceID:   "phone-456",
			deviceName: "Galaxy S24",
			details: map[string]any{
				"pairedBy": "user",
			},
		},
		{
			name:       "pairing denied",
			op:         OpPairingDenied,
			deviceID:   "phone-789",
			deviceName: "Unknown Device",
			details: map[string]any{
				"reason": "user rejected",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			auditLogger := NewSlogLogger(logger)

			auditLogger.LogConnectionEvent(tc.op, tc.deviceID, tc.deviceName, tc.details)

			output := buf.String()
			if !strings.Contains(output, string(tc.op)) {
				t.Errorf("expected operation '%s' in output, got: %s", tc.op, output)
			}
			if !strings.Contains(output, tc.deviceID) {
				t.Errorf("expected deviceID '%s' in output, got: %s", tc.deviceID, output)
			}
			if !strings.Contains(output, tc.deviceName) {
				t.Errorf("expected deviceName '%s' in output, got: %s", tc.deviceName, output)
			}
			// Connection events are always success=true, so expect INFO level
			if !strings.Contains(output, "INFO") {
				t.Errorf("expected INFO level, got: %s", output)
			}
		})
	}
}

func TestSlogLogger_LogServiceEvent(t *testing.T) {
	testCases := []struct {
		name    string
		op      OperationType
		details map[string]any
	}{
		{
			name: "service started",
			op:   OpServiceStarted,
			details: map[string]any{
				"version": "1.0.0",
				"pid":     12345,
			},
		},
		{
			name: "service stopped",
			op:   OpServiceStopped,
			details: map[string]any{
				"reason":   "shutdown",
				"duration": "1h30m",
			},
		},
		{
			name:    "service started no details",
			op:      OpServiceStarted,
			details: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			auditLogger := NewSlogLogger(logger)

			auditLogger.LogServiceEvent(tc.op, tc.details)

			output := buf.String()
			if !strings.Contains(output, string(tc.op)) {
				t.Errorf("expected operation '%s' in output, got: %s", tc.op, output)
			}
			// Service events are always success=true, so expect INFO level
			if !strings.Contains(output, "INFO") {
				t.Errorf("expected INFO level, got: %s", output)
			}
			// Verify details are included if provided
			for k := range tc.details {
				if !strings.Contains(output, k) {
					t.Errorf("expected detail key '%s' in output, got: %s", k, output)
				}
			}
		})
	}
}

func TestSlogLogger_LogKeyOperation_NilError(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	// Log with nil error should work and not include error field
	auditLogger.LogKeyOperation(OpKeyCreated, "tpm2", "test-key", true, nil, 100)

	output := buf.String()
	if strings.Contains(output, "error=") {
		t.Errorf("expected no error field when error is nil, got: %s", output)
	}
}

func TestSlogLogger_LogCryptoOperation_NilError(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	// Log with nil error should work and not include error field
	auditLogger.LogCryptoOperation(OpSignRequest, "tpm2", "key-1", "device-1", "Phone", true, nil, 50)

	output := buf.String()
	if strings.Contains(output, "error=") {
		t.Errorf("expected no error field when error is nil, got: %s", output)
	}
}

func TestOperationType_Constants(t *testing.T) {
	// Verify all operation type constants are unique and non-empty
	ops := []OperationType{
		// Key operations.
		OpKeyCreated,
		OpKeyDeleted,
		OpKeyAccessed,
		OpKeyAttested,

		// Cryptographic operations.
		OpSignRequest,
		OpVerifyRequest,
		OpEncryptRequest,
		OpDecryptRequest,
		OpDeriveKey,

		// Connection operations.
		OpConnectionEstablished,
		OpConnectionClosed,
		OpPairingApproved,
		OpPairingDenied,

		// Device attestation.
		OpDeviceAttested,

		// Service operations.
		OpServiceStarted,
		OpServiceStopped,

		// Policy.
		OpPolicyDenied,

		// FIDO2 operations.
		OpFIDO2CredentialCreated,
		OpFIDO2CredentialDeleted,
		OpFIDO2CredentialAccessed,

		// FIDO2 RP policy operations.
		OpFIDO2RPPolicySet,
		OpFIDO2RPPolicyDeleted,
		OpFIDO2RPPolicyAccessed,

		// Import/export/rotate operations.
		OpKeyImported,
		OpKeyExported,
		OpKeyRotated,

		// PIN operations.
		OpPINVerified,
		OpPINFailed,
		OpPINChanged,
		OpPINLocked,
		OpSOPINVerified,
		OpSOPINFailed,
		OpSOPINChanged,
		OpPINSeeded,

		// TPM operations.
		OpTPMProvisioned,
		OpTPMAuthFailed,
		OpTPMHierarchyChanged,
		OpTPMSealFailed,
		OpTPMUnsealFailed,
		OpTPMReset,

		// Password store operations.
		OpPasswordStoreUnlocked,
		OpPasswordStoreLocked,
		OpPasswordAccessed,
		OpPasswordCreated,
		OpPasswordDeleted,
		OpPasswordUpdated,
		OpPasswordVaultFactorEnrolled,
		OpPasswordVaultFactorRotated,
		OpPasswordVaultFactorRemoved,
		OpPasswordVaultRecovered,
		OpAutofillRequested,
		OpAutofillDenied,

		// User presence operations.
		OpUserPresenceRequested,
		OpUserPresenceConfirmed,
		OpUserPresenceTimedOut,
		OpUserPresenceCancelled,

		// Browser extension / native messaging operations.
		OpExtensionHandshake,
		OpExtensionIdentityOK,
		OpExtensionRejected,
		OpExtensionRelay,
		OpExtensionDisconnected,

		// Pairing verification operations.
		OpPairingStarted,
		OpPairingCompleted,
		OpPairingFailed,
		OpPairingUnpaired,
		OpPairingIdentityOK,
		OpPairingIdentityFail,
		OpPairingRateLimited,
		OpPairingManifest,

		// OATH operations.
		OpOATHCredentialCreated,
		OpOATHCredentialDeleted,
		OpOATHCodeGenerated,

		// IPC operations.
		OpIPCMessageDispatched,
		OpIPCMessageFailed,

		// SecretService (D-Bus) operations.
		OpSecretServiceSessionOpened,
		OpSecretServiceSessionClosed,
		OpSecretServiceSearch,
		OpSecretServiceSecretAccessed,
		OpSecretServiceUnlock,
		OpSecretServiceLock,

		// Barrier operations.
		OpBarrierInitialized,
		OpBarrierUnsealed,
		OpBarrierSealed,

		// Seal operations.
		OpSealData,
		OpUnsealData,
		OpSealBlobDeleted,

		// Configuration operations.
		OpConfigUpdated,

		// Trust store operations.
		OpTrustPurposeChanged,
	}

	seen := make(map[OperationType]bool)
	for _, op := range ops {
		if op == "" {
			t.Error("found empty operation type constant")
		}
		if seen[op] {
			t.Errorf("duplicate operation type: %s", op)
		}
		seen[op] = true
	}
}

func TestSlogLogger_Log_ZeroDuration(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	auditLogger := NewSlogLogger(logger)

	entry := Entry{
		Timestamp:  time.Now(),
		Operation:  OpKeyAccessed,
		Success:    true,
		DurationMs: 0, // Zero duration should not be logged
	}

	auditLogger.Log(entry)

	output := buf.String()
	// Zero duration should not appear in output
	if strings.Contains(output, "durationMs") {
		t.Errorf("expected no durationMs field when duration is 0, got: %s", output)
	}
}

// TestLogger_Interface ensures SlogLogger implements Logger interface.
func TestLogger_Interface(t *testing.T) {
	var _ Logger = (*SlogLogger)(nil)
}

// TestSlogLogger_LogPINOperation verifies the Error field is populated from
// a non-nil error and left empty on success, and that Backend is carried
// through to the log entry unmodified.
func TestSlogLogger_LogPINOperation(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))

		if err := auditLogger.LogPINOperation(OpPINVerified, "pkcs11", true, nil, map[string]any{"attempt": 1}); err != nil {
			t.Fatalf("LogPINOperation() error = %v", err)
		}

		output := buf.String()
		if strings.Contains(output, "error=") {
			t.Errorf("expected no error field on success, got: %s", output)
		}
		if !strings.Contains(output, "pkcs11") {
			t.Errorf("expected backend %q in output, got: %s", "pkcs11", output)
		}
	})

	t.Run("failure", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))
		pinErr := errors.New("pin locked")

		if err := auditLogger.LogPINOperation(OpPINVerified, "pkcs11", false, pinErr, nil); err != nil {
			t.Fatalf("LogPINOperation() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "pin locked") {
			t.Errorf("expected underlying error text in output, got: %s", output)
		}
	})
}

// TestSlogLogger_LogTPMOperation verifies the entry is always attributed to
// the "tpm2" backend regardless of caller input, and that a nil error
// produces no Error field.
func TestSlogLogger_LogTPMOperation(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))

		if err := auditLogger.LogTPMOperation(OpDeviceAttested, true, nil, nil); err != nil {
			t.Fatalf("LogTPMOperation() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "tpm2") {
			t.Errorf("expected backend %q in output, got: %s", "tpm2", output)
		}
		if strings.Contains(output, "error=") {
			t.Errorf("expected no error field on success, got: %s", output)
		}
	})

	t.Run("failure", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))
		tpmErr := errors.New("seal operation failed")

		if err := auditLogger.LogTPMOperation(OpDeviceAttested, false, tpmErr, nil); err != nil {
			t.Fatalf("LogTPMOperation() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "seal operation failed") {
			t.Errorf("expected underlying error text in output, got: %s", output)
		}
	})
}

// TestSlogLogger_LogPasswordStoreOperation verifies the source is injected
// into Details under the "source" key, including when the caller passes a
// nil Details map.
func TestSlogLogger_LogPasswordStoreOperation(t *testing.T) {
	t.Run("success nil details", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))

		if err := auditLogger.LogPasswordStoreOperation(OpAutofillRequested, "autofill", true, nil, nil); err != nil {
			t.Fatalf("LogPasswordStoreOperation() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "source=autofill") {
			t.Errorf("expected source=autofill in output, got: %s", output)
		}
	})

	t.Run("failure preserves caller details", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))
		storeErr := errors.New("store locked")

		err := auditLogger.LogPasswordStoreOperation(OpAutofillRequested, "extension", false, storeErr,
			map[string]any{"domain": "example.com"})
		if err != nil {
			t.Fatalf("LogPasswordStoreOperation() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "source=extension") {
			t.Errorf("expected source=extension in output, got: %s", output)
		}
		if !strings.Contains(output, "example.com") {
			t.Errorf("expected caller-supplied detail to survive, got: %s", output)
		}
		if !strings.Contains(output, "store locked") {
			t.Errorf("expected underlying error text in output, got: %s", output)
		}
	})
}

// TestSlogLogger_LogUserPresenceEvent verifies the source is injected into
// Details and the entry reports success/failure as given (this event has
// no error parameter to convert).
func TestSlogLogger_LogUserPresenceEvent(t *testing.T) {
	t.Run("success nil details", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))

		if err := auditLogger.LogUserPresenceEvent(OpDeviceAttested, "fido2", true, nil); err != nil {
			t.Fatalf("LogUserPresenceEvent() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "source=fido2") {
			t.Errorf("expected source=fido2 in output, got: %s", output)
		}
	})

	t.Run("failure with caller details", func(t *testing.T) {
		var buf bytes.Buffer
		auditLogger := NewSlogLogger(slog.New(slog.NewTextHandler(&buf, nil)))

		err := auditLogger.LogUserPresenceEvent(OpDeviceAttested, "fido2", false,
			map[string]any{"reason": "timeout"})
		if err != nil {
			t.Fatalf("LogUserPresenceEvent() error = %v", err)
		}

		output := buf.String()
		if !strings.Contains(output, "source=fido2") {
			t.Errorf("expected source=fido2 in output, got: %s", output)
		}
		if !strings.Contains(output, "timeout") {
			t.Errorf("expected caller-supplied detail to survive, got: %s", output)
		}
	})
}

// brokenWriter fails every write.
type brokenWriter struct{ err error }

func (w brokenWriter) Write([]byte) (int, error) { return 0, w.err }

// presenceOps are the operations of a user presence request.
var presenceOps = []OperationType{
	OpUserPresenceRequested,
	OpUserPresenceConfirmed,
	OpUserPresenceTimedOut,
	OpUserPresenceCancelled,
}

// TestSlogLogger_PresenceIgnoresTheLevel writes the presence records through a
// logger that drops everything, and leaves the other records to its level.
func TestSlogLogger_PresenceIgnoresTheLevel(t *testing.T) {
	for _, op := range presenceOps {
		for _, success := range []bool{true, false} {
			var buf bytes.Buffer
			auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
			if err := auditLogger.LogUserPresenceEvent(op, "fido2", success, nil); err != nil {
				t.Fatalf("%s: LogUserPresenceEvent() error = %v", op, err)
			}
			var record map[string]any
			if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
				t.Fatalf("%s: no record at level error: %v (%q)", op, err, buf.String())
			}
			for key, want := range map[string]any{
				"operation": string(op), "success": success, "source": "fido2", "component": "audit", "msg": "audit",
			} {
				if record[key] != want {
					t.Errorf("%s: %s = %v, want %v", op, key, record[key], want)
				}
			}
		}
	}

	var buf bytes.Buffer
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
	if err := auditLogger.LogServiceEvent(OpServiceStarted, nil); err != nil {
		t.Fatalf("LogServiceEvent() error = %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("a service event ignored the level: %s", buf.String())
	}
}

// TestSlogLogger_PresenceReturnsTheWriteError returns the error of the
// underlying writer for the presence records only.
func TestSlogLogger_PresenceReturnsTheWriteError(t *testing.T) {
	errDisk := errors.New("disk full")
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(brokenWriter{err: errDisk}, nil)))
	for _, op := range presenceOps {
		err := auditLogger.LogUserPresenceEvent(op, "fido2", true, nil)
		var writeFailed *ErrAuditWriteFailed
		if !errors.As(err, &writeFailed) || writeFailed.Operation != op || !errors.Is(err, errDisk) {
			t.Errorf("%s: error = %v, want *ErrAuditWriteFailed wrapping the write error", op, err)
		}
	}
	if err := auditLogger.LogServiceEvent(OpServiceStarted, nil); err != nil {
		t.Errorf("LogServiceEvent() error = %v, want nil", err)
	}
}

// TestSlogLogger_PresenceThroughAComposedHandler logs a confirmation through a
// handler that passes records on. Children that all drop the level give an
// error. One child that accepts it is enough; that case guards old behaviour
// and passes with or without the check of the level.
func TestSlogLogger_PresenceThroughAComposedHandler(t *testing.T) {
	for _, tt := range []struct {
		name   string
		levels []slog.Level
	}{
		{name: "every child drops the level", levels: []slog.Level{slog.LevelWarn, slog.LevelError}},
		{name: "one child accepts the level", levels: []slog.Level{slog.LevelError, slog.LevelInfo}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			var children []slog.Handler
			for _, level := range tt.levels {
				children = append(children, slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))
			}
			auditLogger := NewSlogLogger(slog.New(slog.NewMultiHandler(children...)))

			err := auditLogger.LogUserPresenceEvent(OpUserPresenceConfirmed, "fido2", true, nil)
			var writeFailed *ErrAuditWriteFailed
			if !errors.As(err, &writeFailed) || writeFailed.Operation != OpUserPresenceConfirmed {
				t.Errorf("error = %v, want *ErrAuditWriteFailed", err)
			}
		})
	}
}

// droppingHandler is enabled for every level, drops each record and returns nil,
// as a handler that samples does.
type droppingHandler struct{ handled *int }

func (h droppingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h droppingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "audit" {
		*h.handled++
	}
	return nil
}
func (h droppingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h droppingHandler) WithGroup(string) slog.Handler      { return h }

// answeringHandler adds the answer of an AcknowledgingHandler to a JSON handler.
type answeringHandler struct {
	slog.Handler
	acknowledges bool
}

func (h answeringHandler) AcknowledgesWrites() bool { return h.acknowledges }
func (h answeringHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return answeringHandler{Handler: h.Handler.WithAttrs(attrs), acknowledges: h.acknowledges}
}
func (h answeringHandler) WithGroup(name string) slog.Handler {
	return answeringHandler{Handler: h.Handler.WithGroup(name), acknowledges: h.acknowledges}
}

// TestSlogLogger_PresenceThroughAHandlerThatDrops passes presence records to a
// handler that is enabled and writes nothing: the caller must learn of it.
func TestSlogLogger_PresenceThroughAHandlerThatDrops(t *testing.T) {
	for op := range userPresenceOps {
		var handled int
		auditLogger := NewSlogLogger(slog.New(droppingHandler{handled: &handled}))

		err := auditLogger.LogUserPresenceEvent(op, "fido2", true, nil)
		var writeFailed *ErrAuditWriteFailed
		if !errors.As(err, &writeFailed) || writeFailed.Operation != op {
			t.Errorf("%s: error = %v, want *ErrAuditWriteFailed", op, err)
		}
		if handled != 0 {
			t.Errorf("%s: the handler received the record", op)
		}
	}
}

// TestSlogLogger_PresenceThroughAnAcknowledgingHandler checks that a handler of
// another type gets presence records when it says that it acknowledges them.
func TestSlogLogger_PresenceThroughAnAcknowledgingHandler(t *testing.T) {
	for _, acknowledges := range []bool{true, false} {
		var buf bytes.Buffer
		handler := answeringHandler{
			Handler:      slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}),
			acknowledges: acknowledges,
		}
		err := NewSlogLogger(slog.New(handler)).LogUserPresenceEvent(OpUserPresenceConfirmed, "fido2", true, nil)
		if (err == nil) != acknowledges {
			t.Errorf("acknowledges = %v: error = %v", acknowledges, err)
		}
		if written := strings.Contains(buf.String(), `"operation":"`+string(OpUserPresenceConfirmed)); written != acknowledges {
			t.Errorf("acknowledges = %v: written = %v", acknowledges, written)
		}
	}
}

// faultyWriter takes nothing and returns err, as a full disk does. While err is
// nil it works.
type faultyWriter struct {
	bytes.Buffer
	err error
}

func (w *faultyWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	return w.Buffer.Write(p)
}

// logLines returns the operation and the request id of each line of the log, and
// "cut" for a line that is not a JSON record.
func logLines(log string) []string {
	var lines []string
	for line := range strings.Lines(log) {
		var record struct {
			Operation string `json:"operation"`
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal([]byte(line), &record) != nil {
			lines = append(lines, "cut")
			continue
		}
		lines = append(lines, record.Operation+" "+record.RequestID)
	}
	return lines
}

// logTouch logs one presence record of the request id.
func logTouch(l *SlogLogger, op OperationType, id string) error {
	return l.LogUserPresenceEvent(op, "fido2", op != OpUserPresenceCancelled, map[string]any{DetailRequestID: id})
}

// TestSlogLogger_RefusalSurvivesFailedWrites: the write of a confirmation fails,
// and the write of its refusal fails too. The log then holds the refusal before
// the next record.
func TestSlogLogger_RefusalSurvivesFailedWrites(t *testing.T) {
	errDisk := errors.New("disk full")
	w := &faultyWriter{}
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(w, nil)))
	if err := logTouch(auditLogger, OpUserPresenceRequested, "a"); err != nil {
		t.Fatal(err)
	}
	w.err = errDisk
	for _, op := range []OperationType{OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceCancelled} {
		if err := logTouch(auditLogger, op, "a"); !errors.Is(err, errDisk) {
			t.Fatalf("%s: error = %v, want the write error", op, err)
		}
	}
	err := logTouch(auditLogger, OpUserPresenceRequested, "b")
	var writeFailed *ErrAuditWriteFailed
	if !errors.As(err, &writeFailed) || !errors.Is(err, errDisk) {
		t.Fatalf("a request before the recovery: error = %v, want *ErrAuditWriteFailed", err)
	}

	w.err = nil
	if err := logTouch(auditLogger, OpUserPresenceRequested, "c"); err != nil {
		t.Fatalf("after the recovery: %v", err)
	}
	want := []string{"user_presence_requested a", "user_presence_cancelled a", "user_presence_requested c"}
	if got := logLines(w.String()); !slices.Equal(got, want) {
		t.Errorf("the log holds %q, want %q\n%s", got, want, w.String())
	}
}

// TestSlogLogger_KeptRefusals: refusals of several requests are written in their
// order, with the content they had, and a repeat of a kept one is written once.
func TestSlogLogger_KeptRefusals(t *testing.T) {
	w := &faultyWriter{err: errors.New("disk full")}
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(w, nil)))
	nested := map[string]string{"key": "original"}
	list := []any{nested}
	details := map[string]any{DetailRequestID: "a", "list": list}
	if err := auditLogger.LogUserPresenceEvent(OpUserPresenceCancelled, "fido2", false, details); err == nil {
		t.Fatal("the failed write returned no error")
	}
	details[DetailRequestID], nested["key"], list[0] = "changed by the caller", "changed", nil
	if err := logTouch(auditLogger, OpUserPresenceCancelled, "b"); err == nil {
		t.Fatal("the failed write returned no error")
	}

	w.err = nil
	if err := logTouch(auditLogger, OpUserPresenceCancelled, "a"); err != nil {
		t.Fatal(err)
	}
	want := []string{"user_presence_cancelled a", "user_presence_cancelled b"}
	if got := logLines(w.String()); !slices.Equal(got, want) {
		t.Errorf("the log holds %q, want %q", got, want)
	}
	if nested := `"list":[{"key":"original"}]`; !strings.Contains(w.String(), nested) {
		t.Errorf("the log does not hold %s:\n%s", nested, w.String())
	}
}

// TestSlogLogger_KeptRefusalSharesNothing: the caller changes a kept refusal
// through a field of a struct and through a pointer. The log gets what it was, and
// the text of an error, as for a record that was not kept.
func TestSlogLogger_KeptRefusalSharesNothing(t *testing.T) {
	w := &faultyWriter{err: errors.New("disk full")}
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(w, nil)))
	details, encoded, change := sharedDetails("a")
	details["cause"] = errors.New("no space")
	if err := auditLogger.LogUserPresenceEvent(OpUserPresenceCancelled, "fido2", false, details); err == nil {
		t.Fatal("the failed write returned no error")
	}
	change()
	w.err = nil
	if err := logTouch(auditLogger, OpUserPresenceRequested, "b"); err != nil {
		t.Fatal(err)
	}

	line, _, _ := strings.Cut(w.String(), "\n")
	var got, want map[string]any
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte("{"+encoded+`,"cause":"no space"}`), &want); err != nil {
		t.Fatal(err)
	}
	for key, value := range want {
		if !reflect.DeepEqual(got[key], value) {
			t.Errorf("%s = %v, want %v", key, got[key], value)
		}
	}
}

// changingHandler acknowledges its writes while acknowledges holds, and drops the
// records otherwise.
type changingHandler struct {
	slog.Handler
	acknowledges *bool
}

func (h changingHandler) AcknowledgesWrites() bool { return *h.acknowledges }
func (h changingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return changingHandler{Handler: h.Handler.WithAttrs(attrs), acknowledges: h.acknowledges}
}
func (h changingHandler) Handle(ctx context.Context, record slog.Record) error {
	if !*h.acknowledges {
		return nil
	}
	return h.Handler.Handle(ctx, record)
}

// TestSlogLogger_RefusalWaitsForAnAcknowledgingHandler: the handler stops
// acknowledging its writes while a refusal is kept. Neither a record of a credential
// nor another refusal may use it up; both refusals are written after the recovery.
func TestSlogLogger_RefusalWaitsForAnAcknowledgingHandler(t *testing.T) {
	w := &faultyWriter{err: errors.New("disk full")}
	acknowledges := true
	auditLogger := NewSlogLogger(slog.New(changingHandler{Handler: slog.NewJSONHandler(w, nil), acknowledges: &acknowledges}))
	if err := logTouch(auditLogger, OpUserPresenceCancelled, "a"); !errors.Is(err, w.err) {
		t.Fatalf("error = %v, want the write error", err)
	}

	w.err, acknowledges = nil, false
	if err := NewFIDO2Logger(auditLogger).LogCredentialCreated("x"); !errors.Is(err, errWriteNotAcknowledged) {
		t.Errorf("a credential while the refusal waits: error = %v", err)
	}
	if err := logTouch(auditLogger, OpUserPresenceCancelled, "b"); !errors.Is(err, errWriteNotAcknowledged) {
		t.Errorf("a further refusal: error = %v", err)
	}

	acknowledges = true
	if err := logTouch(auditLogger, OpUserPresenceRequested, "c"); err != nil {
		t.Fatal(err)
	}
	want := []string{"user_presence_cancelled a", "user_presence_cancelled b", "user_presence_requested c"}
	if got := logLines(w.String()); !slices.Equal(got, want) {
		t.Errorf("the log holds %q, want %q", got, want)
	}
}

// TestSlogLogger_RefusalBeforeARecordOfAnotherKind: the authenticator and the
// touch log through two loggers over one SlogLogger. While a refusal is
// outstanding, the authenticator's records are refused according to their
// severity, and after the recovery the refusal comes before the next one.
func TestSlogLogger_RefusalBeforeARecordOfAnotherKind(t *testing.T) {
	errDisk := errors.New("disk full")
	w := &faultyWriter{}
	auditLogger := NewSlogLogger(slog.New(slog.NewJSONHandler(w, nil)))
	authenticator := NewFIDO2Logger(auditLogger)
	if err := logTouch(auditLogger, OpUserPresenceConfirmed, "a"); err != nil {
		t.Fatal(err)
	}

	w.err = errDisk
	if err := logTouch(auditLogger, OpUserPresenceCancelled, "a"); !errors.Is(err, errDisk) {
		t.Fatalf("refusal: error = %v, want the write error", err)
	}
	err := authenticator.LogCredentialCreated("b")
	var writeFailed *ErrAuditWriteFailed
	if !errors.As(err, &writeFailed) || writeFailed.Operation != OpFIDO2CredentialCreated || !errors.Is(err, errDisk) {
		t.Fatalf("credential before the recovery: error = %v, want *ErrAuditWriteFailed", err)
	}
	if err := auditLogger.LogServiceEvent(OpServiceStarted, nil); err != nil {
		t.Fatalf("informational event before the recovery: error = %v, want nil", err)
	}

	w.err = nil
	if err := authenticator.LogCredentialCreated("b"); err != nil {
		t.Fatalf("after the recovery: %v", err)
	}
	want := []string{"user_presence_confirmed a", "user_presence_cancelled a", "fido2_credential_created "}
	if got := logLines(w.String()); !slices.Equal(got, want) {
		t.Errorf("the log holds %q, want %q", got, want)
	}
}
