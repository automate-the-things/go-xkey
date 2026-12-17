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

package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// WriterLogger writes each audit entry as one JSON line to an io.Writer.
//
// Unlike SlogLogger it does not go through a diagnostic log handler, so the
// process's log level (--log-level warn, a WARN-only probe handler) never
// drops an event, and a failed write is not swallowed: it goes through the
// audit write-failure policy (handleWriteFailure), so a SeveritySecurity
// event that could not be written is returned as *ErrAuditWriteFailed and
// the caller fails the operation it audits.
type WriterLogger struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriterLogger returns a WriterLogger that writes to w.
func NewWriterLogger(w io.Writer) *WriterLogger {
	return &WriterLogger{w: w}
}

// writerRecord is the JSON shape of one line.
type writerRecord struct {
	Audit      bool           `json:"audit"`
	Timestamp  string         `json:"timestamp"`
	Operation  OperationType  `json:"operation"`
	Severity   string         `json:"severity"`
	Success    bool           `json:"success"`
	Backend    string         `json:"backend,omitempty"`
	KeyID      string         `json:"keyId,omitempty"`
	DeviceID   string         `json:"deviceId,omitempty"`
	DeviceName string         `json:"deviceName,omitempty"`
	Error      string         `json:"error,omitempty"`
	DurationMs int64          `json:"durationMs,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
}

// Log writes one entry as a JSON line. An encoding or write failure, or a
// short write, is handled by the audit write-failure policy.
func (l *WriterLogger) Log(e Entry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now()
	}
	severity := "security"
	if e.Operation.Severity() == SeverityInformational {
		severity = "informational"
	}
	line, err := json.Marshal(writerRecord{
		Audit:      true,
		Timestamp:  e.Timestamp.UTC().Format(time.RFC3339Nano),
		Operation:  e.Operation,
		Severity:   severity,
		Success:    e.Success,
		Backend:    e.Backend,
		KeyID:      e.KeyID,
		DeviceID:   e.DeviceID,
		DeviceName: e.DeviceName,
		Error:      e.Error,
		DurationMs: e.DurationMs,
		Details:    e.Details,
	})
	if err != nil {
		return handleWriteFailure(nil, e.Operation, err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w == nil {
		return handleWriteFailure(nil, e.Operation, io.ErrClosedPipe)
	}
	n, err := l.w.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	return handleWriteFailure(nil, e.Operation, err)
}

// LogKeyOperation logs a key-related operation.
func (l *WriterLogger) LogKeyOperation(op OperationType, backend, keyID string, success bool, err error, durationMs int64) error {
	return l.Log(Entry{Operation: op, Backend: backend, KeyID: keyID, Success: success, Error: errString(err), DurationMs: durationMs})
}

// LogCryptoOperation logs a cryptographic operation.
func (l *WriterLogger) LogCryptoOperation(op OperationType, backend, keyID, deviceID, deviceName string, success bool, err error, durationMs int64) error {
	return l.Log(Entry{Operation: op, Backend: backend, KeyID: keyID, DeviceID: deviceID, DeviceName: deviceName,
		Success: success, Error: errString(err), DurationMs: durationMs})
}

// LogConnectionEvent logs a connection-related event.
func (l *WriterLogger) LogConnectionEvent(op OperationType, deviceID, deviceName string, details map[string]any) error {
	return l.Log(Entry{Operation: op, DeviceID: deviceID, DeviceName: deviceName, Success: true, Details: details})
}

// LogServiceEvent logs a service lifecycle event.
func (l *WriterLogger) LogServiceEvent(op OperationType, details map[string]any) error {
	return l.Log(Entry{Operation: op, Success: true, Details: details})
}

// LogPINOperation logs a PIN operation.
func (l *WriterLogger) LogPINOperation(op OperationType, backend string, success bool, err error, details map[string]any) error {
	return l.Log(Entry{Operation: op, Backend: backend, Success: success, Error: errString(err), Details: details})
}

// LogTPMOperation logs a TPM operation.
func (l *WriterLogger) LogTPMOperation(op OperationType, success bool, err error, details map[string]any) error {
	return l.Log(Entry{Operation: op, Backend: "tpm2", Success: success, Error: errString(err), Details: details})
}

// LogPasswordStoreOperation logs a password store operation.
func (l *WriterLogger) LogPasswordStoreOperation(op OperationType, source string, success bool, err error, details map[string]any) error {
	return l.Log(Entry{Operation: op, Backend: source, Success: success, Error: errString(err), Details: details})
}

// LogUserPresenceEvent logs a user presence event.
func (l *WriterLogger) LogUserPresenceEvent(op OperationType, source string, success bool, details map[string]any) error {
	return l.Log(Entry{Operation: op, Backend: source, Success: success, Details: details})
}

// ConfirmingLogger is a Logger whose nil return confirms the entry was
// written: no handler, level or filter can drop it and still return nil.
// A caller that must not proceed unless an event is on record (the TCP
// transport enable, pairing.EnableTCPTransport) accepts only this. SlogLogger
// is not one: a handler that filters the event out still returns nil.
type ConfirmingLogger interface {
	Logger
	// ConfirmsWrites marks the implementation; it does nothing.
	ConfirmsWrites()
}

// ConfirmsWrites marks WriterLogger as a ConfirmingLogger: every return
// from Log is the result of the write itself.
func (l *WriterLogger) ConfirmsWrites() {}

// Compile-time checks.
var (
	_ Logger           = (*WriterLogger)(nil)
	_ ConfirmingLogger = (*WriterLogger)(nil)
)
