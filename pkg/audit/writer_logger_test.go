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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type writerLoggerFailingWriter struct{ err error }

func (w writerLoggerFailingWriter) Write([]byte) (int, error) { return 0, w.err }

type writerLoggerShortWriter struct{}

func (writerLoggerShortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func decodeWriterLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal(line, &rec))
		out = append(out, rec)
	}
	return out
}

// Review finding: the TCP enable event is written whatever the diagnostic
// log level -- a WARN-only process logger must not drop it.
func TestWriterLogger_WritesRegardlessOfLogLevel(t *testing.T) {
	// The process logger is WARN-only, as cmd/e2eprobe's and the relay's at
	// --log-level warn are; the SlogLogger drops the INFO audit record.
	var slogBuf bytes.Buffer
	warnOnly := slog.New(slog.NewTextHandler(&slogBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	require.NoError(t, NewSlogLogger(warnOnly).LogServiceEvent(OpPhoneTCPTransportEnabled, nil))
	require.Empty(t, slogBuf.String(), "precondition: the slog path drops it")

	var buf bytes.Buffer
	require.NoError(t, NewWriterLogger(&buf).LogServiceEvent(OpPhoneTCPTransportEnabled,
		map[string]any{"source": "flag --enable-tcp"}))

	recs := decodeWriterLines(t, &buf)
	require.Len(t, recs, 1)
	assert.Equal(t, true, recs[0]["audit"])
	assert.Equal(t, string(OpPhoneTCPTransportEnabled), recs[0]["operation"])
	assert.Equal(t, "security", recs[0]["severity"])
	assert.Equal(t, true, recs[0]["success"])
	assert.NotEmpty(t, recs[0]["timestamp"])
	details, ok := recs[0]["details"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "flag --enable-tcp", details["source"])
}

// Review finding: a failed write of a security event is returned, not
// swallowed.
func TestWriterLogger_SecurityWriteFailureIsReturned(t *testing.T) {
	cause := errors.New("disk full")
	err := NewWriterLogger(writerLoggerFailingWriter{err: cause}).LogServiceEvent(OpPhoneTCPTransportEnabled, nil)
	var failed *ErrAuditWriteFailed
	require.True(t, errors.As(err, &failed))
	assert.Equal(t, OpPhoneTCPTransportEnabled, failed.Operation)
	assert.ErrorIs(t, err, cause)

	err = NewWriterLogger(writerLoggerShortWriter{}).LogServiceEvent(OpPhoneTCPTransportEnabled, nil)
	require.True(t, errors.As(err, &failed))
	assert.ErrorIs(t, err, io.ErrShortWrite)

	err = NewWriterLogger(nil).LogServiceEvent(OpPhoneTCPTransportEnabled, nil)
	require.True(t, errors.As(err, &failed), "a nil writer cannot record a security event")
}

func TestWriterLogger_AllMethodsWriteOneLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewWriterLogger(&buf)
	cause := errors.New("boom")

	require.NoError(t, l.LogKeyOperation(OpPhoneTCPTransportEnabled, "be", "k", false, cause, 3))
	require.NoError(t, l.LogCryptoOperation(OpPhoneTCPTransportEnabled, "be", "k", "d", "n", true, nil, 1))
	require.NoError(t, l.LogConnectionEvent(OpPhoneTCPTransportEnabled, "d", "n", map[string]any{"a": 1}))
	require.NoError(t, l.LogServiceEvent(OpPhoneTCPTransportEnabled, nil))
	require.NoError(t, l.LogPINOperation(OpPhoneTCPTransportEnabled, "be", true, nil, nil))
	require.NoError(t, l.LogTPMOperation(OpPhoneTCPTransportEnabled, true, nil, nil))
	require.NoError(t, l.LogPasswordStoreOperation(OpPhoneTCPTransportEnabled, "src", true, nil, nil))
	require.NoError(t, l.LogUserPresenceEvent(OpPhoneTCPTransportEnabled, "src", true, nil))

	recs := decodeWriterLines(t, &buf)
	require.Len(t, recs, 8)
	assert.Equal(t, "boom", recs[0]["error"])
	assert.Equal(t, "k", recs[0]["keyId"])
	assert.Equal(t, "d", recs[1]["deviceId"])
	assert.Equal(t, "tpm2", recs[5]["backend"])
}
