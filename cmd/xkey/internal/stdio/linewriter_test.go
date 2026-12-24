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

package stdio

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// faultyWriter takes the first bytes of each write, up to take, and returns err,
// as a full disk does. While err is nil it works.
type faultyWriter struct {
	bytes.Buffer
	take int
	err  error
}

func (w *faultyWriter) Write(p []byte) (int, error) {
	if w.err == nil {
		return w.Buffer.Write(p)
	}
	n, _ := w.Buffer.Write(p[:min(w.take, len(p))])
	return n, w.err
}

// TestLineWriter_KeepsLinesApart: after a write that stopped in the middle, every
// write fails until the cut line could be ended, and the next line stands alone.
func TestLineWriter_KeepsLinesApart(t *testing.T) {
	errDisk := errors.New("disk full")
	w := &faultyWriter{take: 3, err: errDisk}
	lines := NewLineWriter(w)
	if n, err := lines.Write([]byte("first\n")); n != 3 || !errors.Is(err, errDisk) {
		t.Fatalf("Write() = %d, %v; want 3 and the write error", n, err)
	}
	w.take = 0
	if n, err := lines.Write([]byte("second\n")); n != 0 || !errors.Is(err, errDisk) {
		t.Fatalf("Write() = %d, %v; want 0 and the write error", n, err)
	}
	w.err = nil
	for _, line := range []string{"third\n", "fourth\n"} {
		if n, err := lines.Write([]byte(line)); n != len(line) || err != nil {
			t.Fatalf("Write() = %d, %v", n, err)
		}
	}
	if got, want := w.String(), "fir\nthird\nfourth\n"; got != want {
		t.Errorf("the log holds %q, want %q", got, want)
	}
}

// shortWriter takes one byte of each write and returns no error, against the
// contract of io.Writer.
type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 1, nil }

func TestLineWriter_ShortWriteIsAnError(t *testing.T) {
	if _, err := NewLineWriter(shortWriter{}).Write([]byte("line\n")); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("error = %v, want io.ErrShortWrite", err)
	}
}

// TestLineWriter_RefusalSurvivesACutConfirmation: the write of a confirmation
// stops in the middle, and the write of its refusal fails too. The audit log then
// holds the cut line alone, and the refusal before the next record.
func TestLineWriter_RefusalSurvivesACutConfirmation(t *testing.T) {
	errDisk := errors.New("disk full")
	w := &faultyWriter{}
	auditLog := audit.NewSlogLogger(slog.New(slog.NewJSONHandler(NewLineWriter(w), nil)))
	touch := func(op audit.OperationType, id string) error {
		return auditLog.LogUserPresenceEvent(op, "fido2", op != audit.OpUserPresenceCancelled,
			map[string]any{audit.DetailRequestID: id})
	}
	require.NoError(t, touch(audit.OpUserPresenceRequested, "a"))
	w.err, w.take = errDisk, 20
	require.ErrorIs(t, touch(audit.OpUserPresenceConfirmed, "a"), errDisk)
	w.take = 0
	require.ErrorIs(t, touch(audit.OpUserPresenceCancelled, "a"), errDisk)
	require.ErrorIs(t, touch(audit.OpUserPresenceCancelled, "a"), errDisk)
	var writeFailed *audit.ErrAuditWriteFailed
	err := touch(audit.OpUserPresenceRequested, "b")
	require.ErrorAs(t, err, &writeFailed)
	require.ErrorIs(t, err, errDisk)

	w.err = nil
	require.NoError(t, touch(audit.OpUserPresenceRequested, "c"))
	var got []string
	for line := range strings.Lines(w.String()) {
		var record struct {
			Operation string `json:"operation"`
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal([]byte(line), &record) != nil {
			got = append(got, "cut")
			continue
		}
		got = append(got, record.Operation+" "+record.RequestID)
	}
	require.Equal(t, []string{
		"user_presence_requested a", "cut", "user_presence_cancelled a", "user_presence_requested c"}, got, w.String())
}
