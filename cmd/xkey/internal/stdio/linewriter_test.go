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
	"os"
	"path/filepath"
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

// openLog opens a log file as the command does.
func openLog(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestForFile_StartsAtALineBoundary reopens a log and writes two lines.
func TestForFile_StartsAtALineBoundary(t *testing.T) {
	for _, tt := range []struct {
		name, before, want string
	}{
		{name: "half an object", before: "{\"a\":1}\n{\"b\":", want: "{\"a\":1}\n{\"b\":\nfirst\nsecond\n"},
		{name: "empty", before: "", want: "first\nsecond\n"},
		{name: "ends in a newline", before: "{\"a\":1}\n", want: "{\"a\":1}\nfirst\nsecond\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkey.log")
			require.NoError(t, os.WriteFile(path, []byte(tt.before), 0600))
			lines := ForFile(openLog(t, path))
			for _, line := range []string{"first\n", "second\n"} {
				n, err := lines.Write([]byte(line))
				require.NoError(t, err)
				require.Equal(t, len(line), n)
			}
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
		})
	}
}

// TestForFile_UnknownEnd: the end of the log cannot be read, because its name is
// gone, belongs to another file, or may not be read. The line still starts at a
// line boundary.
func TestForFile_UnknownEnd(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(path string) error
	}{
		{name: "removed", change: os.Remove},
		{name: "replaced", change: func(path string) error {
			if err := os.Rename(path, path+".1"); err != nil {
				return err
			}
			return os.WriteFile(path, []byte("other\n"), 0600)
		}},
		{name: "not readable", change: func(path string) error { return os.Chmod(path, 0200) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xkey.log")
			require.NoError(t, os.WriteFile(path, []byte("half"), 0600))
			f := openLog(t, path)
			require.NoError(t, tt.change(path))
			require.True(t, endsInsideLine(f))
		})
	}
}

// TestForFile_NotARegularFile: a pipe has no end to look at and gets the line
// alone. A closed file reports its error from Write.
func TestForFile_NotARegularFile(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close() }()
	lines := ForFile(w)
	_, err = lines.Write([]byte("line\n"))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Equal(t, "line\n", string(got))

	_, err = ForFile(w).Write([]byte("line\n"))
	require.ErrorIs(t, err, os.ErrClosed)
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
