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

// Package stdio holds what the xkey command needs to write its log and its
// messages safely to a log file, a standard output or a standard error.
package stdio

import (
	"fmt"
	"io"
	"os"
	"sync"
)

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

// ForFile returns a LineWriter for an open log file, or for a standard error. If
// it is a regular file that ends in the middle of a line, which a process before
// this one left there, the first line that is written starts on a new line.
func ForFile(f *os.File) *LineWriter {
	return &LineWriter{w: f, cut: endsInsideLine(f)}
}

// endsInsideLine reports whether f is a regular file whose last byte does not end
// a line. The log is open for writing only, so the byte is read through the name
// of the file. If that is not possible, the answer is true: a blank line in the
// log does no harm, but a record that continues a cut line cannot be read.
func endsInsideLine(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	// The name may be gone, or belong to another file by now.
	if named, err := os.Stat(f.Name()); err != nil || !os.SameFile(info, named) {
		return true
	}
	r, err := os.Open(f.Name())
	if err != nil {
		return true
	}
	defer func() { _ = r.Close() }()
	last := make([]byte, 1)
	if _, err := r.ReadAt(last, info.Size()-1); err != nil {
		return true
	}
	return last[0] != '\n'
}

// Write writes p to the underlying writer, after the end of a cut line if there
// is one.
func (l *LineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cut {
		if _, err := l.write([]byte{'\n'}); err != nil {
			return 0, fmt.Errorf("log: write refused until the cut line is ended: %w", err)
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
