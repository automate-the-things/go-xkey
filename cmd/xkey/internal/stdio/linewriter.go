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
