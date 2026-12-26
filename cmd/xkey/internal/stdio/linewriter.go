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
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// LineWriter passes the lines of a log to another writer and keeps each line
// apart from an incomplete one before it. When the other writer took only a part
// of a line, for example on a full disk, the next write ends that line first. The
// cut line stays in the log, alone.
//
// Other processes may have the same log file open, and may leave a cut line in it
// at any time. So LineWriter looks at the end of a file before each write, and
// holds an advisory lock on the file for the look and the write. The lock belongs
// to the open file: processes that share one, as a shell gives them a common
// standard error, are not kept apart.
type LineWriter struct {
	mu  sync.Mutex
	w   io.Writer
	cut bool // the last byte that w took does not end a line

	file *os.File // w, if it is a regular file
	size int64    // of file after the last write under the lock; -1 before it
}

// NewLineWriter returns a LineWriter that writes to w. Nothing else should write
// to w, and each call of Write should pass whole lines, as slog handlers do.
func NewLineWriter(w io.Writer) *LineWriter {
	return &LineWriter{w: w}
}

// ForFile returns a LineWriter for an open log file, or for a standard error. In a
// regular file a line that another writer has cut, before or after this call, is
// ended first.
func ForFile(f *os.File) *LineWriter {
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return NewLineWriter(f)
	}
	return &LineWriter{w: f, file: f, size: -1}
}

// Write writes p to the underlying writer, on a new line if the log ends inside of
// one. If another writer holds the lock of the file for longer than lockWait, Write
// writes nothing and returns an error: that writer may be about to add its line.
func (l *LineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return l.write(p, l.cut)
	}
	end := openAgain(l.file)
	if end != nil {
		defer func() { _ = end.Close() }()
	}
	if err := waitForLock(l.file, end); errors.Is(err, errLockHeld) {
		return 0, fmt.Errorf("log: write refused: %w", err)
	} else if err != nil {
		// The file cannot be locked, so its end may change at any time. A blank
		// line does no harm, but a record that continues a cut line cannot be read.
		return l.write(p, true)
	}
	defer unlock(l.file, end)
	n, err := l.write(p, l.endsInsideLine(end))
	if info, statErr := l.file.Stat(); statErr == nil {
		l.size = info.Size()
	}
	return n, err
}

// write writes p, after the end of a line if newLine is set, and notes whether the
// log now ends inside a line. Both go out in one write, so that no other writer
// gets between them. Callers hold l.mu.
func (l *LineWriter) write(p []byte, newLine bool) (int, error) {
	out := p
	if newLine {
		out = append([]byte{'\n'}, p...)
	}
	n, err := l.w.Write(out)
	if n > 0 {
		l.cut = out[n-1] != '\n'
	}
	if err == nil && n < len(out) {
		err = io.ErrShortWrite
	}
	return max(n-(len(out)-len(p)), 0), err
}

// endsInsideLine reports whether the last byte of the file does not end a line. end
// is the file opened for reading, or nil. If the byte cannot be read, the last
// write of l decides, provided that the file has not changed its size since;
// otherwise the answer is true. Callers hold l.mu and the lock of the file.
func (l *LineWriter) endsInsideLine(end *os.File) bool {
	info, err := l.file.Stat()
	if err != nil || info.Size() == 0 {
		return err != nil
	}
	if end != nil {
		last := make([]byte, 1)
		if _, err := end.ReadAt(last, info.Size()-1); err == nil {
			return last[0] != '\n'
		}
	}
	return l.cut || info.Size() != l.size
}

// openAgain opens f for reading through its name, because a log is open for writing
// only. It returns nil if that is not possible, or if the name belongs to another
// file by now, as after a rotation of the log.
func openAgain(f *os.File) *os.File {
	r, err := os.OpenFile(f.Name(), readFlags, 0)
	if err != nil {
		return nil
	}
	info, err := f.Stat()
	named, namedErr := r.Stat()
	if err != nil || namedErr != nil || !os.SameFile(info, named) {
		_ = r.Close()
		return nil
	}
	return r
}

const (
	lockWait  = time.Second          // for the lock of another writer
	lockRetry = 2 * time.Millisecond // between two attempts
)

// errLockHeld is returned by tryLock while another open file holds the lock.
var errLockHeld = errors.New("another writer holds the lock of the log")

// waitForLock takes the lock of the log f, which end has open for reading. It gives
// up with errLockHeld after lockWait. Any other error means that the file cannot be
// locked here.
func waitForLock(f, end *os.File) error {
	for deadline := time.Now().Add(lockWait); ; time.Sleep(lockRetry) {
		err := tryLock(f, end)
		if !errors.Is(err, errLockHeld) || time.Now().After(deadline) {
			return err
		}
	}
}
