package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	// BarrierPrefix is where the audit records live in the barrier backend of
	// a data directory.
	BarrierPrefix = "audit/"

	// WriterLockFile, in the data directory, is the exclusive writer lock of
	// the records under BarrierPrefix.
	WriterLockFile = "audit.lock"

	// keyUseOutcomeAllow is the outcome of an allowed key use.
	keyUseOutcomeAllow = "allow"

	// writerLockWait bounds the wait for another process's writer lock. A
	// SharedKeyUseSink holds the lock for one record only, so a process that
	// opens the store meanwhile gets it well within this time.
	writerLockWait = time.Second

	// writerLockPoll is the time between two tries for the writer lock.
	writerLockPoll = 10 * time.Millisecond
)

// ErrKeyUseLogOnly is returned by Query on a SharedKeyUseSink that has no
// barrier: its events are in the log.
var ErrKeyUseLogOnly = errors.New("audit: key-use events of this process are in its log only")

// OpenDataDirSink opens the audit records of the data directory dir, whose
// barrier backend is barrier, as their only writer. It waits up to a second
// for a process that is just writing one record, and then fails with
// ErrAuditWriterLocked.
func OpenDataDirSink(ctx context.Context, barrier xkms.StorageBackend, dir string, ringCapacity int) (*BarrierSink, error) {
	return openDataDirSink(ctx, barrier, dir, ringCapacity, writerLockWait)
}

func openDataDirSink(ctx context.Context, barrier xkms.StorageBackend, dir string, ringCapacity int, wait time.Duration) (*BarrierSink, error) {
	records, err := xkms.NewStoragePrefixBackend(barrier, BarrierPrefix)
	if err != nil {
		return nil, fmt.Errorf("audit: scope the barrier backend: %w", err)
	}
	lock := WithWriterLock(filepath.Join(dir, WriterLockFile))
	deadline := time.Now().Add(wait)
	for {
		sink, err := OpenBarrierSink(ctx, records, ringCapacity, lock)
		if !errors.Is(err, ErrAuditWriterLocked) || !time.Now().Before(deadline) {
			return sink, err
		}
		time.Sleep(writerLockPoll)
	}
}

// SharedKeyUseSink is the key-use audit sink of a command: it writes each
// event to the audit records of the data directory, where the desktop app
// keeps its own, before Emit returns.
//
// The records are a hash chain with one writer at a time. The desktop app
// holds the writer lock while it runs, so a command that held it too would
// keep the app from starting. This sink therefore takes the lock for one event
// only, and verifies the chain each time it does. When the lock is not free,
// or the records cannot be written, the event goes to the structured log
// instead. Without a barrier every event goes to the log.
type SharedKeyUseSink struct {
	barrier xkms.StorageBackend
	dir     string
	logger  *slog.Logger

	mu     sync.Mutex
	locked bool // the last try found the lock taken: do not wait again
}

var _ xkms.QRDBNodeAuditLogger = (*SharedKeyUseSink)(nil)

// NewSharedKeyUseSink returns a sink for the audit records of the data
// directory dir, whose open barrier backend is barrier. A nil barrier makes it
// write to logger only; a nil logger is slog.Default(). The caller keeps
// barrier open for as long as it uses keys, and closes it.
func NewSharedKeyUseSink(barrier xkms.StorageBackend, dir string, logger *slog.Logger) *SharedKeyUseSink {
	if logger == nil {
		logger = slog.Default()
	}
	return &SharedKeyUseSink{barrier: barrier, dir: dir, logger: logger}
}

// Emit records ev in the audit store or, when that fails, in the log. It fails
// only when the log refuses the record too.
func (s *SharedKeyUseSink) Emit(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.barrier != nil {
		// The use is recorded also when the command was interrupted.
		err := s.store(context.WithoutCancel(ctx), ev)
		if err == nil {
			return nil
		}
		s.logger.Warn("audit: key-use event goes to the log: the audit store cannot be written", "error", err)
	}
	return NewSlogLogger(s.logger).Log(keyUseEntry(ev))
}

// store appends ev to the audit records. Callers hold mu.
func (s *SharedKeyUseSink) store(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	wait := writerLockWait
	if s.locked {
		wait = 0
	}
	sink, err := openDataDirSink(ctx, s.barrier, s.dir, 1, wait)
	s.locked = errors.Is(err, ErrAuditWriterLocked)
	if err != nil {
		return err
	}
	if err := sink.Emit(ctx, ev); err != nil {
		return errors.Join(err, sink.Close())
	}
	if err := sink.Close(); err != nil {
		// The record is stored; only the release of the sink failed.
		s.logger.Warn("audit: close the audit store", "error", err)
	}
	return nil
}

// Query reads the audit records of the data directory.
func (s *SharedKeyUseSink) Query(ctx context.Context, f xkms.QRDBNodeAuditFilter) (*xkms.QRDBNodeAuditPage, error) {
	if s.barrier == nil {
		return nil, ErrKeyUseLogOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sink, err := OpenDataDirSink(ctx, s.barrier, s.dir, keyUseRingCapacity)
	if err != nil {
		return nil, err
	}
	page, err := sink.Query(ctx, f)
	return page, errors.Join(err, sink.Close())
}

// Close has nothing to release: Emit leaves nothing open and nothing unwritten.
func (s *SharedKeyUseSink) Close() error { return nil }

// keyUseEntry is ev as a record of the structured log. Its attributes are
// identifiers: a key-use event carries no PIN, password or key material.
func keyUseEntry(ev xkms.QRDBNodeAuditEvent) Entry {
	e := Entry{
		Timestamp: ev.Timestamp,
		Operation: OperationType(ev.Action),
		Success:   ev.Outcome == keyUseOutcomeAllow,
		Details:   map[string]any{"actor": ev.Actor, "outcome": ev.Outcome},
	}
	for name, value := range ev.Attributes {
		switch name {
		case "backend":
			e.Backend = fmt.Sprint(value)
		case "key_id":
			e.KeyID = fmt.Sprint(value)
		case "operation":
			// "operation" is the name of the record itself in the log.
			e.Details["key_operation"] = value
		default:
			e.Details[name] = value
		}
	}
	return e
}
