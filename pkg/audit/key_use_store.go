package audit

import (
	"context"
	"errors"
	"log/slog"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// keyUseStoreSink is the KeyUseAudit sink of an xkms service whose process
// has an audit store: key-use decisions are records of that store.
type keyUseStoreSink struct {
	store *QRDBStore
}

var _ xkms.QRDBNodeAuditLogger = keyUseStoreSink{}

// KeyUseSink returns the sink an in-process xkms service writes its key-use
// decisions to (KeyUseAudit) when they belong in this store.
//
// Before the store moves to its persistent sink, a decision stays in the
// start-up memory sink and MoveTo carries it over. While the store cannot be
// written, a decision stays in bounded memory (keyUseRingCapacity events, the
// oldest dropped first) and the key use goes ahead; the next decision, a
// Query or Close writes the held ones first. A write that failed after its
// record was stored is written again, so a record may appear twice.
//
// Closing the returned sink leaves the store open: the store belongs to the
// process, not to the key service.
func (s *QRDBStore) KeyUseSink() xkms.QRDBNodeAuditLogger {
	return keyUseStoreSink{store: s}
}

// Emit records ev in the store, or holds it in memory while the store cannot
// be written.
func (k keyUseStoreSink) Emit(_ context.Context, ev xkms.QRDBNodeAuditEvent) error {
	s := k.store
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	s.keyUseHeld = append(s.keyUseHeld, ev)
	if err := s.flushKeyUse(); err != nil {
		slog.Default().Error("audit: key-use event kept in memory: the audit store cannot be written",
			"held", len(s.keyUseHeld), "error", err)
		xkms.AuditWriteFailuresTotal.WithLabelValues(ev.Action).Inc()
		if over := len(s.keyUseHeld) - keyUseRingCapacity; over > 0 {
			s.keyUseHeld = append([]xkms.QRDBNodeAuditEvent(nil), s.keyUseHeld[over:]...)
		}
	}
	return nil
}

// Query reads the store's records. It fails while decisions are held in
// memory, so a partial read is never reported as complete.
func (k keyUseStoreSink) Query(ctx context.Context, f xkms.QRDBNodeAuditFilter) (*xkms.QRDBNodeAuditPage, error) {
	s := k.store
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	if err := s.flushKeyUse(); err != nil {
		return nil, err
	}
	return s.sink.Query(ctx, f)
}

// Close writes the held decisions and leaves the store open.
func (k keyUseStoreSink) Close() error {
	s := k.store
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	return s.flushKeyUse()
}

// flushKeyUse writes the held key-use decisions to the sink, oldest first,
// and keeps the ones it could not write. Callers hold mu and keyUseMu.
func (s *QRDBStore) flushKeyUse() error {
	for len(s.keyUseHeld) > 0 {
		if err := s.emit(s.keyUseHeld[0]); err != nil {
			return err
		}
		s.keyUseHeld = s.keyUseHeld[1:]
	}
	s.keyUseHeld = nil
	return nil
}

// closeSink writes the held key-use decisions and closes the sink.
func (s *QRDBStore) closeSink() error {
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	return errors.Join(s.flushKeyUse(), s.sink.Close())
}
