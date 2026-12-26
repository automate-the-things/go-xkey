package audit

import (
	"context"
	"errors"
	"log/slog"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// keyUseRingCapacity bounds the key-use events a store holds while it cannot be
// written; the oldest is dropped when there are more.
const keyUseRingCapacity = 1024

// keyUseDroppedLabel is the action label under which AuditWriteFailuresTotal
// counts the key-use decisions that were dropped. A failed write that keeps its
// decision is counted under the decision's own action.
const keyUseDroppedLabel = "key_use_dropped"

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
// oldest dropped first, each one logged and counted) and the key use goes ahead; the next decision, a
// Query, MoveTo or Close writes the held ones first. A BarrierSink that stored
// the record of a failed write does not store it again.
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
			for _, dropped := range s.keyUseHeld[:over] {
				s.countDroppedKeyUse(dropped)
			}
			s.keyUseHeld = append([]xkms.QRDBNodeAuditEvent(nil), s.keyUseHeld[over:]...)
			s.keyUseTried = false
		}
	}
	return nil
}

// countDroppedKeyUse logs and counts the loss of a held decision: ev will never
// be a record of the store. The log line names it, so it is not lost without a
// trace. Callers hold keyUseMu.
func (s *QRDBStore) countDroppedKeyUse(ev xkms.QRDBNodeAuditEvent) {
	s.keyUseDropped++
	xkms.AuditWriteFailuresTotal.WithLabelValues(keyUseDroppedLabel).Inc()
	slog.Default().Error("audit: key-use event dropped: too many are waiting for the audit store",
		"dropped_total", s.keyUseDropped, "time", ev.Timestamp, "actor", ev.Actor,
		"action", ev.Action, "outcome", ev.Outcome, "attributes", ev.Attributes)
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
		if err := s.emitKeyUse(s.keyUseHeld[0], s.keyUseTried); err != nil {
			s.keyUseTried = true
			return err
		}
		s.keyUseHeld, s.keyUseTried = s.keyUseHeld[1:], false
	}
	s.keyUseHeld = nil
	return nil
}

// emitKeyUse is emit for a key-use decision, which has its own share of the
// pending copies. With again set, an earlier write of ev failed.
func (s *QRDBStore) emitKeyUse(ev xkms.QRDBNodeAuditEvent, again bool) error {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	if s.tracking && s.pendingKeyUse >= s.pendingLimit {
		return ErrAuditPendingFull
	}
	write := s.sink.Emit
	if b, ok := s.sink.(*BarrierSink); ok && again {
		write = b.emitAgain
	}
	if err := write(context.Background(), ev); err != nil {
		return err
	}
	if s.tracking {
		s.pending = append(s.pending, ev)
		s.pendingKeyUse++
	}
	return nil
}

// closeSink writes the held key-use decisions and refusals and closes the sink.
func (s *QRDBStore) closeSink() error {
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	err := s.flushKeyUse()
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	return errors.Join(err, s.writeRefusals(), s.sink.Close())
}
