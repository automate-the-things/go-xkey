// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// qrdbActor is the actor xkey's own audit events carry: the desktop records
// the operations of its local user, not of a remote identity.
const qrdbActor = "xkey"

// Attribute keys that carry the xkey Entry fields the go-qrdb record has no
// column for.
const (
	attrBackend    = "backend"
	attrKeyID      = "key_id"
	attrDeviceID   = "device_id"
	attrDeviceName = "device_name"
	attrError      = "error"
	attrDurationMs = "duration_ms"
	attrDetails    = "details"
)

// qrdbQueryPageSize is the page size QRDBStore asks the sink for (the go-qrdb
// maximum).
const qrdbQueryPageSize = 1000

// ErrNilQRDBSink is returned by NewQRDBStore without a go-qrdb sink.
var ErrNilQRDBSink = errors.New("audit: go-qrdb audit sink is nil")

// ErrAuditTimestampOverflow is returned when more audit events share one
// timestamp than one go-qrdb page holds, so they cannot all be read.
var ErrAuditTimestampOverflow = errors.New("audit: more events share one timestamp than a go-qrdb page holds")

// ErrAuditPendingFull is returned when a write would exceed the events a
// store holds for replay before they reach a persistent sink.
var ErrAuditPendingFull = errors.New("audit: too many events wait to reach persistent storage")

// maxPendingReplay bounds the events a store keeps for replay while its sink
// is not persistent (the startup ring).
const maxPendingReplay = 100_000

// QRDBStore is the xkey audit Store over go-qrdb's audit store: every entry
// is written to a go-qrdb node audit sink through go-xkms sdk/go, and Query
// reads it back from that sink. xkey keeps no audit storage of its own.
type QRDBStore struct {
	mu   sync.RWMutex
	sink xkms.QRDBNodeAuditLogger

	// clockMu orders clock-stamped writes; lastClock is the last timestamp
	// Log assigned from the clock.
	clockMu   sync.Mutex
	lastClock time.Time

	// emitMu orders emits and guards pending. While the sink is not
	// persistent (the startup ring, which evicts), pending holds every
	// accepted event until MoveTo replays it into a persistent sink;
	// tracking ends at that move or at KeepInMemory.
	emitMu       sync.Mutex
	tracking     bool
	pending      []xkms.QRDBNodeAuditEvent
	pendingLimit int
	// refusals holds the refusals of touches that the limit kept out of
	// pending, at most one for each request in it; see keepRefusal.
	refusals []xkms.QRDBNodeAuditEvent
	// pendingKeyUse counts the key-use decisions in pending. They have a
	// limit of their own (also pendingLimit), so they never use up the room
	// of the other events.
	pendingKeyUse int

	// keyUseMu guards keyUseHeld, the key-use decisions KeyUseSink could not
	// write to the sink yet, and keyUseTried, which says that a write of the
	// first of them failed.
	keyUseMu    sync.Mutex
	keyUseHeld  []xkms.QRDBNodeAuditEvent
	keyUseTried bool
	// keyUseDropped counts the held decisions dropped because too many waited.
	keyUseDropped uint64
}

var _ Store = (*QRDBStore)(nil)

// NewQRDBStore returns a Store that writes to and queries sink. The sink
// keeps what it accepts (a file or barrier sink), so the store keeps no
// replay copy; a start-up ring uses NewQRDBStartupStore.
func NewQRDBStore(sink xkms.QRDBNodeAuditLogger) (*QRDBStore, error) {
	if sink == nil {
		return nil, ErrNilQRDBSink
	}
	return &QRDBStore{sink: sink, pendingLimit: maxPendingReplay}, nil
}

// NewQRDBStartupStore returns a Store on a go-qrdb ring buffer of capacity
// events that keeps every accepted event for replay: the ring evicts, so
// MoveTo needs the copy to carry the whole start-up history into the
// persistent sink. Tracking ends at MoveTo or KeepInMemory.
func NewQRDBStartupStore(capacity int) (*QRDBStore, error) {
	return newTrackingStore(xkms.NewQRDBAuditRingBuffer(capacity))
}

// newTrackingStore returns a Store on sink that keeps every accepted event
// for replay until MoveTo or KeepInMemory.
func newTrackingStore(sink xkms.QRDBNodeAuditLogger) (*QRDBStore, error) {
	store, err := NewQRDBStore(sink)
	if err != nil {
		return nil, err
	}
	store.tracking = true
	return store, nil
}

// KeepInMemory ends replay tracking: the current sink is the store's final
// home (no barrier to persist through), so its own retention applies.
func (s *QRDBStore) KeepInMemory() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	if err := s.writeRefusals(); err != nil {
		slog.Error("audit: the refusal of a touch is lost", "error", err)
	}
	s.endTracking()
}

// writeRefusals writes the kept refusals to the sink and returns the errors of
// those it did not take. Callers hold emitMu.
func (s *QRDBStore) writeRefusals() error {
	var errs []error
	for _, ev := range s.refusals {
		errs = append(errs, s.sink.Emit(context.Background(), ev))
	}
	s.refusals = nil
	return errors.Join(errs...)
}

// endTracking drops the replay copies. Callers hold emitMu.
func (s *QRDBStore) endTracking() {
	s.tracking = false
	s.pending, s.refusals, s.pendingKeyUse = nil, nil, 0
}

// emit writes ev to the sink and, while tracking, keeps it for replay. It
// refuses a write that would exceed the pending bound instead of letting the
// sink evict an event that never reached persistent storage. A refusal of a
// touch that it turns away is kept for the replay, and still returns the error.
func (s *QRDBStore) emit(ev xkms.QRDBNodeAuditEvent) error {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	if s.tracking && len(s.pending)-s.pendingKeyUse >= s.pendingLimit {
		s.keepRefusal(ev)
		return ErrAuditPendingFull
	}
	if err := s.sink.Emit(context.Background(), ev); err != nil {
		return err
	}
	if s.tracking {
		s.pending = append(s.pending, ev)
	}
	return nil
}

// keepRefusal keeps ev outside the pending bound if it is the refusal of a touch
// whose request is pending: replayed alone, that request would look unanswered.
// One refusal for each such request is kept, so pendingLimit bounds them too. An
// event that does not encode is not kept, because no persistent sink takes it.
// Like pending, the refusals live in memory only and are lost if the process ends
// before the move. Callers hold emitMu.
func (s *QRDBStore) keepRefusal(ev xkms.QRDBNodeAuditEvent) {
	id := eventRequestID(ev)
	if ev.Action != string(OpUserPresenceCancelled) || id == "" || eventFingerprint(ev) == "" {
		return
	}
	requested := func(p xkms.QRDBNodeAuditEvent) bool { return eventRequestID(p) == id }
	refused := func(r xkms.QRDBNodeAuditEvent) bool { return sameRefusalEvent(r, ev) }
	if slices.ContainsFunc(s.pending, requested) && !slices.ContainsFunc(s.pending, refused) && !slices.ContainsFunc(s.refusals, refused) {
		s.refusals = append(s.refusals, ev)
	}
}

// eachUnpersisted visits the events MoveTo replays: every event in the
// current sink plus the pending events it evicted, then the refusals that the
// pending bound turned away, which are the newest. The caller holds mu.
func (s *QRDBStore) eachUnpersisted(ctx context.Context, fn func(xkms.QRDBNodeAuditEvent) (bool, error)) error {
	if len(s.pending) > 0 {
		// The pending events the sink no longer holds (evicted, so the
		// oldest) come first; the sink's own events follow.
		inSink := map[string]int{}
		err := walkSink(ctx, s.sink, xkms.QRDBNodeAuditFilter{}, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
			inSink[eventFingerprint(ev)]++
			return true, nil
		})
		if err != nil {
			return err
		}
		for _, ev := range s.pending {
			if fp := eventFingerprint(ev); inSink[fp] > 0 {
				inSink[fp]--
				continue
			}
			if more, err := fn(ev); err != nil || !more {
				return err
			}
		}
	}
	if err := walkSink(ctx, s.sink, xkms.QRDBNodeAuditFilter{}, fn); err != nil {
		return err
	}
	for _, ev := range s.refusals {
		if more, err := fn(ev); err != nil || !more {
			return err
		}
	}
	return nil
}

// MoveTo replays every event of the current sink into next, closes the
// current sink and writes to next from then on. The desktop starts on a
// go-qrdb ring buffer and moves to the go-qrdb file sink in its data
// directory once that directory is open. On a replay error the store keeps
// its current sink. A successful move ends replay tracking.
func (s *QRDBStore) MoveTo(next xkms.QRDBNodeAuditLogger) error {
	if next == nil {
		return ErrNilQRDBSink
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := context.Background()
	held, err := replayedEvents(ctx, s.eachUnpersisted, next)
	if err != nil {
		return err
	}
	err = s.eachUnpersisted(ctx, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		if fp := eventFingerprint(ev); fp != "" && held[fp] > 0 {
			held[fp]--
			return true, nil
		}
		if err := next.Emit(ctx, ev); err != nil {
			return false, fmt.Errorf("audit: replay into go-qrdb sink: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	// Every pending event now sits in next, the store's persistent home.
	s.emitMu.Lock()
	s.endTracking()
	s.emitMu.Unlock()
	old := s.sink
	s.sink = next
	// The limit that held back a key-use decision is gone.
	s.keyUseMu.Lock()
	defer s.keyUseMu.Unlock()
	if err := s.flushKeyUse(); err != nil {
		slog.Error("audit: key-use events stay in memory", "held", len(s.keyUseHeld), "error", err)
	}
	return old.Close()
}

// replayedEvents counts the fingerprints next already holds inside the time
// window of the events each visits, so a retried replay skips what persisted.
func replayedEvents(ctx context.Context, each func(context.Context, func(xkms.QRDBNodeAuditEvent) (bool, error)) error, next xkms.QRDBNodeAuditLogger) (map[string]int, error) {
	var from, to time.Time
	err := each(ctx, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		if from.IsZero() || ev.Timestamp.Before(from) {
			from = ev.Timestamp
		}
		if ev.Timestamp.After(to) {
			to = ev.Timestamp
		}
		return true, nil
	})
	held := map[string]int{}
	if err != nil || from.IsZero() {
		return held, err
	}
	if bs, durable := next.(*BarrierSink); durable {
		// The sink's Query reads only its bounded ring; an earlier partial
		// replay may have persisted events the ring has since evicted, so
		// read the whole persisted chain.
		err = bs.eachPersisted(ctx, func(ev xkms.QRDBNodeAuditEvent) {
			if !ev.Timestamp.Before(from) && !ev.Timestamp.After(to) {
				held[eventFingerprint(ev)]++
			}
		})
		return held, err
	}
	err = walkSink(ctx, next, xkms.QRDBNodeAuditFilter{From: from, To: to.Add(time.Nanosecond)}, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		held[eventFingerprint(ev)]++
		return true, nil
	})
	return held, err
}

// eventFingerprint identifies an event by its content, ignoring the chain link.
func eventFingerprint(ev xkms.QRDBNodeAuditEvent) string {
	ev.PrevHash = ""
	ev.Timestamp = ev.Timestamp.UTC()
	raw, err := json.Marshal(ev)
	if err != nil {
		return ""
	}
	return string(raw)
}

// walkSink visits every event of sink that matches base, in timestamp
// order, until fn returns false or an error. It pages by timestamp window,
// never by go-qrdb's cursor: in go-qrdb v0.51.0-alpha the cursor is the last
// event's timestamp and resumes after the first event carrying it, so a run of
// equal timestamps across a page boundary repeats forever. Each round takes
// the events before the page's last timestamp, then every event at exactly
// that timestamp in one bounded query, and moves From past it, so From
// strictly advances and the walk ends. More events at one timestamp than a
// page holds cannot be read in full and fail with ErrAuditTimestampOverflow.
func walkSink(ctx context.Context, sink xkms.QRDBNodeAuditLogger, base xkms.QRDBNodeAuditFilter, fn func(xkms.QRDBNodeAuditEvent) (bool, error)) error {
	qf := base
	qf.Cursor = ""
	qf.Limit = qrdbQueryPageSize
	visit := func(events []xkms.QRDBNodeAuditEvent) (bool, error) {
		for i := range events {
			if cont, err := fn(events[i]); err != nil || !cont {
				return false, err
			}
		}
		return true, nil
	}
	for {
		page, err := sink.Query(ctx, qf)
		if err != nil {
			return fmt.Errorf("audit: read go-qrdb sink: %w", err)
		}
		if page == nil || len(page.Events) == 0 {
			return nil
		}
		if page.Next == "" {
			_, err := visit(page.Events)
			return err
		}
		last := page.Events[len(page.Events)-1].Timestamp
		before := 0
		for before < len(page.Events) && page.Events[before].Timestamp.Before(last) {
			before++
		}
		if cont, err := visit(page.Events[:before]); err != nil || !cont {
			return err
		}
		tie := qf
		tie.From = last
		tie.To = last.Add(time.Nanosecond)
		tp, err := sink.Query(ctx, tie)
		if err != nil {
			return fmt.Errorf("audit: read go-qrdb sink: %w", err)
		}
		if tp != nil {
			if tp.Next != "" {
				return fmt.Errorf("%w: %s", ErrAuditTimestampOverflow, last.UTC().Format(time.RFC3339Nano))
			}
			if cont, err := visit(tp.Events); err != nil || !cont {
				return err
			}
		}
		qf.From = last.Add(time.Nanosecond)
	}
}

// SealedAtRest reports whether the store writes to a BarrierSink, so its
// records are persisted under the barrier key.
func (s *QRDBStore) SealedAtRest() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.sink.(*BarrierSink)
	return ok
}

// VerifyChain verifies the hash chain of the persisted records, or returns
// ErrChainUnsupported while the sink keeps none.
func (s *QRDBStore) VerifyChain(ctx context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.sink.(interface{ VerifyChain(context.Context) error })
	if !ok {
		return ErrChainUnsupported
	}
	return v.VerifyChain(ctx)
}

// Close writes the key-use decisions and the refusals of touches still held,
// and closes the go-qrdb sink. It returns the error of what it could not write.
func (s *QRDBStore) Close() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closeSink()
}

// Log writes entry to the go-qrdb sink under the go-xkms write-failure
// policy: a security event the sink did not record is returned as
// *ErrAuditWriteFailed so the caller fails the operation it audits; an
// informational one is logged and dropped.
func (s *QRDBStore) Log(entry Entry) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stamped := entry.Timestamp.IsZero()
	if stamped {
		// Clock-assigned timestamps are made unique: the go-qrdb sink pages
		// by timestamp (walkSink), and a coarse clock would otherwise stamp a
		// burst of events with one value.
		s.clockMu.Lock()
		now := time.Now().UTC()
		if !now.After(s.lastClock) {
			now = s.lastClock.Add(time.Nanosecond)
		}
		s.lastClock = now
		entry.Timestamp = now
		writeErr := s.emit(entryToQRDBEvent(entry))
		s.clockMu.Unlock()
		return handleWriteFailure(slog.Default(), entry.Operation, writeErr)
	}
	writeErr := s.emit(entryToQRDBEvent(entry))
	return handleWriteFailure(slog.Default(), entry.Operation, writeErr)
}

// LogKeyOperation logs a key lifecycle operation.
func (s *QRDBStore) LogKeyOperation(op OperationType, backend, keyID string, success bool, err error, durationMs int64) error {
	return s.Log(Entry{Operation: op, Backend: backend, KeyID: keyID, Success: success, Error: errString(err), DurationMs: durationMs})
}

// LogCryptoOperation logs a cryptographic operation.
func (s *QRDBStore) LogCryptoOperation(op OperationType, backend, keyID, deviceID, deviceName string, success bool, err error, durationMs int64) error {
	return s.Log(Entry{Operation: op, Backend: backend, KeyID: keyID, DeviceID: deviceID, DeviceName: deviceName, Success: success, Error: errString(err), DurationMs: durationMs})
}

// LogConnectionEvent logs a connection event.
func (s *QRDBStore) LogConnectionEvent(op OperationType, deviceID, deviceName string, details map[string]any) error {
	return s.Log(Entry{Operation: op, DeviceID: deviceID, DeviceName: deviceName, Success: true, Details: details})
}

// LogServiceEvent logs a service lifecycle event.
func (s *QRDBStore) LogServiceEvent(op OperationType, details map[string]any) error {
	return s.Log(Entry{Operation: op, Success: true, Details: details})
}

// LogPINOperation logs a PIN operation.
func (s *QRDBStore) LogPINOperation(op OperationType, backend string, success bool, err error, details map[string]any) error {
	return s.Log(Entry{Operation: op, Backend: backend, Success: success, Error: errString(err), Details: details})
}

// LogTPMOperation logs a TPM operation.
func (s *QRDBStore) LogTPMOperation(op OperationType, success bool, err error, details map[string]any) error {
	return s.Log(Entry{Operation: op, Backend: "tpm2", Success: success, Error: errString(err), Details: details})
}

// LogPasswordStoreOperation logs a password store operation.
func (s *QRDBStore) LogPasswordStoreOperation(op OperationType, source string, success bool, err error, details map[string]any) error {
	return s.Log(Entry{Operation: op, Success: success, Error: errString(err), Details: withSource(details, source)})
}

// LogUserPresenceEvent logs a user presence event.
func (s *QRDBStore) LogUserPresenceEvent(op OperationType, source string, success bool, details map[string]any) error {
	return s.Log(Entry{Operation: op, Success: success, Details: withSource(details, source)})
}

// Query returns the entries matching filter, oldest first, read from the
// go-qrdb sink. A read the sink cannot complete (a query error, or more
// events at one timestamp than a page holds) returns the error and no
// entries, so a partial read is never reported as complete.
func (s *QRDBStore) Query(filter QueryFilter) ([]Entry, error) {
	qf := xkms.QRDBNodeAuditFilter{
		From:   filter.Since,
		Action: string(filter.Operation),
	}
	if !filter.Until.IsZero() {
		// QueryFilter.Until is inclusive; the go-qrdb To bound is exclusive.
		qf.To = filter.Until.Add(time.Nanosecond)
	}
	var matched []Entry
	skipped := 0
	// The walk is several page queries; Log holds s.mu shared, so taking it
	// exclusively here keeps writes from evicting unread ring entries
	// between pages (a stable snapshot for the whole walk).
	s.mu.Lock()
	defer s.mu.Unlock()
	err := walkSink(context.Background(), s.sink, qf, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		e := qrdbEventToEntry(ev)
		if !filter.matches(e) {
			return true, nil
		}
		if skipped < filter.Offset {
			skipped++
			return true, nil
		}
		matched = append(matched, e)
		return filter.Limit <= 0 || len(matched) < filter.Limit, nil
	})
	if err != nil {
		return nil, err
	}
	return matched, nil
}

// Count returns the number of entries in the go-qrdb sink, or the error of
// a read that cannot see them all.
func (s *QRDBStore) Count() (int, error) {
	entries, err := s.Query(QueryFilter{})
	return len(entries), err
}

// matches reports whether e passes the filter fields the go-qrdb query does
// not apply itself.
func (f QueryFilter) matches(e Entry) bool {
	switch {
	case f.Operation != "" && e.Operation != f.Operation,
		f.Backend != "" && e.Backend != f.Backend,
		f.KeyID != "" && e.KeyID != f.KeyID,
		f.DeviceID != "" && e.DeviceID != f.DeviceID,
		f.Success != nil && e.Success != *f.Success,
		!f.Since.IsZero() && e.Timestamp.Before(f.Since),
		!f.Until.IsZero() && e.Timestamp.After(f.Until):
		return false
	}
	return true
}

func entryToQRDBEvent(e Entry) xkms.QRDBNodeAuditEvent {
	attrs := map[string]any{}
	put := func(k, v string) {
		if v != "" {
			attrs[k] = v
		}
	}
	put(attrBackend, e.Backend)
	put(attrKeyID, e.KeyID)
	put(attrDeviceID, e.DeviceID)
	put(attrDeviceName, e.DeviceName)
	put(attrError, e.Error)
	if e.DurationMs != 0 {
		attrs[attrDurationMs] = e.DurationMs
	}
	if len(e.Details) > 0 {
		// A snapshot: the start-up store retains the event for replay, so a
		// caller's later change to its details must not reach the copy.
		attrs[attrDetails] = cloneDetail(e.Details)
	}
	outcome := "success"
	if !e.Success {
		outcome = "failure"
		if e.Error != "" {
			outcome = "failure:" + e.Error
		}
	}
	resource := "xkey"
	switch {
	case e.KeyID != "":
		resource = "key:" + e.KeyID
	case e.DeviceID != "":
		resource = "device:" + e.DeviceID
	case e.Backend != "":
		resource = "backend:" + e.Backend
	}
	return xkms.QRDBNodeAuditEvent{
		Timestamp:  e.Timestamp.UTC(),
		Actor:      qrdbActor,
		Resource:   resource,
		Action:     string(e.Operation),
		Outcome:    outcome,
		Attributes: attrs,
	}
}

// cloneDetail returns a copy of an audit detail value that shares nothing with v
// that the caller can change. Maps and slices are copied with their type, at any
// depth. A value behind a struct, a pointer or an array cannot be copied in
// general (it may have unexported fields), so its JSON encoding stands for it,
// which is what every sink stores. A value that does not encode is returned as it
// is; no persistent sink takes it.
func cloneDetail(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = cloneDetail(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = cloneDetail(x)
		}
		return out
	case nil, time.Time:
		return v
	}
	if c, ok := cloneReflect(reflect.ValueOf(v)); ok {
		return c.Interface()
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	return json.RawMessage(raw)
}

// cloneReflect deep-copies typed maps and slices (map[string]string,
// []string, ...); a nil or a scalar is returned as it is. It reports false for a
// value that has no copy of its own type.
func cloneReflect(rv reflect.Value) (reflect.Value, bool) {
	switch rv.Kind() {
	case reflect.Struct, reflect.Array:
		return rv, false
	case reflect.Pointer:
		return rv, rv.IsNil()
	case reflect.Map:
		if rv.IsNil() {
			return rv, true
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			key, keyOK := cloneReflect(iter.Key())
			elem, elemOK := cloneElem(iter.Value(), rv.Type().Elem())
			if !keyOK || !elemOK {
				return rv, false
			}
			out.SetMapIndex(key, elem)
		}
		return out, true
	case reflect.Slice:
		if rv.IsNil() {
			return rv, true
		}
		out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem, ok := cloneElem(rv.Index(i), rv.Type().Elem())
			if !ok {
				return rv, false
			}
			out.Index(i).Set(elem)
		}
		return out, true
	}
	return rv, true
}

// cloneElem clones a container element and converts it back to the
// container's element type (an interface element holds its dynamic value).
func cloneElem(v reflect.Value, elem reflect.Type) (reflect.Value, bool) {
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return reflect.Zero(elem), true
		}
		v = v.Elem()
	}
	c, ok := cloneReflect(v)
	if ok && elem.Kind() == reflect.Interface {
		out := reflect.New(elem).Elem()
		out.Set(c)
		return out, true
	}
	return c, ok
}

func qrdbEventToEntry(ev xkms.QRDBNodeAuditEvent) Entry {
	str := func(k string) string {
		v, _ := ev.Attributes[k].(string)
		return v
	}
	e := Entry{
		Timestamp:  ev.Timestamp,
		Operation:  OperationType(ev.Action),
		Backend:    str(attrBackend),
		KeyID:      str(attrKeyID),
		DeviceID:   str(attrDeviceID),
		DeviceName: str(attrDeviceName),
		Error:      str(attrError),
		Success:    ev.Outcome == "success" || strings.HasPrefix(ev.Outcome, "success:"),
	}
	// A file-backed sink decodes numbers as float64.
	switch d := ev.Attributes[attrDurationMs].(type) {
	case int64:
		e.DurationMs = d
	case float64:
		e.DurationMs = int64(d)
	}
	if d, ok := ev.Attributes[attrDetails].(map[string]any); ok {
		e.Details = d
	}
	return e
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func withSource(details map[string]any, source string) map[string]any {
	if details == nil {
		details = make(map[string]any)
	}
	details["source"] = source
	return details
}
