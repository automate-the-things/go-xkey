package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// ErrNilBarrierBackend is returned by OpenBarrierSink without a backend.
var ErrNilBarrierBackend = errors.New("audit: nil barrier backend")

// ErrChainUnsupported is returned by QRDBStore.VerifyChain while its sink
// keeps no hash chain (the start-up ring buffer, or no barrier).
var ErrChainUnsupported = errors.New("audit: the current sink keeps no hash chain")

// closeSettleTimeout bounds how long Close, which holds the sink's mutex, waits
// for the backend to store the refusals that are still kept.
const closeSettleTimeout = 5 * time.Second

// ChainBrokenError reports the first persisted record whose link to its
// predecessor does not hold.
type ChainBrokenError struct {
	Key    string
	Reason string
}

func (e *ChainBrokenError) Error() string {
	return fmt.Sprintf("audit: hash chain broken at record %s: %s", e.Key, e.Reason)
}

// BarrierSink is xkey's go-qrdb audit sink while the barrier is unsealed.
// Every record is persisted through the barrier-encrypted storage backend,
// so no audit field reaches the disk in plaintext, and an in-process go-qrdb
// ring buffer answers queries. Each persisted record carries in PrevHash the
// SHA-256 digest of the previous record's plaintext encoding: the stored set
// is a hash chain over the plaintext records, which VerifyChain walks.
//
// The backend is not owned: the barrier service closes it.
type BarrierSink struct {
	mu      sync.Mutex
	backend xkms.StorageBackend
	ring    xkms.QRDBNodeAuditLogger
	seq     uint64
	head    string
	lock    *writerLock
	// cpPending is set when the checkpoint of the last record failed to
	// persist; the next Emit seals it before appending, so the checkpoint
	// is never more than one record behind the chain.
	cpPending bool
	// cpEv is the event of that last record while cpPending is set.
	cpEv xkms.QRDBNodeAuditEvent
	// pendingRaw holds the bytes of a record whose Put returned an error;
	// no append runs until record seq+1 is reconciled against it.
	pendingRaw []byte
	pendingEv  xkms.QRDBNodeAuditEvent
	// refusals holds the refusals of touches that could not be stored, oldest
	// first; the next Emit stores them before its own event.
	refusals []xkms.QRDBNodeAuditEvent
	closed   bool
}

// ErrAuditWriterLocked is returned by OpenBarrierSink when another sink,
// in this process or another one, holds the audit writer lock: two writers
// on one chain would both append at the same sequence number.
var ErrAuditWriterLocked = errors.New("audit: another audit writer holds the barrier audit chain")

// ErrBarrierSinkClosed is returned by Emit after Close.
var ErrBarrierSinkClosed = errors.New("audit: barrier audit sink is closed")

// legacySourceAttr names the attribute a migrated legacy record carries:
// its BackendStore key, so an interrupted migration resumes without
// appending a record twice.
const legacySourceAttr = "legacy_source"

// BarrierSinkOption configures OpenBarrierSink.
type BarrierSinkOption func(*barrierSinkOptions)

type barrierSinkOptions struct {
	lockPath string
}

// WithWriterLock makes the sink hold an exclusive lock on path for its
// lifetime, so a second sink over the same chain (a second xkey process on
// the same data dir) fails to open with ErrAuditWriterLocked instead of
// overwriting records.
func WithWriterLock(path string) BarrierSinkOption {
	return func(o *barrierSinkOptions) { o.lockPath = path }
}

// OpenBarrierSink opens the sink over backend (a prefix of the barrier
// backend), verifies the records already stored there, loads them into a
// ring buffer of ringCapacity events and migrates any legacy BackendStore
// records. With WithWriterLock the sink is the chain's only writer until
// Close.
func OpenBarrierSink(ctx context.Context, backend xkms.StorageBackend, ringCapacity int, opts ...BarrierSinkOption) (*BarrierSink, error) {
	if backend == nil {
		return nil, ErrNilBarrierBackend
	}
	var o barrierSinkOptions
	for _, opt := range opts {
		opt(&o)
	}
	s := &BarrierSink{backend: backend}
	if o.lockPath != "" {
		l, err := acquireWriterLock(o.lockPath)
		if err != nil {
			return nil, err
		}
		s.lock = l
	}
	s.ring = xkms.NewQRDBAuditRingBuffer(ringCapacity)
	migrated := map[string]bool{}
	seq, head, err := s.walk(ctx, func(ev xkms.QRDBNodeAuditEvent) error {
		if src, ok := ev.Attributes[legacySourceAttr].(string); ok {
			migrated[src] = true
		}
		return s.ring.Emit(ctx, ev)
	})
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.seq, s.head = seq, head
	if err := s.checkCheckpoint(ctx, true); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateLegacy(ctx, migrated); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// legacyRecord is one Entry the removed BackendStore persisted at
// audit/<unix_nano>-<seq>.json in the same barrier backend.
type legacyRecord struct {
	key   string
	nano  uint64
	seq   uint64
	entry Entry
}

// parseLegacyKey reports whether key (prefix stripped) is a BackendStore
// record key, <unix_nano>-<seq>.json, and returns its two numbers.
func parseLegacyKey(key string) (nano, seq uint64, ok bool) {
	name := key[strings.LastIndex(key, "/")+1:]
	base, found := strings.CutSuffix(name, ".json")
	if !found {
		return 0, 0, false
	}
	left, right, found := strings.Cut(base, "-")
	if !found {
		return 0, 0, false
	}
	nano, errN := strconv.ParseUint(left, 10, 64)
	seq, errS := strconv.ParseUint(right, 10, 64)
	if errN != nil || errS != nil {
		return 0, 0, false
	}
	return nano, seq, true
}

// migrateLegacy appends every record the removed BackendStore left in the
// backend to the hash chain, oldest first, then deletes the legacy keys, so
// an upgraded installation keeps its audit trail. Each migrated record
// carries its legacy key (legacySourceAttr); a key already in the chain
// (migrated, the set walk collected) is not appended again, so a migration
// interrupted by a write or delete failure resumes on the next open without
// duplicating events. A legacy record that does not decode fails the open:
// it is never dropped silently.
func (s *BarrierSink) migrateLegacy(ctx context.Context, migrated map[string]bool) error {
	keys, err := s.backend.List(ctx, "")
	if err != nil {
		return fmt.Errorf("audit: list legacy records: %w", err)
	}
	var legacy []legacyRecord
	for _, key := range keys {
		nano, seq, ok := parseLegacyKey(key)
		if !ok {
			continue
		}
		raw, err := s.backend.Get(ctx, key)
		if err != nil {
			return fmt.Errorf("audit: read legacy record %s: %w", key, err)
		}
		var e Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("audit: decode legacy record %s: %w", key, err)
		}
		legacy = append(legacy, legacyRecord{key: key, nano: nano, seq: seq, entry: e})
	}
	sort.Slice(legacy, func(i, j int) bool {
		if legacy[i].nano != legacy[j].nano {
			return legacy[i].nano < legacy[j].nano
		}
		return legacy[i].seq < legacy[j].seq
	})
	for _, rec := range legacy {
		if migrated[rec.key] {
			continue
		}
		ev := entryToQRDBEvent(rec.entry)
		attrs := make(map[string]any, len(ev.Attributes)+1)
		for k, v := range ev.Attributes {
			attrs[k] = v
		}
		attrs[legacySourceAttr] = rec.key
		ev.Attributes = attrs
		if err := s.Emit(ctx, ev); err != nil {
			return fmt.Errorf("audit: migrate legacy record %s: %w", rec.key, err)
		}
	}
	for _, rec := range legacy {
		if err := s.backend.Delete(ctx, rec.key); err != nil {
			return fmt.Errorf("audit: delete migrated legacy record %s: %w", rec.key, err)
		}
	}
	return nil
}

// Emit links ev to the chain, persists it through the barrier and holds it
// in the ring. A nil return means the sealed record is stored.
//
// The refusal of a touch corrects a confirmation that is already in the chain,
// so a refusal that Emit could not store is kept, and every later Emit stores it
// before its own event, or Close does. It is kept in memory only: if the process
// ends first, the refusal is lost and the chain still ends with the confirmation.
//
// The sink works on its own copy of the attributes, so the caller may change its
// map, and any value in it at any depth, after Emit returned.
func (s *BarrierSink) Emit(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrBarrierSinkClosed
	}
	kept := s.keptRefusal(ev) >= 0
	stored := s.cpPending && sameRefusalEvent(s.cpEv, ev)
	err := s.settle(ctx)
	if err == nil && (kept || stored) {
		// ev is a repeat of a refusal whose record or checkpoint failed
		// before; settle has just completed it.
		return nil
	}
	if err == nil {
		stored, err = s.appendRecord(ctx, ev)
	}
	if err != nil && !stored && !kept {
		s.keepRefusal(ev)
	}
	return err
}

// emitAgain is Emit for an event whose earlier Emit returned an error. That
// call may have stored the record; settle then brings it into the ring, and it
// is not stored a second time.
func (s *BarrierSink) emitAgain(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrBarrierSinkClosed
	}
	if err := s.settle(ctx); err != nil {
		return err
	}
	want, stored := eventFingerprint(ev), false
	at := xkms.QRDBNodeAuditFilter{From: ev.Timestamp, To: ev.Timestamp.Add(time.Nanosecond)}
	err := walkSink(ctx, s.ring, at, func(got xkms.QRDBNodeAuditEvent) (bool, error) {
		stored = eventFingerprint(got) == want
		return !stored, nil
	})
	if err != nil || stored {
		return err
	}
	_, err = s.appendRecord(ctx, ev)
	return err
}

// settle completes what earlier calls of Emit left open: the record of a failed
// write, the checkpoint and the refusals that were not stored, in this order.
// An event may be appended only after it returns nil. Callers hold s.mu.
func (s *BarrierSink) settle(ctx context.Context) error {
	if s.pendingRaw != nil {
		if err := s.reconcilePending(ctx); err != nil {
			return err
		}
	}
	if s.cpPending {
		// Seal the outstanding checkpoint first: appending past it would
		// leave the checkpoint two records behind, which a reopen refuses.
		if err := s.writeCheckpoint(ctx); err != nil {
			return fmt.Errorf("audit: append refused until the outstanding checkpoint persists: %w", err)
		}
		s.cpPending, s.cpEv = false, xkms.QRDBNodeAuditEvent{}
	}
	for len(s.refusals) > 0 {
		stored, err := s.appendRecord(ctx, s.refusals[0])
		if stored {
			s.refusals = s.refusals[1:]
		}
		if err != nil {
			return fmt.Errorf("audit: append refused until the outstanding refusal persists: %w", err)
		}
	}
	return nil
}

// appendRecord stores ev as the next record of the chain and seals the checkpoint.
// It reports whether the record is known to be stored, which can be so although
// it returns an error. Callers hold s.mu and have called settle.
func (s *BarrierSink) appendRecord(ctx context.Context, ev xkms.QRDBNodeAuditEvent) (stored bool, err error) {
	ev.PrevHash = s.head
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, fmt.Errorf("audit: encode event: %w", err)
	}
	ev = ownEvent(ev)
	if err := s.backend.Put(ctx, recordKey(s.seq+1), raw); err != nil {
		// The record may be stored despite the error; the next Emit reconciles it first.
		s.pendingRaw, s.pendingEv = raw, ev
		return false, fmt.Errorf("audit: persist event through the barrier: %w", err)
	}
	s.seq++
	s.head = digest(raw)
	if err := s.writeCheckpoint(ctx); err != nil {
		s.cpPending, s.cpEv = true, ev
		// The record is durable, so it stays queryable while the checkpoint is outstanding.
		return true, errors.Join(err, s.ring.Emit(ctx, ev))
	}
	return true, s.ring.Emit(ctx, ev)
}

// keptRefusal returns the index of ev in s.refusals, or -1. Callers hold s.mu.
func (s *BarrierSink) keptRefusal(ev xkms.QRDBNodeAuditEvent) int {
	return slices.IndexFunc(s.refusals, func(r xkms.QRDBNodeAuditEvent) bool {
		return sameRefusalEvent(r, ev)
	})
}

// sameRefusalEvent reports whether a and b are the refusal of the same user
// presence request. The request id decides, because a repeat may carry another
// time and another cause. Without an id the whole content has to be equal.
func sameRefusalEvent(a, b xkms.QRDBNodeAuditEvent) bool {
	if a.Action != string(OpUserPresenceCancelled) || b.Action != a.Action {
		return false
	}
	idA, idB := eventRequestID(a), eventRequestID(b)
	if idA == "" && idB == "" {
		return eventFingerprint(a) == eventFingerprint(b)
	}
	return idA == idB
}

// eventRequestID returns the id of the user presence request that ev names, or "".
func eventRequestID(ev xkms.QRDBNodeAuditEvent) string {
	details, _ := ev.Attributes[attrDetails].(map[string]any)
	return requestID(details)
}

// keepRefusal keeps ev for the next Emit if it is the refusal of a touch. An
// event that does not encode is not kept: it can never be stored, and would
// refuse every later append. Callers hold s.mu.
func (s *BarrierSink) keepRefusal(ev xkms.QRDBNodeAuditEvent) {
	if ev.Action == string(OpUserPresenceCancelled) && eventFingerprint(ev) != "" {
		s.refusals = append(s.refusals, ownEvent(ev))
	}
}

// ownEvent returns ev with its own copy of the attributes (see cloneDetail), which
// the caller cannot change. It must have encoded before: a map that holds itself
// has no copy.
func ownEvent(ev xkms.QRDBNodeAuditEvent) xkms.QRDBNodeAuditEvent {
	if ev.Attributes != nil {
		ev.Attributes, _ = cloneDetail(ev.Attributes).(map[string]any)
	}
	return ev
}

// reconcilePending resolves a record Put that returned an error: an absent
// record frees its sequence, a record equal to the written bytes is adopted
// into the chain, and any other record refuses appends. Callers hold s.mu.
func (s *BarrierSink) reconcilePending(ctx context.Context) error {
	key := recordKey(s.seq + 1)
	exists, err := s.backend.Exists(ctx, key)
	if err != nil {
		return fmt.Errorf("audit: append refused until record %s is reconciled: %w", key, err)
	}
	if !exists {
		s.pendingRaw, s.pendingEv = nil, xkms.QRDBNodeAuditEvent{}
		return nil
	}
	raw, err := s.backend.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("audit: append refused until record %s is reconciled: %w", key, err)
	}
	if !bytes.Equal(raw, s.pendingRaw) {
		return &ChainBrokenError{Key: key, Reason: "record stored by a failed write does not match the write"}
	}
	ev := s.pendingEv
	s.pendingRaw, s.pendingEv = nil, xkms.QRDBNodeAuditEvent{}
	if i := s.keptRefusal(ev); i >= 0 {
		s.refusals = slices.Delete(s.refusals, i, i+1)
	}
	s.seq++
	s.head = digest(raw)
	// The adopted record has no checkpoint yet; the caller seals it before appending.
	s.cpPending, s.cpEv = true, ev
	if err := s.ring.Emit(ctx, ev); err != nil {
		return fmt.Errorf("audit: load adopted record %s: %w", key, err)
	}
	return nil
}

// Query answers from the ring buffer.
func (s *BarrierSink) Query(ctx context.Context, f xkms.QRDBNodeAuditFilter) (*xkms.QRDBNodeAuditPage, error) {
	return s.ring.Query(ctx, f)
}

// Close stores the refusals of touches that are still kept, or returns the
// error that stopped it, and releases the ring buffer and the writer lock; the
// barrier backend stays open. The backend gets closeSettleTimeout to store the
// refusals: after it, Close returns the error and releases the lock.
func (s *BarrierSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if len(s.refusals) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), closeSettleTimeout)
		defer cancel()
		err = s.settle(ctx)
	}
	if s.ring != nil {
		err = errors.Join(err, s.ring.Close())
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.release())
		s.lock = nil
	}
	return err
}

// VerifyChain re-reads every persisted record and checks that each one
// links to its predecessor and that the stored chain ends where this sink
// last wrote.
func (s *BarrierSink) VerifyChain(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq, head, err := s.walk(ctx, nil)
	if err != nil {
		return err
	}
	if seq != s.seq || head != s.head {
		return &ChainBrokenError{Key: recordKey(seq), Reason: "stored chain does not end at the last record written"}
	}
	return s.checkCheckpoint(ctx, false)
}

// eachPersisted visits every event of the persisted chain, oldest first.
// Unlike Query it does not stop at the in-memory ring's capacity.
func (s *BarrierSink) eachPersisted(ctx context.Context, fn func(xkms.QRDBNodeAuditEvent)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, err := s.walk(ctx, func(ev xkms.QRDBNodeAuditEvent) error {
		fn(ev)
		return nil
	})
	return err
}

// checkpointKey holds the chain head (last sequence number and record
// digest), written through the barrier after every record. The barrier
// seals it, so it cannot be forged without the barrier key, and it is kept
// apart from the record sequence: deleting records from the tail while xkey
// is stopped leaves a checkpoint ahead of the stored chain, and the reopen
// refuses it.
const checkpointKey = "checkpoint"

type chainCheckpoint struct {
	Seq  uint64 `json:"seq"`
	Head string `json:"head"`
}

func (s *BarrierSink) writeCheckpoint(ctx context.Context) error {
	raw, err := json.Marshal(chainCheckpoint{Seq: s.seq, Head: s.head})
	if err != nil {
		return fmt.Errorf("audit: encode chain checkpoint: %w", err)
	}
	if err := s.backend.Put(ctx, checkpointKey, raw); err != nil {
		return fmt.Errorf("audit: persist chain checkpoint through the barrier: %w", err)
	}
	return nil
}

// checkCheckpoint compares the stored chain (s.seq, s.head) with the sealed
// checkpoint. A chain with records needs a checkpoint, and it must name the
// last record. On open (repair=true) one case is repaired: a crash between
// a record's write and its checkpoint's leaves the checkpoint exactly one
// record behind, naming that record's predecessor; the checkpoint is then
// rewritten. Every other mismatch is a ChainBrokenError.
func (s *BarrierSink) checkCheckpoint(ctx context.Context, repair bool) error {
	raw, err := s.backend.Get(ctx, checkpointKey)
	if err != nil {
		exists, existsErr := s.backend.Exists(ctx, checkpointKey)
		if existsErr == nil && !exists {
			if s.seq == 0 {
				// A fresh chain: seal a sequence-zero checkpoint before any
				// append, so a crash between record 1 and its checkpoint is
				// the one-behind case the repair below handles.
				return s.writeCheckpoint(ctx)
			}
			return &ChainBrokenError{Key: checkpointKey, Reason: "chain checkpoint is missing"}
		}
		return fmt.Errorf("audit: read chain checkpoint: %w", err)
	}
	var cp chainCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return &ChainBrokenError{Key: checkpointKey, Reason: "chain checkpoint does not decode"}
	}
	if cp.Seq == s.seq && cp.Head == s.head {
		return nil
	}
	if repair && s.seq == cp.Seq+1 {
		last, err := s.backend.Get(ctx, recordKey(s.seq))
		if err != nil {
			return fmt.Errorf("audit: read sealed record %s: %w", recordKey(s.seq), err)
		}
		var ev xkms.QRDBNodeAuditEvent
		if err := json.Unmarshal(last, &ev); err == nil && ev.PrevHash == cp.Head {
			return s.writeCheckpoint(ctx)
		}
	}
	if cp.Seq > s.seq {
		return &ChainBrokenError{Key: recordKey(s.seq), Reason: fmt.Sprintf("chain truncated: checkpoint names record %d", cp.Seq)}
	}
	return &ChainBrokenError{Key: checkpointKey, Reason: "chain checkpoint does not match the last record"}
}

// walk reads the persisted records in sequence order, checks each link and
// hands each event to fn (when set). It returns the last sequence number
// and digest.
func (s *BarrierSink) walk(ctx context.Context, fn func(xkms.QRDBNodeAuditEvent) error) (uint64, string, error) {
	keys, err := s.backend.List(ctx, "")
	if err != nil {
		return 0, "", fmt.Errorf("audit: list sealed records: %w", err)
	}
	sort.Strings(keys)
	var (
		seq  uint64
		head string
	)
	for _, key := range keys {
		if _, _, legacy := parseLegacyKey(key); legacy {
			continue // migrated by migrateLegacy on open
		}
		if key[strings.LastIndex(key, "/")+1:] == checkpointKey {
			continue // the chain head, checked by checkCheckpoint
		}
		n, err := strconv.ParseUint(key[strings.LastIndex(key, "/")+1:], 10, 64)
		if err != nil {
			return 0, "", &ChainBrokenError{Key: key, Reason: "not a record key"}
		}
		if n != seq+1 {
			return 0, "", &ChainBrokenError{Key: key, Reason: fmt.Sprintf("expected record %d", seq+1)}
		}
		raw, err := s.backend.Get(ctx, key)
		if err != nil {
			return 0, "", fmt.Errorf("audit: read sealed record %s: %w", key, err)
		}
		var ev xkms.QRDBNodeAuditEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			return 0, "", &ChainBrokenError{Key: key, Reason: "record does not decode"}
		}
		if ev.PrevHash != head {
			return 0, "", &ChainBrokenError{Key: key, Reason: "previous-record digest does not match"}
		}
		if fn != nil {
			if err := fn(ev); err != nil {
				return 0, "", fmt.Errorf("audit: load sealed record %s: %w", key, err)
			}
		}
		seq, head = n, digest(raw)
	}
	return seq, head, nil
}

func recordKey(seq uint64) string { return fmt.Sprintf("%020d", seq) }

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
