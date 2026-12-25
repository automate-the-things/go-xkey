package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func newSinkBackend(t *testing.T) xkms.StorageBackend {
	t.Helper()
	be, err := xkms.NewMemoryBackend()
	require.NoError(t, err)
	t.Cleanup(func() { _ = be.Close() })
	return be
}

func emitN(t *testing.T, s *BarrierSink, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		require.NoError(t, s.Emit(context.Background(), xkms.QRDBNodeAuditEvent{
			Actor: "xkey", Resource: "xkey", Action: "op", Outcome: "success",
		}))
	}
}

func TestBarrierSink_ReopenLoadsAndContinuesTheChain(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	s, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	emitN(t, s, 3)
	require.NoError(t, s.VerifyChain(ctx))
	require.NoError(t, s.Close())

	s2, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	defer func() { _ = s2.Close() }()
	emitN(t, s2, 2)
	require.NoError(t, s2.VerifyChain(ctx))
	page, err := s2.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	assert.Len(t, page.Events, 5)
}

func TestBarrierSink_TamperedRecordBreaksTheChain(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	s, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	emitN(t, s, 3)

	raw, err := be.Get(ctx, recordKey(2))
	require.NoError(t, err)
	raw[len(raw)-2] ^= 0x01
	require.NoError(t, be.Put(ctx, recordKey(2), raw))

	var broken *ChainBrokenError
	assert.True(t, errors.As(s.VerifyChain(ctx), &broken))
	_, err = OpenBarrierSink(ctx, be, 100)
	assert.True(t, errors.As(err, &broken), "a broken chain refuses to load")
}

func TestBarrierSink_DeletedRecordBreaksTheChain(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	s, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	emitN(t, s, 3)

	require.NoError(t, be.Delete(ctx, recordKey(3)))
	var broken *ChainBrokenError
	assert.True(t, errors.As(s.VerifyChain(ctx), &broken), "a truncated tail is detected")
	require.NoError(t, be.Delete(ctx, recordKey(1)))
	assert.True(t, errors.As(s.VerifyChain(ctx), &broken), "a gap is detected")
}

// TestBarrierSink_TailDeletedWhileStoppedFailsReopen proves the sealed
// checkpoint keeps the chain head across a restart: records deleted from the
// tail while the sink is closed are refused on reopen, and so is a deleted
// checkpoint.
func TestBarrierSink_TailDeletedWhileStoppedFailsReopen(t *testing.T) {
	ctx := context.Background()

	t.Run("tail deleted", func(t *testing.T) {
		be := newSinkBackend(t)
		s, err := OpenBarrierSink(ctx, be, 100)
		require.NoError(t, err)
		emitN(t, s, 4)
		require.NoError(t, s.Close())

		require.NoError(t, be.Delete(ctx, recordKey(4)))
		require.NoError(t, be.Delete(ctx, recordKey(3)))
		_, err = OpenBarrierSink(ctx, be, 100)
		var broken *ChainBrokenError
		require.ErrorAs(t, err, &broken)
		assert.Contains(t, broken.Reason, "truncated")
	})

	t.Run("checkpoint deleted", func(t *testing.T) {
		be := newSinkBackend(t)
		s, err := OpenBarrierSink(ctx, be, 100)
		require.NoError(t, err)
		emitN(t, s, 2)
		require.NoError(t, s.Close())

		require.NoError(t, be.Delete(ctx, checkpointKey))
		_, err = OpenBarrierSink(ctx, be, 100)
		var broken *ChainBrokenError
		require.ErrorAs(t, err, &broken)
		assert.Contains(t, broken.Reason, "missing")
	})

	t.Run("all records deleted", func(t *testing.T) {
		be := newSinkBackend(t)
		s, err := OpenBarrierSink(ctx, be, 100)
		require.NoError(t, err)
		emitN(t, s, 2)
		require.NoError(t, s.Close())

		require.NoError(t, be.Delete(ctx, recordKey(1)))
		require.NoError(t, be.Delete(ctx, recordKey(2)))
		_, err = OpenBarrierSink(ctx, be, 100)
		var broken *ChainBrokenError
		require.ErrorAs(t, err, &broken)
	})

	t.Run("intact chain reopens and verifies", func(t *testing.T) {
		be := newSinkBackend(t)
		s, err := OpenBarrierSink(ctx, be, 100)
		require.NoError(t, err)
		emitN(t, s, 3)
		require.NoError(t, s.Close())

		s, err = OpenBarrierSink(ctx, be, 100)
		require.NoError(t, err)
		defer func() { _ = s.Close() }()
		require.NoError(t, s.VerifyChain(ctx))
	})
}

// TestBarrierSink_CrashBeforeCheckpointReopens proves the one repair the
// reopen makes: a record persisted whose checkpoint write was lost (a crash
// between the two writes) is accepted and the checkpoint rewritten.
func TestBarrierSink_CrashBeforeCheckpointReopens(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	s, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	emitN(t, s, 2)
	stale, err := be.Get(ctx, checkpointKey)
	require.NoError(t, err)
	emitN(t, s, 1)
	require.NoError(t, s.Close())
	require.NoError(t, be.Put(ctx, checkpointKey, stale)) // checkpoint of record 2

	s, err = OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	require.NoError(t, s.VerifyChain(ctx))

	// A checkpoint two records behind is not a crash: it is refused.
	require.NoError(t, s.Close())
	emitless, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	emitN(t, emitless, 1)
	require.NoError(t, emitless.Close())
	require.NoError(t, be.Put(ctx, checkpointKey, stale))
	_, err = OpenBarrierSink(ctx, be, 100)
	var broken *ChainBrokenError
	require.ErrorAs(t, err, &broken)
}

// checkpointFaultBackend fails every checkpoint Put once armed.
type checkpointFaultBackend struct {
	xkms.StorageBackend
	armed bool
}

func (f *checkpointFaultBackend) Put(ctx context.Context, key string, value []byte) error {
	if f.armed && key == checkpointKey {
		return errInjected
	}
	return f.StorageBackend.Put(ctx, key, value)
}

// A fresh sink seals a sequence-zero checkpoint before its first append, so
// an interruption between record 1 and its checkpoint reopens (repaired)
// instead of failing as a broken chain.
func TestBarrierSink_FirstRecordWithoutCheckpointReopens(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	fb := &checkpointFaultBackend{StorageBackend: be}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	exists, err := be.Exists(ctx, checkpointKey)
	require.NoError(t, err)
	require.True(t, exists, "the open seals a sequence-zero checkpoint")

	fb.armed = true
	err = s.Emit(ctx, xkms.QRDBNodeAuditEvent{
		Actor: "xkey", Resource: "xkey", Action: "first", Outcome: "success",
	})
	require.ErrorIs(t, err, errInjected, "the checkpoint Put fails after record 1")
	require.NoError(t, s.Close())
	_, err = be.Get(ctx, recordKey(1))
	require.NoError(t, err, "record 1 was written")

	s, err = OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err, "the reopen repairs the one-behind checkpoint")
	defer func() { _ = s.Close() }()
	require.NoError(t, s.VerifyChain(ctx))
}

// Repeated checkpoint failures never leave the checkpoint more than one
// record behind: the sink refuses further appends until the outstanding
// checkpoint persists, so the chain still reopens once storage recovers.
func TestBarrierSink_RepeatedCheckpointFailuresStillReopen(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	fb := &checkpointFaultBackend{StorageBackend: be}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	emitN(t, s, 2)

	fb.armed = true
	ev := xkms.QRDBNodeAuditEvent{Actor: "xkey", Resource: "xkey", Action: "op", Outcome: "success"}
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected, "record 3 is written, its checkpoint fails")
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected, "the append is refused while the checkpoint is outstanding")
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected)
	exists, err := be.Exists(ctx, recordKey(4))
	require.NoError(t, err)
	require.False(t, exists, "no record is appended past an outstanding checkpoint")
	require.NoError(t, s.Close())

	// Storage recovers: the one-behind checkpoint is repaired on reopen.
	s, err = OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	require.NoError(t, s.VerifyChain(ctx))
	require.NoError(t, s.Close())

	// Storage recovers without a restart: the next Emit seals the
	// outstanding checkpoint, then appends.
	fb2 := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
	s, err = OpenBarrierSink(ctx, fb2, 100)
	require.NoError(t, err)
	fb2.armed = true
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected)
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected)
	fb2.armed = false
	emitN(t, s, 2)
	require.NoError(t, s.VerifyChain(ctx))
	require.NoError(t, s.Close())
	s, err = OpenBarrierSink(ctx, fb2, 100)
	require.NoError(t, err, "the checkpoint matches the chain")
	defer func() { _ = s.Close() }()
	require.NoError(t, s.VerifyChain(ctx))
}

// touchEvent is the audit event of one record of a user presence request.
func touchEvent(op OperationType, request string) xkms.QRDBNodeAuditEvent {
	return entryToQRDBEvent(Entry{
		Timestamp: time.Now(),
		Operation: op,
		Details:   map[string]any{"request_id": request},
	})
}

// assertChain checks the actions of the persisted records, oldest first, and
// that the chain verifies.
func assertChain(t *testing.T, s *BarrierSink, want ...OperationType) {
	t.Helper()
	got := []OperationType{}
	require.NoError(t, s.eachPersisted(t.Context(), func(ev xkms.QRDBNodeAuditEvent) {
		got = append(got, OperationType(ev.Action))
	}))
	assert.Equal(t, want, got)
	require.NoError(t, s.VerifyChain(t.Context()))
}

// TestBarrierSink_RefusalSurvivesRepeatedCheckpointFailures: the confirmation of
// a touch is stored, but its checkpoint fails, and fails again for the refusal
// that corrects it. The refusal must reach the chain before the next record.
func TestBarrierSink_RefusalSurvivesRepeatedCheckpointFailures(t *testing.T) {
	ctx := t.Context()
	fb := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	fb.armed = true
	refusal := touchEvent(OpUserPresenceCancelled, "a")
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
	require.ErrorIs(t, s.Emit(ctx, refusal), errInjected)
	require.ErrorIs(t, s.Emit(ctx, refusal), errInjected, "a repeat is not kept twice")

	fb.armed = false
	require.NoError(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "b")))
	assertChain(t, s, OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceRequested)
}

// TestBarrierSink_RefusalRepeatedAfterRecovery: a caller that emits the kept
// refusal again gets it stored once.
func TestBarrierSink_RefusalRepeatedAfterRecovery(t *testing.T) {
	ctx := t.Context()
	fb := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	fb.armed = true
	refusal := touchEvent(OpUserPresenceCancelled, "a")
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
	require.ErrorIs(t, s.Emit(ctx, refusal), errInjected)

	fb.armed = false
	require.NoError(t, s.Emit(ctx, refusal))
	assertChain(t, s, OpUserPresenceConfirmed, OpUserPresenceCancelled)
}

// TestBarrierSink_KeptEventIsNotTheCallers: the caller changes its map and the
// values in it after a failed Emit. What the sink stores, compares and answers
// later is the event as it was.
func TestBarrierSink_KeptEventIsNotTheCallers(t *testing.T) {
	newEvent := func() (ev xkms.QRDBNodeAuditEvent, change func()) {
		list := []any{"first"}
		deep := map[string]string{"key": "original"}
		details := map[string]any{DetailRequestID: "a", "list": list, "nested": map[string]any{"deep": deep}}
		ev = touchEvent(OpUserPresenceCancelled, "a")
		ev.Attributes = map[string]any{attrDetails: details}
		return ev, func() {
			list[0], deep["key"], details[DetailRequestID] = "changed", "changed", "changed"
			ev.Attributes["added"] = true
		}
	}
	want := map[string]any{attrDetails: map[string]any{
		DetailRequestID: "a", "list": []any{"first"}, "nested": map[string]any{"deep": map[string]any{"key": "original"}}}}
	refusals := func(t *testing.T, s *BarrierSink) []any {
		var got []any
		require.NoError(t, s.eachPersisted(t.Context(), func(ev xkms.QRDBNodeAuditEvent) {
			if ev.Action == string(OpUserPresenceCancelled) {
				got = append(got, ev.Attributes)
			}
		}))
		return got
	}

	for _, tt := range []struct {
		name string
		// before is stored with a failed checkpoint, so that the refusal itself is not.
		before bool
	}{
		{name: "the record was not stored", before: true},
		{name: "the checkpoint failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			fb := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
			s, err := OpenBarrierSink(ctx, fb, 100)
			require.NoError(t, err)
			defer func() { _ = s.Close() }()

			fb.armed = true
			if tt.before {
				require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
			}
			ev, change := newEvent()
			require.ErrorIs(t, s.Emit(ctx, ev), errInjected)
			change()
			fb.armed = false
			repeat, _ := newEvent()
			require.NoError(t, s.Emit(ctx, repeat))

			require.Equal(t, []any{want}, refusals(t, s))
			require.NoError(t, s.VerifyChain(ctx))
			page, err := s.Query(ctx, xkms.QRDBNodeAuditFilter{Action: string(OpUserPresenceCancelled)})
			require.NoError(t, err)
			require.Len(t, page.Events, 1)
			raw, err := json.Marshal(page.Events[0].Attributes)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "changed")
		})
	}
}

// TestBarrierSink_KeptEventSharesNothing: the caller changes a kept refusal through
// a field of a struct and through a pointer. The chain gets what it was.
func TestBarrierSink_KeptEventSharesNothing(t *testing.T) {
	ctx := t.Context()
	be := newSinkBackend(t)
	fb := &checkpointFaultBackend{StorageBackend: be}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	fb.armed = true
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
	refusal := touchEvent(OpUserPresenceCancelled, "a")
	details, encoded, change := sharedDetails("a")
	refusal.Attributes = map[string]any{attrDetails: details}
	require.ErrorIs(t, s.Emit(ctx, refusal), errInjected)
	change()
	fb.armed = false
	require.NoError(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "b")))

	assertChain(t, s, OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceRequested)
	raw, err := be.Get(ctx, recordKey(2))
	require.NoError(t, err)
	require.Contains(t, string(raw), encoded)
}

// TestBarrierSink_UnencodableEventIsRefused: an event whose attributes hold
// themselves gives an error, and does not stop the next event.
func TestBarrierSink_UnencodableEventIsRefused(t *testing.T) {
	s, err := OpenBarrierSink(t.Context(), newSinkBackend(t), 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	ev := touchEvent(OpUserPresenceCancelled, "a")
	ev.Attributes["self"] = ev.Attributes
	require.Error(t, s.Emit(t.Context(), ev))
	require.NoError(t, s.Emit(t.Context(), touchEvent(OpUserPresenceRequested, "b")))
	assertChain(t, s, OpUserPresenceRequested)
}

// TestBarrierSink_KeptRefusalFailsAgain: storage fails once more while the kept
// refusal is stored. The next record is refused, and only a refusal is kept.
func TestBarrierSink_KeptRefusalFailsAgain(t *testing.T) {
	ctx := t.Context()
	fb := &checkpointFaultBackend{StorageBackend: &faultBackend{StorageBackend: newSinkBackend(t), failPut: 2}}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	fb.armed = true
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceCancelled, "a")), errInjected)

	fb.armed = false
	require.ErrorIs(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "b")), errInjected)
	assertChain(t, s, OpUserPresenceConfirmed)

	require.NoError(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "c")))
	assertChain(t, s, OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceRequested)
}

// TestBarrierSink_RefusalStoredByAFailedWrite: the write of a refusal returns an
// error but stores the record, so the next Emit adopts it and must not store it
// a second time.
func TestBarrierSink_RefusalStoredByAFailedWrite(t *testing.T) {
	ctx := t.Context()
	fb := &storeThenFailBackend{StorageBackend: newSinkBackend(t)}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	fb.armed = true
	require.Error(t, s.Emit(ctx, touchEvent(OpUserPresenceCancelled, "a")))
	fb.armed = false
	require.NoError(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "b")))
	assertChain(t, s, OpUserPresenceCancelled, OpUserPresenceRequested)
}

// TestBarrierSink_RefusalRetriedWithoutATime: the caller repeats a failed refusal
// and leaves the time to the sink, so each try gets another one. The chain holds
// the refusal once, whether the record or only its checkpoint had failed.
func TestBarrierSink_RefusalRetriedWithoutATime(t *testing.T) {
	for _, tt := range []struct {
		name  string
		first OperationType // emitted while the checkpoint fails
		want  []OperationType
	}{
		{name: "the record failed", first: OpUserPresenceConfirmed,
			want: []OperationType{OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceCancelled}},
		{name: "the checkpoint failed", first: OpUserPresenceCancelled,
			want: []OperationType{OpUserPresenceCancelled, OpUserPresenceCancelled}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			fb := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
			s, err := OpenBarrierSink(ctx, fb, 100)
			require.NoError(t, err)
			defer func() { _ = s.Close() }()
			emit := func(op OperationType, request string) error {
				ev := touchEvent(op, request)
				ev.Timestamp = time.Time{}
				return s.Emit(ctx, ev)
			}

			fb.armed = true
			require.ErrorIs(t, emit(tt.first, "a"), errInjected)
			require.ErrorIs(t, emit(OpUserPresenceCancelled, "a"), errInjected)
			fb.armed = false
			require.NoError(t, emit(OpUserPresenceCancelled, "a"))
			require.NoError(t, emit(OpUserPresenceCancelled, "b"), "the refusal of another request")
			assertChain(t, s, tt.want...)
		})
	}
}

// TestSameRefusalEvent: the request id decides, and the content if there is none.
func TestSameRefusalEvent(t *testing.T) {
	refusal := touchEvent(OpUserPresenceCancelled, "a")
	bare := refusal
	bare.Attributes = nil
	otherBare := bare
	otherBare.Outcome = "failure:other"
	assert.True(t, sameRefusalEvent(refusal, touchEvent(OpUserPresenceCancelled, "a")))
	assert.False(t, sameRefusalEvent(refusal, touchEvent(OpUserPresenceCancelled, "b")))
	assert.False(t, sameRefusalEvent(refusal, touchEvent(OpUserPresenceConfirmed, "a")))
	assert.False(t, sameRefusalEvent(refusal, bare))
	assert.True(t, sameRefusalEvent(bare, bare))
	assert.False(t, sameRefusalEvent(bare, otherBare))
}

// TestBarrierSink_RefusalThatDoesNotEncodeIsNotKept: such a refusal can never be
// stored, so it must not hold up the records after it.
func TestBarrierSink_RefusalThatDoesNotEncodeIsNotKept(t *testing.T) {
	ctx := t.Context()
	s, err := OpenBarrierSink(ctx, newSinkBackend(t), 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	refusal := touchEvent(OpUserPresenceCancelled, "a")
	refusal.Attributes["bad"] = func() {}
	require.Error(t, s.Emit(ctx, refusal))
	require.NoError(t, s.Emit(ctx, touchEvent(OpUserPresenceRequested, "b")))
	assertChain(t, s, OpUserPresenceRequested)
}

func TestBarrierSink_NilBackend(t *testing.T) {
	_, err := OpenBarrierSink(context.Background(), nil, 1)
	assert.ErrorIs(t, err, ErrNilBarrierBackend)
}

// TestBarrierSink_MigratesLegacyBackendStoreRecords: an installation the
// removed BackendStore wrote to (Entry JSON at <unix_nano>-<seq>.json under
// the audit prefix) opens, keeps those records in the chain oldest first,
// and holds no legacy key afterwards.
func TestBarrierSink_MigratesLegacyBackendStoreRecords(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	dir := filepath.Join("testdata", "legacy-backendstore")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 2)
	// Written in reverse so the migration's ordering is what is tested.
	for i := len(files) - 1; i >= 0; i-- {
		raw, err := os.ReadFile(filepath.Join(dir, files[i].Name()))
		require.NoError(t, err)
		require.NoError(t, be.Put(ctx, files[i].Name(), raw))
	}

	s, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err, "an upgraded installation opens")
	emitN(t, s, 1)
	require.NoError(t, s.VerifyChain(ctx))
	page, err := s.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 3)
	actions := map[string]bool{}
	for _, ev := range page.Events {
		actions[ev.Action] = true
	}
	assert.True(t, actions[string(OpKeyCreated)])
	assert.True(t, actions[string(OpKeyDeleted)])
	require.NoError(t, s.Close())

	keys, err := be.List(ctx, "")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{recordKey(1), recordKey(2), recordKey(3), checkpointKey}, keys, "legacy keys are gone")

	first, err := be.Get(ctx, recordKey(1))
	require.NoError(t, err)
	assert.Contains(t, string(first), string(OpKeyCreated), "the oldest legacy record is first")

	s2, err := OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err, "reopening after migration")
	defer func() { _ = s2.Close() }()
	page, err = s2.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	assert.Len(t, page.Events, 3, "migration runs once")
}

func TestBarrierSink_UndecodableLegacyRecordFailsOpen(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	require.NoError(t, be.Put(ctx, "1731000000000000000-1.json", []byte("{not json")))
	_, err := OpenBarrierSink(ctx, be, 100)
	require.Error(t, err, "a legacy record is never dropped silently")
}

func TestBarrierSink_SecondWriterOnTheChainIsRefused(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	lock := filepath.Join(t.TempDir(), "audit.lock")

	first, err := OpenBarrierSink(ctx, be, 100, WithWriterLock(lock))
	require.NoError(t, err)
	_, err = OpenBarrierSink(ctx, be, 100, WithWriterLock(lock))
	require.ErrorIs(t, err, ErrAuditWriterLocked, "two sinks must never append to one chain")

	emitN(t, first, 2)
	require.NoError(t, first.Close())

	second, err := OpenBarrierSink(ctx, be, 100, WithWriterLock(lock))
	require.NoError(t, err, "the lock is free once the first writer closes")
	defer func() { _ = second.Close() }()
	emitN(t, second, 1)
	require.NoError(t, second.VerifyChain(ctx))
	page, err := second.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	assert.Len(t, page.Events, 3, "no record was overwritten")
}

// storeThenFailBackend stores a record Put and then reports an error, as a
// file engine does when the directory sync after the rename fails.
type storeThenFailBackend struct {
	xkms.StorageBackend
	armed bool
}

func (f *storeThenFailBackend) Put(ctx context.Context, key string, value []byte) error {
	if err := f.StorageBackend.Put(ctx, key, value); err != nil {
		return err
	}
	if f.armed && key != checkpointKey {
		return errInjected
	}
	return nil
}

// A Put that stored its record and still failed never lets the next append
// reuse the record's sequence.
func TestBarrierSink_AmbiguousPutNeverReusesTheSequence(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	fb := &storeThenFailBackend{StorageBackend: be}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	emitN(t, s, 1)

	fb.armed = true
	ev := xkms.QRDBNodeAuditEvent{Actor: "xkey", Resource: "xkey", Action: "ambiguous", Outcome: "success"}
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected, "the Put error reaches the caller")
	fb.armed = false
	ev.Action = "next"
	require.NoError(t, s.Emit(ctx, ev))

	require.NoError(t, s.VerifyChain(ctx))
	page, err := s.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	assert.Len(t, page.Events, 3, "the stored record of the failed Put is kept")
	require.NoError(t, s.Close())

	s, err = OpenBarrierSink(ctx, be, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	require.NoError(t, s.VerifyChain(ctx))
	page, err = s.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	actions := map[string]bool{}
	for _, e := range page.Events {
		actions[e.Action] = true
	}
	assert.Len(t, page.Events, 3, "no record was overwritten")
	assert.True(t, actions["ambiguous"], "the ambiguous record survives")
	assert.True(t, actions["next"])
}

// A stored record that differs from the failed Put's bytes is never adopted
// or overwritten: the sink refuses appends.
func TestBarrierSink_AmbiguousPutWithForeignRecordRefusesAppends(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	fb := &faultBackend{StorageBackend: be, failPut: 2}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	emitN(t, s, 1)
	ev := xkms.QRDBNodeAuditEvent{Actor: "xkey", Resource: "xkey", Action: "op", Outcome: "success"}
	require.ErrorIs(t, s.Emit(ctx, ev), errInjected)
	require.NoError(t, be.Put(ctx, recordKey(2), []byte(`{"action":"foreign"}`)))

	require.Error(t, s.Emit(ctx, ev), "a foreign record at the next sequence refuses the append")
	raw, err := be.Get(ctx, recordKey(2))
	require.NoError(t, err)
	assert.Equal(t, `{"action":"foreign"}`, string(raw), "the stored record is not overwritten")
}

// blockingPutBackend parks the first record Put after arm until release is closed.
type blockingPutBackend struct {
	xkms.StorageBackend
	armed            atomic.Bool
	entered, release chan struct{}
}

func (f *blockingPutBackend) Put(ctx context.Context, key string, value []byte) error {
	if key != checkpointKey && f.armed.CompareAndSwap(true, false) {
		close(f.entered)
		<-f.release
	}
	return f.StorageBackend.Put(ctx, key, value)
}

// Close waits for an in-flight append before it releases the writer lock,
// and the sink refuses appends once closed.
// stuckPutBackend answers no Put while it is stuck, until the context ends.
type stuckPutBackend struct {
	xkms.StorageBackend
	stuck bool
}

func (f *stuckPutBackend) Put(ctx context.Context, key string, value []byte) error {
	if f.stuck {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.StorageBackend.Put(ctx, key, value)
}

// Close gives a backend that does not answer a limited time to store a kept
// refusal, then reports the loss and releases the writer lock.
func TestBarrierSink_CloseDoesNotWaitForeverForTheBackend(t *testing.T) {
	be := newSinkBackend(t)
	lock := filepath.Join(t.TempDir(), "audit.lock")
	synctest.Test(t, func(t *testing.T) {
		fb := &stuckPutBackend{StorageBackend: be}
		s, err := OpenBarrierSink(t.Context(), fb, 100, WithWriterLock(lock))
		require.NoError(t, err)
		s.keepRefusal(touchEvent(OpUserPresenceCancelled, "a"))
		require.Len(t, s.refusals, 1)
		fb.stuck = true

		start := time.Now()
		require.ErrorIs(t, s.Close(), context.DeadlineExceeded)
		assert.Equal(t, closeSettleTimeout, time.Since(start))
	})

	reopened, err := OpenBarrierSink(t.Context(), be, 100, WithWriterLock(lock))
	require.NoError(t, err, "the writer lock is released")
	require.NoError(t, reopened.Close())
}

func TestBarrierSink_CloseDuringAppendWaitsAndRefusesLaterAppends(t *testing.T) {
	ctx := context.Background()
	be := newSinkBackend(t)
	lock := filepath.Join(t.TempDir(), "audit.lock")
	fb := &blockingPutBackend{StorageBackend: be, entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(fb.release) }) }
	t.Cleanup(release)

	first, err := OpenBarrierSink(ctx, fb, 100, WithWriterLock(lock))
	require.NoError(t, err)
	fb.armed.Store(true)
	ev := xkms.QRDBNodeAuditEvent{Actor: "xkey", Resource: "xkey", Action: "op", Outcome: "success"}
	emitErr := make(chan error, 1)
	go func() { emitErr <- first.Emit(ctx, ev) }()
	<-fb.entered

	closeErr := make(chan error, 1)
	go func() { closeErr <- first.Close() }()
	select {
	case err := <-closeErr:
		t.Fatalf("Close returned while an append was in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_, err = OpenBarrierSink(ctx, be, 100, WithWriterLock(lock))
	require.ErrorIs(t, err, ErrAuditWriterLocked, "the writer lock is held until the append finishes")

	release()
	require.NoError(t, <-emitErr)
	require.NoError(t, <-closeErr)
	require.ErrorIs(t, first.Emit(ctx, ev), ErrBarrierSinkClosed, "a closed sink refuses appends")

	second, err := OpenBarrierSink(ctx, be, 100, WithWriterLock(lock))
	require.NoError(t, err)
	defer func() { _ = second.Close() }()
	emitN(t, second, 1)
	require.NoError(t, second.VerifyChain(ctx))
	page, err := second.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	assert.Len(t, page.Events, 2, "no record was overwritten")
}

// faultBackend fails the record Put or the Delete numbered failPut /
// failDelete (1-based, 0 never); checkpoint Puts are not counted.
type faultBackend struct {
	xkms.StorageBackend
	puts, deletes       int
	failPut, failDelete int
}

var errInjected = errors.New("injected I/O failure")

func (f *faultBackend) Put(ctx context.Context, key string, value []byte) error {
	if key == checkpointKey {
		return f.StorageBackend.Put(ctx, key, value)
	}
	f.puts++
	if f.puts == f.failPut {
		return errInjected
	}
	return f.StorageBackend.Put(ctx, key, value)
}

func (f *faultBackend) Delete(ctx context.Context, key string) error {
	f.deletes++
	if f.deletes == f.failDelete {
		return errInjected
	}
	return f.StorageBackend.Delete(ctx, key)
}

func TestBarrierSink_InterruptedLegacyMigrationResumesWithoutDuplicates(t *testing.T) {
	for _, tc := range []struct {
		name                string
		failPut, failDelete int
	}{
		{name: "second append fails", failPut: 2},
		{name: "first delete fails", failDelete: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			be := newSinkBackend(t)
			dir := filepath.Join("testdata", "legacy-backendstore")
			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			for _, f := range files {
				raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
				require.NoError(t, err)
				require.NoError(t, be.Put(ctx, f.Name(), raw))
			}

			fb := &faultBackend{StorageBackend: be, failPut: tc.failPut, failDelete: tc.failDelete}
			_, err = OpenBarrierSink(ctx, fb, 100)
			require.ErrorIs(t, err, errInjected, "the interrupted migration fails the open")

			s, err := OpenBarrierSink(ctx, be, 100)
			require.NoError(t, err, "the retry opens")
			defer func() { _ = s.Close() }()
			require.NoError(t, s.VerifyChain(ctx))
			page, err := s.Query(ctx, xkms.QRDBNodeAuditFilter{})
			require.NoError(t, err)
			require.Len(t, page.Events, len(files), "each legacy record is in the chain exactly once")
			sources := map[string]bool{}
			for _, ev := range page.Events {
				src, _ := ev.Attributes[legacySourceAttr].(string)
				assert.False(t, sources[src], "legacy record %s migrated twice", src)
				sources[src] = true
			}
			keys, err := be.List(ctx, "")
			require.NoError(t, err)
			for _, k := range keys {
				_, _, legacy := parseLegacyKey(k)
				assert.False(t, legacy, "legacy key %s left behind", k)
			}
		})
	}
}
