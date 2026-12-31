package audit

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// keyUseAction is the action go-xkms records a key-use decision under.
const keyUseAction = "key_use"

// switchedSink is a go-qrdb ring whose writes fail while down is set.
type switchedSink struct {
	xkms.QRDBNodeAuditLogger
	down error
}

func (s *switchedSink) Emit(ctx context.Context, ev xkms.QRDBNodeAuditEvent) error {
	if s.down != nil {
		return s.down
	}
	return s.QRDBNodeAuditLogger.Emit(ctx, ev)
}

// newSwitchedStore returns a store on a sink a test can take down.
func newSwitchedStore(t *testing.T) (*QRDBStore, *switchedSink) {
	t.Helper()
	sink := &switchedSink{QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(2 * keyUseRingCapacity)}
	store, err := NewQRDBStore(sink)
	require.NoError(t, err)
	return store, sink
}

// storedActions returns the actions sink holds, oldest first.
func storedActions(t *testing.T, sink xkms.QRDBNodeAuditLogger) []string {
	t.Helper()
	var actions []string
	require.NoError(t, walkSink(t.Context(), sink, xkms.QRDBNodeAuditFilter{}, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		actions = append(actions, ev.Action)
		return true, nil
	}))
	return actions
}

// A signature by a service with the store's sink is a record of the store,
// and MoveTo carries one made during start-up into the persistent sink.
func TestQRDBStore_KeyUseSinkRecordsASignature(t *testing.T) {
	store, err := NewQRDBStartupStore(16)
	require.NoError(t, err)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.AutoInitialize(&xkms.AutoConfig{KeyUseAudit: store.KeyUseSink()}))
	service, err := xkms.Get()
	require.NoError(t, err)
	_, err = service.GenerateKey(t.Context(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "audited", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = service.Sign(t.Context(), &transport.SignRequest{
		Backend: "software", KeyID: "audited", Data: []byte("data"),
	})
	require.NoError(t, err)

	next := xkms.NewQRDBAuditRingBuffer(16)
	require.NoError(t, store.MoveTo(next))

	assert.Contains(t, storedActions(t, next), keyUseAction)
}

func TestQRDBStore_KeyUseSinkHoldsWhatTheStoreCannotWrite(t *testing.T) {
	flushes := map[string]func(*testing.T, *QRDBStore, xkms.QRDBNodeAuditLogger){
		"the next decision": func(t *testing.T, _ *QRDBStore, sink xkms.QRDBNodeAuditLogger) {
			require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: "last"}))
		},
		"a query": func(t *testing.T, _ *QRDBStore, sink xkms.QRDBNodeAuditLogger) {
			page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
			require.NoError(t, err)
			assert.Len(t, page.Events, 2)
		},
		"closing the sink": func(t *testing.T, _ *QRDBStore, sink xkms.QRDBNodeAuditLogger) {
			require.NoError(t, sink.Close())
		},
	}
	for name, flush := range flushes {
		t.Run(name, func(t *testing.T) {
			store, inner := newSwitchedStore(t)
			sink := store.KeyUseSink()
			inner.down = errSinkDown

			require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: "first"}), "the key use goes ahead")
			require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: "second"}))
			_, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
			require.ErrorIs(t, err, errSinkDown, "a partial read is not reported as complete")
			require.ErrorIs(t, sink.Close(), errSinkDown)

			inner.down = nil
			flush(t, store, sink)

			got := storedActions(t, inner)
			require.GreaterOrEqual(t, len(got), 2)
			assert.Equal(t, []string{"first", "second"}, got[:2])
			require.NoError(t, store.LogServiceEvent(OpServiceStarted, nil), "the store is still open")
		})
	}
}

func TestQRDBStore_KeyUseSinkDropsTheOldestHeldDecision(t *testing.T) {
	store, inner := newSwitchedStore(t)
	sink := store.KeyUseSink()
	inner.down = errSinkDown
	for i := range keyUseRingCapacity + 2 {
		require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: fmt.Sprint(i)}))
	}

	inner.down = nil
	require.NoError(t, sink.Close())

	got := storedActions(t, inner)
	require.Len(t, got, keyUseRingCapacity)
	assert.Equal(t, "2", got[0])
	assert.Equal(t, fmt.Sprint(keyUseRingCapacity+1), got[len(got)-1])
}

// captureDefaultLog routes slog.Default into a buffer, as JSON, for the rest
// of the test.
//
// slog.SetDefault also points package log at the new handler and clears its
// flags, and setting the earlier logger again does not undo that. Without the
// repair below, the message of a log.Fatal in any later test would go to the
// buffer of this one, and the test program would end without a word.
func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	logs := &bytes.Buffer{}
	previous := slog.Default()
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		// The logger first: slog.SetDefault may change package log again.
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	return logs
}

// TestCaptureDefaultLog_RestoresPackageLog verifies that package log and the default slog
// logger write to their earlier writer again, with the earlier flags and
// prefix, once the test that captured the log has ended.
func TestCaptureDefaultLog_RestoresPackageLog(t *testing.T) {
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	earlier := &bytes.Buffer{}
	log.SetOutput(earlier)
	log.SetFlags(log.Lmsgprefix)
	log.SetPrefix("earlier: ")

	var captured *bytes.Buffer
	t.Run("capture", func(t *testing.T) {
		captured = captureDefaultLog(t)
		log.SetPrefix("capture: ")
		slog.Warn("during the capture")
	})
	log.Print("after the capture")
	slog.Warn("slog after the capture")

	assert.Contains(t, captured.String(), "during the capture")
	assert.NotContains(t, earlier.String(), "during the capture")
	assert.NotContains(t, captured.String(), "after the capture", "the buffer of an ended test must get nothing more")
	assert.Contains(t, earlier.String(), "earlier: after the capture", "package log must write to its earlier writer")
	assert.Contains(t, earlier.String(), "slog after the capture", "slog must write to its earlier writer")
	assert.Same(t, earlier, log.Writer())
	assert.Equal(t, log.Lmsgprefix, log.Flags())
	assert.Equal(t, "earlier: ", log.Prefix())
}

// Each decision the full memory drops is logged with what it says and counted,
// apart from the failed writes, which drop nothing until the memory is full.
func TestQRDBStore_KeyUseSinkCountsEachDroppedDecision(t *testing.T) {
	logs := captureDefaultLog(t)
	store, inner := newSwitchedStore(t)
	sink := store.KeyUseSink()
	inner.down = errSinkDown
	emit := func(key string) {
		require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{
			Action: keyUseAction, Attributes: map[string]any{"key_id": key},
		}))
	}

	for i := range keyUseRingCapacity {
		emit(fmt.Sprint("key-", i))
	}
	assert.Zero(t, store.keyUseDropped)
	assert.NotContains(t, logs.String(), "event dropped")

	emit("one-more")
	emit("two-more")

	assert.EqualValues(t, 2, store.keyUseDropped)
	assert.Equal(t, 2, strings.Count(logs.String(), "event dropped"))
	assert.Contains(t, logs.String(), `"dropped_total":2`)
	assert.Contains(t, logs.String(), `"attributes":{"key_id":"key-0"}`)
	assert.Contains(t, logs.String(), `"attributes":{"key_id":"key-1"}`)
	assert.NotContains(t, logs.String(), `"attributes":{"key_id":"key-2"}`)
}

// closingSink records the events it held when it was closed.
type closingSink struct {
	*switchedSink
	t        *testing.T
	atClose  []string
	closeErr error
}

func (s *closingSink) Close() error {
	s.atClose = storedActions(s.t, s.switchedSink)
	return s.closeErr
}

func TestQRDBStore_CloseWritesHeldKeyUseDecisions(t *testing.T) {
	inner := &closingSink{t: t, switchedSink: &switchedSink{
		QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(8), down: errSinkDown,
	}}
	store, err := NewQRDBStore(inner)
	require.NoError(t, err)
	require.NoError(t, store.KeyUseSink().Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: "held"}))
	require.ErrorIs(t, store.Close(), errSinkDown, "a decision that is lost is reported")

	inner.down = nil
	require.NoError(t, store.Close())

	assert.Equal(t, []string{"held"}, inner.atClose)
}

// Key-use decisions made during start-up have a limit of their own: they take no
// room from the touches, and one beyond that limit is held until the move.
func TestQRDBStore_KeyUseLeavesTheLimitToTheTouches(t *testing.T) {
	store, err := NewQRDBStartupStore(1) // the ring evicts
	require.NoError(t, err)
	store.pendingLimit = 2
	sink := store.KeyUseSink()
	for range 3 {
		require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
	}
	require.Len(t, store.keyUseHeld, 1)
	require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "a"))
	require.NoError(t, logTouchTo(store, OpUserPresenceConfirmed, "a"))
	require.ErrorIs(t, logTouchTo(store, OpUserPresenceRequested, "b"), ErrAuditPendingFull)

	dst, err := OpenBarrierSink(t.Context(), newSinkBackend(t), 100)
	require.NoError(t, err)
	require.NoError(t, store.MoveTo(dst))
	defer func() { _ = store.Close() }()

	assertChain(t, dst, keyUseAction, keyUseAction, OpUserPresenceRequested, OpUserPresenceConfirmed, keyUseAction)
	require.Empty(t, store.keyUseHeld)
	require.Zero(t, store.pendingKeyUse)
}

// A decision that the persistent sink does not take after the move stays held.
func TestQRDBStore_KeyUseStaysHeldWhenTheMoveCannotWriteIt(t *testing.T) {
	store, err := NewQRDBStartupStore(4)
	require.NoError(t, err)
	store.pendingLimit = 0
	require.NoError(t, store.KeyUseSink().Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
	next := &switchedSink{QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(4), down: errSinkDown}

	require.NoError(t, store.MoveTo(next))
	require.Len(t, store.keyUseHeld, 1)

	next.down = nil
	require.NoError(t, store.KeyUseSink().Close())
	assert.Equal(t, []string{keyUseAction}, storedActions(t, next))
}

// A write that stores a decision and still fails puts it into the chain once,
// also when a touch is recorded before the decision is tried again.
func TestQRDBStore_KeyUseStoredByAFailedWriteIsNotStoredAgain(t *testing.T) {
	backends := map[string]func(xkms.StorageBackend) (be xkms.StorageBackend, armed *bool){
		"the checkpoint fails": func(be xkms.StorageBackend) (xkms.StorageBackend, *bool) {
			f := &checkpointFaultBackend{StorageBackend: be}
			return f, &f.armed
		},
		"the record is stored with an error": func(be xkms.StorageBackend) (xkms.StorageBackend, *bool) {
			f := &storeThenFailBackend{StorageBackend: be}
			return f, &f.armed
		},
	}
	for name, open := range backends {
		for _, touch := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, touch between %t", name, touch), func(t *testing.T) {
				be, armed := open(newSinkBackend(t))
				dst, err := OpenBarrierSink(t.Context(), be, 100)
				require.NoError(t, err)
				store, err := NewQRDBStore(dst)
				require.NoError(t, err)
				defer func() { _ = store.Close() }()
				sink := store.KeyUseSink()

				*armed = true
				require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
				require.Len(t, store.keyUseHeld, 1, "it is held while the storage fails")
				*armed = false
				want := []OperationType{keyUseAction}
				if touch {
					require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "a"))
					want = append(want, OpUserPresenceRequested)
				}
				require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))

				assertChain(t, dst, append(want, keyUseAction)...)
			})
		}
	}
}

// A decision whose failed write stored nothing is written by the next try, and
// reported when the sink was closed first.
func TestQRDBStore_KeyUseOfAFailedWriteIsStoredLater(t *testing.T) {
	be := &faultBackend{StorageBackend: newSinkBackend(t), failPut: 1}
	dst, err := OpenBarrierSink(t.Context(), be, 100)
	require.NoError(t, err)
	store, err := NewQRDBStore(dst)
	require.NoError(t, err)
	sink := store.KeyUseSink()
	require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
	require.Len(t, store.keyUseHeld, 1)
	require.NoError(t, sink.Close())
	assertChain(t, dst, keyUseAction)

	be.failPut = be.puts + 1
	require.NoError(t, sink.Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
	require.NoError(t, dst.Close())
	require.ErrorIs(t, store.Close(), ErrBarrierSinkClosed)
}

// Close writes the held decision and the refusal the limit turned away, and
// reports both when the sink takes neither.
func TestQRDBStore_CloseWritesHeldDecisionsAndRefusals(t *testing.T) {
	for _, down := range []bool{false, true} {
		t.Run(fmt.Sprintf("sink down %t", down), func(t *testing.T) {
			inner := &closingSink{t: t, switchedSink: &switchedSink{QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(8)}}
			store, err := newTrackingStore(inner)
			require.NoError(t, err)
			store.pendingLimit = 1
			require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "a"))
			require.ErrorIs(t, logTouchTo(store, OpUserPresenceCancelled, "a"), ErrAuditPendingFull)
			inner.down = errSinkDown
			require.NoError(t, store.KeyUseSink().Emit(t.Context(), xkms.QRDBNodeAuditEvent{Action: keyUseAction}))
			if down {
				err := store.Close()
				require.ErrorIs(t, err, errSinkDown)
				require.Equal(t, 2, strings.Count(err.Error(), errSinkDown.Error()), "the decision and the refusal")
				return
			}
			inner.down = nil
			require.NoError(t, store.Close())
			assert.Equal(t, []string{string(OpUserPresenceRequested), string(OpUserPresenceCancelled), keyUseAction}, inner.atClose,
				"in the order of their times")
		})
	}
}

// Closing the persistent sink stores the refusal it kept, or reports it.
func TestBarrierSink_CloseStoresTheKeptRefusal(t *testing.T) {
	for _, down := range []bool{false, true} {
		t.Run(fmt.Sprintf("storage down %t", down), func(t *testing.T) {
			be := newSinkBackend(t)
			fb := &checkpointFaultBackend{StorageBackend: be, armed: false}
			dst, err := OpenBarrierSink(t.Context(), fb, 100)
			require.NoError(t, err)
			fb.armed = true
			require.ErrorIs(t, dst.Emit(t.Context(), touchEvent(OpUserPresenceConfirmed, "a")), errInjected)
			require.ErrorIs(t, dst.Emit(t.Context(), touchEvent(OpUserPresenceCancelled, "a")), errInjected)
			fb.armed = down
			if down {
				require.ErrorIs(t, dst.Close(), errInjected)
				return
			}
			require.NoError(t, dst.Close())
			reopened, err := OpenBarrierSink(t.Context(), be, 100)
			require.NoError(t, err)
			defer func() { _ = reopened.Close() }()
			assertChain(t, reopened, OpUserPresenceConfirmed, OpUserPresenceCancelled)
		})
	}
}
