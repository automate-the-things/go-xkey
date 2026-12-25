package audit

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// startupStore returns a ring-backed store holding three distinct events.
func startupStore(t *testing.T) *QRDBStore {
	t.Helper()
	store, err := NewQRDBStartupStore(16)
	require.NoError(t, err)
	require.NoError(t, store.LogServiceEvent(OpServiceStarted, nil))
	require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", "k1", true, nil, 1))
	require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", "k2", true, nil, 1))
	return store
}

// TestQRDBStore_RefusesWritesBeyondThePendingBound: a store on a ring keeps
// each accepted event for replay and refuses a write past its bound rather
// than lose an unpersisted event; KeepInMemory ends the bound.
func TestQRDBStore_RefusesWritesBeyondThePendingBound(t *testing.T) {
	store, err := NewQRDBStartupStore(2)
	require.NoError(t, err)
	store.pendingLimit = 3
	for _, k := range []string{"k1", "k2", "k3"} {
		require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", k, true, nil, 1))
	}
	err = store.LogKeyOperation(OpKeyCreated, "software", "k4", true, nil, 1)
	require.ErrorIs(t, err, ErrAuditPendingFull)
	require.Len(t, store.pending, 3, "the refused event is not pending")

	store.KeepInMemory()
	require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", "k4", true, nil, 1))
	require.Empty(t, store.pending)
}


// logTouchTo logs one presence record of the request id to store.
func logTouchTo(store *QRDBStore, op OperationType, id string) error {
	return store.LogUserPresenceEvent(op, "fido2", op != OpUserPresenceCancelled, map[string]any{DetailRequestID: id})
}

// fullStartupStore returns a store whose last pending slot went to the request
// "a", and which turned away the confirmation and the refusal of that request.
func fullStartupStore(t *testing.T) *QRDBStore {
	t.Helper()
	store, err := NewQRDBStartupStore(1) // the ring evicts the first event
	require.NoError(t, err)
	store.pendingLimit = 2
	require.NoError(t, store.LogServiceEvent(OpServiceStarted, nil))
	require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "a"))
	for _, op := range []OperationType{OpUserPresenceConfirmed, OpUserPresenceCancelled, OpUserPresenceCancelled} {
		require.ErrorIs(t, logTouchTo(store, op, "a"), ErrAuditPendingFull)
	}
	return store
}

// The refusal of a touch that found the pending bound reached follows its request
// into the persistent chain, once, also when the replay has to be repeated.
func TestQRDBStore_RefusalBeyondThePendingBound(t *testing.T) {
	store := fullStartupStore(t)
	// The slot is taken, so nothing else is kept: a request that is not pending,
	// a refusal that names none, and one that no persistent sink takes.
	require.ErrorIs(t, logTouchTo(store, OpUserPresenceCancelled, "b"), ErrAuditPendingFull)
	require.ErrorIs(t, store.LogUserPresenceEvent(OpUserPresenceCancelled, "fido2", false, nil), ErrAuditPendingFull)
	require.Len(t, store.refusals, 1)
	require.Len(t, store.pending, 2)

	be := &faultBackend{StorageBackend: newSinkBackend(t), failPut: 3}
	dst, err := OpenBarrierSink(t.Context(), be, 100)
	require.NoError(t, err)
	require.Error(t, store.MoveTo(dst), "the refusal is the third record")
	require.NoError(t, store.MoveTo(dst))
	defer func() { _ = store.Close() }()
	assertChain(t, dst, OpServiceStarted, OpUserPresenceRequested, OpUserPresenceCancelled)

	require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "c"))
	require.Empty(t, store.refusals)
}

// A refusal that does not encode would fail every replay, so it is not kept.
func TestQRDBStore_RefusalThatDoesNotEncodeIsNotKept(t *testing.T) {
	store, err := NewQRDBStartupStore(1)
	require.NoError(t, err)
	store.pendingLimit = 1
	require.NoError(t, logTouchTo(store, OpUserPresenceRequested, "a"))
	details := map[string]any{DetailRequestID: "a", "func": func() {}}
	require.ErrorIs(t, store.LogUserPresenceEvent(OpUserPresenceCancelled, "fido2", false, details), ErrAuditPendingFull)
	require.Empty(t, store.refusals)
}

// brokenSink takes no event.
type brokenSink struct{ xkms.QRDBNodeAuditLogger }

func (brokenSink) Emit(context.Context, xkms.QRDBNodeAuditEvent) error { return errInjected }

// A store that stays in memory gets the refusal at the end of the tracking. If its
// sink does not take it, the log of the process says so.
func TestQRDBStore_KeepInMemoryStoresTheRefusal(t *testing.T) {
	store := fullStartupStore(t)
	store.KeepInMemory()
	page, err := store.sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	require.Equal(t, string(OpUserPresenceCancelled), page.Events[0].Action)

	store = fullStartupStore(t)
	store.sink = brokenSink{store.sink}
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(previous)
	store.KeepInMemory()
	require.Contains(t, log.String(), "the refusal of a touch is lost")
}

// A persistent file sink holds every event it accepts, so the store keeps no
// replay copy for it: writes beyond the pending bound succeed, whether the
// file sink is the first sink or the one the startup ring moved into.
func TestQRDBStore_FileSinkWritesBeyondThePendingBound(t *testing.T) {
	newFile := func(t *testing.T) xkms.QRDBNodeAuditLogger {
		t.Helper()
		file, err := xkms.NewQRDBAuditFileLogger(filepath.Join(t.TempDir(), "audit.log"))
		require.NoError(t, err)
		return file
	}
	writeBeyond := func(t *testing.T, store *QRDBStore) {
		t.Helper()
		store.pendingLimit = 3
		for i := 0; i < 2*store.pendingLimit; i++ {
			require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", fmt.Sprintf("k%d", i), true, nil, 1))
		}
		require.Empty(t, store.pending, "a file sink needs no replay copy")
	}

	t.Run("first sink", func(t *testing.T) {
		store, err := NewQRDBStore(newFile(t))
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		writeBeyond(t, store)
	})
	t.Run("moved from the startup ring", func(t *testing.T) {
		store := startupStore(t)
		require.NotEmpty(t, store.pending, "the startup ring tracks its events")
		require.NoError(t, store.MoveTo(newFile(t)))
		t.Cleanup(func() { _ = store.Close() })
		writeBeyond(t, store)
	})
}

// countByResource walks the whole sink and counts the events per resource.
func countByResource(t *testing.T, sink xkms.QRDBNodeAuditLogger) map[string]int {
	t.Helper()
	got := map[string]int{}
	require.NoError(t, walkSink(context.Background(), sink, xkms.QRDBNodeAuditFilter{}, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
		got[ev.Resource+"/"+ev.Action]++
		return true, nil
	}))
	return got
}

// A replay that fails part way and is retried into the reopened chain
// stores each event exactly once.
func TestQRDBStore_MoveToRetryAfterPartialReplayIsIdempotent(t *testing.T) {
	ctx := context.Background()
	// Each case wraps the backend and returns the fault switch, armed after the open.
	cases := map[string]func(be xkms.StorageBackend) (xkms.StorageBackend, func()){
		"record put fails on the second event": func(be xkms.StorageBackend) (xkms.StorageBackend, func()) {
			return &faultBackend{StorageBackend: be, failPut: 2}, func() {}
		},
		"checkpoint put fails after the first event": func(be xkms.StorageBackend) (xkms.StorageBackend, func()) {
			cf := &checkpointFaultBackend{StorageBackend: be}
			return cf, func() { cf.armed = true }
		},
	}
	for name, wrap := range cases {
		t.Run(name, func(t *testing.T) {
			store := startupStore(t)
			want := countByResource(t, store.sink)
			require.Len(t, want, 3)

			be := newSinkBackend(t)
			fb, arm := wrap(be)
			dst, err := OpenBarrierSink(ctx, fb, 100)
			require.NoError(t, err)
			arm()
			require.Error(t, store.MoveTo(dst), "the replay fails part way")
			require.NoError(t, dst.Close())

			dst, err = OpenBarrierSink(ctx, be, 100)
			require.NoError(t, err)
			require.NoError(t, store.MoveTo(dst), "the retry replays into the reopened chain")
			defer func() { _ = store.Close() }()
			require.NoError(t, dst.VerifyChain(ctx))
			for k, n := range countByResource(t, dst) {
				require.Equalf(t, 1, n, "event %s stored %d times", k, n)
			}
			require.Equal(t, want, countByResource(t, dst))
		})
	}
}

// A retried replay checks the whole persisted chain, not the destination's
// bounded ring: events persisted before the failure that the reopened ring
// no longer holds are not appended again.
func TestQRDBStore_MoveToRetryChecksChainBeyondTheRing(t *testing.T) {
	ctx := context.Background()
	store := startupStore(t)
	require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", "k3", true, nil, 1))
	want := countByResource(t, store.sink)
	require.Len(t, want, 4)

	be := newSinkBackend(t)
	// The ring holds two events; the fourth record put fails, so three
	// events reach the chain and only the last two of them are in the ring.
	dst, err := OpenBarrierSink(ctx, &faultBackend{StorageBackend: be, failPut: 4}, 2)
	require.NoError(t, err)
	require.Error(t, store.MoveTo(dst), "the replay fails part way")
	require.NoError(t, dst.Close())

	dst, err = OpenBarrierSink(ctx, be, 2)
	require.NoError(t, err)
	require.NoError(t, store.MoveTo(dst), "the retry replays into the reopened chain")
	defer func() { _ = store.Close() }()
	require.NoError(t, dst.VerifyChain(ctx))

	got := map[string]int{}
	_, _, err = dst.walk(ctx, func(ev xkms.QRDBNodeAuditEvent) error {
		got[ev.Resource+"/"+ev.Action]++
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, want, got, "the durable chain holds each event exactly once")
}

// An event evicted from the start-up ring is replayed from the pending copy
// taken when Log accepted it: a caller that later mutates the details map
// (or a nested map or slice in it) does not change what MoveTo persists.
func TestQRDBStore_MoveToReplaysEvictedEventAsAccepted(t *testing.T) {
	ctx := context.Background()
	store, err := NewQRDBStartupStore(1)
	require.NoError(t, err)
	nested := map[string]any{"k": "v"}
	list := []any{"a"}
	details := map[string]any{"who": "alice", "nested": nested, "list": list}
	require.NoError(t, store.Log(Entry{
		Operation: OpKeyCreated, Backend: "software", KeyID: "k1", Success: true, Details: details,
	}))
	require.NoError(t, store.LogKeyOperation(OpKeyCreated, "software", "k2", true, nil, 1))

	details["who"] = "mallory"
	details["added"] = "x"
	nested["k"] = "changed"
	list[0] = "changed"

	dst, err := OpenBarrierSink(ctx, newSinkBackend(t), 4)
	require.NoError(t, err)
	require.NoError(t, store.MoveTo(dst))
	defer func() { _ = store.Close() }()

	var got map[string]any
	_, _, err = dst.walk(ctx, func(ev xkms.QRDBNodeAuditEvent) error {
		if ev.Resource == "key:k1" {
			got, _ = ev.Attributes[attrDetails].(map[string]any)
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		"who":    "alice",
		"nested": map[string]any{"k": "v"},
		"list":   []any{"a"},
	}, got, "replay persists the details Log accepted")
}
