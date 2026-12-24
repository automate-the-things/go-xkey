package audit

import (
	"context"
	"fmt"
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
