package audit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// An event whose record persisted but whose checkpoint failed is still
// returned by Query before any reopen.
func TestBarrierSink_CheckpointFailureKeepsPersistedEventQueryable(t *testing.T) {
	ctx := context.Background()
	fb := &checkpointFaultBackend{StorageBackend: newSinkBackend(t)}
	s, err := OpenBarrierSink(ctx, fb, 100)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	emitN(t, s, 2)

	fb.armed = true
	third := xkms.QRDBNodeAuditEvent{Actor: "xkey", Resource: "xkey", Action: "third", Outcome: "success"}
	require.ErrorIs(t, s.Emit(ctx, third), errInjected, "record 3 is written, its checkpoint fails")
	exists, err := fb.Exists(ctx, recordKey(3))
	require.NoError(t, err)
	require.True(t, exists, "record 3 is durable")
	page, err := s.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 3, "the durable record is queryable")
	require.Equal(t, "third", page.Events[2].Action)

	fb.armed = false
	emitN(t, s, 1)
	page, err = s.Query(ctx, xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 4, "recovery keeps every durable record queryable")
	require.NoError(t, s.VerifyChain(ctx))
}
