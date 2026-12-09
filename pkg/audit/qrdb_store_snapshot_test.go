package audit

import (
	"context"
	"sync"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// pageHookSink is a go-qrdb sink that runs a hook after its first page query.
type pageHookSink struct {
	xkms.QRDBNodeAuditLogger
	once sync.Once
	hook func()
}

func (p *pageHookSink) Query(ctx context.Context, f xkms.QRDBNodeAuditFilter) (*xkms.QRDBNodeAuditPage, error) {
	page, err := p.QRDBNodeAuditLogger.Query(ctx, f)
	p.once.Do(p.hook)
	return page, err
}

// TestQRDBStore_QueryExcludesWritesBetweenPages proves a Query that walks
// several pages of a full ring sees a stable snapshot: writes that would
// evict unread entries wait until the walk ends.
func TestQRDBStore_QueryExcludesWritesBetweenPages(t *testing.T) {
	const capacity = 3 * qrdbQueryPageSize
	sink := &pageHookSink{QRDBNodeAuditLogger: xkms.NewQRDBAuditRingBuffer(capacity)}
	store, err := NewQRDBStore(sink)
	if err != nil {
		t.Fatalf("NewQRDBStore: %v", err)
	}
	sink.once.Do(func() {}) // no hook while filling
	for i := 0; i < capacity; i++ {
		if err := store.LogServiceEvent(OperationType("svc.fill"), nil); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}

	writes := make(chan struct{})
	sink.once = sync.Once{}
	sink.hook = func() {
		go func() {
			defer close(writes)
			for i := 0; i < 2*qrdbQueryPageSize; i++ {
				_ = store.LogServiceEvent(OperationType("svc.evict"), nil)
			}
		}()
		// Give the concurrent writes the chance to evict unread pages; with
		// the walk holding the store, they cannot start before it ends.
		select {
		case <-writes:
		case <-time.After(300 * time.Millisecond):
		}
	}

	got, err := store.Query(QueryFilter{})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	<-writes
	if len(got) != capacity {
		t.Fatalf("Query returned %d events, want the %d present when it started", len(got), capacity)
	}
	for i, e := range got {
		if e.Operation != OperationType("svc.fill") {
			t.Fatalf("event %d operation = %q, want svc.fill (a write ran inside the walk)", i, e.Operation)
		}
	}
}
