package audit

import (
	"context"
	"fmt"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// TestQRDBSinkContract pins the semantics of the pinned go-qrdb audit sink
// that walkSink relies on: ascending timestamp order, From inclusive and To
// exclusive, a page size of at most qrdbQueryPageSize served in full, and an
// empty Next exactly when the page holds every remaining match.
func TestQRDBSinkContract(t *testing.T) {
	ctx := context.Background()
	const n = qrdbQueryPageSize + 5
	sink := xkms.NewQRDBAuditRingBuffer(2 * n)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// Emit in reverse order so the page order comes from the sink's sort.
	for i := n - 1; i >= 0; i-- {
		ev := xkms.QRDBNodeAuditEvent{
			Timestamp: base.Add(time.Duration(i) * time.Microsecond),
			Action:    fmt.Sprintf("op.%d", i),
		}
		if err := sink.Emit(ctx, ev); err != nil {
			t.Fatalf("Emit %d: %v", i, err)
		}
	}

	t.Run("page size and order", func(t *testing.T) {
		page, err := sink.Query(ctx, xkms.QRDBNodeAuditFilter{Limit: qrdbQueryPageSize})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(page.Events) != qrdbQueryPageSize || page.Next == "" {
			t.Fatalf("page = %d events, Next %q; want a full page of %d with Next set", len(page.Events), page.Next, qrdbQueryPageSize)
		}
		for i := 1; i < len(page.Events); i++ {
			if !page.Events[i-1].Timestamp.Before(page.Events[i].Timestamp) {
				t.Fatalf("event %d not after event %d", i, i-1)
			}
		}
		if !page.Events[0].Timestamp.Equal(base) {
			t.Fatalf("first event %v, want the oldest %v", page.Events[0].Timestamp, base)
		}
	})

	t.Run("limit above the page size is clamped", func(t *testing.T) {
		page, err := sink.Query(ctx, xkms.QRDBNodeAuditFilter{Limit: 10 * qrdbQueryPageSize})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(page.Events) > qrdbQueryPageSize || page.Next == "" {
			t.Fatalf("page = %d events, Next %q; walkSink's page size exceeds the sink's", len(page.Events), page.Next)
		}
	})

	t.Run("From inclusive, To exclusive, last page has no Next", func(t *testing.T) {
		from := base.Add(10 * time.Microsecond)
		to := base.Add(20 * time.Microsecond)
		page, err := sink.Query(ctx, xkms.QRDBNodeAuditFilter{From: from, To: to, Limit: qrdbQueryPageSize})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(page.Events) != 10 || page.Next != "" {
			t.Fatalf("page = %d events, Next %q; want 10 and no Next", len(page.Events), page.Next)
		}
		if !page.Events[0].Timestamp.Equal(from) || !page.Events[9].Timestamp.Before(to) {
			t.Fatalf("bounds = [%v, %v], want [%v, %v)", page.Events[0].Timestamp, page.Events[9].Timestamp, from, to)
		}
	})

	t.Run("walkSink visits every event once in order", func(t *testing.T) {
		var seen []time.Time
		err := walkSink(ctx, sink, xkms.QRDBNodeAuditFilter{}, func(ev xkms.QRDBNodeAuditEvent) (bool, error) {
			seen = append(seen, ev.Timestamp)
			return true, nil
		})
		if err != nil {
			t.Fatalf("walkSink: %v", err)
		}
		if len(seen) != n {
			t.Fatalf("walkSink visited %d events, want %d", len(seen), n)
		}
		for i, ts := range seen {
			if want := base.Add(time.Duration(i) * time.Microsecond); !ts.Equal(want) {
				t.Fatalf("event %d at %v, want %v", i, ts, want)
			}
		}
	})
}
