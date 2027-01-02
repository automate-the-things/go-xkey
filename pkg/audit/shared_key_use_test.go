package audit

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

func keyUseEvent(id string) xkms.QRDBNodeAuditEvent {
	return xkms.QRDBNodeAuditEvent{
		Actor: xkms.LocalServiceSubject, Resource: "keys", Action: "key_use", Outcome: "allow",
		Attributes: map[string]any{"backend": "software", "key_id": id, "operation": "sign", "reason": "allowed"},
	}
}

// storedKeyIDs reopens the audit records as the desktop app does and returns
// the key of each event. Opening them verifies the chain.
func storedKeyIDs(t *testing.T, barrier xkms.StorageBackend, dir string) []string {
	t.Helper()
	sink, err := OpenDataDirSink(t.Context(), barrier, dir, 100)
	require.NoError(t, err)
	defer func() { require.NoError(t, sink.Close()) }()
	require.NoError(t, sink.VerifyChain(t.Context()))
	page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	var ids []string
	for _, ev := range page.Events {
		ids = append(ids, fmt.Sprint(ev.Attributes["key_id"]))
	}
	return ids
}

func TestSharedKeyUseSink_StoresTheEventBeforeEmitReturns(t *testing.T) {
	barrier, dir := newSinkBackend(t), t.TempDir()
	var log bytes.Buffer
	sink := NewSharedKeyUseSink(barrier, dir, slog.New(slog.NewTextHandler(&log, nil)))

	interrupted, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, sink.Emit(interrupted, keyUseEvent("one")), "an interrupted command still records")

	// The sink is not closed: a process that ends now has its record stored.
	assert.Equal(t, []string{"one"}, storedKeyIDs(t, barrier, dir))
	assert.Empty(t, log.String())

	page, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	assert.False(t, page.Events[0].Timestamp.IsZero())
	require.NoError(t, sink.Close())
}

// Two commands that use keys at the same time share one chain.
func TestSharedKeyUseSink_TwoWritersKeepOneValidChain(t *testing.T) {
	barrier, dir := newSinkBackend(t), t.TempDir()
	const each = 10
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b"} {
		sink := NewSharedKeyUseSink(barrier, dir, slog.New(slog.DiscardHandler))
		wg.Go(func() {
			for i := range each {
				assert.NoError(t, sink.Emit(t.Context(), keyUseEvent(fmt.Sprint(name, i))))
			}
		})
	}
	wg.Wait()

	assert.Len(t, storedKeyIDs(t, barrier, dir), 2*each)
}

// While the desktop app holds the store, a command writes its events to the
// log, waits for the lock once only, and uses the store again when it is free.
func TestSharedKeyUseSink_LogsWhileAnotherProcessHoldsTheStore(t *testing.T) {
	barrier, dir := newSinkBackend(t), t.TempDir()
	app, err := OpenDataDirSink(t.Context(), barrier, dir, 100)
	require.NoError(t, err)
	var log bytes.Buffer
	sink := NewSharedKeyUseSink(barrier, dir, slog.New(slog.NewTextHandler(&log, nil)))

	require.NoError(t, sink.Emit(t.Context(), keyUseEvent("first")))
	start := time.Now()
	require.NoError(t, sink.Emit(t.Context(), keyUseEvent("second")))
	assert.Less(t, time.Since(start), writerLockWait, "only the first event waits for the lock")

	assert.Contains(t, log.String(), "level=INFO msg=audit component=audit operation=key_use success=true")
	assert.Contains(t, log.String(), "keyId=first")
	assert.Contains(t, log.String(), "keyId=second")
	assert.Contains(t, log.String(), "key_operation=sign")
	assert.Contains(t, log.String(), ErrAuditWriterLocked.Error())
	_, err = sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.ErrorIs(t, err, ErrAuditWriterLocked)

	require.NoError(t, app.Close())
	require.NoError(t, sink.Emit(t.Context(), keyUseEvent("third")))
	assert.Equal(t, []string{"third"}, storedKeyIDs(t, barrier, dir))
}

// The desktop app opens its store while a command is writing one event.
func TestOpenDataDirSink_WaitsForAnotherWriter(t *testing.T) {
	barrier, dir := newSinkBackend(t), t.TempDir()
	lock, err := acquireWriterLock(filepath.Join(dir, WriterLockFile))
	require.NoError(t, err)
	released := make(chan error, 1)
	time.AfterFunc(5*writerLockPoll, func() { released <- lock.release() })

	sink, err := OpenDataDirSink(t.Context(), barrier, dir, 100)
	require.NoError(t, err)
	require.NoError(t, <-released)
	require.NoError(t, sink.Close())
}

func TestSharedKeyUseSink_LogsWhatTheStoreRefuses(t *testing.T) {
	failing := &storeThenFailBackend{StorageBackend: newSinkBackend(t), armed: true}
	var log bytes.Buffer
	sink := NewSharedKeyUseSink(failing, t.TempDir(), slog.New(slog.NewTextHandler(&log, nil)))

	require.NoError(t, sink.Emit(t.Context(), keyUseEvent("refused")))

	assert.Contains(t, log.String(), "keyId=refused")
	assert.Contains(t, log.String(), errInjected.Error())
}

func TestSharedKeyUseSink_WithoutABarrierLogs(t *testing.T) {
	var log bytes.Buffer
	sink := NewSharedKeyUseSink(nil, "", slog.New(slog.NewTextHandler(&log, nil)))
	denied := keyUseEvent("token-key")
	denied.Outcome = "deny"

	require.NoError(t, sink.Emit(t.Context(), denied))

	assert.Contains(t, log.String(), "level=WARN msg=audit component=audit operation=key_use success=false")
	assert.Contains(t, log.String(), "keyId=token-key")
	assert.Contains(t, log.String(), "outcome=deny")
	_, err := sink.Query(t.Context(), xkms.QRDBNodeAuditFilter{})
	require.ErrorIs(t, err, ErrKeyUseLogOnly)
}

func TestOpenDataDirSink_NilBarrier(t *testing.T) {
	_, err := OpenDataDirSink(t.Context(), nil, t.TempDir(), 100)
	require.Error(t, err)
}
