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

package sharecustody

import (
	"context"
	"errors"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// errFaultInjected is a sentinel error returned by faultyBackend to simulate
// a storage fault unrelated to any "not found" condition.
var errFaultInjected = errors.New("sharecustody: injected storage fault")

// faultyBackend wraps a real storage backend and injects failures on
// selected operations, letting tests exercise the raw-error propagation
// paths in backendShareStore without a mock framework.
type faultyBackend struct {
	xkms.StorageBackend
	failExists bool
	failPut    bool
	failGet    bool
	failScan   bool
}

func (f *faultyBackend) Exists(ctx context.Context, key string) (bool, error) {
	if f.failExists {
		return false, errFaultInjected
	}
	return f.StorageBackend.Exists(ctx, key)
}

func (f *faultyBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if f.failPut {
		return false, errFaultInjected
	}
	return f.StorageBackend.PutIfAbsent(ctx, key, value)
}

func (f *faultyBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if f.failGet {
		return nil, errFaultInjected
	}
	return f.StorageBackend.Get(ctx, key)
}

func (f *faultyBackend) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if f.failScan {
		return errFaultInjected
	}
	return f.StorageBackend.Scan(ctx, prefix, fn)
}

// TestBackendShareStore_Save_PutError verifies Save propagates a raw backend
// error from the write, rather than swallowing it or misreporting
// ErrHoldingExists.
func TestBackendShareStore_Save_PutError(t *testing.T) {
	backend := &faultyBackend{StorageBackend: xkms.NewStorageMemory(), failPut: true}
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}

	err = store.Save(context.Background(), sampleHolding(t, "ops"))
	if !errors.Is(err, errFaultInjected) {
		t.Fatalf("Save() = %v, want errFaultInjected", err)
	}
}

// TestBackendShareStore_Save_MarshalError verifies Save propagates a JSON
// marshal error. time.Time.MarshalJSON genuinely fails for years outside
// [0, 9999], giving a real (not synthetic) marshal failure.
func TestBackendShareStore_Save_MarshalError(t *testing.T) {
	store, err := NewBackendShareStore(xkms.NewStorageMemory(), BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}

	entry := sampleHolding(t, "ops")
	entry.StoredAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

	err = store.Save(context.Background(), entry)
	if err == nil {
		t.Fatal("Save() = nil, want marshal error")
	}
	if errors.Is(err, ErrHoldingExists) {
		t.Fatalf("Save() = %v, want a marshal error not ErrHoldingExists", err)
	}
}

// TestBackendShareStore_Load_GetError verifies Load propagates a raw backend
// error, rather than translating it to ErrHoldingNotFound, when the failure is
// unrelated to a missing key.
func TestBackendShareStore_Load_GetError(t *testing.T) {
	backend := &faultyBackend{StorageBackend: xkms.NewStorageMemory()}
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}

	entry := sampleHolding(t, "ops")
	if err := store.Save(context.Background(), entry); err != nil {
		t.Fatalf("Save: %v", err)
	}

	backend.failGet = true
	loaded, err := store.Load(context.Background(), entry.Name)
	if !errors.Is(err, errFaultInjected) {
		t.Fatalf("Load() err = %v, want errFaultInjected", err)
	}
	if loaded != nil {
		t.Fatalf("Load() entry = %+v, want nil", loaded)
	}
}

// TestBackendShareStore_Load_UnmarshalError verifies Load surfaces a JSON
// decode error when the persisted value is corrupt.
func TestBackendShareStore_Load_UnmarshalError(t *testing.T) {
	backend := xkms.NewStorageMemory()
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	bss := store.(*backendShareStore)

	k := bss.key("ops")
	if err := backend.Put(context.Background(), k, []byte("not-json")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	loaded, err := store.Load(context.Background(), "ops")
	if !errors.Is(err, ErrHoldingUnreadable) {
		t.Fatalf("Load() = %v, want ErrHoldingUnreadable", err)
	}
	if loaded != nil {
		t.Fatalf("Load() entry = %+v, want nil", loaded)
	}
}

// TestBackendShareStore_List_ScanError verifies List propagates a raw
// backend error encountered while scanning.
func TestBackendShareStore_List_ScanError(t *testing.T) {
	backend := &faultyBackend{StorageBackend: xkms.NewStorageMemory(), failScan: true}
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}

	entries, err := store.List(context.Background())
	if !errors.Is(err, errFaultInjected) {
		t.Fatalf("List() err = %v, want errFaultInjected", err)
	}
	if entries != nil {
		t.Fatalf("List() entries = %+v, want nil", entries)
	}
}

// TestBackendShareStore_List_UnmarshalError verifies List surfaces a JSON
// decode error when a scanned value is corrupt.
func TestBackendShareStore_List_UnmarshalError(t *testing.T) {
	backend := xkms.NewStorageMemory()
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	bss := store.(*backendShareStore)

	k := bss.key("ops")
	if err := backend.Put(context.Background(), k, []byte("not-json")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	entries, err := store.List(context.Background())
	var named *HoldingError
	if !errors.Is(err, ErrHoldingUnreadable) || !errors.As(err, &named) || named.Name != "ops" {
		t.Fatalf("List() = %v, want ErrHoldingUnreadable that names ops", err)
	}
	if entries != nil {
		t.Fatalf("List() entries = %+v, want nil", entries)
	}
}

// TestBackendShareStore_Delete_ExistsError verifies Delete propagates a raw
// backend error from the existence check, rather than misreporting
// ErrHoldingNotFound.
func TestBackendShareStore_Delete_ExistsError(t *testing.T) {
	backend := &faultyBackend{StorageBackend: xkms.NewStorageMemory(), failExists: true}
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}

	err = store.Delete(context.Background(), "ops")
	if !errors.Is(err, errFaultInjected) {
		t.Fatalf("Delete() = %v, want errFaultInjected", err)
	}
}

// TestBackendShareStore_RecordThatIsNoHolding verifies that a record which
// decodes but is not the holding of its name is refused.
func TestBackendShareStore_RecordThatIsNoHolding(t *testing.T) {
	other, err := encodeHolding(sampleHolding(t, "other"))
	if err != nil {
		t.Fatalf("encodeHolding: %v", err)
	}
	for name, record := range map[string][]byte{
		"no envelope":     []byte(`{"name":"ops","server":"https://xkms.example.com"}`),
		"of another name": other,
	} {
		t.Run(name, func(t *testing.T) {
			backend := xkms.NewStorageMemory()
			store, err := NewBackendShareStore(backend, BarrierPrefix)
			if err != nil {
				t.Fatalf("NewBackendShareStore: %v", err)
			}
			k := store.(*backendShareStore).key("ops")
			if err := backend.Put(context.Background(), k, record); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if _, err := store.Load(context.Background(), "ops"); !errors.Is(err, ErrHoldingUnreadable) {
				t.Fatalf("Load() = %v, want ErrHoldingUnreadable", err)
			}
		})
	}
}

// TestBackendShareStore_List_KeyOfAnotherWriter verifies that a record under a
// key that the store does not build is reported by that key.
func TestBackendShareStore_List_KeyOfAnotherWriter(t *testing.T) {
	backend := xkms.NewStorageMemory()
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	if err := backend.Put(context.Background(), BarrierPrefix+"not base64", []byte("{}")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_, err = store.List(context.Background())
	var named *HoldingError
	if !errors.As(err, &named) || named.Name != BarrierPrefix+"not base64" {
		t.Fatalf("List() = %v, want an error that names the key", err)
	}
}
