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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// testCiphertext stands for the sealed share in the envelopes of these tests.
const testCiphertext = "the-sealed-share-of-the-test"

// sampleEnvelope returns the envelope of share index 1 of holder alice, as a
// server gives it out.
func sampleEnvelope(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(qrdb.ShareEnvelope{
		Version:    1,
		KEM:        qrdb.KEMMLKEM768X25519,
		Scope:      "tenant:acme",
		Domain:     "unseal",
		Holder:     "alice",
		ShareIndex: 1,
		Threshold:  2,
		Total:      3,
		Ciphertext: []byte(testCiphertext),
	})
	if err != nil {
		t.Fatalf("Marshal envelope: %v", err)
	}
	return raw
}

// sampleHolding returns a holding of the given name.
func sampleHolding(t *testing.T, name string) *Holding {
	t.Helper()
	h, err := NewHolding(name, "https://xkms.example.com", sampleEnvelope(t), time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewHolding: %v", err)
	}
	return h
}

func TestNewBackendShareStore_NilBackend(t *testing.T) {
	if _, err := NewBackendShareStore(nil, ""); !errors.Is(err, ErrNilStorage) {
		t.Fatalf("expected ErrNilStorage, got %v", err)
	}
}

// runStoreContract exercises the ShareStore contract against any implementation.
func runStoreContract(t *testing.T, store ShareStore) {
	t.Helper()
	ctx := context.Background()
	holding := sampleHolding(t, "ops")

	if err := store.Save(ctx, holding); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Duplicate save is rejected.
	if err := store.Save(ctx, holding); !errors.Is(err, ErrHoldingExists) {
		t.Fatalf("duplicate Save = %v, want ErrHoldingExists", err)
	}

	// Invalid holding is rejected before storage.
	if err := store.Save(ctx, &Holding{Name: "g"}); !errors.Is(err, ErrInvalidHolding) {
		t.Fatalf("invalid Save = %v, want ErrInvalidHolding", err)
	}

	loaded, err := store.Load(ctx, holding.Name)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(loaded.Envelope(), holding.Envelope()) || loaded.Username != holding.Username {
		t.Fatalf("Load returned %v, want %v", loaded, holding)
	}

	// Second holding, whose name sorts first.
	if err := store.Save(ctx, sampleHolding(t, "backup")); err != nil {
		t.Fatalf("Save second: %v", err)
	}

	list, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("List len = %d, want 2", len(list))
	}
	if list[0].Name != "backup" || list[1].Name != "ops" {
		t.Fatalf("List not ordered by name: %s, %s", list[0].Name, list[1].Name)
	}

	if err := store.Delete(ctx, holding.Name); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Load(ctx, holding.Name); !errors.Is(err, ErrHoldingNotFound) {
		t.Fatalf("Load after delete = %v, want ErrHoldingNotFound", err)
	}
	if err := store.Delete(ctx, holding.Name); !errors.Is(err, ErrHoldingNotFound) {
		t.Fatalf("Delete missing = %v, want ErrHoldingNotFound", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestBackendShareStore_Contract(t *testing.T) {
	store, err := NewBackendShareStore(xkms.NewStorageMemory(), BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	runStoreContract(t, store)
}

func TestMemoryShareStore_Contract(t *testing.T) {
	runStoreContract(t, NewMemoryShareStore())
}

// TestStore_RoundTripsAHolding stores a holding and reads every field and the
// envelope, byte for byte, through a second store on the same backend.
func TestStore_RoundTripsAHolding(t *testing.T) {
	ctx := context.Background()
	backend := xkms.NewStorageMemory()
	first, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	want := sampleHolding(t, "Ops / 1")
	if err := first.Save(ctx, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	second, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	got, err := second.Load(ctx, want.Name)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(got.Envelope(), sampleEnvelope(t)) {
		t.Fatal("the envelope is not the one that was stored")
	}
	gotFields, wantFields := *got, *want
	gotFields.envelope, wantFields.envelope = nil, nil
	if !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatalf("Load() = %v, want %v", got, want)
	}
}

// TestStore_SecondHoldingOfOneNameRefused verifies that the first holding
// keeps its place, and that the error names it.
func TestStore_SecondHoldingOfOneNameRefused(t *testing.T) {
	backendStore, err := NewBackendShareStore(xkms.NewStorageMemory(), BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	for name, store := range map[string]ShareStore{"backend": backendStore, "memory": NewMemoryShareStore()} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := store.Save(ctx, sampleHolding(t, "ops")); err != nil {
				t.Fatalf("Save: %v", err)
			}
			second := sampleHolding(t, "ops")
			second.Server = "https://other.example.com"

			err := store.Save(ctx, second)
			var named *HoldingError
			if !errors.Is(err, ErrHoldingExists) || !errors.As(err, &named) || named.Name != "ops" {
				t.Fatalf("second Save = %v, want ErrHoldingExists that names ops", err)
			}
			kept, err := store.Load(ctx, "ops")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if kept.Server != "https://xkms.example.com" {
				t.Fatalf("the first holding was replaced: %v", kept)
			}
		})
	}
}

// caseFoldingBackend answers for a key as a file system that ignores case does.
type caseFoldingBackend struct {
	xkms.StorageBackend
}

func (b caseFoldingBackend) Exists(ctx context.Context, key string) (bool, error) {
	return b.StorageBackend.Exists(ctx, strings.ToLower(key))
}

func (b caseFoldingBackend) Get(ctx context.Context, key string) ([]byte, error) {
	return b.StorageBackend.Get(ctx, strings.ToLower(key))
}

func (b caseFoldingBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	return b.StorageBackend.PutIfAbsent(ctx, strings.ToLower(key), value)
}

func (b caseFoldingBackend) Delete(ctx context.Context, key string) error {
	return b.StorageBackend.Delete(ctx, strings.ToLower(key))
}

// Two names whose storage keys differ in the case of their letters only.
const (
	caseTwinA = "aaa"
	caseTwinB = "aaG"
)

func TestStore_DeleteLeavesTheHoldingWhoseKeyDiffersInCase(t *testing.T) {
	ctx := context.Background()
	t.Run("backend that keeps case", func(t *testing.T) {
		store, err := NewBackendShareStore(xkms.NewStorageMemory(), BarrierPrefix)
		if err != nil {
			t.Fatalf("NewBackendShareStore: %v", err)
		}
		keys := store.(*backendShareStore)
		if a, b := keys.key(caseTwinA), keys.key(caseTwinB); a == b || !strings.EqualFold(a, b) {
			t.Fatalf("keys %q and %q must differ in case only", a, b)
		}
		for _, name := range []string{caseTwinA, caseTwinB} {
			if err := store.Save(ctx, sampleHolding(t, name)); err != nil {
				t.Fatalf("Save(%q): %v", name, err)
			}
		}
		if err := store.Delete(ctx, caseTwinA); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := store.Load(ctx, caseTwinA); !errors.Is(err, ErrHoldingNotFound) {
			t.Fatalf("Load of the deleted holding = %v, want ErrHoldingNotFound", err)
		}
		if _, err := store.Load(ctx, caseTwinB); err != nil {
			t.Fatalf("Load of the other holding: %v", err)
		}
	})
	t.Run("backend that ignores case", func(t *testing.T) {
		store, err := NewBackendShareStore(caseFoldingBackend{xkms.NewStorageMemory()}, BarrierPrefix)
		if err != nil {
			t.Fatalf("NewBackendShareStore: %v", err)
		}
		if err := store.Save(ctx, sampleHolding(t, caseTwinB)); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := store.Delete(ctx, caseTwinA); !errors.Is(err, ErrHoldingNotFound) {
			t.Fatalf("Delete of the name that has no holding = %v, want ErrHoldingNotFound", err)
		}
		if _, err := store.Load(ctx, caseTwinB); err != nil {
			t.Fatalf("Load of the other holding: %v", err)
		}
	})
}

func TestStore_UnreadableRecordHidesNoOther(t *testing.T) {
	ctx := context.Background()
	backend := xkms.NewStorageMemory()
	store, err := NewBackendShareStore(backend, BarrierPrefix)
	if err != nil {
		t.Fatalf("NewBackendShareStore: %v", err)
	}
	if err := store.Save(ctx, sampleHolding(t, "good")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	foreign := BarrierPrefix + "not base64"
	for _, key := range []string{store.(*backendShareStore).key("bad"), foreign} {
		if err := backend.Put(ctx, key, []byte("not-json")); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}

	for _, bad := range []string{"bad", foreign} {
		holdings, err := store.List(ctx)
		if len(holdings) != 1 || holdings[0].Name != "good" {
			t.Fatalf("List() = %v, want the good holding", holdings)
		}
		if !errors.Is(err, ErrHoldingUnreadable) || !strings.Contains(err.Error(), strconv.Quote(bad)) {
			t.Fatalf("List() error = %v, want ErrHoldingUnreadable that names %q", err, bad)
		}
		if _, err := store.Load(ctx, bad); !errors.Is(err, ErrHoldingUnreadable) {
			t.Fatalf("Load(%q) = %v, want ErrHoldingUnreadable", bad, err)
		}
		if err := store.Delete(ctx, bad); err != nil {
			t.Fatalf("Delete(%q): %v", bad, err)
		}
	}
	if holdings, err := store.List(ctx); err != nil || len(holdings) != 1 {
		t.Fatalf("List() after the deletes = %v, %v, want the good holding and no error", holdings, err)
	}
}
