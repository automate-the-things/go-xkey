// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slotByID returns the slot with the given ID from a listing.
func slotByID(t *testing.T, slots []PIVSlot, id string) PIVSlot {
	t.Helper()
	for _, slot := range slots {
		if slot.Slot == id {
			return slot
		}
	}
	require.Failf(t, "slot is not listed", "slot %s", id)
	return PIVSlot{}
}

// damageStoredCertificate replaces the stored bytes of the certificate in slot
// with bytes that are not a certificate.
func damageStoredCertificate(t *testing.T, storage xkms.StorageBackend, slot string) {
	t.Helper()
	keys, err := storage.List(context.Background(), "")
	require.NoError(t, err)
	for _, key := range keys {
		value, err := storage.Get(context.Background(), key)
		require.NoError(t, err)
		var record map[string]json.RawMessage
		if json.Unmarshal(value, &record) != nil || string(record["slot"]) != fmt.Sprintf("%q", slot) {
			continue
		}
		record["der"], err = json.Marshal([]byte("damaged certificate"))
		require.NoError(t, err)
		value, err = json.Marshal(record)
		require.NoError(t, err)
		require.NoError(t, storage.Put(context.Background(), key, value))
		return
	}
	require.Failf(t, "no stored certificate", "slot %s", slot)
}

// The server lists a slot whose certificate it cannot describe. The listing
// keeps every slot, and only the read of the damaged certificate fails.
func TestPIVService_DamagedCertificate_RemoteListing(t *testing.T) {
	svc := NewPIVService(&mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{Slots: []transport.PIVSlotStatus{
			{Slot: "9a", HasCert: true, Subject: "CN=good", Algorithm: "ECDSA"},
			{Slot: "9c", HasCert: true},
		}},
		getPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9c",
			Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("damaged certificate")}),
		},
	}, "software")
	svc.SetContext(context.Background())

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Len(t, slots, len(pivSlotMeta))
	assert.Equal(t, "CN=good", slotByID(t, slots, "9a").Subject)
	damaged := slotByID(t, slots, "9c")
	assert.True(t, damaged.HasCert, "a slot with a damaged certificate is not free")
	assert.True(t, damaged.HasKey, "a slot with a damaged certificate is not free")
	assert.False(t, slotByID(t, slots, "9d").HasCert)

	_, err = svc.GetCertificate("9c")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrPIVNoCertificate)
}

// newDamagedStoreFixture returns a PIV service on this computer with a
// certificate in 9a, one in 9c, only a key in 9d and nothing in 9e, and the
// storage below the certificates.
func newDamagedStoreFixture(t *testing.T) (*pivIPCFixture, xkms.StorageBackend) {
	t.Helper()
	f := newPIVIPCFixture(t)
	storage := xkms.NewStorageMemory()
	daos, err := xkms.NewBackendDAOFactory(storage)
	require.NoError(t, err)
	store, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	xkms.XKMSResetPIV()
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{"software": store},
	}))
	f.software.certs = store
	f.software.fillSlot(t, "9a", "piv-9a", "9a")
	f.software.fillSlot(t, "9c", "piv-9c", "9c")
	f.software.addKey(t, "piv-9d", "9d")
	return f, storage
}

// The same on this computer, with a certificate that is damaged in the store.
func TestPIVService_DamagedCertificate_LocalListing(t *testing.T) {
	f, storage := newDamagedStoreFixture(t)
	before, err := f.piv.GetSlots()
	require.NoError(t, err)
	damageStoredCertificate(t, storage, "9c")

	slots, err := f.piv.GetSlots()
	require.NoError(t, err)
	require.Len(t, slots, len(pivSlotMeta))
	for i, slot := range slots {
		if slot.Slot != "9c" {
			assert.Equal(t, before[i], slot, "the other slots are listed as before")
			continue
		}
		assert.True(t, slot.HasCert, "a slot with a damaged certificate is not free")
		assert.True(t, slot.HasKey, "a slot with a damaged certificate is not free")
		assert.Empty(t, slot.Subject)
	}
	assert.True(t, slotByID(t, slots, "9a").HasCert)
	assert.True(t, slotByID(t, slots, "9d").HasKey, "a slot with only a key is not free")
	assert.False(t, slotByID(t, slots, "9e").HasKey)

	_, err = f.piv.GetCertificate("9c")
	require.ErrorIs(t, err, xkms.ErrPIVInvalidCertificate)
	require.NotErrorIs(t, err, ErrPIVNoCertificate)

	// A slot that holds nothing is still an empty slot.
	_, err = f.piv.GetCertificate("9e")
	require.ErrorIs(t, err, ErrPIVNoCertificate)
}

// damagedListPIVStore is a certificate store that cannot list its slots because
// of a damaged certificate. A read of slot 9c gives data and err.
type damagedListPIVStore struct {
	xkms.PIVCertificateStorage
	data []byte
	err  error
	// onList runs at the start of each list if it is not nil.
	onList func()
}

func (s *damagedListPIVStore) List() ([]xkms.PIVSlotInfo, error) {
	if s.onList != nil {
		s.onList()
	}
	return nil, xkms.ErrPIVInvalidCertificate
}

func (s *damagedListPIVStore) Export(slot xkms.PIVSlot, _ xkms.PIVCertFormat) ([]byte, error) {
	if slot != "9c" {
		return nil, xkms.ErrPIVCertificateNotFound
	}
	return s.data, s.err
}

func (s *damagedListPIVStore) Close() error { return nil }

// A store that hands out a certificate that does not parse, or fails to read,
// or whose keys cannot be read or told apart.
func TestPIVService_DamagedCertificate_SlotsOneByOne(t *testing.T) {
	setup := func(t *testing.T, store *damagedListPIVStore) *pivIPCFixture {
		t.Helper()
		f := newPIVIPCFixture(t)
		xkms.XKMSResetPIV()
		require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
			Stores: map[string]xkms.PIVCertificateStorage{"software": store},
		}))
		return f
	}

	t.Run("a certificate that does not parse", func(t *testing.T) {
		f := setup(t, &damagedListPIVStore{data: []byte("damaged certificate")})
		slots, err := f.piv.GetSlots()
		require.NoError(t, err)
		require.Len(t, slots, len(pivSlotMeta))
		assert.True(t, slotByID(t, slots, "9c").HasCert)
		assert.False(t, slotByID(t, slots, "9a").HasKey)
	})

	t.Run("a slot that cannot be read", func(t *testing.T) {
		cause := errors.New("device error")
		f := setup(t, &damagedListPIVStore{err: cause})
		slots, err := f.piv.GetSlots()
		require.ErrorIs(t, err, cause)
		assert.Nil(t, slots)
	})

	t.Run("a key that cannot be read", func(t *testing.T) {
		f := setup(t, &damagedListPIVStore{data: []byte("damaged certificate")})
		f.software.listErr = errors.New("key store failure")
		slots, err := f.piv.GetSlots()
		require.ErrorIs(t, err, f.software.listErr)
		assert.Nil(t, slots)
	})

	t.Run("several keys in one slot", func(t *testing.T) {
		f := setup(t, &damagedListPIVStore{data: []byte("damaged certificate")})
		f.software.addKey(t, "one", "9d")
		f.software.addKey(t, "two", "9d")
		slots, err := f.piv.GetSlots()
		require.ErrorIs(t, err, pivslot.ErrKeyAmbiguous)
		require.ErrorContains(t, err, "slot 9d")
		assert.Nil(t, slots)
	})
}

// newOneByOneTokenFixture returns a PIV service whose backend is a token that
// has provider and whose slots are read one by one. Slot 9c has a certificate.
func newOneByOneTokenFixture(t *testing.T, provider xkms.KeyProvider) *pivIPCFixture {
	t.Helper()
	f := newPIVIPCFixture(t)
	xkms.XKMSResetPIV()
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{
			"software": &damagedListPIVStore{data: []byte("damaged certificate")},
		},
	}))
	f.software.isToken = true
	f.software.provider = provider
	return f
}

// occupancyExcept states that every slot is empty and says nothing about the
// slot unknown.
func occupancyExcept(unknown string) map[xkms.PIVSlot]*xkms.PIVSlotOccupancyInfo {
	stated := map[xkms.PIVSlot]*xkms.PIVSlotOccupancyInfo{}
	for _, meta := range pivSlotMeta {
		if meta.Slot != unknown {
			stated[xkms.PIVSlot(meta.Slot)] = &xkms.PIVSlotOccupancyInfo{Slot: xkms.PIVSlot(meta.Slot)}
		}
	}
	return stated
}

// "Key not found" makes a slot an empty one only with the token's own word.
func TestPIVService_SlotsOneByOne_KeyNotFound(t *testing.T) {
	occupied := occupancyExcept("")
	occupied["9d"] = &xkms.PIVSlotOccupancyInfo{Slot: "9d", Occupied: true}

	for name, tc := range map[string]struct {
		provider xkms.KeyProvider
		doubtful string // the slot that the error names, or "" for a list
	}{
		"nothing is stated":            {nil, pivSlotMeta[0].Slot},
		"nothing is stated of a slot":  {fakeSlotProvider{model: &fakeSlotModel{occupancy: occupancyExcept("9d")}}, "9d"},
		"the slot holds a key":         {fakeSlotProvider{model: &fakeSlotModel{occupancy: occupied}}, "9d"},
		"every slot is stated empty":   {fakeSlotProvider{model: &fakeSlotModel{occupancy: occupancyExcept("")}}, ""},
		"the token states it has none": {fakeSlotProvider{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			cause := errors.New("token failure")
			f := newOneByOneTokenFixture(t, tc.provider)
			f.software.ServiceBackend = &slotChoiceBackend{
				ServiceBackend: f.software.ServiceBackend, kind: xkms.StorePKCS11,
				signerErr: errors.Join(cause, xkms.ErrBackendKeyNotFound),
			}

			slots, err := f.piv.GetSlots()
			if tc.doubtful != "" {
				require.ErrorIs(t, err, cause)
				require.ErrorIs(t, err, xkms.ErrBackendKeyNotFound)
				require.ErrorContains(t, err, "slot "+tc.doubtful)
				assert.Nil(t, slots)
				return
			}
			require.NoError(t, err)
			require.Len(t, slots, len(pivSlotMeta))
			for _, slot := range slots {
				assert.Equal(t, slot.Slot == "9c", slot.HasKey, "slot %s", slot.Slot)
			}
		})
	}
}

// A token that does not single out the key of a slot gives an error that keeps
// the reason, also when the reason is a key that is not found.
func TestPIVService_SlotsOneByOne_KeyAmbiguous(t *testing.T) {
	setup := func(t *testing.T, model *fakeSlotModel) *pivIPCFixture {
		t.Helper()
		f := newOneByOneTokenFixture(t, fakeSlotProvider{model: model})
		f.software.addKey(t, "piv-9a", "")
		f.software.bySlot["9a"] = "piv-9a"
		return f
	}
	requireAmbiguous := func(t *testing.T, f *pivIPCFixture, cause error) {
		t.Helper()
		slots, err := f.piv.GetSlots()
		require.ErrorIs(t, err, pivslot.ErrKeyAmbiguous)
		require.ErrorIs(t, err, cause)
		require.ErrorContains(t, err, "slot 9a")
		assert.Nil(t, slots)
	}

	t.Run("the slots cannot be refreshed", func(t *testing.T) {
		cause := errors.New("token failure")
		requireAmbiguous(t, setup(t, &fakeSlotModel{refreshErr: cause}), cause)
	})

	t.Run("the named key is not found", func(t *testing.T) {
		f := setup(t, &fakeSlotModel{occupancy: occupancyExcept("")})
		f.software.storedAs = map[string]string{"piv-9a": "missing"}
		requireAmbiguous(t, f, xkms.ErrBackendKeyNotFound)
	})
}

// A connection that takes the place of the chosen token waits until the last
// slot is read, wherever in the request it starts.
func TestPIVService_SlotsOneByOne_TokenHeld(t *testing.T) {
	for _, start := range []string{"choice", "list", "slot"} {
		t.Run(start, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			registry := f.listModuleTokens(t, "token a", "token b")
			for _, entry := range registry.List() {
				delete(entry.Metadata, "library_path") // so that the choice asks for it
			}
			token := f.connectModuleToken(t, 0, "token a")
			for _, meta := range pivSlotMeta {
				token.addKey(t, "key of "+meta.Slot, meta.Slot)
			}
			f.putToken(1, "token b", serialOf("token b"))
			f.piv.SetBackend("module-slot-0")
			SetPIVRegisteredToken(f.piv, &PKCS11Token{LibraryPath: "/lib/module.so", SlotID: 0})

			// The other token has no key at all.
			other := newSlotKeyStore(t)
			other.isToken = true
			var changed atomic.Bool
			f.useModule().connectFn = func(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) { return nil, nil }
			f.tokens.SetConnectHook(func(_, library string, slot uint, _, _, _ string) {
				assert.NoError(t, xkms.RegisterServiceBackend("pkcs11", other))
				assert.NoError(t, xkms.RegisterPIVStore("pkcs11", other.certs))
				SetPIVRegisteredToken(f.piv, &PKCS11Token{LibraryPath: library, SlotID: slot})
				changed.Store(true)
			})

			done := make(chan error, 1)
			var once sync.Once
			at := func(point string) {
				if point != start {
					return
				}
				once.Do(func() {
					change := func() { done <- f.tokens.Connect("module", 1, "123456", "") }
					if f.tokens.inUse.TryLock() {
						f.tokens.inUse.Unlock()
						t.Error("the connections are not held")
						change()
						return
					}
					go change()
					// A reader is refused as soon as the change waits.
					for f.tokens.inUse.TryRLock() {
						f.tokens.inUse.RUnlock()
						runtime.Gosched()
					}
				})
			}
			SetPIVTokenLookup(f.piv, func(string) string { at("choice"); return "/lib/module.so" })
			require.NoError(t, xkms.RegisterPIVStore("pkcs11", &damagedListPIVStore{
				data: []byte("damaged certificate"), onList: func() { at("list") },
			}))
			read := 0
			token.onSigner = func() {
				at("slot")
				read++
				assert.False(t, changed.Load(), "the token is replaced before slot read %d ends", read)
			}

			slots, err := f.piv.GetSlots()
			require.NoError(t, err)
			require.NoError(t, <-done)
			assert.True(t, changed.Load())
			assert.Equal(t, len(pivSlotMeta)-1, read, "every slot without a certificate")
			require.Len(t, slots, len(pivSlotMeta))
			for _, slot := range slots {
				assert.True(t, slot.HasKey, "slot %s is of the other token", slot.Slot)
				assert.Equal(t, slot.Slot == "9c", slot.HasCert, "slot %s", slot.Slot)
			}
		})
	}
}

func TestPublicKeyAlgorithmName(t *testing.T) {
	assert.Equal(t, "RSA", publicKeyAlgorithmName(&rsa.PublicKey{}))
	assert.Equal(t, "ECDSA", publicKeyAlgorithmName(&ecdsa.PublicKey{}))
	assert.Equal(t, "Ed25519", publicKeyAlgorithmName(ed25519.PublicKey{}))
	assert.Equal(t, "Unknown", publicKeyAlgorithmName(nil))
}
