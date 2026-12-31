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
	"testing"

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
}

func (s *damagedListPIVStore) List() ([]xkms.PIVSlotInfo, error) {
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
		require.NoError(t, err)
		assert.True(t, slotByID(t, slots, "9d").HasKey, "the slot is not free")
	})
}

func TestPublicKeyAlgorithmName(t *testing.T) {
	assert.Equal(t, "RSA", publicKeyAlgorithmName(&rsa.PublicKey{}))
	assert.Equal(t, "ECDSA", publicKeyAlgorithmName(&ecdsa.PublicKey{}))
	assert.Equal(t, "Ed25519", publicKeyAlgorithmName(ed25519.PublicKey{}))
	assert.Equal(t, "Unknown", publicKeyAlgorithmName(nil))
}
