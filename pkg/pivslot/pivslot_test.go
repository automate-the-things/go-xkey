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

package pivslot

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	testBackend = "token-a" // not the name of a backend type
	testSlot    = xkms.PIVSlotAuthentication
	otherTenant = "tenant-b"
)

var (
	errToken = errors.New("token failure")
	// errTokenNoKey is how the SDK reports a key it does not find, and other
	// failures to reach a key.
	errTokenNoKey = errors.Join(errToken, xkms.ErrBackendKeyNotFound)
)

type testKey struct {
	name, slot, tenant string
	signer             crypto.Signer
}

func newKey(t *testing.T, name, slot, tenant string) testKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return testKey{name: name, slot: slot, tenant: tenant, signer: key}
}

// fakeBackend is a key backend. With bySlot it finds a key by its PIV slot, as
// a smart card does, and otherwise by its name alone.
type fakeBackend struct {
	xkms.ServiceBackend
	kind             xkms.StoreType // PKCS#11 when empty
	listed, unlisted []testKey
	bySlot           bool
	listErr          error
	slotErr          error // answers every lookup of a slot
	nameErr          error // answers every lookup without a slot or of slot 9c
	provider         xkms.KeyProvider
	slotLookups      int
	listings         int
}

func (f *fakeBackend) Close() error                  { return nil }
func (f *fakeBackend) KeyProvider() xkms.KeyProvider { return f.provider }

func (f *fakeBackend) Type() xkms.StoreType {
	if f.kind == "" {
		return xkms.StorePKCS11
	}
	return f.kind
}

func (f *fakeBackend) ListKeys(context.Context) ([]*xkms.KeyAttributes, error) {
	f.listings++
	keys := []*xkms.KeyAttributes{nil}
	for _, k := range f.listed {
		keys = append(keys, &xkms.KeyAttributes{CN: k.name, PIVSlot: k.slot, TenantID: k.tenant})
	}
	return keys, f.listErr
}

func (f *fakeBackend) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if attrs.PIVSlot == string(testSlot) {
		f.slotLookups++
		if f.slotErr != nil {
			return nil, f.slotErr
		}
	} else if f.nameErr != nil {
		return nil, f.nameErr
	}
	for _, k := range append(append([]testKey{}, f.listed...), f.unlisted...) {
		if f.bySlot && attrs.PIVSlot != "" {
			if k.slot == attrs.PIVSlot {
				return k.signer, nil
			}
		} else if k.name == attrs.CN {
			return k.signer, nil
		}
	}
	return nil, errTokenNoKey
}

// plainProvider says nothing about PIV slots.
type plainProvider struct{ xkms.KeyProvider }

// slotProvider answers for the slots of its token.
type slotProvider struct {
	xkms.KeyProvider
	model xkms.PIVSlotModel
}

func (p slotProvider) SlotModel() xkms.PIVSlotModel { return p.model }

// fakeSlots is a slot model whose info is right only after a refresh.
type fakeSlots struct {
	xkms.PIVSlotModel
	info       *xkms.PIVSlotOccupancyInfo
	infoErr    error
	refreshErr error
	refreshed  bool
}

func (m *fakeSlots) Refresh() error {
	m.refreshed = true
	return m.refreshErr
}

func (m *fakeSlots) SlotOccupancy(slot xkms.PIVSlot) (*xkms.PIVSlotOccupancyInfo, error) {
	if slot != testSlot || !m.refreshed {
		return &xkms.PIVSlotOccupancyInfo{Occupied: true}, nil
	}
	return m.info, m.infoErr
}

// holds is the provider of a token whose slot holds a key of algorithm.
func holds(algorithm string) xkms.KeyProvider {
	return slotProvider{model: &fakeSlots{info: &xkms.PIVSlotOccupancyInfo{
		Slot: testSlot, Occupied: true, KeyAlgorithm: algorithm}}}
}

// opaqueSigner has a public key that cannot be compared.
type opaqueSigner struct{ crypto.Signer }

func (opaqueSigner) Public() crypto.PublicKey { return struct{}{} }

func use(t *testing.T, backend *fakeBackend) {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{testBackend: backend},
		DefaultBackend: testBackend,
		KeyUseAudit:    xkms.NewQRDBAuditRingBuffer(16),
	}))
}

// requireSigner looks the slot up on backend. The error must match every one of
// wantErrs that is not nil; without one, the signer must be that of want.
func requireSigner(t *testing.T, backend *fakeBackend, want testKey, wantErrs ...error) {
	t.Helper()
	use(t, backend)
	signer, err := Signer(t.Context(), testBackend, testSlot)
	if wantErr := errors.Join(wantErrs...); wantErr != nil {
		for _, target := range wantErrs {
			require.ErrorIs(t, err, target)
		}
		require.Nil(t, signer)
		return
	}
	require.NoError(t, err)
	require.Equal(t, want.signer.Public(), signer.Public())
}

func TestSigner_Token(t *testing.T) {
	misnamed := newKey(t, "piv-9a", "9c", "")
	inSlot := newKey(t, "auth", "9a", "")
	noSlot := newKey(t, "piv-9a", "", "")
	noSlots := slotProvider{}

	for name, tc := range map[string]struct {
		backend *fakeBackend
		want    testKey
		wantErr error
	}{
		"slot before name": {
			backend: &fakeBackend{listed: []testKey{misnamed, noSlot, inSlot}, bySlot: true}, want: inSlot},
		"slot in upper case": {
			backend: &fakeBackend{listed: []testKey{noSlot, {name: "auth", slot: "9A", signer: inSlot.signer}}}, want: inSlot},
		"unlisted key in the slot before the name": {
			backend: &fakeBackend{listed: []testKey{noSlot}, unlisted: []testKey{inSlot}, bySlot: true, provider: holds("ECDSA P-256")},
			want:    inSlot},
		"unlisted key beside the name, not confirmed": {
			backend: &fakeBackend{listed: []testKey{noSlot}, unlisted: []testKey{inSlot}, bySlot: true}, wantErr: ErrKeyAmbiguous},
		"unlisted key beside the name, other algorithm": {
			backend: &fakeBackend{listed: []testKey{noSlot}, unlisted: []testKey{inSlot}, bySlot: true, provider: holds("RSA 2048")},
			wantErr: ErrKeyAmbiguous},
		"token answers with the named key": {
			backend: &fakeBackend{listed: []testKey{noSlot}, provider: noSlots}, want: noSlot},
		"named key cannot be read": {
			backend: &fakeBackend{listed: []testKey{noSlot}, nameErr: errToken, provider: noSlots}, wantErr: ErrKeyAmbiguous},
		"named key cannot be read, slot holds a key": {
			backend: &fakeBackend{listed: []testKey{noSlot}, unlisted: []testKey{inSlot}, bySlot: true, nameErr: errToken, provider: holds("")},
			want:    inSlot},
		"named key cannot be compared": {
			backend: &fakeBackend{listed: []testKey{{name: "piv-9a", signer: opaqueSigner{}}}, provider: noSlots}, wantErr: ErrKeyAmbiguous},
		"name on a token without slots": {
			backend: &fakeBackend{listed: []testKey{noSlot}, slotErr: errTokenNoKey, provider: noSlots}, want: noSlot},
		"no key at all": {
			backend: &fakeBackend{provider: noSlots}, wantErr: xkms.ErrBackendKeyNotFound},
		"only the misnamed key is listed": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true, provider: holds("ECDSA P-256")},
			want:    inSlot},
		"only the misnamed key is listed, not confirmed": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true}, wantErr: ErrKeyAmbiguous},
		"only the misnamed key is listed, other algorithm": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true, provider: holds("RSA 2048")},
			wantErr: ErrKeyAmbiguous},
		"misnamed key cannot be compared": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true, nameErr: errToken, provider: holds("")},
			wantErr: ErrKeyAmbiguous},
		"misnamed key has an unknown public key": {
			backend: &fakeBackend{listed: []testKey{{name: "piv-9a", slot: "9c", signer: opaqueSigner{}}},
				unlisted: []testKey{inSlot}, bySlot: true, provider: holds("")},
			wantErr: ErrKeyAmbiguous},
		"token answers for the slot with the misnamed key": {
			backend: &fakeBackend{listed: []testKey{misnamed}, provider: holds("")}, wantErr: ErrKeyAmbiguous},
		"token finds keys by name alone": {
			backend: &fakeBackend{listed: []testKey{misnamed}}, wantErr: ErrKeyAmbiguous},
		"slot key shares its label": {
			backend: &fakeBackend{listed: []testKey{newKey(t, "auth", "9c", ""), inSlot}, bySlot: true}, wantErr: ErrKeyAmbiguous},
		"two keys with the slot's key name": {
			backend: &fakeBackend{listed: []testKey{noSlot, noSlot}}, wantErr: ErrKeyAmbiguous},
		"two keys state the slot": {
			backend: &fakeBackend{listed: []testKey{inSlot, newKey(t, "other", "9a", "")}, bySlot: true}, wantErr: ErrKeyAmbiguous},
		"slot key cannot be read": {
			backend: &fakeBackend{listed: []testKey{inSlot}, slotErr: errToken}, wantErr: errToken},
		"keys cannot be listed": {
			backend: &fakeBackend{listErr: errToken, unlisted: []testKey{inSlot}, bySlot: true}, wantErr: errToken},
	} {
		t.Run(name, func(t *testing.T) { requireSigner(t, tc.backend, tc.want, tc.wantErr) })
	}
}

// A failed lookup of the slot leads to the named key only when the token says
// that the slot has no key. "Key not found" alone does not.
func TestSigner_FailedSlotLookup(t *testing.T) {
	noSlot := newKey(t, "piv-9a", "", "")
	empty := &xkms.PIVSlotOccupancyInfo{Slot: testSlot}

	for name, tc := range map[string]struct {
		slotErr  error
		provider xkms.KeyProvider
		found    bool
	}{
		"slot is empty":              {errTokenNoKey, slotProvider{model: &fakeSlots{info: empty}}, true},
		"other failure, empty slot":  {errToken, slotProvider{model: &fakeSlots{info: empty}}, false},
		"slot holds a key":           {errTokenNoKey, slotProvider{model: &fakeSlots{info: &xkms.PIVSlotOccupancyInfo{Occupied: true}}}, false},
		"slots cannot be refreshed":  {errTokenNoKey, slotProvider{model: &fakeSlots{info: empty, refreshErr: errToken}}, false},
		"slot cannot be read":        {errTokenNoKey, slotProvider{model: &fakeSlots{info: empty, infoErr: errToken}}, false},
		"no answer for the slot":     {errTokenNoKey, slotProvider{model: &fakeSlots{}}, false},
		"provider knows no slots":    {errTokenNoKey, plainProvider{}, false},
		"backend without a provider": {errTokenNoKey, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			var wantErr error
			if !tc.found {
				wantErr = tc.slotErr
			}
			requireSigner(t, &fakeBackend{
				listed: []testKey{noSlot}, bySlot: true, slotErr: tc.slotErr, provider: tc.provider,
			}, noSlot, wantErr)
		})
	}
}

// Only the token's own word makes a slot one without a key.
func TestStatesNoKey(t *testing.T) {
	empty := &xkms.PIVSlotOccupancyInfo{Slot: testSlot}

	for name, tc := range map[string]struct {
		provider xkms.KeyProvider
		want     bool
	}{
		"slot is empty":              {slotProvider{model: &fakeSlots{info: empty}}, true},
		"slot holds a key":           {holds("ECDSA P-256"), false},
		"token without slots":        {slotProvider{}, true},
		"slots cannot be refreshed":  {slotProvider{model: &fakeSlots{info: empty, refreshErr: errToken}}, false},
		"slot cannot be read":        {slotProvider{model: &fakeSlots{info: empty, infoErr: errToken}}, false},
		"no answer for the slot":     {slotProvider{model: &fakeSlots{}}, false},
		"provider knows no slots":    {plainProvider{}, false},
		"backend without a provider": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, StatesNoKey(&fakeBackend{provider: tc.provider}, testSlot))
		})
	}
}

// A signer for a key that the token does not list is used only when the token
// says that the slot holds a private key, of the algorithm of that signer.
func TestSigner_UnlistedKey(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	nameOnly := newKey(t, "piv-9a", "", "")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	inSlotRSA := testKey{name: "auth", slot: "9a", signer: rsaKey}
	inSlotEd := testKey{name: "auth", slot: "9a", signer: edKey}
	occupied := &xkms.PIVSlotOccupancyInfo{Slot: testSlot, Occupied: true}
	empty := &xkms.PIVSlotOccupancyInfo{Slot: testSlot}

	for name, tc := range map[string]struct {
		key      testKey
		provider xkms.KeyProvider
		found    bool
	}{
		"slot holds a key":           {inSlot, holds(""), true},
		"ECDSA key":                  {inSlot, holds("ECDSA P-256"), true},
		"EC key":                     {inSlot, holds("EC"), true},
		"RSA key":                    {inSlotRSA, holds("RSA 2048"), true},
		"Ed25519 key":                {inSlotEd, holds("Ed25519"), true},
		"unknown algorithm":          {inSlot, holds("Unknown"), true},
		"RSA slot, ECDSA key":        {inSlot, holds("RSA 2048"), false},
		"ECDSA slot, RSA key":        {inSlotRSA, holds("ECDSA P-256"), false},
		"ECDSA slot, Ed25519 key":    {inSlotEd, holds("ECDSA P-256"), false},
		"Ed25519 slot, ECDSA key":    {inSlot, holds("Ed25519"), false},
		"Ed25519 slot, RSA key":      {inSlotRSA, holds("Ed25519"), false},
		"slot is empty":              {nameOnly, slotProvider{model: &fakeSlots{info: empty}}, false},
		"token without slots":        {nameOnly, slotProvider{}, false},
		"slots cannot be refreshed":  {inSlot, slotProvider{model: &fakeSlots{info: occupied, refreshErr: errToken}}, false},
		"slot cannot be read":        {inSlot, slotProvider{model: &fakeSlots{info: occupied, infoErr: errToken}}, false},
		"no answer for the slot":     {inSlot, slotProvider{model: &fakeSlots{}}, false},
		"provider knows no slots":    {nameOnly, plainProvider{}, false},
		"backend without a provider": {nameOnly, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			var wantErr error
			if !tc.found {
				wantErr = ErrKeyAmbiguous
			}
			// A key without a slot is found by its name alone.
			requireSigner(t, &fakeBackend{
				unlisted: []testKey{tc.key}, bySlot: tc.key.slot != "", provider: tc.provider,
			}, tc.key, wantErr)
		})
	}
}

// The token's answer with the listed key that has the slot's key name does not
// tell where the key is. The token must say that the slot holds a key, and not
// one of another algorithm, or that no slot can hold another key. A token that
// cannot say is refused, with the reason.
func TestSigner_NamedKey(t *testing.T) {
	named := newKey(t, "piv-9a", "", "")
	rsaSlot := func(occupied bool, infoErr, refreshErr error) xkms.KeyProvider {
		return slotProvider{model: &fakeSlots{infoErr: infoErr, refreshErr: refreshErr, info: &xkms.PIVSlotOccupancyInfo{
			Slot: testSlot, Occupied: occupied, KeyAlgorithm: "RSA 2048"}}}
	}

	for name, tc := range map[string]struct {
		provider xkms.KeyProvider
		wantErrs []error
	}{
		"other algorithm":            {rsaSlot(true, nil, nil), []error{ErrKeyAmbiguous}},
		"same algorithm":             {holds("ECDSA P-256"), nil},
		"algorithm not stated":       {holds(""), nil},
		"unknown algorithm":          {holds("Unknown"), nil},
		"slot is empty":              {rsaSlot(false, nil, nil), nil},
		"token without slots":        {slotProvider{}, nil},
		"slots cannot be refreshed":  {rsaSlot(false, nil, errToken), []error{ErrKeyAmbiguous, errToken}},
		"slot cannot be read":        {rsaSlot(false, errToken, nil), []error{ErrKeyAmbiguous, errToken}},
		"no answer for the slot":     {slotProvider{model: &fakeSlots{}}, []error{ErrKeyAmbiguous, errSlotNotStated}},
		"provider knows no slots":    {plainProvider{}, []error{ErrKeyAmbiguous, errSlotNotStated}},
		"backend without a provider": {nil, []error{ErrKeyAmbiguous, errSlotNotStated}},
	} {
		t.Run(name, func(t *testing.T) {
			requireSigner(t, &fakeBackend{listed: []testKey{named}, provider: tc.provider}, named, tc.wantErrs...)
		})
	}
}

// The key that the token finds by the slot is not the one it finds by the name.
// Without the token's word that the slot holds a key, neither is used, and the
// refusal carries the failure.
func TestSigner_NamedKeyIsAnotherKey(t *testing.T) {
	named := newKey(t, "piv-9a", "", "")
	inSlot := newKey(t, "auth", "9a", "")
	errName := errors.New("name failure")
	empty := &xkms.PIVSlotOccupancyInfo{Slot: testSlot}

	for name, tc := range map[string]struct {
		model    *fakeSlots
		nameErr  error
		wantErrs []error
	}{
		"slot is empty":                           {&fakeSlots{info: empty}, nil, []error{ErrKeyAmbiguous}},
		"slots cannot be refreshed":               {&fakeSlots{info: empty, refreshErr: errToken}, nil, []error{ErrKeyAmbiguous, errToken}},
		"slot cannot be read":                     {&fakeSlots{info: empty, infoErr: errToken}, nil, []error{ErrKeyAmbiguous, errToken}},
		"slot is empty, named key cannot be read": {&fakeSlots{info: empty}, errName, []error{ErrKeyAmbiguous, errName}},
	} {
		t.Run(name, func(t *testing.T) {
			requireSigner(t, &fakeBackend{
				listed: []testKey{named}, unlisted: []testKey{inSlot}, bySlot: true,
				nameErr: tc.nameErr, provider: slotProvider{model: tc.model},
			}, testKey{}, tc.wantErrs...)
		})
	}
}

// The failure to read the named key is not lost in the refusal.
func TestSigner_NamedKeyCannotBeRead(t *testing.T) {
	named := newKey(t, "piv-9a", "", "")
	requireSigner(t, &fakeBackend{listed: []testKey{named}, nameErr: errToken, provider: slotProvider{}},
		testKey{}, ErrKeyAmbiguous, errToken)
}

// Keys that cannot be compared are refused with the reason.
func TestSigner_KeysCannotBeCompared(t *testing.T) {
	opaque := testKey{name: "piv-9a", signer: opaqueSigner{}}
	misnamed := testKey{name: "piv-9a", slot: "9c", signer: opaqueSigner{}}
	inSlot := newKey(t, "auth", "9a", "")
	empty := &fakeSlots{info: &xkms.PIVSlotOccupancyInfo{Slot: testSlot}}

	for name, backend := range map[string]*fakeBackend{
		"named key, token without slots": {listed: []testKey{opaque}, provider: slotProvider{}},
		"named key, slot is empty":       {listed: []testKey{opaque}, provider: slotProvider{model: empty}},
		"misnamed key": {listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true,
			provider: holds("ECDSA P-256")},
	} {
		t.Run(name, func(t *testing.T) {
			requireSigner(t, backend, testKey{}, ErrKeyAmbiguous, errKeysNotCompared)
			_, err := Signer(t.Context(), testBackend, testSlot)
			require.ErrorContains(t, err, "unsupported public key type")
		})
	}
}

// A listed key that states the slot needs no confirmation, but the token must
// not state another algorithm for the slot.
func TestSigner_ListedKeyOfTheSlot(t *testing.T) {
	rsaSlot := func(occupied bool, refreshErr error) xkms.KeyProvider {
		return slotProvider{model: &fakeSlots{refreshErr: refreshErr, info: &xkms.PIVSlotOccupancyInfo{
			Slot: testSlot, Occupied: occupied, KeyAlgorithm: "RSA 2048"}}}
	}

	for name, tc := range map[string]struct {
		kind     xkms.StoreType
		provider xkms.KeyProvider
		wantErr  error
	}{
		"other algorithm":           {"", rsaSlot(true, nil), ErrKeyAmbiguous},
		"same algorithm":            {"", holds("ECDSA P-256"), nil},
		"algorithm not stated":      {"", holds(""), nil},
		"slot is empty":             {"", rsaSlot(false, nil), nil},
		"token without slots":       {"", slotProvider{}, nil},
		"slots cannot be refreshed": {"", rsaSlot(true, errToken), nil},
		"not a token":               {xkms.StoreSoftware, rsaSlot(true, nil), nil},
	} {
		for _, label := range []string{"piv-9a", "auth"} {
			t.Run(name+"/"+label, func(t *testing.T) {
				key := newKey(t, label, "9a", "")
				requireSigner(t, &fakeBackend{
					kind: tc.kind, listed: []testKey{key}, bySlot: true, provider: tc.provider}, key, tc.wantErr)
			})
		}
	}
}

// The token could answer for the slot with the key of another tenant, so the
// slot is not looked up on it.
func TestSigner_KeyOfAnotherTenantInTheSlot(t *testing.T) {
	for label, beside := range map[string][]testKey{
		"alone":                     nil,
		"with a key without a slot": {newKey(t, "piv-9a", "", "")},
		"with a key in the slot":    {newKey(t, "own", "9a", "")},
	} {
		for _, name := range []string{"piv-9a", "auth"} {
			t.Run(name+"/"+label, func(t *testing.T) {
				backend := &fakeBackend{
					listed: append([]testKey{newKey(t, name, "9a", otherTenant)}, beside...), bySlot: true}
				requireSigner(t, backend, testKey{}, ErrKeyAmbiguous)
				require.Zero(t, backend.slotLookups)
			})
		}
	}

	t.Run("in another slot", func(t *testing.T) {
		own := newKey(t, "own", "9a", "")
		requireSigner(t, &fakeBackend{listed: []testKey{newKey(t, "auth", "9c", otherTenant), own}, bySlot: true}, own, nil)
	})
}

func TestSigner_OtherBackends(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	noSlot := newKey(t, "piv-9a", "", "")
	foreign := newKey(t, "piv-9a", "9a", otherTenant)
	misnamed := newKey(t, "piv-9a", "9c", "")

	for name, tc := range map[string]struct {
		listed  []testKey
		want    testKey
		wantErr error
	}{
		"slot before name":              {[]testKey{noSlot, inSlot}, inSlot, nil},
		"name of a key without a slot":  {[]testKey{noSlot}, noSlot, nil},
		"key of another tenant":         {[]testKey{foreign}, testKey{}, ErrKeyNotFound},
		"key of another tenant ignored": {[]testKey{inSlot, foreign}, inSlot, nil},
		"name of a key in another slot": {[]testKey{misnamed}, testKey{}, ErrKeyNotFound},
		"empty":                         {nil, testKey{}, ErrKeyNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			requireSigner(t, &fakeBackend{kind: xkms.StoreSoftware, listed: tc.listed, bySlot: true}, tc.want, tc.wantErr)
		})
	}
}

func TestSigner_NilContext(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	use(t, &fakeBackend{listed: []testKey{inSlot}, bySlot: true})
	var ctx context.Context
	signer, err := Signer(ctx, testBackend, testSlot)
	require.NoError(t, err)
	require.Equal(t, inSlot.signer.Public(), signer.Public())
}

// A slot that is empty or unknown is refused before a key is read: an empty
// one would match each key that states no slot.
func TestSigner_InvalidSlot(t *testing.T) {
	for name, slot := range map[string]xkms.PIVSlot{"empty": "", "unknown": "zz"} {
		t.Run(name, func(t *testing.T) {
			backend := &fakeBackend{kind: xkms.StoreSoftware, listed: []testKey{newKey(t, "piv-"+string(slot), "", "")}}
			use(t, backend)
			signer, err := Signer(t.Context(), testBackend, slot)
			require.ErrorIs(t, err, xkms.ErrPIVInvalidSlot)
			require.ErrorContains(t, err, fmt.Sprintf("%q", string(slot)))
			require.Nil(t, signer)
			require.Zero(t, backend.listings)
		})
	}
}

func TestSigner_UnknownBackend(t *testing.T) {
	use(t, &fakeBackend{})
	_, err := Signer(t.Context(), "absent", testSlot)
	require.Error(t, err)
}

func TestKeyToDelete(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	noSlot := newKey(t, "piv-9a", "", "")
	misnamed := newKey(t, "piv-9a", "9c", "")
	foreign := newKey(t, "other", "9a", otherTenant)

	for name, tc := range map[string]struct {
		kind     xkms.StoreType
		listed   []testKey
		listErr  error
		provider xkms.KeyProvider
		want     string
		wantErr  error
	}{
		"slot before name":           {listed: []testKey{noSlot, inSlot}, want: "auth"},
		"slot in upper case":         {listed: []testKey{newKey(t, "auth", "9A", "")}, want: "auth"},
		"slot beside a misnamed key": {listed: []testKey{misnamed, inSlot}, want: "auth"},
		"name of a key without a slot": {
			listed: []testKey{noSlot}, provider: slotProvider{}, want: "piv-9a"},
		"name of a key elsewhere": {
			kind: xkms.StoreSoftware, listed: []testKey{noSlot}, want: "piv-9a"},
		"name of a key in another slot": {listed: []testKey{misnamed}, wantErr: ErrKeyNotFound},
		"empty":                         {wantErr: ErrKeyNotFound},
		"two keys state the slot": {
			listed: []testKey{inSlot, newKey(t, "second", "9a", "")}, wantErr: ErrKeyAmbiguous},
		"two keys with the slot's key name": {listed: []testKey{noSlot, noSlot}, wantErr: ErrKeyAmbiguous},
		"slot key shares its label": {
			listed: []testKey{newKey(t, "auth", "9c", ""), inSlot}, wantErr: ErrKeyAmbiguous},
		"key of another tenant on a token": {listed: []testKey{foreign, noSlot}, wantErr: ErrKeyAmbiguous},
		"key of another tenant elsewhere": {
			kind: xkms.StoreSoftware, listed: []testKey{foreign}, wantErr: ErrKeyNotFound},
		"keys cannot be listed": {listed: []testKey{inSlot}, listErr: errToken, wantErr: errToken},
	} {
		t.Run(name, func(t *testing.T) {
			use(t, &fakeBackend{kind: tc.kind, listed: tc.listed, listErr: tc.listErr, provider: tc.provider})
			key, err := KeyToDelete(t.Context(), testBackend, testSlot)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, key)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, key.CN)
			require.Equal(t, testBackend, key.Backend)
		})
	}
}

// BackendSigner follows the rules of Signer for a backend without a name.
func TestBackendSigner_InvalidSlot(t *testing.T) {
	for name, slot := range map[string]xkms.PIVSlot{"empty": "", "unknown": "zz"} {
		t.Run(name, func(t *testing.T) {
			backend := &fakeBackend{kind: xkms.StoreSoftware, listed: []testKey{newKey(t, "piv-"+string(slot), "", "")}}
			signer, err := BackendSigner(t.Context(), backend, slot)
			require.ErrorIs(t, err, xkms.ErrPIVInvalidSlot)
			require.ErrorContains(t, err, fmt.Sprintf("%q", string(slot)))
			require.Nil(t, signer)
			require.Zero(t, backend.listings)
		})
	}
}

// On a token, the key that is deleted is the key that signs for the slot.
func TestKeyToDelete_TokenHasASay(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	named := newKey(t, "piv-9a", "", "")
	for name, tc := range map[string]struct {
		backend *fakeBackend
		want    string
		wantErr error
	}{
		"slot key confirmed": {
			&fakeBackend{listed: []testKey{inSlot}, provider: holds("ECDSA P-256")}, "auth", nil},
		"slot key of another algorithm": {
			&fakeBackend{listed: []testKey{inSlot}, provider: holds("RSA 2048")}, "", ErrKeyAmbiguous},
		"slot key cannot sign": {
			&fakeBackend{listed: []testKey{inSlot}, slotErr: errToken}, "auth", nil},
		"named key is the answer for the slot": {
			&fakeBackend{listed: []testKey{named}, provider: holds("ECDSA P-256")}, "piv-9a", nil},
		"named key beside an unlisted slot key": {
			&fakeBackend{listed: []testKey{named}, unlisted: []testKey{inSlot}, bySlot: true,
				provider: holds("ECDSA P-256")}, "", ErrKeyNotFound},
		"named key, slot not stated": {
			&fakeBackend{listed: []testKey{named}}, "", ErrKeyAmbiguous},
		"named key, token fails": {
			&fakeBackend{listed: []testKey{named}, slotErr: errToken}, "", ErrKeyAmbiguous},
		"named key cannot be read": {
			&fakeBackend{listed: []testKey{named}, unlisted: []testKey{inSlot}, bySlot: true,
				nameErr: errToken, provider: holds("ECDSA P-256")}, "", ErrKeyAmbiguous},
		"only an unlisted slot key": {
			&fakeBackend{unlisted: []testKey{inSlot}, bySlot: true, provider: holds("ECDSA P-256")}, "", ErrKeyNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			use(t, tc.backend)
			key, err := KeyToDelete(t.Context(), testBackend, testSlot)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, key)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, key.CN)
		})
	}
}

func TestKeyToDelete_InvalidSlot(t *testing.T) {
	for name, slot := range map[string]xkms.PIVSlot{"empty": "", "unknown": "zz"} {
		t.Run(name, func(t *testing.T) {
			backend := &fakeBackend{kind: xkms.StoreSoftware, listed: []testKey{newKey(t, "piv-"+string(slot), "", "")}}
			use(t, backend)
			key, err := KeyToDelete(t.Context(), testBackend, slot)
			require.ErrorIs(t, err, xkms.ErrPIVInvalidSlot)
			require.Nil(t, key)
		})
	}
}

// The key only has the name of the slot, so the token must answer for it, and
// it refuses a nil context.
func TestKeyToDelete_NilContext(t *testing.T) {
	use(t, &fakeBackend{listed: []testKey{newKey(t, "piv-9a", "", "")}, provider: holds("ECDSA P-256")})
	var ctx context.Context
	key, err := KeyToDelete(ctx, testBackend, testSlot)
	require.NoError(t, err)
	require.Equal(t, "piv-9a", key.CN)
}

func TestKeyToDelete_UnknownBackend(t *testing.T) {
	use(t, &fakeBackend{})
	_, err := KeyToDelete(t.Context(), "absent", testSlot)
	require.Error(t, err)
}

func TestBackendSigner_TokenConfirmsTheKey(t *testing.T) {
	inSlot := newKey(t, "auth", "9a", "")
	for name, tc := range map[string]struct {
		backend *fakeBackend
		wantErr error
	}{
		"confirmed":     {&fakeBackend{unlisted: []testKey{inSlot}, provider: holds("ECDSA P-256")}, nil},
		"not confirmed": {&fakeBackend{unlisted: []testKey{inSlot}}, ErrKeyAmbiguous},
		"slot stated empty": {&fakeBackend{unlisted: []testKey{inSlot},
			provider: slotProvider{model: &fakeSlots{info: &xkms.PIVSlotOccupancyInfo{Slot: testSlot}}}}, ErrKeyAmbiguous},
		"other algorithm":         {&fakeBackend{unlisted: []testKey{inSlot}, provider: holds("RSA 2048")}, ErrKeyAmbiguous},
		"listed, other algorithm": {&fakeBackend{listed: []testKey{inSlot}, provider: holds("RSA 2048")}, ErrKeyAmbiguous},
		"listed, label not unique": {&fakeBackend{listed: []testKey{inSlot, newKey(t, "auth", "", "")},
			provider: holds("ECDSA P-256")}, ErrKeyAmbiguous},
	} {
		t.Run(name, func(t *testing.T) {
			tc.backend.bySlot = true
			signer, err := BackendSigner(t.Context(), tc.backend, testSlot)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, signer)
				return
			}
			require.NoError(t, err)
			require.Equal(t, inSlot.signer.Public(), signer.Public())
		})
	}
}

func TestCreateCSR(t *testing.T) {
	key := newKey(t, "auth", "9a", "").signer
	subject := xkms.TrustedCASubject{
		CommonName: "user", Organization: "ACME", OrganizationalUnit: "IT",
		Country: "US", Province: "Ohio", Locality: "Dayton",
	}
	for name, sans := range map[string]*xkms.TrustedCASubjectAlternativeNames{
		"without SANs": nil,
		"with SANs":    {DNS: []string{"example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			csrPEM, err := CreateCSR(key, subject, sans)
			require.NoError(t, err)
			block, rest := pem.Decode(csrPEM)
			require.NotNil(t, block)
			require.Empty(t, rest)
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			require.Equal(t, key.Public(), csr.PublicKey)
			require.Equal(t, "user", csr.Subject.CommonName)
			require.Equal(t, []string{"ACME"}, csr.Subject.Organization)
			require.Equal(t, []string{"IT"}, csr.Subject.OrganizationalUnit)
			require.Equal(t, []string{"US"}, csr.Subject.Country)
			require.Equal(t, []string{"Ohio"}, csr.Subject.Province)
			require.Equal(t, []string{"Dayton"}, csr.Subject.Locality)
			if sans != nil {
				require.Equal(t, sans.DNS, csr.DNSNames)
			}
		})
	}
}

// failingSigner is a key that cannot sign.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errToken
}

func TestCreateCSR_SignerFails(t *testing.T) {
	_, err := CreateCSR(failingSigner{newKey(t, "auth", "9a", "").signer}, xkms.TrustedCASubject{CommonName: "user"}, nil)
	require.ErrorIs(t, err, errToken)
}
