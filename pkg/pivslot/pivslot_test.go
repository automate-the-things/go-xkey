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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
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

func use(t *testing.T, backend *fakeBackend) {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{testBackend: backend},
		DefaultBackend: testBackend,
	}))
}

func requireSigner(t *testing.T, backend *fakeBackend, want testKey, wantErr error) {
	t.Helper()
	use(t, backend)
	signer, err := Signer(t.Context(), testBackend, testSlot)
	if wantErr != nil {
		require.ErrorIs(t, err, wantErr)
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
			backend: &fakeBackend{listed: []testKey{noSlot}, unlisted: []testKey{inSlot}, bySlot: true}, want: inSlot},
		"name on a token without slots": {
			backend: &fakeBackend{listed: []testKey{noSlot}, slotErr: errTokenNoKey, provider: noSlots}, want: noSlot},
		"no key at all": {
			backend: &fakeBackend{provider: noSlots}, wantErr: xkms.ErrBackendKeyNotFound},
		"only the misnamed key is listed": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true}, want: inSlot},
		"misnamed key cannot be compared": {
			backend: &fakeBackend{listed: []testKey{misnamed}, unlisted: []testKey{inSlot}, bySlot: true, nameErr: errToken},
			wantErr: ErrKeyAmbiguous},
		"token finds keys by name alone": {
			backend: &fakeBackend{listed: []testKey{misnamed}}, wantErr: ErrKeyAmbiguous},
		"slot key shares its label": {
			backend: &fakeBackend{listed: []testKey{newKey(t, "auth", "9c", ""), inSlot}, bySlot: true}, wantErr: ErrKeyAmbiguous},
		"two keys with the slot's key name": {
			backend: &fakeBackend{listed: []testKey{noSlot, noSlot}}, wantErr: ErrKeyAmbiguous},
		"two keys state the slot": {
			backend: &fakeBackend{listed: []testKey{inSlot, newKey(t, "other", "9a", "")}, bySlot: true}, wantErr: ErrKeyAmbiguous},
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
		kind    xkms.StoreType
		listed  []testKey
		listErr error
		want    string
		wantErr error
	}{
		"slot before name":              {listed: []testKey{noSlot, inSlot}, want: "auth"},
		"slot in upper case":            {listed: []testKey{{name: "auth", slot: "9A"}}, want: "auth"},
		"slot beside a misnamed key":    {listed: []testKey{misnamed, inSlot}, want: "auth"},
		"name of a key without a slot":  {listed: []testKey{noSlot}, want: "piv-9a"},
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
			use(t, &fakeBackend{kind: tc.kind, listed: tc.listed, listErr: tc.listErr})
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

func TestKeyToDelete_NilContext(t *testing.T) {
	use(t, &fakeBackend{listed: []testKey{newKey(t, "auth", "9a", "")}})
	var ctx context.Context
	key, err := KeyToDelete(ctx, testBackend, testSlot)
	require.NoError(t, err)
	require.Equal(t, "auth", key.CN)
}

func TestKeyToDelete_UnknownBackend(t *testing.T) {
	use(t, &fakeBackend{})
	_, err := KeyToDelete(t.Context(), "absent", testSlot)
	require.Error(t, err)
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
