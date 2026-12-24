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

package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	pkcs11svc "github.com/automate-the-things/go-xkey/pkg/pkcs11"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/backend/software"
	pkgstorage "github.com/jeremyhahn/go-xkms/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// handlerOp calls one PKCS11IPCHandler operation, with its request or with a
// nil one, and returns only the error.
type handlerOp func(h *PKCS11IPCHandler, withRequest bool) error

func opOf[Req, Resp any](call func(*PKCS11IPCHandler, context.Context, *Req) (*Resp, error), req *Req) handlerOp {
	return func(h *PKCS11IPCHandler, withRequest bool) error {
		sent := req
		if !withRequest {
			sent = nil
		}
		resp, err := call(h, context.Background(), sent)
		if err == nil && resp == nil {
			return errors.New("nil response without an error")
		}
		return err
	}
}

func noResultOpOf[Req any](call func(*PKCS11IPCHandler, context.Context, *Req) error, req *Req) handlerOp {
	return func(h *PKCS11IPCHandler, withRequest bool) error {
		if !withRequest {
			return call(h, context.Background(), nil)
		}
		return call(h, context.Background(), req)
	}
}

// handlerOps holds every operation that needs unsealed keys, each with a
// request naming a key that does not exist.
func handlerOps() map[string]handlerOp {
	return map[string]handlerOp{
		ipc.ActionGenerateKey: opOf((*PKCS11IPCHandler).HandlePKCS11GenerateKey,
			&transport.GenerateKeyRequest{Backend: "missing", KeyID: "k", Algorithm: "ECDSA"}),
		ipc.ActionSign: opOf((*PKCS11IPCHandler).HandlePKCS11Sign,
			&transport.SignRequest{Backend: "missing", KeyID: "k", Data: []byte("d")}),
		ipc.ActionVerify: opOf((*PKCS11IPCHandler).HandlePKCS11Verify,
			&transport.VerifyRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionEncrypt: opOf((*PKCS11IPCHandler).HandlePKCS11Encrypt,
			&transport.EncryptRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionEncryptAsym: opOf((*PKCS11IPCHandler).HandlePKCS11EncryptAsym,
			&transport.EncryptAsymRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionDecrypt: opOf((*PKCS11IPCHandler).HandlePKCS11Decrypt,
			&transport.DecryptRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionDeriveKey: opOf((*PKCS11IPCHandler).HandlePKCS11DeriveKey,
			&transport.DeriveKeyRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionDeriveKeyECDH: opOf((*PKCS11IPCHandler).HandlePKCS11DeriveKeyECDH,
			&transport.DeriveKeyECDHRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionWrapKeyByID: opOf((*PKCS11IPCHandler).HandlePKCS11WrapKeyByID,
			&transport.WrapKeyByIDRequest{WrappingKeyBackend: "missing", WrappingKeyID: "w"}),
		ipc.ActionUnwrapKeyByID: opOf((*PKCS11IPCHandler).HandlePKCS11UnwrapKeyByID,
			&transport.UnwrapKeyByIDRequest{UnwrappingKeyBackend: "missing", UnwrappingKeyID: "w"}),
		ipc.ActionExportKeyMaterial: opOf((*PKCS11IPCHandler).HandlePKCS11ExportKeyMaterial,
			&transport.ExportKeyMaterialRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionGetImportParameters: opOf((*PKCS11IPCHandler).HandlePKCS11GetImportParameters,
			&transport.GetImportParametersRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionImportKey: opOf((*PKCS11IPCHandler).HandlePKCS11ImportKey,
			&transport.ImportKeyRequest{Backend: "missing", KeyID: "k"}),
		ipc.ActionListPIVSlots: opOf((*PKCS11IPCHandler).HandlePKCS11ListPIVSlots,
			&transport.ListPIVSlotsRequest{Backend: "missing"}),
		ipc.ActionGetPIVCertificate: opOf((*PKCS11IPCHandler).HandlePKCS11GetPIVCertificate,
			&transport.GetPIVCertificateRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionGeneratePIVKey: opOf((*PKCS11IPCHandler).HandlePKCS11GeneratePIVKey,
			&transport.GeneratePIVKeyRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionStorePIVCertificate: noResultOpOf((*PKCS11IPCHandler).HandlePKCS11StorePIVCertificate,
			&transport.StorePIVCertificateRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionDeletePIVCertificate: noResultOpOf((*PKCS11IPCHandler).HandlePKCS11DeletePIVCertificate,
			&transport.DeletePIVCertificateRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionImportPIVCertificate: noResultOpOf((*PKCS11IPCHandler).HandlePKCS11ImportPIVCertificate,
			&transport.StorePIVCertificateRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionExportPIVCertificate: opOf((*PKCS11IPCHandler).HandlePKCS11ExportPIVCertificate,
			&transport.GetPIVCertificateRequest{Backend: "missing", Slot: "9a"}),
		ipc.ActionGeneratePIVCSR: opOf((*PKCS11IPCHandler).HandlePKCS11GeneratePIVCSR,
			&transport.GeneratePIVCSRRequest{Backend: "missing", Slot: "9a"}),
	}
}

func TestNewPKCS11IPCHandler(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return false })
	assert.NotNil(t, handler)
}

func TestPKCS11IPCHandler_ImplementsInterface(t *testing.T) {
	var _ ipc.PKCS11Handler = (*PKCS11IPCHandler)(nil)
}

func TestPKCS11IPCHandler_HandlerOpsCoverEveryOperation(t *testing.T) {
	// barrier_status is the one operation that must answer while sealed.
	assert.Len(t, handlerOps(), 21)
}

func TestPKCS11IPCHandler_BarrierStatus_Unsealed(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return false })

	result, err := handler.HandlePKCS11BarrierStatus()
	require.NoError(t, err)
	assert.False(t, result.Sealed)
}

func TestPKCS11IPCHandler_BarrierStatus_Sealed(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return true })

	result, err := handler.HandlePKCS11BarrierStatus()
	require.NoError(t, err)
	assert.True(t, result.Sealed)
}

func TestPKCS11IPCHandler_EveryOperation_BarrierSealed(t *testing.T) {
	// The transport is real but the barrier refuses first, so not even a
	// nil request reaches it.
	handler := NewPKCS11IPCHandler(&pkcs11svc.EmbeddedTransport{}, testLogger(), func() bool { return true })
	for action, op := range handlerOps() {
		for _, withRequest := range []bool{true, false} {
			err := op(handler, withRequest)
			assert.ErrorIs(t, err, ipc.ErrBarrierSealed, "%s (request: %v)", action, withRequest)
		}
	}
}

func TestPKCS11IPCHandler_EveryOperation_NilTransport(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return false })
	for action, op := range handlerOps() {
		err := op(handler, true)
		require.ErrorIs(t, err, ipc.ErrPKCS11Operation, action)
		assert.Contains(t, err.Error(), "embedded transport not initialized", action)
	}
}

func TestPKCS11IPCHandler_EveryOperation_NilRequest(t *testing.T) {
	handler := NewPKCS11IPCHandler(&pkcs11svc.EmbeddedTransport{}, testLogger(), func() bool { return false })
	for action, op := range handlerOps() {
		err := op(handler, false)
		require.ErrorIs(t, err, ipc.ErrInvalidMessage, action)
		assert.Contains(t, err.Error(), action+" request required")
	}
}

func TestPKCS11IPCHandler_EveryOperation_EmbeddedFailureWrapped(t *testing.T) {
	// The xkms service is not initialized here, so every embedded call
	// fails; the handler must report the operation sentinel and keep the
	// embedded cause reachable for the log, never a bare cause.
	handler := NewPKCS11IPCHandler(&pkcs11svc.EmbeddedTransport{}, testLogger(), func() bool { return false })
	for action, op := range handlerOps() {
		err := op(handler, true)
		assert.ErrorIs(t, err, ipc.ErrPKCS11Operation, action)
	}
}

func TestPKCS11IPCHandler_CheckBarrier_Unsealed(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return false })
	assert.NoError(t, handler.checkBarrier())
}

func TestPKCS11IPCHandler_CheckBarrier_Sealed(t *testing.T) {
	handler := NewPKCS11IPCHandler(nil, testLogger(), func() bool { return true })
	err := handler.checkBarrier()
	assert.True(t, errors.Is(err, ipc.ErrBarrierSealed))
}

// secondPIVBackend is the backend of pivIPCFixture that is not the default.
const secondPIVBackend = "second"

// slotKeyStore is an in-memory software key store that states the slot of the
// keys in slots, as a token does, and counts how often its keys are listed.
// As a token, it knows the key named in bySlot by a lookup of the slot only,
// and it does not list the key named hidden.
type slotKeyStore struct {
	xkms.ServiceBackend
	certs   xkms.PIVCertificateStorage
	slots   map[string]string
	isToken bool
	bySlot  map[string]string
	hidden  string
	listErr error
	listed  atomic.Int32
}

func (s *slotKeyStore) Type() xkms.StoreType {
	if s.isToken {
		return xkms.StorePKCS11
	}
	return s.ServiceBackend.Type()
}

func (s *slotKeyStore) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	name := s.bySlot[attrs.PIVSlot]
	if !s.isToken || name == "" {
		return s.ServiceBackend.Signer(ctx, attrs)
	}
	keys, err := s.ServiceBackend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.CN == name {
			return s.ServiceBackend.Signer(ctx, key)
		}
	}
	return nil, xkms.ErrBackendKeyNotFound
}

func (s *slotKeyStore) ListKeys(ctx context.Context) ([]*xkms.KeyAttributes, error) {
	s.listed.Add(1)
	if s.listErr != nil {
		return nil, s.listErr
	}
	keys, err := s.ServiceBackend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	stated := make([]*xkms.KeyAttributes, 0, len(keys))
	for _, key := range keys {
		if s.hidden != "" && key.CN == s.hidden {
			continue
		}
		attrs := *key
		attrs.PIVSlot = s.slots[key.CN]
		stated = append(stated, &attrs)
	}
	return stated, nil
}

func newSlotKeyStore(t *testing.T) *slotKeyStore {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: pkgstorage.New()})
	require.NoError(t, err)
	backend, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{Backend: provider, CertStorage: pkgstorage.New()})
	require.NoError(t, err)
	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	require.NoError(t, err)
	certs, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	return &slotKeyStore{ServiceBackend: backend, certs: certs, slots: map[string]string{}, bySlot: map[string]string{}}
}

// addKey creates a key named keyID that states slot, or no slot if it is
// empty, and returns a self-signed certificate of it.
func (s *slotKeyStore) addKey(t *testing.T, keyID, slot string) *x509.Certificate {
	t.Helper()
	attrs := &xkms.KeyAttributes{
		CN: keyID, KeyType: xkms.KeyTypeSigning, StoreType: s.ServiceBackend.Type(),
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err := s.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)
	if slot != "" {
		s.slots[keyID] = slot
	}
	signer, err := s.Signer(context.Background(), attrs)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: keyID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// fillSlot creates a key as addKey does and stores its certificate in slot.
func (s *slotKeyStore) fillSlot(t *testing.T, slot, keyID, statedSlot string) *x509.Certificate {
	t.Helper()
	cert := s.addKey(t, keyID, statedSlot)
	require.NoError(t, s.certs.Store(xkms.PIVSlot(slot), cert))
	return cert
}

// pivIPCFixture is a PKCS#11 IPC handler with a PIV service over two software
// key stores: "software", the default backend and the one first chosen for
// PIV, and secondPIVBackend. The xkms service is a process singleton, so tests
// that use it do not run in parallel.
type pivIPCFixture struct {
	software, second *slotKeyStore
	piv              *PIVService
	sealed           atomic.Bool
	handler          *PKCS11IPCHandler
}

func newPIVIPCFixture(t *testing.T) *pivIPCFixture {
	t.Helper()
	f := &pivIPCFixture{software: newSlotKeyStore(t), second: newSlotKeyStore(t)}
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"software": f.software, secondPIVBackend: f.second},
		DefaultBackend: "software",
	}))
	xkms.XKMSResetPIV()
	t.Cleanup(xkms.XKMSResetPIV)
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{"software": f.software.certs, secondPIVBackend: f.second.certs},
	}))

	f.piv = NewPIVService(nil, "software")
	f.piv.SetLocalEnabled(true)
	f.piv.SetContext(context.Background())
	embedded, err := pkcs11svc.NewEmbeddedTransport()
	require.NoError(t, err)
	f.handler = NewPKCS11IPCHandlerWithPIV(embedded, testLogger(), f.sealed.Load, f.piv)
	return f
}

// connectToken registers a new token under name, in place of the one that had
// the name before.
func (f *pivIPCFixture) connectToken(t *testing.T, name string) *slotKeyStore {
	t.Helper()
	token := newSlotKeyStore(t)
	token.isToken = true
	require.NoError(t, xkms.RegisterServiceBackend(name, token))
	require.NoError(t, xkms.RegisterPIVStore(name, token.certs))
	return token
}

// certificate requests the certificate of slot, and checks that the caller's
// request is left as it was.
func (f *pivIPCFixture) certificate(t *testing.T, backend, slot string) (*x509.Certificate, error) {
	t.Helper()
	req := &transport.GetPIVCertificateRequest{Backend: backend, Slot: slot, Format: "pem"}
	sent := *req
	resp, err := f.handler.HandlePKCS11GetPIVCertificate(context.Background(), req)
	assert.Equal(t, sent, *req)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	return x509.ParseCertificate(block.Bytes)
}

// signature signs data with keyID, and checks that the caller's request is
// left as it was.
func (f *pivIPCFixture) signature(t *testing.T, backend, keyID string, data []byte) ([]byte, error) {
	t.Helper()
	req := &transport.SignRequest{Backend: backend, KeyID: keyID, Data: data, Hash: "SHA-256"}
	sent := *req
	resp, err := f.handler.HandlePKCS11Sign(context.Background(), req)
	assert.Equal(t, sent, *req)
	if err != nil {
		return nil, err
	}
	return resp.Signature, nil
}

func verifiesWith(cert *x509.Certificate, data, signature []byte) bool {
	digest := sha256.Sum256(data)
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && ecdsa.VerifyASN1(key, digest[:], signature)
}

// requireSlot checks that a request for slot with backend gives want, and a
// signature by its key.
func (f *pivIPCFixture) requireSlot(t *testing.T, backend, slot string, want *x509.Certificate) {
	t.Helper()
	cert, err := f.certificate(t, backend, slot)
	require.NoError(t, err)
	assert.True(t, want.Equal(cert), "certificate of %s", cert.Subject)
	data := []byte("signed over ipc")
	signature, err := f.signature(t, backend, "piv-"+slot, data)
	require.NoError(t, err)
	assert.True(t, verifiesWith(want, data, signature))
}

func TestPKCS11IPCHandler_PIVWithoutBackend_UsesTheChosenBackend(t *testing.T) {
	for _, slot := range []string{"9a", "9c", "9d", "9e"} {
		t.Run(slot, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			inSoftware := f.software.fillSlot(t, slot, "piv-"+slot, "")
			inSecond := f.second.fillSlot(t, slot, "piv-"+slot, "")

			f.requireSlot(t, "", slot, inSoftware)
			f.piv.SetBackend(secondPIVBackend)
			f.requireSlot(t, "", slot, inSecond)
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyWithAnotherName(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "piv-9a", "")
	inSecond := f.second.fillSlot(t, "9a", "login", "9a")
	f.piv.SetBackend(secondPIVBackend)
	f.requireSlot(t, "", "9a", inSecond)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_StatedSlotWinsOverTheName(t *testing.T) {
	// The names sort before and after "piv-9a", so the order of the list
	// does not decide.
	for _, keyID := range []string{"a-login", "z-login"} {
		t.Run(keyID, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.second.addKey(t, "piv-9a", "")
			inSlot := f.second.fillSlot(t, "9a", keyID, "9a")
			f.piv.SetBackend(secondPIVBackend)
			f.requireSlot(t, "", "9a", inSlot)
		})
	}
}

func TestPKCS11IPCHandler_PIVWithNamedBackend_Unchanged(t *testing.T) {
	f := newPIVIPCFixture(t)
	inSoftware := f.software.fillSlot(t, "9a", "piv-9a", "")
	inSecond := f.second.fillSlot(t, "9a", "piv-9a", "")

	f.requireSlot(t, secondPIVBackend, "9a", inSecond)
	f.piv.SetBackend(secondPIVBackend)
	f.requireSlot(t, "software", "9a", inSoftware)
}

func TestPKCS11IPCHandler_SignWithoutBackend_OtherKeyIDsUnchanged(t *testing.T) {
	// The transport signs these with the key of that name on the default
	// backend, also while another backend is chosen for PIV.
	for _, keyID := range []string{"login", "piv-9b", "piv-82", "piv-9A", "piv-", "9a"} {
		t.Run(keyID, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			inDefault := f.software.addKey(t, keyID, "")
			f.second.addKey(t, keyID, "")
			f.piv.SetBackend(secondPIVBackend)

			data := []byte("signed over ipc")
			signature, err := f.signature(t, "", keyID, data)
			require.NoError(t, err)
			assert.True(t, verifiesWith(inDefault, data, signature))
			assert.Zero(t, f.second.listed.Load())
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_FailsInsteadOfTheDefaultBackend(t *testing.T) {
	errList := errors.New("token removed")
	for name, tc := range map[string]struct {
		prepare  func(*pivIPCFixture)
		wantSign error
		wantCert error
	}{
		"empty slot": {
			prepare:  func(f *pivIPCFixture) { f.piv.SetBackend(secondPIVBackend) },
			wantSign: pivslot.ErrKeyNotFound, wantCert: xkms.ErrPIVCertificateNotFound,
		},
		"keys cannot be listed": {
			prepare: func(f *pivIPCFixture) {
				f.second.listErr = errList
				f.piv.SetBackend(secondPIVBackend)
			},
			wantSign: errList, wantCert: xkms.ErrPIVCertificateNotFound,
		},
		"no backend chosen": {
			prepare:  func(f *pivIPCFixture) { f.piv.SetBackend("") },
			wantSign: ipc.ErrPIVNoBackend, wantCert: ipc.ErrPIVNoBackend,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.software.fillSlot(t, "9c", "piv-9c", "")
			tc.prepare(f)

			_, err := f.signature(t, "", "piv-9c", []byte("d"))
			require.ErrorIs(t, err, ipc.ErrPKCS11Operation)
			require.ErrorIs(t, err, tc.wantSign)
			assert.Contains(t, err.Error(), "slot 9c")

			_, err = f.certificate(t, "", "9c")
			require.ErrorIs(t, err, ipc.ErrPKCS11Operation)
			require.ErrorIs(t, err, tc.wantCert)
			assert.Contains(t, err.Error(), "slot 9c")
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyNotListedByToken(t *testing.T) {
	inSlot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	newPIVIPCFixture(t)
	require.NoError(t, xkms.RegisterServiceBackend("token", &fakeSlotToken{inSlot: inSlot, named: other}))

	keyID, err := listedSlotKeyID(context.Background(), "token", "9a", inSlot.Public())
	require.NoError(t, err)
	assert.Equal(t, "auth", keyID)
	_, err = listedSlotKeyID(context.Background(), "token", "9c", inSlot.Public())
	require.ErrorIs(t, err, ipc.ErrPIVKeyNotListed)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_BarrierSealed(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "piv-9a", "")
	f.software.listed.Store(0)
	f.sealed.Store(true)

	_, err := f.certificate(t, "", "9a")
	require.ErrorIs(t, err, ipc.ErrBarrierSealed)
	_, err = f.signature(t, "", "piv-9a", []byte("d"))
	require.ErrorIs(t, err, ipc.ErrBarrierSealed)
	assert.Zero(t, f.software.listed.Load()+f.second.listed.Load())
}

func TestPKCS11IPCHandler_PIVWithoutBackend_WithoutPIVService(t *testing.T) {
	f := newPIVIPCFixture(t)
	inDefault := f.software.fillSlot(t, "9a", "piv-9a", "")
	f.piv.SetBackend(secondPIVBackend)
	f.handler = NewPKCS11IPCHandlerWithPIV(f.handler.transport, testLogger(), f.sealed.Load, nil)

	data := []byte("signed over ipc")
	signature, err := f.signature(t, "", "piv-9a", data)
	require.NoError(t, err)
	assert.True(t, verifiesWith(inDefault, data, signature))
}
