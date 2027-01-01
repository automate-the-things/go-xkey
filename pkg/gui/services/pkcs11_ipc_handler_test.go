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
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/config"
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
	isTPM   bool
	// provider replaces the key provider if it is not nil.
	provider xkms.KeyProvider

	bySlot map[string]string
	hidden string
	// relist changes the list of keys if it is not nil, and storedAs gives the
	// stored key of a listed name that relist made up or gave to a tenant.
	relist   func([]*xkms.KeyAttributes) []*xkms.KeyAttributes
	storedAs map[string]string

	listErr error
	listed  atomic.Int32
	// onSigner runs after each lookup of a signer if it is not nil.
	onSigner func()
}

// slotTokenConfig has the fields of the SDK's PKCS#11 configuration that say
// which token a backend is connected to.
type slotTokenConfig struct {
	Library    string
	Slot       *int
	TokenLabel string
}

type slotTokenProvider[T any] struct {
	xkms.KeyProvider
	config T
	token  *slotKeyStore
}

func (p slotTokenProvider[T]) Config() T { return p.config }

// SlotModel answers as a real token does: each slot in bySlot holds an ECDSA
// key.
func (p slotTokenProvider[T]) SlotModel() xkms.PIVSlotModel {
	model := &fakeSlotModel{occupancy: map[xkms.PIVSlot]*xkms.PIVSlotOccupancyInfo{}}
	for slot := range p.token.bySlot {
		model.occupancy[xkms.PIVSlot(slot)] = &xkms.PIVSlotOccupancyInfo{
			Slot: xkms.PIVSlot(slot), Occupied: true, KeyAlgorithm: "ECDSA P-256",
		}
	}
	return model
}

func (s *slotKeyStore) KeyProvider() xkms.KeyProvider {
	if s.provider == nil {
		return s.ServiceBackend.KeyProvider()
	}
	return s.provider
}

func configure[T any](token *slotKeyStore, config T) {
	token.provider = slotTokenProvider[T]{KeyProvider: token.ServiceBackend.KeyProvider(), config: config, token: token}
}

func (s *slotKeyStore) Type() xkms.StoreType {
	if s.isToken {
		return xkms.StorePKCS11
	}
	if s.isTPM {
		return xkms.StoreTPM2
	}
	return s.ServiceBackend.Type()
}

func (s *slotKeyStore) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	if s.onSigner != nil {
		defer func() { s.onSigner() }()
	}
	if stored, ok := s.storedAs[attrs.CN]; ok {
		found := *attrs
		found.CN, found.TenantID = stored, ""
		attrs = &found
	}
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
	if s.relist != nil {
		stated = s.relist(stated)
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

	// tokens is the service over the tokens of "module": present holds those
	// that are in a slot, and connected the slots the app is connected to.
	tokens      *PKCS11Service
	present     []xkms.PKCS11SlotInfo
	connectedMu sync.Mutex
	connected   map[uint]bool
	// certs has the certificate store that was opened with the keys of a token.
	certs map[xkms.ServiceBackend]xkms.PIVCertificateStorage
}

// serialOf returns the serial number of the token with label.
func serialOf(label string) string { return "serial of " + label }

// tokenOption gives a new PIV service a manager of the tokens in f.present.
func (f *pivIPCFixture) tokenOption() PIVServiceOption {
	f.connected = map[uint]bool{}
	f.certs = map[xkms.ServiceBackend]xkms.PIVCertificateStorage{}
	f.tokens = newPKCS11ServiceWithMock(&pkcs11MockManager{
		refreshSlotsFn: func(string) ([]xkms.PKCS11SlotInfo, error) { return f.present, nil },
		getModuleFn: func(module string) (*xkms.PKCS11ModuleInfo, error) {
			return &xkms.PKCS11ModuleInfo{ID: module, LibraryPath: "/lib/module.so", Slots: f.present}, nil
		},
		getConnectionFn: func(module string, slot uint) (*xkms.PKCS11Connection, error) {
			f.connectedMu.Lock()
			defer f.connectedMu.Unlock()
			if module != "module" || !f.connected[slot] {
				return nil, errors.New("no connection")
			}
			return &xkms.PKCS11Connection{ModuleID: module, SlotID: slot}, nil
		},
		disconnectFn: func(_ string, slot uint) error {
			f.connectedMu.Lock()
			defer f.connectedMu.Unlock()
			delete(f.connected, slot)
			return nil
		},
	})
	return WithPKCS11Tokens(f.tokens, func(keys xkms.ServiceBackend) xkms.PIVCertificateStorage { return f.certs[keys] })
}

// putToken puts a token in slot of "module", in place of the one that is there.
func (f *pivIPCFixture) putToken(slot uint, label, serial string) {
	f.present = slices.DeleteFunc(f.present, func(info xkms.PKCS11SlotInfo) bool { return info.SlotID == slot })
	f.present = append(f.present, xkms.PKCS11SlotInfo{SlotID: slot, Label: label, Serial: serial, TokenPresent: true})
}

func newPIVIPCFixture(t *testing.T) *pivIPCFixture {
	t.Helper()
	f := &pivIPCFixture{software: newSlotKeyStore(t), second: newSlotKeyStore(t)}
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"software": f.software, secondPIVBackend: f.second},
		DefaultBackend: "software",
		KeyUseAudit:    xkms.NewQRDBAuditRingBuffer(16),
	}))
	xkms.XKMSResetPIV()
	t.Cleanup(xkms.XKMSResetPIV)
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{"software": f.software.certs, secondPIVBackend: f.second.certs},
	}))

	f.piv = NewPIVService(nil, "software", f.tokenOption())
	f.piv.SetLocalEnabled(true)
	f.piv.SetContext(context.Background())
	embedded, err := pkcs11svc.NewEmbeddedTransport()
	require.NoError(t, err)
	f.handler = NewPKCS11IPCHandler(embedded, testLogger(), f.sealed.Load, f.piv)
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
	f.certs[token] = token.certs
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

func TestPKCS11IPCHandler_PIVWithoutBackend_AppConnectedToServer(t *testing.T) {
	f := newPIVIPCFixture(t)
	inSlot := f.software.fillSlot(t, "9a", "piv-9a", "")

	f.piv.SetClient(&mockPIVClient{})
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer)
	f.requireSlot(t, "software", "9a", inSlot) // a named backend is unchanged
	f.piv.SetBackend("")                       // reported before the missing choice
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer)

	f.piv.SetBackend("software")
	f.piv.SetClient(nil)
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer) // chosen on the server
	f.openPIVPage(t, "software")
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer)
	f.piv.SetBackend("software")
	f.requireSlot(t, "", "9a", inSlot)

	// A choice made before the app connected is good again.
	f.piv.SetClient(&mockPIVClient{})
	f.piv.SetClient(nil)
	f.requireSlot(t, "", "9a", inSlot)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_NoCallToTheServer has a server that
// does not answer, which must not hold up the refusal.
func TestPKCS11IPCHandler_PIVWithoutBackend_NoCallToTheServer(t *testing.T) {
	f := newPIVIPCFixture(t)
	calls := 0
	f.piv.SetBackendTypeFn(func(string) string { calls++; return "software" })
	f.piv.SetBackend("not-in-the-registry")
	f.piv.SetClient(&mockPIVClient{})
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer)
	assert.Zero(t, calls)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_ChosenBackendOnServer(t *testing.T) {
	f := newPIVIPCFixture(t)
	inSlot := f.software.fillSlot(t, "9a", "piv-9a", "")
	registry := backendregistry.NewMemoryRegistry()
	for id, location := range map[string]backendregistry.BackendLocation{
		"on-server": backendregistry.LocationRemote,
		"local":     backendregistry.LocationLocal,
	} {
		require.NoError(t, registry.Register(&backendregistry.RegisteredBackend{
			ID: id, Location: location, Category: backendregistry.CategorySoftware, DisplayName: id,
		}))
	}
	f.piv.SetRegistry(registry)

	f.piv.SetBackend("on-server")
	f.requireRefused(t, ipc.ErrPIVSelectionOnServer)
	f.piv.SetBackend("local")
	f.requireSlot(t, "", "9a", inSlot)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_ConnectionChangesWhileRequestsRun is
// for the race detector.
func TestPKCS11IPCHandler_PIVWithoutBackend_ConnectionChangesWhileRequestsRun(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "piv-9a", "")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			if _, err := f.certificate(t, "", "9a"); err != nil {
				assert.ErrorIs(t, err, ipc.ErrPIVSelectionOnServer)
			}
		}
	}()
	for {
		f.piv.SetClient(&mockPIVClient{})
		f.piv.SetClient(nil)
		select {
		case <-done:
			return
		default:
		}
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyChangedAfterTheCertificate(t *testing.T) {
	f := newPIVIPCFixture(t)
	inSoftware := f.software.fillSlot(t, "9a", "piv-9a", "")
	inSecond := f.second.fillSlot(t, "9a", "login", "9a")
	otherSlot := f.second.fillSlot(t, "9c", "piv-9c", "")
	data := []byte("signed over ipc")
	requireSignature := func(keyID string, want *x509.Certificate) {
		t.Helper()
		signature, err := f.signature(t, "", keyID, data)
		require.NoError(t, err)
		assert.True(t, verifiesWith(want, data, signature))
	}

	// Without a certificate request, the key that is in the slot signs.
	requireSignature("piv-9a", inSoftware)
	f.piv.SetBackend(secondPIVBackend)
	requireSignature("piv-9a", inSecond)

	f.requireSlot(t, "", "9a", inSecond)
	f.piv.SetBackend("software")
	_, err := f.signature(t, "", "piv-9a", data)
	require.ErrorIs(t, err, ipc.ErrPIVKeyChanged)

	// A certificate request that fails or names a backend changes nothing.
	f.piv.SetBackend("")
	_, err = f.certificate(t, "", "9a")
	require.ErrorIs(t, err, ipc.ErrPIVNoBackend)
	f.piv.SetBackend("software")
	_, err = f.certificate(t, "software", "9a")
	require.NoError(t, err)
	_, err = f.signature(t, "", "piv-9a", data)
	require.ErrorIs(t, err, ipc.ErrPIVKeyChanged)

	// The record is of one slot, and the first choice is good again.
	f.piv.SetBackend(secondPIVBackend)
	requireSignature("piv-9c", otherSlot)
	requireSignature("piv-9a", inSecond)

	// A new certificate request lifts the refusal.
	f.piv.SetBackend("software")
	f.requireSlot(t, "", "9a", inSoftware)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyChangedAfterAnUpperCaseSlot(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	token := f.connectModuleToken(t, 0, "token a")
	first := token.fillSlot(t, "9a", "first", "9a")
	token.bySlot["9a"] = "first"
	f.piv.SetBackend("module-slot-0")
	cert, err := f.certificate(t, "", "9A")
	require.NoError(t, err)
	assert.True(t, first.Equal(cert))
	data := []byte("signed over ipc")
	signature, err := f.signature(t, "", "piv-9a", data)
	require.NoError(t, err)
	assert.True(t, verifiesWith(first, data, signature))

	delete(token.slots, "first")
	second := token.fillSlot(t, "9a", "second", "9a")
	token.bySlot["9a"] = "second"
	_, err = f.signature(t, "", "piv-9a", data)
	require.ErrorIs(t, err, ipc.ErrPIVKeyChanged)
	_, err = f.certificate(t, "", "9A")
	require.NoError(t, err)
	signature, err = f.signature(t, "", "piv-9a", data)
	require.NoError(t, err)
	assert.True(t, verifiesWith(second, data, signature))
}

// TestPKCS11IPCHandler_PIVWithoutBackend_CertificateWithoutFormat leaves out the
// format, which a client does not have to send.
func TestPKCS11IPCHandler_PIVWithoutBackend_CertificateWithoutFormat(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	for backend, inSlot := range map[string]*x509.Certificate{
		"software":      f.software.fillSlot(t, "9a", "piv-9a", ""),
		"module-slot-0": f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a"),
	} {
		t.Run(backend, func(t *testing.T) {
			f.piv.SetBackend(backend)
			req := &transport.GetPIVCertificateRequest{Slot: "9a"}
			resp, err := f.handler.HandlePKCS11GetPIVCertificate(context.Background(), req)
			require.NoError(t, err)
			assert.Equal(t, transport.GetPIVCertificateRequest{Slot: "9a"}, *req)
			assert.Equal(t, "pem", resp.Format)
			block, _ := pem.Decode(resp.Certificate)
			require.NotNil(t, block)
			assert.Equal(t, inSlot.Raw, block.Bytes)
		})
	}
}

// TestPKCS11IPCHandler_PIVWithoutBackend_KeyReplacedWhileSigning puts a new key
// with the same name in the slot after each lookup of a signer in turn.
func TestPKCS11IPCHandler_PIVWithoutBackend_KeyReplacedWhileSigning(t *testing.T) {
	const maxLookups = 20
	data := []byte("signed over ipc")
	for lookup := 1; lookup <= maxLookups; lookup++ {
		f := newPIVIPCFixture(t)
		checked := f.software.fillSlot(t, "9a", "piv-9a", "")
		f.requireSlot(t, "", "9a", checked)

		count, replaced := 0, false
		f.software.onSigner = func() {
			if count++; count != lookup {
				return
			}
			replaced = true
			f.software.onSigner = func() {}
			require.NoError(t, f.software.DeleteKey(context.Background(), &xkms.KeyAttributes{
				CN: "piv-9a", KeyType: xkms.KeyTypeSigning, StoreType: f.software.ServiceBackend.Type(),
				KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P256()},
			}))
			f.software.addKey(t, "piv-9a", "")
		}
		signature, err := f.signature(t, "", "piv-9a", data)
		if err == nil {
			assert.True(t, verifiesWith(checked, data, signature), "signed by the new key after lookup %d", lookup)
		}
		if !replaced {
			require.Greater(t, lookup, 1, "no lookup of a signer")
			return
		}
	}
	require.Fail(t, "too many lookups of a signer")
}

// TestPKCS11IPCHandler_PIVWithoutBackend_SignsAsTheService compares the
// signature for a slot with the one the xkms service makes for the named key.
func TestPKCS11IPCHandler_PIVWithoutBackend_SignsAsTheService(t *testing.T) {
	digest := sha256.Sum256([]byte("d"))
	requests := map[string]transport.SignRequest{
		"defaults":         {Data: []byte("d")},
		"SHA-384":          {Data: []byte("d"), Hash: "SHA-384"},
		"digest":           {Data: digest[:], Hash: "SHA-256", DataIsDigest: true},
		"digest too short": {Data: digest[:9], Hash: "SHA-256", DataIsDigest: true},
		"no hash":          {Data: digest[:], Hash: "none"},
		"no hash, short":   {Data: digest[:9], Hash: "NONE"},
		"unknown hash":     {Data: []byte("d"), Hash: "SHA-9"},
		"no data":          {},
		"PKCS #1 v1.5":     {Data: []byte("d"), Padding: " PKCS1v15"},
		"PSS":              {Data: []byte("d"), Padding: "pss", SaltLength: 32},
		"PSS digest":       {Data: digest[:], Hash: "SHA-256", DataIsDigest: true, Padding: "pss", SaltLength: 32},
		"PSS, no hash":     {Data: digest[:], Hash: "NONE", Padding: "pss"},
		"PSS, long salt":   {Data: []byte("d"), Padding: "pss", SaltLength: 400},
		"PSS, wrong salt":  {Data: []byte("d"), Padding: "pss", SaltLength: -2},
		"no hash, long":    {Data: make([]byte, 300), Hash: "NONE"},
		"unknown padding":  {Data: []byte("d"), Padding: "x"},
		"Ed25519ph":        {Data: []byte("d"), PreHash: true},
		"Ed25519ctx":       {Data: []byte("d"), Context: []byte("c")},
		"long context":     {Data: []byte("d"), Context: make([]byte, 256)},
	}
	ctx := context.Background()
	for algorithm, generate := range map[string]func(*slotKeyStore, *xkms.KeyAttributes) (crypto.PrivateKey, error){
		"RSA": func(s *slotKeyStore, attrs *xkms.KeyAttributes) (crypto.PrivateKey, error) {
			attrs.KeyAlgorithm, attrs.RSAAttributes = x509.RSA, &xkms.RSAAttributes{KeySize: 2048}
			return s.GenerateRSA(ctx, attrs)
		},
		"ECDSA": func(s *slotKeyStore, attrs *xkms.KeyAttributes) (crypto.PrivateKey, error) {
			attrs.KeyAlgorithm, attrs.ECCAttributes = x509.ECDSA, &xkms.ECCAttributes{Curve: elliptic.P256()}
			return s.GenerateECDSA(ctx, attrs)
		},
		"Ed25519": func(s *slotKeyStore, attrs *xkms.KeyAttributes) (crypto.PrivateKey, error) {
			attrs.KeyAlgorithm = x509.Ed25519
			return s.GenerateEd25519(ctx, attrs)
		},
	} {
		f := newPIVIPCFixture(t)
		_, err := generate(f.software, &xkms.KeyAttributes{
			CN: "piv-9a", KeyType: xkms.KeyTypeSigning, StoreType: f.software.ServiceBackend.Type(),
		})
		require.NoError(t, err)
		for name, req := range requests {
			t.Run(algorithm+"/"+name, func(t *testing.T) {
				req.KeyID = "piv-9a"
				bySlot, slotErr := f.handler.HandlePKCS11Sign(ctx, &req)
				req.Backend = "software"
				byName, nameErr := f.handler.HandlePKCS11Sign(ctx, &req)
				if nameErr != nil {
					require.Error(t, slotErr)
					return
				}
				require.NoError(t, slotErr)
				assert.Equal(t, byName.Algorithm, bySlot.Algorithm)
				assert.Equal(t, byName.KeyVersion, bySlot.KeyVersion)
				if algorithm != "ECDSA" && req.Padding != "pss" {
					assert.Equal(t, byName.Signature, bySlot.Signature) // no random part
				}
				verified, err := f.handler.HandlePKCS11Verify(ctx, &transport.VerifyRequest{
					Backend: "software", KeyID: "piv-9a", Data: req.Data, Signature: bySlot.Signature, Hash: req.Hash,
					DataIsDigest: req.DataIsDigest, Padding: req.Padding, SaltLength: req.SaltLength,
					PreHash: req.PreHash, Context: req.Context,
				})
				require.NoError(t, err)
				assert.True(t, verified.Valid)
			})
		}
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyNotListedByToken(t *testing.T) {
	inSlot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	newPIVIPCFixture(t)
	token := &fakeSlotToken{inSlot: inSlot, named: other}

	keyID, err := listedSlotKeyID(context.Background(), token, "9a", inSlot.Public())
	require.NoError(t, err)
	assert.Equal(t, "auth", keyID)
	_, err = listedSlotKeyID(context.Background(), token, "9c", inSlot.Public())
	require.ErrorIs(t, err, ipc.ErrPIVKeyNotListed)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_KeyListedUnderItsOwnName has a token
// that answers for slot 9a with the key "login". Its list does not say that
// "login" is in the slot, so the public key must single it out.
func TestPKCS11IPCHandler_PIVWithoutBackend_KeyListedUnderItsOwnName(t *testing.T) {
	// add lists one more key, and change changes how "login" is listed.
	add := func(key *xkms.KeyAttributes) func(*slotKeyStore) {
		return func(token *slotKeyStore) {
			token.relist = func(keys []*xkms.KeyAttributes) []*xkms.KeyAttributes { return append(keys, key) }
		}
	}
	change := func(edit func(*xkms.KeyAttributes)) func(*slotKeyStore) {
		return func(token *slotKeyStore) {
			token.relist = func(keys []*xkms.KeyAttributes) []*xkms.KeyAttributes {
				for _, key := range keys {
					if key.CN == "login" {
						edit(key)
					}
				}
				return keys
			}
		}
	}
	for name, tc := range map[string]struct {
		prepare func(*slotKeyStore)
		refused bool
	}{
		"only key with the public key": {prepare: func(*slotKeyStore) {}},
		"symmetric key listed":         {prepare: add(&xkms.KeyAttributes{CN: "secret", SymmetricAlgorithm: "aes256-gcm"})},
		"two keys with the public key": {prepare: add(&xkms.KeyAttributes{CN: "copy"}), refused: true},
		"copy of a tenant":             {prepare: add(&xkms.KeyAttributes{CN: "copy", TenantID: "acme"}), refused: true},
		"key of a tenant":              {prepare: change(func(key *xkms.KeyAttributes) { key.TenantID = "acme" }), refused: true},
		"states another slot":          {prepare: change(func(key *xkms.KeyAttributes) { key.PIVSlot = "9c" }), refused: true},
		"name listed twice":            {prepare: add(&xkms.KeyAttributes{CN: "login", SymmetricAlgorithm: "aes256-gcm"}), refused: true},
		"another key cannot be read":   {prepare: add(&xkms.KeyAttributes{CN: "broken"}), refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.listModuleTokensAs(t, "token", "token a", "token b")
			token := f.connectModuleTokenAs(t, "token", 0, "token a")
			token.addKey(t, "other", "")
			inSlot := token.fillSlot(t, "9a", "login", "")
			token.bySlot["9a"] = "login"
			token.storedAs = map[string]string{"login": "login", "copy": "login", "broken": "missing"}
			tc.prepare(token)
			f.piv.SetBackend("module-slot-0")

			if !tc.refused {
				f.requireSlot(t, "", "9a", inSlot)
				// The name does not say that this is a token, its type does.
				f.connectModuleTokenAs(t, "token", 1, "token b").fillSlot(t, "9a", "piv-9a", "9a")
				f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
				return
			}
			_, err := f.signature(t, "", "piv-9a", []byte("d"))
			require.ErrorIs(t, err, ipc.ErrPIVKeyNotListed)
		})
	}
}

// connectModuleToken connects a new token in slot of the module "module".
func (f *pivIPCFixture) connectModuleToken(t *testing.T, slot int, label string) *slotKeyStore {
	t.Helper()
	return f.connectModuleTokenAs(t, "pkcs11", slot, label)
}

// connectModuleTokenAs is connectModuleToken for a token that xkms knows as
// name.
func (f *pivIPCFixture) connectModuleTokenAs(t *testing.T, name string, slot int, label string) *slotKeyStore {
	t.Helper()
	token := f.connectToken(t, name)
	configure(token, &slotTokenConfig{Library: "/lib/module.so", Slot: &slot, TokenLabel: label})
	f.putToken(uint(slot), label, serialOf(label))
	f.connected[uint(slot)] = true
	return token
}

// listModuleTokens puts the registry entries of the tokens of "module" in
// place: a slot for each label. A slot with an empty label has no token that
// can be used.
func (f *pivIPCFixture) listModuleTokens(t *testing.T, labels ...string) *backendregistry.MemoryRegistry {
	t.Helper()
	return f.listModuleTokensAs(t, "pkcs11", labels...)
}

// tokenRegistry gives name as the category of every entry it finds. The PIV
// service takes the category for the name of the backend.
type tokenRegistry struct {
	backendregistry.Registry
	name string
}

func (r tokenRegistry) Get(id string) (*backendregistry.RegisteredBackend, error) {
	entry, err := r.Registry.Get(id)
	if err != nil {
		return nil, err
	}
	return &backendregistry.RegisteredBackend{
		ID: entry.ID, Location: entry.Location, Category: backendregistry.BackendCategory(r.name), Metadata: entry.Metadata,
	}, nil
}

// listModuleTokensAs is listModuleTokens for tokens that xkms knows as name.
func (f *pivIPCFixture) listModuleTokensAs(t *testing.T, name string, labels ...string) *backendregistry.MemoryRegistry {
	t.Helper()
	registry := backendregistry.NewMemoryRegistry()
	ids := map[string]map[string]string{"module": {}, "custom": {}}
	for slot, label := range labels {
		ids[slotBackendID("module", uint(slot))] = map[string]string{
			"module_id": "module", "library_path": "/lib/module.so",
			slotBackendMetadataKey: strconv.Itoa(slot), "token_label": label,
		}
		if label != "" {
			ids[slotBackendID("module", uint(slot))]["token_serial"] = serialOf(label)
		}
	}
	for id, metadata := range ids {
		require.NoError(t, registry.Register(&backendregistry.RegisteredBackend{
			ID: id, Location: backendregistry.LocationLocal, Category: backendregistry.CategoryPKCS11,
			DisplayName: id, Metadata: metadata,
		}))
	}
	f.piv.SetRegistry(tokenRegistry{Registry: registry, name: name})
	return registry
}

// openPIVPage makes the calls that the PIV page makes when it opens. They are not
// a choice, so they must leave the chosen device as it is.
func (f *pivIPCFixture) openPIVPage(t *testing.T, chosen string) {
	t.Helper()
	assert.Equal(t, chosen, f.piv.GetBackend())
	_, err := f.piv.GetSlots()
	require.NoError(t, err)
}

// requireRefused checks that both requests for slot 9a are refused with want.
func (f *pivIPCFixture) requireRefused(t *testing.T, want error) {
	t.Helper()
	_, err := f.certificate(t, "", "9a")
	require.ErrorIs(t, err, want)
	_, err = f.signature(t, "", "piv-9a", []byte("d"))
	require.ErrorIs(t, err, want)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_TwoTokens(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "piv-9a", "")
	f.listModuleTokens(t, "token a", "token b")
	f.piv.SetBackend("module-slot-0")
	f.requireRefused(t, ipc.ErrPIVTokenNotChosen) // no token is connected

	inA := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
	f.requireSlot(t, "", "9a", inA)

	inB := f.connectModuleToken(t, 1, "token b").fillSlot(t, "9a", "piv-9a", "9a")
	f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
	f.piv.SetBackend("module") // names either token
	f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
	f.piv.SetBackend("module-slot-1")
	f.requireSlot(t, "", "9a", inB)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_ModuleWithOneToken(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a", "")
	inSlot := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module")
	f.requireSlot(t, "", "9a", inSlot)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_ChosenDuringARefresh chooses a backend
// at each change of the registry that a refresh of two tokens makes.
func TestPKCS11IPCHandler_PIVWithoutBackend_ChosenDuringARefresh(t *testing.T) {
	for stop := range 4 { // each of the two entries goes and comes back
		t.Run(strconv.Itoa(stop), func(t *testing.T) {
			f := newPIVIPCFixture(t)
			registry := f.listModuleTokens(t, "token a", "token b")
			inA := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
			f.putToken(1, "token b", serialOf("token b"))
			f.tokens.SetRegistry(registry)

			chosen := ""
			changes := 0
			registry.Subscribe(func(backendregistry.Event) {
				if changes == stop {
					f.piv.SetBackend(chosen)
				}
				changes++
			})
			refresh := func(choice string) {
				chosen, changes = choice, 0
				_, err := f.tokens.RefreshSlots("module")
				require.NoError(t, err)
				require.Equal(t, 4, changes)
				require.Equal(t, choice, f.piv.GetBackend())
			}
			refresh("module") // names either token
			_, err := f.signature(t, "", "piv-9a", []byte("d"))
			assert.ErrorIs(t, err, ipc.ErrPIVTokenNotChosen)
			refresh("module-slot-0")
			f.requireSlot(t, "", "9a", inA)
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_TokenNotShownToBeTheChosenOne(t *testing.T) {
	slot, negative := 0, -1
	token := func(library string, slot *int, label string) func(*slotKeyStore) {
		return func(s *slotKeyStore) {
			configure(s, &slotTokenConfig{Library: library, Slot: slot, TokenLabel: label})
		}
	}
	for name, tc := range map[string]struct {
		chosen    string
		configure func(*slotKeyStore)
	}{
		"entry without a slot":    {"custom", token("/lib/module.so", &slot, "token a")},
		"ID without an entry":     {"pkcs11", token("/lib/module.so", &slot, "token a")},
		"another library":         {"module-slot-0", token("/lib/other.so", &slot, "token a")},
		"another token in a slot": {"module-slot-0", token("/lib/module.so", &slot, "token b")},
		"token without a slot":    {"module-slot-0", token("/lib/module.so", nil, "token a")},
		"negative slot":           {"module-slot-0", token("/lib/module.so", &negative, "token a")},
		"other configuration": {"module-slot-0", func(s *slotKeyStore) {
			configure(s, &struct{ Library string }{"/lib/module.so"})
		}},
		"configuration of another kind": {"module-slot-0", func(s *slotKeyStore) { configure(s, "token a") }},
		"nil configuration":             {"module-slot-0", func(s *slotKeyStore) { configure[*slotTokenConfig](s, nil) }},
		"no configuration":              {"module-slot-0", func(*slotKeyStore) {}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.listModuleTokens(t, "token a")
			f.piv.SetBackendTypeFn(func(string) string { return "pkcs11" })
			token := f.connectModuleToken(t, 0, "token a") // the module shows the right token
			token.fillSlot(t, "9a", "piv-9a", "9a")
			token.provider = nil
			tc.configure(token)
			f.piv.SetBackend(tc.chosen)
			f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
		})
	}
}

// TestPKCS11IPCHandler_PIVWithoutBackend_TokenReplaced puts a token with the
// same label in the slot of the chosen one.
func TestPKCS11IPCHandler_PIVWithoutBackend_TokenReplaced(t *testing.T) {
	f := newPIVIPCFixture(t)
	registry := f.listModuleTokens(t, "token a")
	first := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module-slot-0")
	f.requireSlot(t, "", "9a", first)

	second := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
	f.putToken(0, "token a", "another serial")
	entry, err := registry.Get("module-slot-0")
	require.NoError(t, err)
	entry.Metadata["token_serial"] = "another serial" // the page reads the slots again
	f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
	f.openPIVPage(t, "module-slot-0")
	f.requireRefused(t, ipc.ErrPIVTokenNotChosen)

	// The user selects the token that is in the slot now.
	f.piv.SetBackend("module-slot-0")
	f.requireSlot(t, "", "9a", second)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_TokenRemoved takes the token out, and
// the page reads the slots again, which removes the registry entry of the token.
func TestPKCS11IPCHandler_PIVWithoutBackend_TokenRemoved(t *testing.T) {
	for _, chosen := range []string{"module-slot-0", "module"} {
		t.Run(chosen, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			registry := f.listModuleTokens(t, "token a")
			require.NoError(t, registry.Unregister("module")) // the app found the module itself
			f.useModule()
			f.tokens.SetRegistry(registry)
			token := f.connectModuleToken(t, 0, "token a")
			inSlot := token.fillSlot(t, "9a", "piv-9a", "9a")
			f.piv.SetBackend(chosen)
			f.requireSlot(t, "", "9a", inSlot)

			f.present = nil
			_, err := f.tokens.RefreshSlots("module")
			require.NoError(t, err)
			_, err = registry.Get("module-slot-0")
			require.Error(t, err)
			f.requireRefused(t, ipc.ErrPIVTokenNotChosen)

			// The same token is the chosen one again.
			f.putToken(0, "token a", serialOf("token a"))
			_, err = f.tokens.RefreshSlots("module")
			require.NoError(t, err)
			f.requireSlot(t, "", "9a", inSlot)
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_TokenCannotBeRead(t *testing.T) {
	for name, change := range map[string]func(*pivIPCFixture){
		"another label": func(f *pivIPCFixture) { f.putToken(0, "token b", serialOf("token a")) },
		"no serial":     func(f *pivIPCFixture) { f.putToken(0, "token a", "") },
		"no token":      func(f *pivIPCFixture) { f.present[0].TokenPresent = false },
		"no slot":       func(f *pivIPCFixture) { f.present = nil },
		"module fails": func(f *pivIPCFixture) {
			f.tokens.manager.(*pkcs11MockManager).refreshSlotsFn = nil
		},
		"no manager":             func(f *pivIPCFixture) { f.tokens.SetManager(nil) },
		"no serial when chosen":  func(f *pivIPCFixture) { f.chooseTokenWithoutSerial() },
		"never read when chosen": func(f *pivIPCFixture) { f.piv.SetRegistry(nil); f.piv.SetBackend("module-slot-0") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.listModuleTokens(t, "token a")
			f.piv.SetBackendTypeFn(func(string) string { return "pkcs11" })
			inSlot := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
			f.piv.SetBackend("module-slot-0")
			f.requireSlot(t, "", "9a", inSlot)
			change(f)
			f.requireRefused(t, ipc.ErrPIVTokenNotChosen)
		})
	}
}

// chooseTokenWithoutSerial chooses the token in slot 0 when neither the
// registry nor the token gives a serial number.
func (f *pivIPCFixture) chooseTokenWithoutSerial() {
	for _, entry := range f.piv.registry.List() {
		delete(entry.Metadata, "token_serial")
	}
	f.putToken(0, "token a", "")
	f.piv.SetBackend("module-slot-0")
}

// TestPKCS11IPCHandler_PIVWithoutBackend_TokenDisconnected sends both requests
// over the socket directly after the app disconnects the token, while xkms
// still has the token under its name.
func TestPKCS11IPCHandler_PIVWithoutBackend_TokenDisconnected(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	inSlot := f.connectModuleToken(t, 0, "token a").fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module-slot-0")
	f.requireSlot(t, "", "9a", inSlot)
	socketPath := f.serveIPC(t)
	assert.Empty(t, requestIPC(t, socketPath, pivSignPayload()).Error)

	require.NoError(t, f.tokens.Disconnect("module", 0))
	for _, payload := range []*ipc.PKCS11Payload{pivSignPayload(), pivCertificatePayload()} {
		resp := requestIPC(t, socketPath, payload)
		assert.Equal(t, ipc.ErrPIVTokenNotChosen.Error(), resp.Error, payload.Action)
		assert.Nil(t, resp.PKCS11, payload.Action)
	}
}

// fakeTPM is a TPM of which only the path is known. It opens no device.
type fakeTPM struct {
	xkms.TrustedPlatformModule
	device string
}

func (f fakeTPM) Device() string { return f.device }

// tpmProvider is the key provider of a TPM backend that uses tpm.
type tpmProvider struct {
	xkms.KeyProvider
	tpm xkms.TrustedPlatformModule
}

func (p tpmProvider) TPM() xkms.TrustedPlatformModule { return p.tpm }

// useTPM registers a software key store as the TPM backend on device.
func (f *pivIPCFixture) useTPM(t *testing.T, device string) *slotKeyStore {
	t.Helper()
	store := newSlotKeyStore(t)
	store.isTPM = true
	store.provider = tpmProvider{KeyProvider: store.ServiceBackend.KeyProvider(), tpm: fakeTPM{device: device}}
	require.NoError(t, xkms.RegisterServiceBackend("tpm2", store))
	require.NoError(t, xkms.RegisterPIVStore("tpm2", store.certs))
	return store
}

// listTPMs puts a registry entry in place for each ID. An entry with nil
// metadata is as one that is read from the configuration file.
func (f *pivIPCFixture) listTPMs(t *testing.T, metadata map[string]map[string]string) {
	t.Helper()
	registry := backendregistry.NewMemoryRegistry()
	for id, values := range metadata {
		require.NoError(t, registry.Register(&backendregistry.RegisteredBackend{
			ID: id, Location: backendregistry.LocationLocal, Category: backendregistry.CategoryTPM2,
			DisplayName: id, Metadata: values,
		}))
	}
	f.piv.SetRegistry(registry)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_TwoTPMs(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listTPMs(t, map[string]map[string]string{"tpm-a": {"device": "/fake/tpm-a"}, "tpm-b": {"device": "/fake/tpm-b"}})
	inA := f.useTPM(t, "/fake/tpm-a").fillSlot(t, "9a", "piv-9a", "")

	f.piv.SetBackend("tpm-b")
	f.requireRefused(t, ipc.ErrPIVTPMNotChosen)
	f.piv.SetBackend("tpm-a")
	f.requireSlot(t, "", "9a", inA)

	inB := f.useTPM(t, "/fake/tpm-b").fillSlot(t, "9a", "piv-9a", "")
	f.requireRefused(t, ipc.ErrPIVTPMNotChosen)
	f.piv.SetBackend("tpm-b")
	f.requireSlot(t, "", "9a", inB)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_DeviceOfTheTPM(t *testing.T) {
	noDevice := map[string]map[string]string{"tpm-a": nil}
	tpmAt := func(device string) map[string]map[string]string {
		return map[string]map[string]string{"tpm-a": {"device": device}}
	}
	for name, tc := range map[string]struct {
		listed  map[string]map[string]string
		saved   string // the device in the configuration file
		inUse   string
		chosen  string
		change  func(*slotKeyStore)
		allowed bool
	}{
		"found by the app":         {inUse: "/fake/tpm-a", chosen: "tpm2", allowed: true},
		"found by the app, others": {listed: noDevice, inUse: "/fake/tpm-a", chosen: "tpm2", allowed: true},
		"default device":           {listed: map[string]map[string]string{"tpm-a": {"device": ""}}, inUse: defaultTPMDevice, chosen: "tpm-a", allowed: true},
		"device is saved":          {listed: noDevice, saved: "/fake/tpm-a", inUse: "/fake/tpm-a", chosen: "tpm-a", allowed: true},
		"other device is saved":    {listed: noDevice, saved: "/fake/tpm-b", inUse: "/fake/tpm-a", chosen: "tpm-a"},
		"device not known":         {listed: noDevice, inUse: "/fake/tpm-a", chosen: "tpm-a"},
		"name of the backend with another device": {
			listed: map[string]map[string]string{"tpm2": {"device": "/fake/tpm-b"}}, inUse: "/fake/tpm-a", chosen: "tpm2",
		},
		"ID without an entry": {inUse: "/fake/tpm-a", chosen: "tpm-a"},
		"TPM not open": {
			listed: map[string]map[string]string{"tpm-a": {"device": "/fake/tpm-a"}}, inUse: "/fake/tpm-a", chosen: "tpm-a",
			change: func(s *slotKeyStore) { s.provider = tpmProvider{KeyProvider: s.ServiceBackend.KeyProvider()} },
		},
		"address of this computer":           {listed: tpmAt("tcp://127.0.0.1:2321"), inUse: "tcp://127.0.0.1:2321", chosen: "tpm-a", allowed: true},
		"IPv6 address of this computer":      {listed: tpmAt("tcp://[::1]:2321"), inUse: "tcp://[::1]:2321", chosen: "tpm-a", allowed: true},
		"found by the app, address":          {inUse: "tcp://127.0.0.1:2321", chosen: "tpm2", allowed: true},
		"another computer":                   {listed: tpmAt("tcp://192.0.2.1:2321"), inUse: "tcp://192.0.2.1:2321", chosen: "tpm-a"},
		"found by the app, another computer": {inUse: "tcp://192.0.2.1:2321", chosen: "tpm2"},
		"name of a computer":                 {listed: tpmAt("tcp://localhost:2321"), inUse: "tcp://localhost:2321", chosen: "tpm-a"},
		"found by the app, name":             {inUse: "tcp://tpm.example:2321", chosen: "tpm2"},
		"every address":                      {inUse: "tcp://0.0.0.0:2321", chosen: "tpm2"},
		"address without a port":             {inUse: "tcp://127.0.0.1", chosen: "tpm2"},
		"scheme in capitals":                 {inUse: "TCP://192.0.2.1:2321", chosen: "tpm2"},
		"found by the app, no device":        {chosen: "tpm2"},
		"provider without a TPM": {
			listed: map[string]map[string]string{"tpm-a": {"device": "/fake/tpm-a"}}, inUse: "/fake/tpm-a", chosen: "tpm-a",
			change: func(s *slotKeyStore) { s.provider = nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			if tc.saved != "" {
				cfg := config.DefaultConfig()
				cfg.Backends.Local = []config.LocalBackendConfig{{
					ID: "tpm-a", Category: "tpm2", Name: "tpm-a", TPM2: &config.TPM2BackendConfig{Device: tc.saved},
				}}
				require.NoError(t, config.Save(cfg))
			}
			f := newPIVIPCFixture(t)
			f.listTPMs(t, tc.listed)
			f.piv.SetBackendTypeFn(func(string) string { return "tpm2" })
			store := f.useTPM(t, tc.inUse)
			inSlot := store.fillSlot(t, "9a", "piv-9a", "")
			if tc.change != nil {
				tc.change(store)
			}
			f.piv.SetBackend(tc.chosen)
			if tc.allowed {
				f.requireSlot(t, "", "9a", inSlot)
				return
			}
			f.requireRefused(t, ipc.ErrPIVTPMNotChosen)
		})
	}
}

// staticTPMStatus is the live status of a TPM that is not opened.
type staticTPMStatus TPMStatus

func (s staticTPMStatus) GetStatus() (*TPMStatus, error) { return (*TPMStatus)(&s), nil }

func TestPKCS11IPCHandler_PIVWithoutBackend_TPMSelectedWhileBackendsAreListed(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listTPMs(t, map[string]map[string]string{"tpm-a": {"device": "/fake/tpm-a"}})
	inSlot := f.useTPM(t, "/fake/tpm-a").fillSlot(t, "9a", "piv-9a", "")
	admin := NewAdminService()
	admin.SetBackendRegistry(f.piv.registry)
	admin.SetTPMStatusProvider(staticTPMStatus{Available: true, Manufacturer: "maker", FirmwareVer: "1", DevicePath: "/fake/tpm-a"})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			backends, err := admin.ListBackends()
			if assert.NoError(t, err) {
				i := slices.IndexFunc(backends, func(b BackendInfo) bool { return b.ID == "tpm-a" })
				if assert.GreaterOrEqual(t, i, 0) {
					assert.Equal(t, "maker", backends[i].Metadata["manufacturer"])
				}
			}
		}
	}()
	for range 200 {
		f.piv.SetBackend("tpm-a")
	}
	<-done
	f.requireSlot(t, "", "9a", inSlot)
	entry, err := f.piv.registry.Get("tpm-a")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"device": "/fake/tpm-a"}, entry.Metadata)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_NoTPMInUse(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.piv.SetBackend("tpm2")
	f.requireRefused(t, ipc.ErrPIVTPMNotChosen)
}

func TestPKCS11IPCHandler_PIVWithoutBackend_CertificateStoreOfAnotherToken(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a", "token b")
	token := f.connectModuleToken(t, 0, "token a")
	token.fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module-slot-0")
	other := newSlotKeyStore(t)
	other.fillSlot(t, "9a", "piv-9a", "")
	f.certs[token] = other.certs

	_, err := f.certificate(t, "", "9a")
	require.ErrorIs(t, err, ipc.ErrPIVTokenNotChosen)
}

// certifyAgain returns another certificate of the key of cert.
func (s *slotKeyStore) certifyAgain(t *testing.T, cert *x509.Certificate) *x509.Certificate {
	t.Helper()
	signer, err := s.Signer(context.Background(), &xkms.KeyAttributes{
		CN: cert.Subject.CommonName, KeyType: xkms.KeyTypeSigning, StoreType: s.ServiceBackend.Type(),
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)
	template := *cert
	template.SerialNumber = big.NewInt(2)
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, signer.Public(), signer)
	require.NoError(t, err)
	again, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return again
}

// TestPKCS11IPCHandler_PIVWithoutBackend_TwoCertificatesOfOneKey has the
// certificate store of the token before under the name of the connected one. Both
// tokens hold the same key.
func TestPKCS11IPCHandler_PIVWithoutBackend_TwoCertificatesOfOneKey(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	token := f.connectModuleToken(t, 0, "token a")
	own := token.fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module-slot-0")
	before := newSlotKeyStore(t)
	require.NoError(t, before.certs.Store(xkms.PIVSlot("9a"), token.certifyAgain(t, own)))
	require.NoError(t, xkms.RegisterPIVStore("pkcs11", before.certs))
	f.requireSlot(t, "", "9a", own)

	delete(f.certs, token) // the store of the connected token did not open
	_, err := f.certificate(t, "", "9a")
	require.ErrorIs(t, err, ipc.ErrPIVTokenNotChosen)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_NameTakenByAnotherToken gives the name
// of the chosen token to another one after each reading of the slots in turn,
// and gives it back when the other one was asked for a signer a few times.
func TestPKCS11IPCHandler_PIVWithoutBackend_NameTakenByAnotherToken(t *testing.T) {
	const maxReadings = 20
	for lookups := 1; lookups <= 4; lookups++ {
		reading := 1
		for ; signWhileNameIsTaken(t, reading, lookups); reading++ {
			require.Less(t, reading, maxReadings, "too many readings of the slots")
		}
		require.Greater(t, reading, 1, "no reading of the slots")
	}
}

// signWhileNameIsTaken signs while another token has the name of the chosen one
// from the given reading of the slots until the given lookup of its signer. It
// reports whether the slots were read as often.
func signWhileNameIsTaken(t *testing.T, reading, lookups int) bool {
	t.Helper()
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	other := f.connectModuleToken(t, 0, "token a")
	other.fillSlot(t, "9a", "piv-9a", "9a")
	chosen := f.connectModuleToken(t, 0, "token a")
	inSlot := chosen.fillSlot(t, "9a", "piv-9a", "9a")
	f.piv.SetBackend("module-slot-0")
	register := func(token *slotKeyStore) { assert.NoError(t, xkms.RegisterServiceBackend("pkcs11", token)) }
	asked := 0
	other.onSigner = func() {
		if asked++; asked == lookups {
			register(chosen)
		}
	}

	count := 0
	manager := f.tokens.manager.(*pkcs11MockManager)
	readSlots := manager.refreshSlotsFn
	manager.refreshSlotsFn = func(module string) ([]xkms.PKCS11SlotInfo, error) {
		if count++; count == reading {
			register(other)
		}
		return readSlots(module)
	}
	data := []byte("signed over ipc")
	signature, err := f.signature(t, "", "piv-9a", data)
	if err == nil {
		assert.True(t, verifiesWith(inSlot, data, signature),
			"signed by the other token after reading %d and lookup %d", reading, lookups)
	}
	assert.Zero(t, asked, "the other token was asked for a key")
	return count >= reading
}

// changeTokens are the calls that close or replace the connection to a token.
func (f *pivIPCFixture) changeTokens() map[string]func() error {
	return map[string]func() error{
		"connect":    func() error { return f.tokens.Connect("module", 0, "123456", "") },
		"disconnect": func() error { return f.tokens.Disconnect("module", 0) },
		"unregister": func() error { return f.tokens.UnregisterModule("module") },
		"close":      f.tokens.Close,
	}
}

// useModule lets the manager connect to the tokens in f.present.
func (f *pivIPCFixture) useModule() *pkcs11MockManager {
	manager := f.tokens.manager.(*pkcs11MockManager)
	manager.available = true
	manager.getModuleFn = func(string) (*xkms.PKCS11ModuleInfo, error) {
		info := &xkms.PKCS11ModuleInfo{ID: "module", LibraryPath: "/lib/module.so"}
		for _, slot := range f.present {
			slot.Initialized = true
			info.Slots = append(info.Slots, slot)
		}
		return info, nil
	}
	return manager
}

// closeRecorder is a manager that records when a connection is closed or
// replaced.
type closeRecorder struct {
	*pkcs11MockManager
	changed atomic.Bool
}

func (m *closeRecorder) Connect(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) {
	m.changed.Store(true)
	return nil, nil
}
func (m *closeRecorder) Disconnect(string, uint) error { m.changed.Store(true); return nil }
func (m *closeRecorder) UnregisterModule(string) error { m.changed.Store(true); return nil }
func (m *closeRecorder) Close() error                  { m.changed.Store(true); return nil }

func TestPKCS11IPCHandler_PIVWithoutBackend_TokenHeldWhileSigning(t *testing.T) {
	for name := range (&pivIPCFixture{}).changeTokens() {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			f.listModuleTokens(t, "token a")
			token := f.connectModuleToken(t, 0, "token a")
			inSlot := token.fillSlot(t, "9a", "piv-9a", "9a")
			f.piv.SetBackend("module-slot-0")
			manager := &closeRecorder{pkcs11MockManager: f.useModule()}
			f.tokens.SetManager(manager)
			change := f.changeTokens()[name]

			done := make(chan error, 1)
			var once sync.Once
			token.onSigner = func() {
				once.Do(func() {
					go func() { done <- change() }()
					assert.Never(t, manager.changed.Load, 100*time.Millisecond, 5*time.Millisecond)
				})
			}
			data := []byte("signed over ipc")
			signature, err := f.signature(t, "", "piv-9a", data)
			require.NoError(t, err)
			assert.True(t, verifiesWith(inSlot, data, signature))
			require.NoError(t, <-done)
			assert.True(t, manager.changed.Load())
		})
	}
}

// TestPKCS11Service_ConnectWhileBackendsAreListed connects a token, which writes
// to the entry of its module, while the page reads the entries.
func TestPKCS11Service_ConnectWhileBackendsAreListed(t *testing.T) {
	f := newPIVIPCFixture(t)
	registry := f.listModuleTokens(t, "token a")
	f.putToken(0, "token a", serialOf("token a"))
	f.useModule().connectFn = func(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) { return nil, nil }
	f.tokens.SetRegistry(registry)
	admin := NewAdminService()
	admin.SetBackendRegistry(registry)

	var connected atomic.Bool
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for !connected.Load() {
				_, err := admin.ListBackends()
				assert.NoError(t, err)
			}
		})
	}
	for range 3000 {
		assert.NoError(t, f.tokens.Connect("module", 0, "123456", ""))
	}
	connected.Store(true)
	readers.Wait()

	backends, err := admin.ListBackends()
	require.NoError(t, err)
	i := slices.IndexFunc(backends, func(b BackendInfo) bool { return b.ID == "module" })
	require.GreaterOrEqual(t, i, 0)
	assert.Equal(t, map[string]string{
		"connected_slot": "0", "library_path": "/lib/module.so", "token_label": "token a", "source": "local",
	}, backends[i].Metadata)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_TokenConnectedAgainWhileRequestsRun
// replaces the backend and the certificate store of the token with each
// connection. The race detector shows a request that uses them in between.
func TestPKCS11IPCHandler_PIVWithoutBackend_TokenConnectedAgainWhileRequestsRun(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.listModuleTokens(t, "token a")
	slot := 0
	var tokens []*slotKeyStore
	var inSlot []*x509.Certificate
	open := make([]bool, 2) // not atomic: the lock of the service guards it
	for i := range open {
		token := f.connectModuleToken(t, slot, "token a")
		inSlot = append(inSlot, token.fillSlot(t, "9a", "piv-9a", "9a"))
		token.onSigner = func() { assert.True(t, open[i], "token %d is closed", i) }
		tokens = append(tokens, token)
	}
	open[1] = true
	f.piv.SetBackend("module-slot-0")
	f.useModule().connectFn = func(string, uint, string, string) (xkms.PKCS11ManagerBackend, error) { return nil, nil }
	next := 0
	f.tokens.SetConnectHook(func(string, string, uint, string, string, string) {
		open[1-next] = false
		assert.NoError(t, xkms.RegisterServiceBackend("pkcs11", tokens[next]))
		f.certs = map[xkms.ServiceBackend]xkms.PIVCertificateStorage{tokens[next]: tokens[next].certs}
		open[next] = true
		next = 1 - next
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		data := []byte("signed over ipc")
		for range 40 {
			cert, err := f.certificate(t, "", "9a")
			if !assert.NoError(t, err) {
				continue
			}
			assert.True(t, cert.Equal(inSlot[0]) || cert.Equal(inSlot[1]))
			signature, err := f.signature(t, "", "piv-9a", data)
			if err != nil {
				assert.ErrorIs(t, err, ipc.ErrPIVKeyChanged) // the other token is connected
				continue
			}
			assert.True(t, verifiesWith(cert, data, signature))
		}
	}()
	for {
		assert.NoError(t, f.tokens.Connect("module", 0, "123456", ""))
		select {
		case <-done:
			return
		default:
		}
	}
}

// setKeyStores gives the xkms service a store of key policies and one of key
// versions, both empty.
func setKeyStores(t *testing.T) (*xkms.KeyPolicyStore, *xkms.KeyVersionStore) {
	t.Helper()
	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	require.NoError(t, err)
	policies, err := xkms.NewKeyPolicyStore(daos)
	require.NoError(t, err)
	versions, err := xkms.NewKeyVersionStore(daos)
	require.NoError(t, err)
	service, err := xkms.Get()
	require.NoError(t, err)
	service.SetKeyPolicyStore(policies)
	service.SetKeyVersionStore(versions)
	return policies, versions
}

// setKeyPolicy sets the policy of a key through the xkms service.
func setKeyPolicy(t *testing.T, backend, keyID string, policy *transport.KeyPolicy) {
	t.Helper()
	service, err := xkms.Get()
	require.NoError(t, err)
	_, err = service.SetKeyPolicy(context.Background(), &transport.SetKeyPolicyRequest{Backend: backend, KeyID: keyID, Policy: policy})
	require.NoError(t, err)
}

// TestPKCS11IPCHandler_PIVWithoutBackend_KeyPolicy also signs with the backend
// named, so that the xkms service shows what it does for the same key.
func TestPKCS11IPCHandler_PIVWithoutBackend_KeyPolicy(t *testing.T) {
	ctx := context.Background()
	policy := func(policy transport.KeyPolicy) func(*testing.T, *xkms.KeyPolicyStore) {
		return func(t *testing.T, _ *xkms.KeyPolicyStore) { setKeyPolicy(t, secondPIVBackend, "piv-9a", &policy) }
	}
	for name, tc := range map[string]struct {
		change  func(*testing.T, *xkms.KeyPolicyStore) // nil leaves the key without a record
		allowed bool
	}{
		"no record": {allowed: true},
		"record, no policy": {allowed: true, change: func(t *testing.T, policies *xkms.KeyPolicyStore) {
			record, _, err := policies.Load(ctx, "", secondPIVBackend, "piv-9a")
			require.NoError(t, err)
			require.NoError(t, policies.Put(ctx, "", record))
		}},
		"signing allowed": {allowed: true, change: policy(transport.KeyPolicy{
			AllowedOperations: []transport.KeyUsage{transport.KeyUsageSign},
		})},
		"signing not allowed": {change: policy(transport.KeyPolicy{
			AllowedOperations: []transport.KeyUsage{transport.KeyUsageEncrypt},
		})},
		"other principals only": {change: policy(transport.KeyPolicy{AllowedPrincipals: []string{"alice"}})},
		"expired":               {change: policy(transport.KeyPolicy{ExpiresAt: 1})},
		"disabled": {change: func(t *testing.T, _ *xkms.KeyPolicyStore) {
			service, err := xkms.Get()
			require.NoError(t, err)
			_, err = service.UpdateKeyStatus(ctx, &transport.UpdateKeyStatusRequest{
				Backend: secondPIVBackend, KeyID: "piv-9a", Status: transport.KeyStatusDisabled,
			})
			require.NoError(t, err)
		}},
		"being deleted": {change: func(t *testing.T, policies *xkms.KeyPolicyStore) {
			record, _, err := policies.Load(ctx, "", secondPIVBackend, "piv-9a")
			require.NoError(t, err)
			record.Deleting, record.DeletingOwner, record.DeletingSince = true, "test", time.Now().Unix()
			require.NoError(t, policies.Put(ctx, "", record))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			inSlot := f.second.fillSlot(t, "9a", "piv-9a", "")
			f.second.fillSlot(t, "9c", "piv-9c", "")
			f.piv.SetBackend(secondPIVBackend)
			policies, _ := setKeyStores(t)
			if tc.change != nil {
				tc.change(t, policies)
			}

			data := []byte("signed over ipc")
			for _, backend := range []string{secondPIVBackend, ""} {
				signature, err := f.signature(t, backend, "piv-9a", data)
				if !tc.allowed {
					assert.Error(t, err, "backend %q", backend)
					continue
				}
				require.NoError(t, err, "backend %q", backend)
				assert.True(t, verifiesWith(inSlot, data, signature))
			}
			_, err := f.signature(t, "", "piv-9c", data)
			assert.NoError(t, err, "a policy is of one key")
		})
	}
}

// TestPKCS11IPCHandler_PIVWithoutBackend_RefusedRequestIsNoUse sends requests
// that cannot be signed before the only one that the policy of the key allows.
func TestPKCS11IPCHandler_PIVWithoutBackend_RefusedRequestIsNoUse(t *testing.T) {
	ctx := context.Background()
	data := []byte("d")
	refused := map[string]transport.SignRequest{
		"unknown hash":     {Data: data, Hash: "SHA-9"},
		"unknown padding":  {Data: data, Hash: "SHA-256", Padding: "x"},
		"digest too short": {Data: data, Hash: "SHA-256", DataIsDigest: true},
		"no data":          {Hash: "SHA-256"},
		"no hash, long":    {Data: make([]byte, 300), Hash: "NONE"},
		"PSS, long salt":   {Data: data, Hash: "SHA-256", Padding: "pss", SaltLength: 400},
		"PSS, wrong salt":  {Data: data, Hash: "SHA-256", Padding: "pss", SaltLength: -2},
	}
	rsaRefused := maps.Clone(refused)
	rsaRefused["hash without an identifier"] = transport.SignRequest{Data: data, Hash: "BLAKE2b-256"}
	ed25519Refused := map[string]transport.SignRequest{
		"digest":       {Data: make([]byte, 64), DataIsDigest: true},
		"padding":      {Data: data, Padding: "pss"},
		"long context": {Data: data, Context: make([]byte, 256)},
	}
	for name, tc := range map[string]struct {
		generate func(*slotKeyStore, *xkms.KeyAttributes) error
		refused  map[string]transport.SignRequest
	}{
		"RSA": {refused: rsaRefused, generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
			attrs.KeyAlgorithm, attrs.RSAAttributes = x509.RSA, &xkms.RSAAttributes{KeySize: 2048}
			_, err := s.GenerateRSA(ctx, attrs)
			return err
		}},
		"ECDSA": {refused: refused, generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
			attrs.KeyAlgorithm, attrs.ECCAttributes = x509.ECDSA, &xkms.ECCAttributes{Curve: elliptic.P256()}
			_, err := s.GenerateECDSA(ctx, attrs)
			return err
		}},
		"Ed25519": {refused: ed25519Refused, generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
			attrs.KeyAlgorithm = x509.Ed25519
			_, err := s.GenerateEd25519(ctx, attrs)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			require.NoError(t, tc.generate(f.software, &xkms.KeyAttributes{
				CN: "piv-9a", KeyType: xkms.KeyTypeSigning, StoreType: f.software.ServiceBackend.Type(),
			}))
			policies, _ := setKeyStores(t)
			setKeyPolicy(t, "software", "piv-9a", &transport.KeyPolicy{MaxUsageCount: 1})
			for what, req := range tc.refused {
				req.KeyID = "piv-9a"
				_, err := f.handler.HandlePKCS11Sign(ctx, &req)
				require.Error(t, err, what)
				record, _, err := policies.Load(ctx, "", "software", "piv-9a")
				require.NoError(t, err)
				assert.Zero(t, record.Usage.Uses, what)
			}
			_, err := f.signature(t, "", "piv-9a", data)
			require.NoError(t, err)
			_, err = f.signature(t, "", "piv-9a", data)
			require.Error(t, err, "the policy allows one use")
		})
	}
}

// If only FIPS 140 is allowed, Go refuses more requests than the encoding does.
// They are no use of the key either.
func TestPKCS11IPCHandler_PIVWithoutBackend_StrictFIPSRefusalIsNoUse(t *testing.T) {
	if !fips140.Enforced() {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		require.Contains(t, string(out), "--- PASS: "+t.Name()+" ")
		return
	}
	ctx := context.Background()
	data := []byte("d")
	for name, tc := range map[string]struct {
		generate func(*slotKeyStore, *xkms.KeyAttributes) error
		refused  transport.SignRequest
		allowed  transport.SignRequest
	}{
		"PSS, salt longer than the hash": {
			generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
				attrs.KeyAlgorithm, attrs.RSAAttributes = x509.RSA, &xkms.RSAAttributes{KeySize: 2048}
				_, err := s.GenerateRSA(ctx, attrs)
				return err
			},
			refused: transport.SignRequest{Data: data, Hash: "SHA-256", Padding: "pss", SaltLength: 33},
			allowed: transport.SignRequest{Data: data, Hash: "SHA-256", Padding: "pss", SaltLength: 32},
		},
		"PSS with a hash that is not approved": {
			generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
				attrs.KeyAlgorithm, attrs.RSAAttributes = x509.RSA, &xkms.RSAAttributes{KeySize: 2048}
				_, err := s.GenerateRSA(ctx, attrs)
				return err
			},
			refused: transport.SignRequest{Data: data, Hash: "BLAKE2b-256", Padding: "pss"},
			allowed: transport.SignRequest{Data: data, Hash: "SHA3-256", Padding: "pss"},
		},
		"Ed25519 with a context": {
			generate: func(s *slotKeyStore, attrs *xkms.KeyAttributes) error {
				attrs.KeyAlgorithm = x509.Ed25519
				_, err := s.GenerateEd25519(ctx, attrs)
				return err
			},
			refused: transport.SignRequest{Data: data, Context: []byte("c")},
			allowed: transport.SignRequest{Data: data, Context: []byte("c"), PreHash: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPIVIPCFixture(t)
			require.NoError(t, tc.generate(f.software, &xkms.KeyAttributes{
				CN: "piv-9a", KeyType: xkms.KeyTypeSigning, StoreType: f.software.ServiceBackend.Type(),
			}))
			policies, _ := setKeyStores(t)
			setKeyPolicy(t, "software", "piv-9a", &transport.KeyPolicy{MaxUsageCount: 1})
			tc.refused.KeyID, tc.allowed.KeyID = "piv-9a", "piv-9a"

			_, err := f.handler.HandlePKCS11Sign(ctx, &tc.refused)
			require.Error(t, err)
			record, _, err := policies.Load(ctx, "", "software", "piv-9a")
			require.NoError(t, err)
			assert.Zero(t, record.Usage.Uses)

			_, err = f.handler.HandlePKCS11Sign(ctx, &tc.allowed)
			require.NoError(t, err)
			_, err = f.handler.HandlePKCS11Sign(ctx, &tc.allowed)
			require.Error(t, err, "the policy allows one use")
		})
	}
}

func TestPKCS11IPCHandler_PIVWithoutBackend_KeyPolicyCountsUses(t *testing.T) {
	const allowed, tries = 20, 32
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "login", "9a") // the policy is of the key, not of the slot
	policies, _ := setKeyStores(t)
	ctx := context.Background()
	setKeyPolicy(t, "software", "login", &transport.KeyPolicy{MaxUsageCount: allowed})

	var signed atomic.Int32
	var requests sync.WaitGroup
	for range tries {
		requests.Go(func() {
			if _, err := f.signature(t, "", "piv-9a", []byte("d")); err == nil {
				signed.Add(1)
			}
		})
	}
	requests.Wait()
	assert.EqualValues(t, allowed, signed.Load())
	record, found, err := policies.Load(ctx, "", "software", "login")
	require.NoError(t, err)
	require.True(t, found)
	assert.EqualValues(t, allowed, record.Usage.Uses)
	assert.EqualValues(t, allowed, record.OperationCounts["sign"])
}

func TestWaitForKeyUse_FirstAttemptDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		require.NoError(t, waitForKeyUse(t.Context(), 0))
		assert.Zero(t, time.Since(start))
	})
}

func TestWaitForKeyUse_CancelledContextReturnsAtOnce(t *testing.T) {
	for _, attempt := range []int{0, 1, maxKeyUseAttempts - 1} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			start := time.Now()
			require.ErrorIs(t, waitForKeyUse(ctx, attempt), context.Canceled)
			assert.Zero(t, time.Since(start))
		})
	}
}

func TestWaitForKeyUse_StaysWithinTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		waits := make(map[time.Duration]struct{})
		for attempt := 1; attempt <= 100; attempt++ {
			start := time.Now()
			require.NoError(t, waitForKeyUse(t.Context(), attempt))
			wait := time.Since(start)
			assert.GreaterOrEqual(t, wait, time.Millisecond, "attempt %d", attempt)
			assert.Less(t, wait, time.Duration(min(attempt, 19)+1)*time.Millisecond, "attempt %d", attempt)
			waits[wait] = struct{}{}
		}
		assert.Greater(t, len(waits), 1, "the wait is not random")
	})
}

func TestKeyUseWait_WithoutRandomDataWaitsForTheLimit(t *testing.T) {
	failing := iotest.ErrReader(errors.New("no random data"))
	assert.Equal(t, 2*time.Millisecond, keyUseWait(failing, 1))
	assert.Equal(t, 20*time.Millisecond, keyUseWait(failing, 19))
	assert.Equal(t, 20*time.Millisecond, keyUseWait(failing, 100))
}

// TestPKCS11IPCHandler_PIVWithoutBackend_KeyVersion has the key of slot 9a and a
// second version of it, which only one of the two slots holds.
func TestPKCS11IPCHandler_PIVWithoutBackend_KeyVersion(t *testing.T) {
	f := newPIVIPCFixture(t)
	f.software.fillSlot(t, "9a", "login", "9a")
	newer := f.software.fillSlot(t, "9c", xkms.KeyVersionName("login", 2), "9c")
	policies, versions := setKeyStores(t)
	ctx := context.Background()
	data := []byte("signed over ipc")
	sign := func(slot string) (*transport.SignResponse, error) {
		return f.handler.HandlePKCS11Sign(ctx, &transport.SignRequest{KeyID: "piv-" + slot, Data: data, Hash: "SHA-256"})
	}

	resp, err := sign("9a")
	require.NoError(t, err)
	assert.EqualValues(t, 1, resp.KeyVersion)
	_, err = sign("9c")
	require.Error(t, err, "a name of a version without a record of it")

	record := xkms.KeyVersionImplicit("login", "software")
	record.AddCurrent(2, time.Now(), "")
	require.NoError(t, versions.Put(ctx, "", record))
	_, err = sign("9a")
	require.Error(t, err, "not the current version")
	resp, err = sign("9c")
	require.NoError(t, err)
	assert.EqualValues(t, 2, resp.KeyVersion)
	assert.True(t, verifiesWith(newer, data, resp.Signature))

	uses, found, err := policies.Load(ctx, "", "software", "login")
	require.NoError(t, err)
	require.True(t, found)
	assert.EqualValues(t, 2, uses.Usage.Version)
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
	f.handler = NewPKCS11IPCHandler(f.handler.transport, testLogger(), f.sealed.Load, nil)

	data := []byte("signed over ipc")
	signature, err := f.signature(t, "", "piv-9a", data)
	require.NoError(t, err)
	assert.True(t, verifiesWith(inDefault, data, signature))
}
