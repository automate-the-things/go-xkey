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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

var errSlotChoice = errors.New("slot choice: key store failure")

// newSlotChoiceFixture returns a PIV service and the key store chosen for it,
// which is not the default one.
func newSlotChoiceFixture(t *testing.T) (*PIVService, *slotKeyStore) {
	t.Helper()
	f := newPIVIPCFixture(t)
	f.piv.SetBackend(secondPIVBackend)
	return f.piv, f.second
}

// requireSlotChoiceExport checks that the export for slot gives the key of want.
func requireSlotChoiceExport(t *testing.T, piv *PIVService, slot string, want *x509.Certificate) {
	t.Helper()
	exported, err := piv.ExportPublicKey(slot)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(exported))
	require.NotNil(t, block)
	require.Equal(t, "PUBLIC KEY", block.Type)
	require.Equal(t, want.RawSubjectPublicKeyInfo, block.Bytes)
}

// requireSlotChoiceKeys checks that the store holds exactly the named keys.
func requireSlotChoiceKeys(t *testing.T, store *slotKeyStore, want ...string) {
	t.Helper()
	keys, err := store.ServiceBackend.ListKeys(context.Background())
	require.NoError(t, err)
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, key.CN)
	}
	require.ElementsMatch(t, want, names)
}

func TestPIVService_SlotChoice_ExportIgnoresAKeyThatStatesAnotherSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	signature := store.addKey(t, "piv-9a", "9c")

	exported, err := piv.ExportPublicKey("9a")
	require.EqualError(t, err, "pivcert: no key found in slot 9a")
	require.Empty(t, exported)
	requireSlotChoiceExport(t, piv, "9c", signature)
}

func TestPIVService_SlotChoice_DeleteLeavesAKeyThatStatesAnotherSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	signature := store.fillSlot(t, "9a", "piv-9a", "9c")

	// The slot holds a certificate, but no key.
	require.NoError(t, piv.DeleteCertificate("9a"))
	_, err := store.certs.Retrieve("9a")
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)
	requireSlotChoiceKeys(t, store, "piv-9a")
	requireSlotChoiceExport(t, piv, "9c", signature)

	// Now it holds neither.
	require.ErrorIs(t, piv.DeleteCertificate("9a"), ErrPIVNoCertificate)
	requireSlotChoiceKeys(t, store, "piv-9a")
}

// fillSlotChoiceBesideTheName adds a key that has the name of slot 9a and
// states slot 9c, and then the key of slot 9a. That one sorts last, so taking
// the first key that fits by slot or by name takes the wrong one.
func fillSlotChoiceBesideTheName(t *testing.T, store *slotKeyStore) (signature, login *x509.Certificate) {
	t.Helper()
	return store.addKey(t, "piv-9a", "9c"), store.fillSlot(t, "9a", "z-login", "9a")
}

func TestPIVService_SlotChoice_ExportPrefersTheStatedSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	signature, login := fillSlotChoiceBesideTheName(t, store)

	requireSlotChoiceExport(t, piv, "9a", login)
	requireSlotChoiceExport(t, piv, "9c", signature)
}

func TestPIVService_SlotChoice_DeletePrefersTheStatedSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	signature, _ := fillSlotChoiceBesideTheName(t, store)

	require.NoError(t, piv.DeleteCertificate("9A"))
	requireSlotChoiceKeys(t, store, "piv-9a")
	requireSlotChoiceExport(t, piv, "9c", signature)
}

func TestPIVService_SlotChoice_NameOfAKeyThatStatesNoSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	want := store.fillSlot(t, "9d", "piv-9d", "")

	requireSlotChoiceExport(t, piv, "9d", want)
	require.NoError(t, piv.DeleteCertificate("9d"))
	requireSlotChoiceKeys(t, store)
	_, err := store.certs.Retrieve("9d")
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)
}

func TestPIVService_SlotChoice_ExportWhenSeveralKeysFit(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	store.addKey(t, "a-login", "9a")
	store.addKey(t, "z-login", "9a")

	exported, err := piv.ExportPublicKey("9a")
	require.ErrorIs(t, err, pivslot.ErrKeyAmbiguous)
	require.Empty(t, exported)
}

func TestPIVService_SlotChoice_DeleteWhenSeveralKeysFit(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	cert := store.fillSlot(t, "9a", "a-login", "9a")
	store.addKey(t, "z-login", "9a")

	require.ErrorIs(t, piv.DeleteCertificate("9a"), pivslot.ErrKeyAmbiguous)
	requireSlotChoiceKeys(t, store, "a-login", "z-login")
	kept, err := store.certs.Retrieve("9a")
	require.NoError(t, err)
	require.True(t, cert.Equal(kept))
}

// A failed listing is reported after the certificate step, as before.
func TestPIVService_SlotChoice_DeleteWhenKeysCannotBeListed(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	store.fillSlot(t, "9a", "piv-9a", "")
	store.listErr = errSlotChoice

	err := piv.DeleteCertificate("9a")
	require.ErrorIs(t, err, errSlotChoice)
	require.ErrorContains(t, err, "certificate deleted but key listing failed")
	requireSlotChoiceKeys(t, store, "piv-9a")
	_, err = store.certs.Retrieve("9a")
	require.ErrorIs(t, err, xkms.ErrPIVCertificateNotFound)
}

// An invalid slot is refused before a key is listed: the listing would fail
// here with errSlotChoice.
func TestPIVService_SlotChoice_DeleteRefusesAnInvalidSlot(t *testing.T) {
	for _, slot := range []string{"96", "9b", "0x9a"} {
		t.Run(slot, func(t *testing.T) {
			piv, store := newSlotChoiceFixture(t)
			cert := store.fillSlot(t, "9a", "piv-"+slot, "")
			store.listErr = errSlotChoice

			err := piv.DeleteCertificate(slot)
			require.ErrorIs(t, err, ErrPIVInvalidSlot)
			require.NotErrorIs(t, err, errSlotChoice)
			require.ErrorContains(t, err, slot)
			requireSlotChoiceKeys(t, store, "piv-"+slot)
			kept, err := store.certs.Retrieve("9a")
			require.NoError(t, err)
			require.True(t, cert.Equal(kept))
		})
	}
}

// deleteCallsClient counts the calls of a delete that reach the server.
type deleteCallsClient struct {
	mockPIVClient
	calls int
}

func (c *deleteCallsClient) ListKeys(context.Context, string, ...transport.ListOption) (*transport.ListKeysResponse, error) {
	c.calls++
	return &transport.ListKeysResponse{}, nil
}

func (c *deleteCallsClient) DeleteKey(context.Context, string, string) (*transport.DeleteKeyResponse, error) {
	c.calls++
	return &transport.DeleteKeyResponse{}, nil
}

func (c *deleteCallsClient) DeletePIVCertificate(context.Context, *transport.DeletePIVCertificateRequest) error {
	c.calls++
	return nil
}

func TestPIVService_DeleteCertificate_InvalidSlotDoesNotReachTheServer(t *testing.T) {
	client := &deleteCallsClient{}
	piv := NewPIVService(client, "software")
	piv.SetContext(context.Background())

	err := piv.DeleteCertificate("96")
	require.ErrorIs(t, err, ErrPIVInvalidSlot)
	require.ErrorContains(t, err, "96")
	require.Zero(t, client.calls)

	require.NoError(t, piv.DeleteCertificate("95"))
	require.Equal(t, 2, client.calls)
}

// slotChoiceBackend changes the type of a key store and its answers.
type slotChoiceBackend struct {
	xkms.ServiceBackend
	kind      xkms.StoreType
	signer    crypto.Signer
	signerErr error
	deleteErr error
}

func (b *slotChoiceBackend) Type() xkms.StoreType { return b.kind }

func (b *slotChoiceBackend) Signer(context.Context, *xkms.KeyAttributes) (crypto.Signer, error) {
	return b.signer, b.signerErr
}

func (b *slotChoiceBackend) DeleteKey(context.Context, *xkms.KeyAttributes) error {
	return b.deleteErr
}

func TestPIVService_SlotChoice_ExportFromAnEmptyTokenSlot(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	store.ServiceBackend = &slotChoiceBackend{
		ServiceBackend: store.ServiceBackend, kind: xkms.StorePKCS11, signerErr: xkms.ErrBackendKeyNotFound}

	_, err := piv.ExportPublicKey("9a")
	require.ErrorIs(t, err, xkms.ErrBackendKeyNotFound)
	require.ErrorContains(t, err, "pivcert: no key found in slot 9a")
}

// slotChoiceSigner is a key whose public key has no PKIX form.
type slotChoiceSigner struct{ crypto.Signer }

func (slotChoiceSigner) Public() crypto.PublicKey { return "none" }

func TestPIVService_SlotChoice_ExportOfAnUnknownKindOfKey(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	store.addKey(t, "piv-9a", "")
	store.ServiceBackend = &slotChoiceBackend{
		ServiceBackend: store.ServiceBackend, kind: store.Type(), signer: slotChoiceSigner{}}

	_, err := piv.ExportPublicKey("9a")
	require.ErrorContains(t, err, "marshal public key")
}

func TestPIVService_SlotChoice_KeyCannotBeDeleted(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	store.addKey(t, "piv-9a", "")
	store.ServiceBackend = &slotChoiceBackend{
		ServiceBackend: store.ServiceBackend, kind: store.Type(), deleteErr: errSlotChoice}

	err := piv.DeleteCertificate("9a")
	require.ErrorIs(t, err, errSlotChoice)
	require.ErrorContains(t, err, "delete key for slot 9a")
}

// On a token, a key that only has the name of the slot is deleted when it is
// the token's key for the slot. Here the token does not say so.
func TestPIVService_SlotChoice_DeleteWhenTheTokenDoesNotConfirm(t *testing.T) {
	piv, store := newSlotChoiceFixture(t)
	cert := store.fillSlot(t, "9a", "piv-9a", "")
	store.ServiceBackend = &slotChoiceBackend{
		ServiceBackend: store.ServiceBackend, kind: xkms.StorePKCS11, signerErr: errSlotChoice}

	err := piv.DeleteCertificate("9a")
	require.ErrorIs(t, err, pivslot.ErrKeyAmbiguous)
	require.ErrorIs(t, err, errSlotChoice)
	requireSlotChoiceKeys(t, store, "piv-9a")
	kept, err := store.certs.Retrieve("9a")
	require.NoError(t, err)
	require.True(t, cert.Equal(kept))
}

// TestPIVService_SetBackend_WhileRequestsRun is for the race detector: the app
// connects, disconnects and changes the backend while requests run. A request
// that saw a server must not lose it halfway.
func TestPIVService_SetBackend_WhileRequestsRun(t *testing.T) {
	requests := map[string]func(*PIVService){
		"IsConnected":       func(piv *PIVService) { piv.IsConnected() },
		"GetCAAvailability": func(piv *PIVService) { piv.GetCAAvailability() },
		"GetBackend":        func(piv *PIVService) { piv.GetBackend() },
		"GetSlots":          func(piv *PIVService) { _, _ = piv.GetSlots() },
		"GetCertificate":    func(piv *PIVService) { _, _ = piv.GetCertificate("9a") },
		"GenerateKey":       func(piv *PIVService) { _, _ = piv.GenerateKey("9c", "ECDSA-P256") },
		"GenerateKeyAdvanced": func(piv *PIVService) {
			_, _ = piv.GenerateKeyAdvanced(PIVGenerateOptions{
				Slot: "9c", Algorithm: "ECDSA-P256", OutputFormat: "ca-signed", CASource: "remote"})
		},
		"ImportCertificate":   func(piv *PIVService) { _ = piv.ImportCertificate("9a", []byte("none")) },
		"ExportCertificate":   func(piv *PIVService) { _, _ = piv.ExportCertificate("9a") },
		"ExportPublicKey":     func(piv *PIVService) { _, _ = piv.ExportPublicKey("9a") },
		"GenerateCSR":         func(piv *PIVService) { _, _ = piv.GenerateCSR("9a", &CSRSubject{CommonName: "login"}) },
		"DeleteCertificate":   func(piv *PIVService) { _ = piv.DeleteCertificate("9d") },
		"SelfSignExistingKey": func(piv *PIVService) { _, _ = piv.SelfSignExistingKey("9e", "login", 1) },
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			piv, store := newSlotChoiceFixture(t)
			store.fillSlot(t, "9a", "piv-9a", "")
			server := &mockPIVClient{
				listPIVSlotsErr: errSlotChoice, getPIVCertErr: errSlotChoice, deletePIVCertErr: errSlotChoice,
				generatePIVKeyErr: errSlotChoice, importPIVCertErr: errSlotChoice,
				exportPIVCertErr: errSlotChoice, generatePIVCSRErr: errSlotChoice,
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 20 {
					request(piv)
				}
			}()
			for running := true; running; {
				piv.SetClient(server)
				piv.SetBackend(secondPIVBackend)
				piv.SetClient(nil)
				piv.SetLocalBackend(secondPIVBackend)
				piv.SetLocalEnabled(true)
				piv.SetLocalCAAvailable(true)
				select {
				case <-done:
					running = false
				default:
				}
			}
		})
	}
}
