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
	"log/slog"
	"strings"
	"sync"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	pkcs11svc "github.com/automate-the-things/go-xkey/pkg/pkcs11"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// PKCS11IPCHandler implements ipc.PKCS11Handler by delegating to the
// embedded PKCS#11 transport and checking barrier seal status before
// each operation that requires unsealed keys.
type PKCS11IPCHandler struct {
	transport *pkcs11svc.EmbeddedTransport
	logger    *slog.Logger
	isSealed  func() bool

	// piv knows the backend a PIV request without a backend is for. Without
	// it, such a request goes to the transport unchanged.
	piv *PIVService

	// certKeys holds the public key of the last certificate each PIV slot gave
	// to a request without a backend; sign uses no other key for the slot. The
	// IPC server does not say which client sent a request, so all clients share
	// the record: a certificate request of one client lifts the refusal for all.
	certKeysMu sync.Mutex
	certKeys   map[string]crypto.PublicKey
}

// ipcSignSlots are the PIV slots a sign request can name as "piv-<slot>".
var ipcSignSlots = map[string]struct{}{"9a": {}, "9c": {}, "9d": {}, "9e": {}}

// Compile-time interface compliance check.
var _ ipc.PKCS11Handler = (*PKCS11IPCHandler)(nil)

// NewPKCS11IPCHandler creates a new PKCS#11 IPC handler. The isSealed
// callback returns true when the barrier is sealed, preventing access
// to protected keys.
func NewPKCS11IPCHandler(
	transport *pkcs11svc.EmbeddedTransport,
	logger *slog.Logger,
	isSealed func() bool,
) *PKCS11IPCHandler {
	return &PKCS11IPCHandler{
		transport: transport,
		logger:    logger,
		isSealed:  isSealed,
		certKeys:  map[string]crypto.PublicKey{},
	}
}

// recordCertificateKey records pub as the key of the certificate slot gave out.
func (h *PKCS11IPCHandler) recordCertificateKey(slot string, pub crypto.PublicKey) {
	h.certKeysMu.Lock()
	defer h.certKeysMu.Unlock()
	h.certKeys[slot] = pub
}

// checkCertificateKey returns an error if slot gave out a certificate of
// another key than pub.
func (h *PKCS11IPCHandler) checkCertificateKey(slot string, pub crypto.PublicKey) error {
	h.certKeysMu.Lock()
	defer h.certKeysMu.Unlock()
	if given, ok := h.certKeys[slot]; ok && !samePublicKey(given, pub) {
		return &WrappedError{Msg: "piv_service: key of slot " + slot, Err: ipc.ErrPIVKeyChanged}
	}
	return nil
}

// NewPKCS11IPCHandlerWithPIV creates a PKCS#11 IPC handler that resolves the
// PIV requests that name no backend on the backend chosen in piv. A nil piv
// gives the handler of NewPKCS11IPCHandler.
func NewPKCS11IPCHandlerWithPIV(
	transport *pkcs11svc.EmbeddedTransport,
	logger *slog.Logger,
	isSealed func() bool,
	piv *PIVService,
) *PKCS11IPCHandler {
	h := NewPKCS11IPCHandler(transport, logger, isSealed)
	h.piv = piv
	return h
}

// embeddedCall is an EmbeddedTransport operation as a method expression,
// for example (*pkcs11svc.EmbeddedTransport).Sign.
type embeddedCall[Req, Resp any] func(*pkcs11svc.EmbeddedTransport, context.Context, *Req) (*Resp, error)

// invokePKCS11 runs one operation on the embedded transport under ctx, the
// IPC request's context, so a client that abandons the request cancels the
// operation. It refuses while the barrier is sealed, without a transport,
// or without a request, and otherwise returns the transport's own result.
// Key material crosses the socket only where the transport operation itself
// returns it, under that operation's policy.
func invokePKCS11[Req, Resp any](ctx context.Context, h *PKCS11IPCHandler, action string, req *Req, call embeddedCall[Req, Resp]) (*Resp, error) {
	if err := h.checkBarrier(); err != nil {
		return nil, err
	}
	if h.transport == nil {
		return nil, &DetailError{Err: ipc.ErrPKCS11Operation, Detail: ": embedded transport not initialized"}
	}
	if req == nil {
		return nil, &DetailError{Err: ipc.ErrInvalidMessage, Detail: ": " + action + " request required"}
	}

	resp, err := call(h.transport, ctx, req)
	if err != nil {
		h.logger.Error("pkcs11 ipc operation failed", "action", action, "error", err)
		return nil, &SentinelCauseError{Sentinel: ipc.ErrPKCS11Operation, Cause: err}
	}
	return resp, nil
}

// invokePKCS11NoResult is invokePKCS11 for an operation that returns only
// an error.
func invokePKCS11NoResult[Req any](ctx context.Context, h *PKCS11IPCHandler, action string, req *Req, call func(*pkcs11svc.EmbeddedTransport, context.Context, *Req) error) error {
	_, err := invokePKCS11(ctx, h, action, req, func(t *pkcs11svc.EmbeddedTransport, ctx context.Context, r *Req) (*struct{}, error) {
		return &struct{}{}, call(t, ctx, r)
	})
	return err
}

// HandlePKCS11GenerateKey generates a key via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionGenerateKey, req, (*pkcs11svc.EmbeddedTransport).GenerateKey)
}

// HandlePKCS11Sign signs data via the embedded transport. A request that
// names no backend and has the key ID "piv-<slot>" is signed by the key in
// that slot of the backend chosen for PIV, if it is still the key of the
// certificate the slot gave out last.
func (h *PKCS11IPCHandler) HandlePKCS11Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionSign, req, h.sign)
}

// sign resolves the PIV slot of req, if it has one to resolve, and signs.
func (h *PKCS11IPCHandler) sign(t *pkcs11svc.EmbeddedTransport, ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	slot, isPIV := strings.CutPrefix(req.KeyID, "piv-")
	if _, ok := ipcSignSlots[slot]; !ok || !isPIV || req.Backend != "" || h.piv == nil {
		return t.Sign(ctx, req)
	}
	key, err := h.piv.localSlotKey(ctx, slot)
	if err != nil {
		return nil, err
	}
	if err := h.checkCertificateKey(slot, key.pub); err != nil {
		return nil, err
	}
	resolved := *req
	resolved.Backend, resolved.KeyID = key.backend.name, key.id
	resp, err := t.Sign(ctx, &resolved)
	if err != nil {
		return nil, err
	}
	// Another token can have taken the name while this one signed.
	if err := h.piv.checkToken(key.backend); err != nil {
		return nil, &WrappedError{Msg: "piv_service: signature of slot " + slot, Err: err}
	}
	return resp, nil
}

// HandlePKCS11Verify verifies a signature via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11Verify(ctx context.Context, req *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionVerify, req, (*pkcs11svc.EmbeddedTransport).Verify)
}

// HandlePKCS11Encrypt encrypts via the embedded transport, which delegates
// to the xkms service so every cipher parameter (mode, IV or nonce, AAD,
// tag size) is honoured.
func (h *PKCS11IPCHandler) HandlePKCS11Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionEncrypt, req, (*pkcs11svc.EmbeddedTransport).Encrypt)
}

// HandlePKCS11EncryptAsym encrypts with an RSA key under OAEP via the
// embedded transport, which delegates to the xkms service so the OAEP hash
// and label are honoured.
func (h *PKCS11IPCHandler) HandlePKCS11EncryptAsym(ctx context.Context, req *transport.EncryptAsymRequest) (*transport.EncryptAsymResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionEncryptAsym, req, (*pkcs11svc.EmbeddedTransport).EncryptAsym)
}

// HandlePKCS11Decrypt decrypts via the embedded transport, which delegates
// to the xkms service: symmetric mode, IV, AAD, nonce mode and tag size, and
// RSA PKCS#1 v1.5 or OAEP with its hash and label.
func (h *PKCS11IPCHandler) HandlePKCS11Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionDecrypt, req, (*pkcs11svc.EmbeddedTransport).Decrypt)
}

// HandlePKCS11DeriveKey derives key material via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11DeriveKey(ctx context.Context, req *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionDeriveKey, req, (*pkcs11svc.EmbeddedTransport).DeriveKey)
}

// HandlePKCS11DeriveKeyECDH performs ECDH key agreement via the embedded
// transport.
func (h *PKCS11IPCHandler) HandlePKCS11DeriveKeyECDH(ctx context.Context, req *transport.DeriveKeyECDHRequest) (*transport.DeriveKeyECDHResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionDeriveKeyECDH, req, (*pkcs11svc.EmbeddedTransport).DeriveKeyECDH)
}

// HandlePKCS11WrapKeyByID wraps a key via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionWrapKeyByID, req, (*pkcs11svc.EmbeddedTransport).WrapKeyByID)
}

// HandlePKCS11UnwrapKeyByID unwraps a key via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionUnwrapKeyByID, req, (*pkcs11svc.EmbeddedTransport).UnwrapKeyByID)
}

// HandlePKCS11ExportKeyMaterial exports key material via the embedded
// transport, which applies its own export policy.
func (h *PKCS11IPCHandler) HandlePKCS11ExportKeyMaterial(ctx context.Context, req *transport.ExportKeyMaterialRequest) (*transport.ExportKeyMaterialResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionExportKeyMaterial, req, (*pkcs11svc.EmbeddedTransport).ExportKeyMaterial)
}

// HandlePKCS11GetImportParameters begins a key import ceremony via the
// embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionGetImportParameters, req, (*pkcs11svc.EmbeddedTransport).GetImportParameters)
}

// HandlePKCS11ImportKey imports a key via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionImportKey, req, (*pkcs11svc.EmbeddedTransport).ImportKey)
}

// HandlePKCS11ListPIVSlots lists all PIV slots via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11ListPIVSlots(ctx context.Context, req *transport.ListPIVSlotsRequest) (*transport.ListPIVSlotsResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionListPIVSlots, req, (*pkcs11svc.EmbeddedTransport).ListPIVSlots)
}

// HandlePKCS11GetPIVCertificate retrieves a certificate from a PIV slot
// via the embedded transport. A request that names no backend is for the
// backend chosen for PIV.
func (h *PKCS11IPCHandler) HandlePKCS11GetPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionGetPIVCertificate, req, h.getPIVCertificate)
}

// getPIVCertificate resolves the backend of req, if it names none, and
// retrieves the certificate.
func (h *PKCS11IPCHandler) getPIVCertificate(t *pkcs11svc.EmbeddedTransport, ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if req.Backend != "" || h.piv == nil {
		return t.GetPIVCertificate(ctx, req)
	}
	backend, err := h.piv.localSlotBackend(req.Slot)
	if err != nil {
		return nil, err
	}
	resolved := *req
	resolved.Backend = backend.name
	resp, err := t.GetPIVCertificate(ctx, &resolved)
	var pub crypto.PublicKey
	if err == nil {
		if pub, err = certificateKey(resp.Certificate); err == nil {
			err = h.piv.checkTokenCertificate(ctx, backend, req.Slot, pub)
		}
	}
	if err != nil {
		return nil, &WrappedError{Msg: "piv_service: certificate of slot " + req.Slot + " on backend " + backend.name, Err: err}
	}
	h.recordCertificateKey(req.Slot, pub)
	return resp, nil
}

// certificateKey returns the public key of a certificate in PEM or DER form.
func certificateKey(data []byte) (crypto.PublicKey, error) {
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, err
	}
	return cert.PublicKey, nil
}

// HandlePKCS11GeneratePIVKey generates a key in a PIV slot via the embedded
// transport.
func (h *PKCS11IPCHandler) HandlePKCS11GeneratePIVKey(ctx context.Context, req *transport.GeneratePIVKeyRequest) (*transport.GeneratePIVKeyResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionGeneratePIVKey, req, (*pkcs11svc.EmbeddedTransport).GeneratePIVKey)
}

// HandlePKCS11StorePIVCertificate stores a certificate in a PIV slot via
// the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11StorePIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	return invokePKCS11NoResult(ctx, h, ipc.ActionStorePIVCertificate, req, (*pkcs11svc.EmbeddedTransport).StorePIVCertificate)
}

// HandlePKCS11DeletePIVCertificate removes the certificate from a PIV slot
// via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11DeletePIVCertificate(ctx context.Context, req *transport.DeletePIVCertificateRequest) error {
	return invokePKCS11NoResult(ctx, h, ipc.ActionDeletePIVCertificate, req, (*pkcs11svc.EmbeddedTransport).DeletePIVCertificate)
}

// HandlePKCS11ImportPIVCertificate imports a certificate into a PIV slot
// via the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11ImportPIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	return invokePKCS11NoResult(ctx, h, ipc.ActionImportPIVCertificate, req, (*pkcs11svc.EmbeddedTransport).ImportPIVCertificate)
}

// HandlePKCS11ExportPIVCertificate exports the certificate of a PIV slot via
// the embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11ExportPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionExportPIVCertificate, req, (*pkcs11svc.EmbeddedTransport).ExportPIVCertificate)
}

// HandlePKCS11GeneratePIVCSR generates a CSR for a PIV slot key via the
// embedded transport.
func (h *PKCS11IPCHandler) HandlePKCS11GeneratePIVCSR(ctx context.Context, req *transport.GeneratePIVCSRRequest) (*transport.GeneratePIVCSRResponse, error) {
	return invokePKCS11(ctx, h, ipc.ActionGeneratePIVCSR, req, (*pkcs11svc.EmbeddedTransport).GeneratePIVCSR)
}

// HandlePKCS11BarrierStatus returns the current barrier seal status.
// This operation does not require the barrier to be unsealed.
func (h *PKCS11IPCHandler) HandlePKCS11BarrierStatus() (*ipc.BarrierStatusResult, error) {
	return &ipc.BarrierStatusResult{
		Sealed: h.isSealed(),
	}, nil
}

// checkBarrier returns ErrBarrierSealed if the barrier is currently sealed.
func (h *PKCS11IPCHandler) checkBarrier() error {
	if h.isSealed() {
		return ipc.ErrBarrierSealed
	}
	return nil
}
