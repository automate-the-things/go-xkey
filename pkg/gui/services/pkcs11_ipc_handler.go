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
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/ipc"
	pkcs11svc "github.com/automate-the-things/go-xkey/pkg/pkcs11"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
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
// to protected keys. With piv, the PIV requests that name no backend are
// resolved on the backend chosen there; without it, or with nil, they go to
// the transport unchanged.
func NewPKCS11IPCHandler(
	transport *pkcs11svc.EmbeddedTransport,
	logger *slog.Logger,
	isSealed func() bool,
	piv ...*PIVService,
) *PKCS11IPCHandler {
	h := &PKCS11IPCHandler{
		transport: transport,
		logger:    logger,
		isSealed:  isSealed,
		certKeys:  map[string]crypto.PublicKey{},
	}
	if len(piv) > 0 {
		h.piv = piv[0]
	}
	return h
}

// recordCertificateKey records pub as the key of the certificate slot gave out.
// A token gives the certificate of a slot for either spelling, so slot counts as
// the lower-case ID that a sign request names.
func (h *PKCS11IPCHandler) recordCertificateKey(slot string, pub crypto.PublicKey) {
	h.certKeysMu.Lock()
	defer h.certKeysMu.Unlock()
	h.certKeys[strings.ToLower(slot)] = pub
}

// checkCertificateKey returns an error if slot gave out a certificate of
// another key than pub.
func (h *PKCS11IPCHandler) checkCertificateKey(slot string, pub crypto.PublicKey) error {
	h.certKeysMu.Lock()
	defer h.certKeysMu.Unlock()
	if given, ok := h.certKeys[strings.ToLower(slot)]; ok && !samePublicKey(given, pub) {
		return &WrappedError{Msg: "piv_service: key of slot " + slot, Err: ipc.ErrPIVKeyChanged}
	}
	return nil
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
	defer h.piv.holdTokens()()
	key, err := h.piv.localSlotKey(ctx, slot)
	if err != nil {
		return nil, err
	}
	if err := h.checkCertificateKey(slot, key.signer.Public()); err != nil {
		return nil, err
	}
	// Before the use is counted: a request that cannot be signed is none.
	input, err := slotSignInput(key.signer, req)
	if err != nil {
		return nil, err
	}
	version, err := admitSlotKey(ctx, key, slot)
	if err != nil {
		return nil, &WrappedError{Msg: "piv_service: key of slot " + slot, Err: err}
	}
	// Not by a name: the slot can have another key by now.
	resp, err := signWithSlotKey(key.signer, input)
	if err != nil {
		return nil, err
	}
	resp.KeyVersion = version
	// The user can have taken the token out while it signed.
	if err := h.piv.checkDevice(key.backend); err != nil {
		return nil, &WrappedError{Msg: "piv_service: signature of slot " + slot, Err: err}
	}
	return resp, nil
}

// maxKeyUseAttempts limits how often the use of a key is counted again after
// another process changed the policy record of the key at the same time.
const maxKeyUseAttempts = 64

var (
	errKeyDeletion = errors.New("piv_service: the key is being deleted")
	errKeyPolicy   = errors.New("piv_service: the policy of the key changes too often")
)

// admitSlotKey applies the key versions and the key policy of the xkms service
// to a signature by key, counts the use, and returns the version of the key. It
// does what the service does for a key that a request names, because the service
// itself takes no signer: a key without a version record has version 1, and a key
// without a policy record can be used. An IPC request has no principal.
func admitSlotKey(ctx context.Context, key slotKey, slot string) (uint32, error) {
	service, err := xkms.Get()
	if err != nil {
		return 0, err
	}
	keyID := xkms.KeyVersionBaseKeyID(key.name)
	versions := xkms.KeyVersionImplicit(keyID, key.backend.name)
	if store := service.KeyVersionStore(); store != nil {
		recorded, found, err := store.Load(ctx, "", key.backend.name, keyID)
		if err != nil {
			return 0, err
		}
		if found {
			versions = recorded
		}
	}
	if xkms.KeyVersionName(keyID, versions.Current) != key.name {
		// The service signs with the current version, which is another key.
		return 0, &xkms.KeyVersionMissingError{KeyID: keyID, Version: versions.Current}
	}
	policies := service.KeyPolicyStore()
	if policies == nil {
		return versions.Current, nil
	}
	defer policies.Lock("", key.backend.name, keyID)()
	for attempt := range maxKeyUseAttempts {
		if err := waitForKeyUse(ctx, attempt); err != nil {
			return 0, err
		}
		record, found, err := policies.Load(ctx, "", key.backend.name, keyID)
		if err != nil {
			return 0, err
		}
		if record.Deleting && record.DeletingVersion == 0 {
			return 0, errKeyDeletion
		}
		expected := record.Clone()
		if !found {
			expected = nil
			// The key can have been deleted with its record.
			listed, err := listedSlotKeyID(ctx, key.backend.keys, slot, key.signer.Public())
			if err != nil {
				return 0, err
			}
			if listed != key.name {
				return 0, ipc.ErrPIVKeyNotListed
			}
		}
		counted := record.Usage.Version
		if !record.Material(versions.Current) {
			// The uses of a newer version are counted already.
			return 0, &xkms.KeyVersionMissingError{KeyID: keyID, Version: record.Usage.Version}
		}
		now := time.Now()
		if moved := record.Usage.Version != counted && (counted != 0 || versions.Current > 1); moved &&
			record.Rotation != nil && record.Rotation.Enabled {
			// A rotation made this version, so the next one is due an interval later.
			created := now
			if version, err := versions.Version(versions.Current); err == nil && !version.CreatedAt.IsZero() {
				created = version.CreatedAt
			}
			record.Rotation.NextRotation = created.Unix() + record.Rotation.IntervalSeconds
		}
		if err := record.CheckMetered("", "sign", false, 0, now); err != nil {
			return 0, err
		}
		record.UseMetered("sign", false, 0, now)
		saved, err := policies.CompareAndPut(ctx, "", expected, record)
		if err != nil {
			return 0, err
		}
		if saved {
			return versions.Current, nil
		}
	}
	return 0, errKeyPolicy
}

// waitForKeyUse waits before each attempt but the first, up to 20 ms.
func waitForKeyUse(ctx context.Context, attempt int) error {
	if attempt == 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(keyUseWait(rand.Reader, attempt)):
		return nil
	}
}

// keyUseWait returns the wait before an attempt after the first: 1 ms and a
// random part, so that two requests for one key do not repeat in step. The limit
// of the random part grows by 1 ms with each attempt, up to 19 ms. The wait
// protects no secret, so a failed read of random data does not end the request:
// it then waits for the limit.
func keyUseWait(random io.Reader, attempt int) time.Duration {
	limit := time.Duration(min(attempt, 19)) * time.Millisecond
	part, err := rand.Int(random, big.NewInt(int64(limit)))
	if err != nil {
		return time.Millisecond + limit
	}
	return time.Millisecond + time.Duration(part.Int64())
}

// signInput is what a signer gets for a sign request.
type signInput struct {
	data      []byte
	opts      crypto.SignerOpts
	algorithm x509.PublicKeyAlgorithm
}

// slotSignInput returns the input for signer that the xkms service makes from a
// request that names the key, with the same defaults and refusals. It also
// refuses what only the signer would refuse, such as data too long for the key.
func slotSignInput(signer crypto.Signer, req *transport.SignRequest) (signInput, error) {
	var input signInput
	var err error
	switch pub := signer.Public().(type) {
	case ed25519.PublicKey:
		input.algorithm = x509.Ed25519
		input.data, input.opts, err = ed25519Input(signer, req)
	case *ecdsa.PublicKey:
		input.algorithm = x509.ECDSA
		input.data, input.opts, err = digestInput(signer, req, input.algorithm)
	case *rsa.PublicKey:
		input.algorithm = x509.RSA
		if input.data, input.opts, err = digestInput(signer, req, input.algorithm); err == nil {
			err = checkRSALength(pub, input)
		}
	default:
		err = signingRefusal("key type of the slot")
	}
	return input, err
}

// checkRSALength returns an error if the padded input is longer than pub, or
// names no valid length of the salt.
func checkRSALength(pub *rsa.PublicKey, input signInput) error {
	pss, ok := input.opts.(*rsa.PSSOptions)
	if !ok {
		if len(input.data)+11 > pub.Size() {
			return signingRefusal("length of the data")
		}
		return nil
	}
	salt := pss.SaltLength
	switch salt {
	case rsa.PSSSaltLengthEqualsHash:
		salt = pss.Hash.Size()
	case rsa.PSSSaltLengthAuto: // as long as the key allows
	}
	// The encoded message has one bit less than the key.
	if salt < 0 || salt > (pub.N.BitLen()+6)/8-pss.Hash.Size()-2 {
		return signingRefusal("length of the salt")
	}
	// FIPS 186-5 allows no salt longer than the hash.
	if fips140.Enforced() && salt > pss.Hash.Size() {
		return signingRefusal("length of the salt")
	}
	return nil
}

// signWithSlotKey signs input. The xkms service itself takes no signer.
func signWithSlotKey(signer crypto.Signer, input signInput) (*transport.SignResponse, error) {
	signature, err := signer.Sign(rand.Reader, input.data, input.opts)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: pkcs11svc.ErrSigningFailed, Cause: err}
	}
	return &transport.SignResponse{Signature: signature, Algorithm: input.algorithm.String()}, nil
}

// signingRefusal is the error for a sign request with a value that cannot be
// used.
func signingRefusal(what string) error {
	return &DetailError{Err: pkcs11svc.ErrSigningFailed, Detail: ": not supported: " + what}
}

// isPSSPadding reports whether padding, as a request names it, is RSA-PSS.
func isPSSPadding(padding string, algorithm x509.PublicKeyAlgorithm) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", "pkcs1v15":
		return false, nil
	case "pss":
		if algorithm == x509.RSA {
			return true, nil
		}
	}
	return false, signingRefusal("padding")
}

// ed25519Input returns what an Ed25519 signer signs for req: the message, or
// its digest for Ed25519ph. Only a key in memory knows the variants.
func ed25519Input(signer crypto.Signer, req *transport.SignRequest) ([]byte, crypto.SignerOpts, error) {
	if _, err := isPSSPadding(req.Padding, x509.Ed25519); err != nil {
		return nil, nil, err
	}
	if req.DataIsDigest {
		return nil, nil, xkms.ServiceErrEd25519DigestInput
	}
	if !req.PreHash && len(req.Context) == 0 {
		return req.Data, crypto.Hash(0), nil
	}
	if _, ok := signer.(ed25519.PrivateKey); !ok {
		return nil, nil, signingRefusal("Ed25519 variant")
	}
	if len(req.Context) > 255 { // the longest that RFC 8032 allows
		return nil, nil, signingRefusal("length of the context")
	}
	opts := &ed25519.Options{Context: string(req.Context)}
	if !req.PreHash {
		if fips140.Enforced() { // which has no Ed25519ctx
			return nil, nil, signingRefusal("Ed25519 variant")
		}
		return req.Data, opts, nil
	}
	opts.Hash = crypto.SHA512
	digest := sha512.Sum512(req.Data)
	return digest[:], opts, nil
}

// ecdsaDigestHashes gives the hash of an ECDSA digest that a request sends
// without the name of the hash. A signer must be told one.
var ecdsaDigestHashes = map[int]crypto.Hash{
	28: crypto.SHA224, 32: crypto.SHA256, 48: crypto.SHA384, 64: crypto.SHA512,
}

// digestInput returns the digest that an RSA or ECDSA signer signs for req. The
// hash "NONE" says that the data is signed as it is.
func digestInput(signer crypto.Signer, req *transport.SignRequest, algorithm x509.PublicKeyAlgorithm) ([]byte, crypto.SignerOpts, error) {
	isPSS, err := isPSSPadding(req.Padding, algorithm)
	if err != nil {
		return nil, nil, err
	}
	if len(req.Data) == 0 {
		return nil, nil, signingRefusal("empty data")
	}
	digest, hash := req.Data, crypto.SHA256
	switch {
	case strings.EqualFold(req.Hash, "NONE"):
		hash = 0
	case req.Hash != "":
		if hash = xkms.ParseHash(req.Hash); !hash.Available() {
			return nil, nil, signingRefusal("hash")
		}
		// PKCS#1 v1.5 has no identifier for BLAKE2, and FIPS 140 does not allow it.
		if algorithm == x509.RSA && hash >= crypto.BLAKE2s_256 && (!isPSS || fips140.Enforced()) {
			return nil, nil, signingRefusal("hash")
		}
	}
	switch {
	case hash == 0 && algorithm == x509.ECDSA:
		if hash = ecdsaDigestHashes[len(digest)]; hash == 0 {
			return nil, nil, signingRefusal("length of the digest")
		}
	case hash == 0:
		// crypto/rsa panics on such a signature if only FIPS 140 is allowed.
		if _, inMemory := signer.(*rsa.PrivateKey); isPSS || inMemory && fips140.Enforced() {
			return nil, nil, signingRefusal("RSA signature without a hash")
		}
	case !req.DataIsDigest:
		hasher := hash.New()
		hasher.Write(req.Data)
		digest = hasher.Sum(nil)
	case len(digest) != hash.Size():
		return nil, nil, signingRefusal("length of the digest")
	}
	if isPSS {
		return digest, &rsa.PSSOptions{Hash: hash, SaltLength: req.SaltLength}, nil
	}
	return digest, hash, nil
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
	resolved := *req
	resolved.Format = cmp.Or(req.Format, "pem") // the answer names the format
	defer h.piv.holdTokens()()
	backend, err := h.piv.localSlotBackend(req.Slot)
	if err != nil {
		return nil, err
	}
	var resp *transport.GetPIVCertificateResponse
	if backend.keys.Type() == xkms.StorePKCS11 {
		resp, err = h.piv.tokenCertificate(backend, &resolved)
	} else {
		resolved.Backend = backend.name
		resp, err = t.GetPIVCertificate(ctx, &resolved)
	}
	var pub crypto.PublicKey
	if err == nil {
		if pub, err = certificateKey(resp.Certificate); err == nil {
			err = h.piv.checkDeviceCertificate(ctx, backend, req.Slot, pub)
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
