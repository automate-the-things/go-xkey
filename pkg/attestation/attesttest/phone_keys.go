// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0)
// for non-commercial use. Commercial licenses are available.
// See LICENSE and LICENSE-COMMERCIAL for details.

package attesttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// This file is the phone's FIDO2 credential keys: the four methods a desktop
// sends once paired (generateKey, sign, loadKey, deleteKey).
//
// The answers are what a relying party would check, not what a mock would
// echo: the public key is a real COSE_Key (EC2, P-256, ES256) and a signature
// is ASN.1 DER over SHA-256 of the data, low-S, exactly as the desktop's own
// key backends produce. A credential the phone does not hold is a JSON-RPC
// error answer, never a signature by some other key.

// credentialKey is one credential's key pair.
type credentialKey struct {
	key       *ecdsa.PrivateKey
	algorithm int
}

// pairingRecord is what the phone keeps about the desktop it paired with:
// the desktop's static Noise key, and the fingerprint the phone echoes when
// that desktop reconnects.
type pairingRecord struct {
	desktopPub  []byte
	fingerprint []byte
}

// recordPairing stores the desktop a pairing.confirm came from.
func (p *Phone) recordPairing(desktopPub, fingerprint []byte) error {
	p.mu.Lock()
	previous := p.paired
	p.paired = &pairingRecord{
		desktopPub:  append([]byte(nil), desktopPub...),
		fingerprint: append([]byte(nil), fingerprint...),
	}
	p.mu.Unlock()
	return p.persistOr(func() { p.paired = previous })
}

// persistOr saves the phone's state. If the save fails it runs undo, which
// puts the state in memory back to what is saved, with the lock held.
func (p *Phone) persistOr(undo func()) error {
	err := p.persist()
	if err != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		undo()
	}
	return err
}

// PairedDesktop is the static Noise key of the desktop this phone confirmed a
// pairing with, or nil before the first pairing.
func (p *Phone) PairedDesktop() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.paired == nil {
		return nil
	}
	return append([]byte(nil), p.paired.desktopPub...)
}

// recogniseStored answers as a known device only to the desktop the phone
// paired with, echoing the fingerprint it stored then. Any other desktop gets
// the first-pairing answer.
func (p *Phone) recogniseStored(initiatorPub []byte) (bool, []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.paired == nil || !bytes.Equal(p.paired.desktopPub, initiatorPub) {
		return false, nil
	}
	return true, append([]byte(nil), p.paired.fingerprint...)
}

// CredentialCount is how many credential keys the phone holds.
func (p *Phone) CredentialCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.credentials)
}

// generateKey answers generateKey with a fresh ES256 key for the credential.
func (p *Phone) generateKey(req *pairingproto.Request, _ *exchangeSession) (any, error) {
	var params pairingproto.GenerateKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "invalid params"}
	}
	if len(params.CredentialID) == 0 {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "empty credential ID"}
	}
	if params.Algorithm != pairingproto.COSEAlgES256 {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeUnsupportedAlg, message: "unsupported algorithm"}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	cose, err := encodeCOSEES256(&key.PublicKey)
	if err != nil {
		return nil, err
	}

	id := hex.EncodeToString(params.CredentialID)
	p.mu.Lock()
	if _, exists := p.credentials[id]; exists {
		p.mu.Unlock()
		// Never replace a key silently: a desktop that already holds the old
		// public key would then accept nothing this credential signs.
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeKeyExists, message: "credential exists"}
	}
	if p.credentials == nil {
		p.credentials = make(map[string]*credentialKey)
	}
	p.credentials[id] = &credentialKey{key: key, algorithm: params.Algorithm}
	p.mu.Unlock()

	if err := p.persistOr(func() { delete(p.credentials, id) }); err != nil {
		return nil, err
	}
	return &pairingproto.GenerateKeyResult{PublicKeyCOSE: cose}, nil
}

// sign answers sign with the credential's key over the data the desktop sent.
func (p *Phone) sign(req *pairingproto.Request, _ *exchangeSession) (any, error) {
	var params pairingproto.SignParams
	if err := decodeParams(req, &params); err != nil {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "invalid params"}
	}
	cred, refusal := p.credential(params.CredentialID)
	if refusal != nil {
		return nil, refusal
	}
	sig, err := signES256(cred.key, params.DataHash)
	if err != nil {
		return nil, err
	}
	return &pairingproto.SignResult{Signature: sig}, nil
}

// loadKey answers loadKey: a credential the phone holds exists, with its
// public key; one it does not hold is refused.
func (p *Phone) loadKey(req *pairingproto.Request, _ *exchangeSession) (any, error) {
	var params pairingproto.LoadKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "invalid params"}
	}
	cred, refusal := p.credential(params.CredentialID)
	if refusal != nil {
		return nil, refusal
	}
	if params.Algorithm != cred.algorithm {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeUnsupportedAlg, message: "algorithm does not match the credential"}
	}
	cose, err := encodeCOSEES256(&cred.key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &pairingproto.LoadKeyResult{Exists: true, PublicKeyCOSE: cose}, nil
}

// deleteKey answers deleteKey by forgetting the credential's key.
func (p *Phone) deleteKey(req *pairingproto.Request, _ *exchangeSession) (any, error) {
	var params pairingproto.DeleteKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "invalid params"}
	}
	cred, refusal := p.credential(params.CredentialID)
	if refusal != nil {
		return nil, refusal
	}
	id := hex.EncodeToString(params.CredentialID)
	p.mu.Lock()
	delete(p.credentials, id)
	p.mu.Unlock()
	if err := p.persistOr(func() { p.credentials[id] = cred }); err != nil {
		return nil, err
	}
	return &pairingproto.DeleteKeyResult{Deleted: true}, nil
}

// credential looks a credential up, or says why the phone refuses it.
func (p *Phone) credential(id []byte) (*credentialKey, *rpcRefusal) {
	if len(id) == 0 {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeInvalidParams, message: "empty credential ID"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cred, ok := p.credentials[hex.EncodeToString(id)]
	if !ok {
		return nil, &rpcRefusal{code: pairingproto.ErrorCodeKeyNotFound, message: "key not found"}
	}
	return cred, nil
}

// COSE_Key labels (RFC 9052 §7, RFC 9053 §7.1).
const (
	coseKeyKty   = 1
	coseKeyAlg   = 3
	coseKeyCrv   = -1
	coseKeyX     = -2
	coseKeyY     = -3
	coseKtyEC2   = 2
	coseCrvP256  = 1
	p256CoordLen = 32
)

// encodeCOSEES256 encodes an ES256 public key as a deterministic CBOR COSE_Key.
func encodeCOSEES256(pub *ecdsa.PublicKey) ([]byte, error) {
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	point := ecdhPub.Bytes() // 0x04 || X || Y
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, err
	}
	return mode.Marshal(map[int]any{
		coseKeyKty: coseKtyEC2,
		coseKeyAlg: pairingproto.COSEAlgES256,
		coseKeyCrv: coseCrvP256,
		coseKeyX:   point[1 : 1+p256CoordLen],
		coseKeyY:   point[1+p256CoordLen:],
	})
}

// cosePublicKey is the COSE_Key fields an ES256 verifier reads.
type cosePublicKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// ParseCOSEES256 decodes an ES256 COSE_Key, as a relying party reads the
// public key a credential was registered with.
func ParseCOSEES256(publicKeyCOSE []byte) (*ecdsa.PublicKey, error) {
	var k cosePublicKey
	if err := cbor.Unmarshal(publicKeyCOSE, &k); err != nil {
		return nil, fmt.Errorf("COSE key: %w", err)
	}
	if k.Kty != coseKtyEC2 || k.Alg != pairingproto.COSEAlgES256 || k.Crv != coseCrvP256 {
		return nil, fmt.Errorf("COSE key is not ES256: kty=%d alg=%d crv=%d", k.Kty, k.Alg, k.Crv)
	}
	if len(k.X) != p256CoordLen || len(k.Y) != p256CoordLen {
		return nil, errors.New("COSE key coordinates are not 32 bytes")
	}
	point := append(append([]byte{0x04}, k.X...), k.Y...)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

// VerifyCredentialSignature checks a credential signature as a relying party
// does for ES256: the COSE_Key the credential returned, SHA-256 over the data,
// ASN.1 DER.
func VerifyCredentialSignature(publicKeyCOSE, data, signature []byte) error {
	pub, err := ParseCOSEES256(publicKeyCOSE)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return errors.New("credential signature does not verify")
	}
	return nil
}

// ecdsaSignature is the ASN.1 DER layout of an ECDSA signature.
type ecdsaSignature struct {
	R, S *big.Int
}

// signES256 signs SHA-256(data), ASN.1 DER, with S normalised to the low half
// of the curve order as WebAuthn requires.
func signES256(key *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var sig ecdsaSignature
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	n := key.Curve.Params().N
	if sig.S.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		sig.S.Sub(n, sig.S)
		return asn1.Marshal(sig)
	}
	return der, nil
}
