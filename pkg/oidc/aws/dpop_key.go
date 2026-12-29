// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package aws

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// KeyKind says what holds the private half of a DPoP key.
type KeyKind string

const (
	// KeyKindSoftware is a key in this process's memory, stored with the
	// session. It is the default.
	KeyKindSoftware KeyKind = "software"

	// KeyKindTPM is a key held by the machine's TPM.
	KeyKindTPM KeyKind = "tpm"

	// KeyKindPhone is a key held by a paired phone.
	KeyKindPhone KeyKind = "phone"
)

// ParseKeyKind returns the kind s spells. An empty s is KeyKindSoftware; any
// other spelling than the three kinds, also one that differs only in case or
// surrounding space, is ErrUnknownDPoPKeyKind.
func ParseKeyKind(s string) (KeyKind, error) {
	switch kind := KeyKind(s); kind {
	case "":
		return KeyKindSoftware, nil
	case KeyKindSoftware, KeyKindTPM, KeyKindPhone:
		return kind, nil
	default:
		return "", &DetailError{Err: ErrUnknownDPoPKeyKind, Detail: ": " + strconv.Quote(s)}
	}
}

// ProofKey signs the DPoP proofs of a Client. *oidc.DPoPKey is one.
type ProofKey interface {
	// GenerateProof returns a DPoP proof JWT for the described request.
	GenerateProof(opts *oidc.DPoPProofOptions) (string, error)
}

// HeldKey is a key a KeyHolder gives out.
type HeldKey struct {
	// Key signs with the private key, wherever that is held.
	Key ProofKey

	// PublicKey is the public half of the key that Key signs with.
	PublicKey *ecdsa.PublicKey
}

// KeyHolder makes DPoP keys and finds them again. A holder that cannot reach
// its hardware returns a *KeyUnavailableError and never a key of another kind.
type KeyHolder interface {
	// Kind says what holds the keys. Login refuses a hardware kind from any
	// holder that this package did not make.
	Kind() KeyKind

	// LoginKey returns the key for a new login, and the reference RefreshKey
	// finds it by. The reference is opaque to the caller, which may store it
	// in clear: it holds no private key material. Only a holder of
	// KeyKindSoftware may return an empty reference or a *oidc.DPoPKey.
	LoginKey(ctx context.Context) (key *HeldKey, ref string, err error)

	// RefreshKey returns the key LoginKey returned with ref, possibly in
	// another process.
	RefreshKey(ctx context.Context, ref string) (*HeldKey, error)
}

// hardwareKeys are the two methods of a KeyHolder that reach a device.
type hardwareKeys interface {
	LoginKey(ctx context.Context) (*HeldKey, string, error)
	RefreshKey(ctx context.Context, ref string) (*HeldKey, error)
}

// hardwareHolder is the only KeyHolder whose hardware kind a login accepts.
// Only the code of this package that opens the device makes one, and that code
// sets the kind: neither the device nor its keys are asked what they are.
type hardwareHolder struct {
	hardwareKeys
	kind KeyKind
}

// newHardwareHolder returns the holder of the keys in a device of the given
// kind. The caller answers for keys being in such a device.
func newHardwareHolder(kind KeyKind, keys hardwareKeys) *hardwareHolder {
	return &hardwareHolder{hardwareKeys: keys, kind: kind}
}

// Kind returns the kind the holder was made with.
func (h *hardwareHolder) Kind() KeyKind { return h.kind }

// holderKind returns the established kind of holder. A hardware kind is
// established by a hardwareHolder; from any other holder it is only a claim,
// and refused. The software kind needs no such proof, because a login then
// accepts only a key that is in this process's memory.
func holderKind(holder KeyHolder) (KeyKind, error) {
	kind, err := ParseKeyKind(string(holder.Kind()))
	if err != nil {
		return "", err
	}
	if _, established := holder.(*hardwareHolder); kind != KeyKindSoftware && !established {
		return "", &DetailError{
			Err:    ErrUnknownDPoPKeyKind,
			Detail: ": the key holder only claims to be of kind " + strconv.Quote(string(kind)),
		}
	}
	return kind, nil
}

// curvePoint has the fields of an ecdsa.PublicKey, whose own coordinates are
// deprecated. It serves only to see whether they are set.
type curvePoint struct {
	elliptic.Curve
	X, Y *big.Int
}

// privateScalar has the fields of an ecdsa.PrivateKey, whose own scalar is
// deprecated. It serves only to see whether that is set.
type privateScalar struct {
	ecdsa.PublicKey
	D *big.Int
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of a P-256 public key,
// base64url-encoded without padding. Any other key is ErrInvalidDPoPPublicKey.
func Thumbprint(key *ecdsa.PublicKey) (string, error) {
	if key == nil {
		return "", ErrInvalidDPoPPublicKey
	}
	if key.Curve != elliptic.P256() {
		return "", ErrInvalidDPoPPublicKey
	}
	// Bytes panics on a key that lacks a coordinate.
	if point := curvePoint(*key); point.X == nil || point.Y == nil {
		return "", ErrInvalidDPoPPublicKey
	}
	// Bytes also refuses a point that is not on the curve.
	point, err := key.Bytes()
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrInvalidDPoPPublicKey, Cause: err}
	}

	// The point is 0x04, x, y with full-length coordinates. RFC 7638 fixes
	// the members of the hashed JWK, their order and the absence of spaces.
	coordinates := point[1:]
	half := len(coordinates) / 2
	enc := base64.RawURLEncoding
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + enc.EncodeToString(coordinates[:half]) +
		`","y":"` + enc.EncodeToString(coordinates[half:]) + `"}`))
	return enc.EncodeToString(sum[:]), nil
}

// isNil reports whether v holds a nil value of a kind that can be nil.
func isNil(v any) bool {
	switch value := reflect.ValueOf(v); value.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		return value.IsNil()
	default:
		return false
	}
}

// presentKey returns key, or an untyped nil when key holds a nil value of any
// type, so that a missing key compares equal to nil.
func presentKey(key ProofKey) ProofKey {
	if isNil(key) {
		return nil
	}
	return key
}

// signProof returns a proof key signs, or the error of ctx when that has ended
// before or while key signs. It calls key directly: a key that waits for a
// device holds up the caller until the device answers or gives up.
func signProof(ctx context.Context, key ProofKey, opts *oidc.DPoPProofOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	proof, err := key.GenerateProof(opts)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	return proof, err
}

// proofMembers and jwkMembers are the names of all members that a proof header
// and its P-256 key hold. No other member is accepted, so nothing in a header
// needs to be searched for private key material.
var (
	proofMembers = []string{"typ", "alg", "jwk"}
	jwkMembers   = []string{"kty", "crv", "x", "y"}
)

// invalidProofKey is the error for a proof whose public key cannot be used.
// The detail is fixed text: a name or a value of the proof may be private.
func invalidProofKey(detail string) error {
	return &DetailError{Err: ErrInvalidDPoPPublicKey, Detail: ": " + detail}
}

// exactObject decodes one JSON object whose member names are all in known. It
// refuses any other name, also one that differs only in its case, and a name
// that occurs twice.
func exactObject(data []byte, known []string) (map[string]jsontext.Value, error) {
	if jsontext.Value(data).Kind() != jsontext.KindBeginObject {
		return nil, invalidProofKey("the proof header or its jwk is not a JSON object")
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(data, &members); err != nil {
		// The decoder's error quotes member names, and callers log errors.
		return nil, invalidProofKey("the proof header or its jwk does not decode, or repeats a member")
	}
	for name := range members {
		if !slices.Contains(known, name) {
			return nil, invalidProofKey("the proof header or its jwk holds a member it does not need")
		}
	}
	return members, nil
}

// stringMember returns the value of a member that is a JSON string, or an
// empty string for any other value.
func stringMember(members map[string]jsontext.Value, name string) string {
	var value string
	if err := json.Unmarshal(members[name], &value); err != nil {
		return ""
	}
	return value
}

// decodeBase64URL decodes s when it is the one unpadded base64url spelling of
// its bytes. The decoder itself skips line breaks, which other readers do not.
func decodeBase64URL(s string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(s)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == s
}

// coordinate returns the 32 bytes of a P-256 coordinate of a JWK.
func coordinate(jwk map[string]jsontext.Value, name string) ([]byte, error) {
	decoded, ok := decodeBase64URL(stringMember(jwk, name))
	if !ok || len(decoded) != 32 {
		return nil, invalidProofKey("the jwk member " + name + " is not 32 bytes in base64url")
	}
	return decoded, nil
}

// proofThumbprint returns the thumbprint of the public key in the header of
// proof, which is the key a server binds a refresh token to. A header that
// holds anything but the type and algorithm of a DPoP proof and one public
// P-256 key is ErrInvalidDPoPPublicKey.
func proofThumbprint(proof string) (string, error) {
	encoded, _, _ := strings.Cut(proof, ".")
	decoded, ok := decodeBase64URL(encoded)
	if !ok {
		return "", invalidProofKey("the proof header is not base64url")
	}
	header, err := exactObject(decoded, proofMembers)
	if err != nil {
		return "", err
	}
	if stringMember(header, "typ") != "dpop+jwt" || stringMember(header, "alg") != "ES256" {
		return "", invalidProofKey("the header is not the one of an ES256 DPoP proof")
	}
	jwk, err := exactObject(header["jwk"], jwkMembers)
	if err != nil {
		return "", err
	}
	if stringMember(jwk, "kty") != "EC" || stringMember(jwk, "crv") != "P-256" {
		return "", invalidProofKey("the jwk is not a P-256 key")
	}
	x, err := coordinate(jwk, "x")
	if err != nil {
		return "", err
	}
	y, err := coordinate(jwk, "y")
	if err != nil {
		return "", err
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrInvalidDPoPPublicKey, Cause: err}
	}
	return Thumbprint(public)
}

// checkProofKey returns an error unless proof names a public key and nothing
// private. With a thumbprint, the key must also be the one that has it; any
// other key is ErrDPoPKeyMismatch.
func checkProofKey(proof, thumbprint string) error {
	named, err := proofThumbprint(proof)
	if err != nil {
		return err
	}
	if thumbprint != "" && named != thumbprint {
		return ErrDPoPKeyMismatch
	}
	return nil
}

// loginKey is the key of one login, in the form LoginResult reports it.
type loginKey struct {
	key        ProofKey
	software   *oidc.DPoPKey // set for KeyKindSoftware only
	kind       KeyKind
	ref        string
	thumbprint string
}

// checkSoftwareKey returns an error unless key can sign proofs that verify
// with public, whose thumbprint is given.
func checkSoftwareKey(key *oidc.DPoPKey, public *ecdsa.PublicKey, thumbprint string) error {
	if key.PrivateKey == nil || (*privateScalar)(key.PrivateKey).D == nil {
		return ErrMissingDPoPKey
	}
	// A proof names the public key stored with the private key.
	own, err := Thumbprint(&key.PrivateKey.PublicKey)
	if err != nil {
		return err
	}
	if own != thumbprint {
		return ErrDPoPKeyMismatch
	}
	// That public key may still belong to another private key.
	digest := sha256.Sum256(nil)
	signature, err := ecdsa.SignASN1(rand.Reader, key.PrivateKey, digest[:])
	if err != nil || !ecdsa.VerifyASN1(public, digest[:], signature) {
		return ErrDPoPKeyMismatch
	}
	return nil
}

// newLoginKey returns the key holder gives for a new login, or a new software
// key when holder is nil. A holder's failure is returned as it is: no software
// key takes the place of a key that a holder could not give.
func newLoginKey(ctx context.Context, holder KeyHolder) (*loginKey, error) {
	if holder == nil {
		key, err := oidc.GenerateDPoPKey()
		if err != nil {
			return nil, err
		}
		thumbprint, err := Thumbprint(&key.PrivateKey.PublicKey)
		if err != nil {
			return nil, err
		}
		return &loginKey{key: key, software: key, kind: KeyKindSoftware, thumbprint: thumbprint}, nil
	}
	// A holder that is set but nil is a fault of the caller, who did not ask
	// for a software key.
	if isNil(holder) {
		return nil, &DetailError{Err: ErrMissingDPoPKey, Detail: ": the key holder is nil"}
	}

	kind, err := holderKind(holder)
	if err != nil {
		return nil, err
	}
	held, ref, err := holder.LoginKey(ctx)
	if err != nil {
		return nil, err
	}
	if held == nil || presentKey(held.Key) == nil {
		return nil, ErrMissingDPoPKey
	}
	thumbprint, err := Thumbprint(held.PublicKey)
	if err != nil {
		return nil, err
	}
	software, isSoftware := held.Key.(*oidc.DPoPKey)
	if kind == KeyKindSoftware {
		// Callers store a software key from LoginResult.DPoPKey, so a holder
		// of that kind must give one.
		if !isSoftware {
			return nil, ErrMissingDPoPKey
		}
		if err := checkSoftwareKey(software, held.PublicKey, thumbprint); err != nil {
			return nil, err
		}
		return &loginKey{key: held.Key, software: software, kind: kind, ref: ref, thumbprint: thumbprint}, nil
	}
	if isSoftware {
		return nil, &DetailError{Err: ErrMissingDPoPKey, Detail: ": the " + string(kind) + " key holder gave a software key"}
	}
	// Only the reference finds a key in hardware again for a refresh.
	if ref == "" {
		return nil, &DetailError{
			Err:    ErrMissingDPoPKey,
			Detail: ": the " + string(kind) + " key holder gave no reference to its key",
		}
	}
	return &loginKey{key: held.Key, kind: kind, ref: ref, thumbprint: thumbprint}, nil
}
