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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseKeyKind(t *testing.T) {
	for spelling, want := range map[string]KeyKind{
		"":         KeyKindSoftware,
		"software": KeyKindSoftware,
		"tpm":      KeyKindTPM,
		"phone":    KeyKindPhone,
	} {
		got, err := ParseKeyKind(spelling)
		require.NoError(t, err, "%q", spelling)
		assert.Equal(t, want, got, "%q", spelling)
	}

	for _, spelling := range []string{
		"TPM", "Software", "Phone", " tpm", "tpm ", "tpm\n", " ", "tpm2", "hardware", "software,tpm", "none",
	} {
		got, err := ParseKeyKind(spelling)
		require.ErrorIs(t, err, ErrUnknownDPoPKeyKind, "%q", spelling)
		assert.Empty(t, got, "%q", spelling)
	}
}

func TestKeyUnavailableError(t *testing.T) {
	cause := errors.New("no device")
	var err error = &KeyUnavailableError{Kind: KeyKindTPM, Cause: cause}
	assert.ErrorIs(t, err, ErrDPoPKeyUnavailable)
	assert.ErrorIs(t, err, cause)
	assert.NotErrorIs(t, err, ErrMissingDPoPKey)
	assert.EqualError(t, err, "aws: DPoP key is unavailable (tpm): no device")

	err = &KeyUnavailableError{Kind: KeyKindPhone}
	assert.ErrorIs(t, err, ErrDPoPKeyUnavailable)
	assert.EqualError(t, err, "aws: DPoP key is unavailable (phone)")
}

// TestThumbprint_RFC9449Example uses the key of the RFC 9449 example proofs
// and the jkt that section 6.1 gives for it.
func TestThumbprint_RFC9449Example(t *testing.T) {
	x, err := base64.RawURLEncoding.DecodeString("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs")
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")
	require.NoError(t, err)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	require.NoError(t, err)

	thumbprint, err := Thumbprint(key)
	require.NoError(t, err)
	assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", thumbprint)
}

func TestThumbprint_RefusesAnInvalidKey(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	for name, key := range map[string]*ecdsa.PublicKey{
		"nil":              nil,
		"no curve":         {},
		"P-384":            &p384.PublicKey,
		"without a point":  {Curve: elliptic.P256()},
		"only X":           {Curve: elliptic.P256(), X: big.NewInt(1)},
		"only Y":           {Curve: elliptic.P256(), Y: big.NewInt(1)},
		"not on the curve": {Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, // a validating constructor would refuse to build it
	} {
		t.Run(name, func(t *testing.T) {
			thumbprint, err := Thumbprint(key)
			require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
			assert.Empty(t, thumbprint)
		})
	}
}

// TestClient_NilSoftwareKeyIsMissing proves that a nil *oidc.DPoPKey is a
// missing key by every way it can reach a client.
func TestClient_NilSoftwareKeyIsMissing(t *testing.T) {
	var none *oidc.DPoPKey
	config := &ClientConfig{Region: "us-east-1", TokenEndpointOverride: "http://127.0.0.1:0/token"}

	made, err := NewClient(config, none)
	require.NoError(t, err)
	madeWithProofKey, err := NewClientWithProofKey(config, none)
	require.NoError(t, err)
	key, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	unset, err := NewClient(config, key)
	require.NoError(t, err)
	unset.SetDPoPKey(none)

	for name, client := range map[string]*Client{
		"NewClient": made, "NewClientWithProofKey": madeWithProofKey, "SetDPoPKey": unset,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := client.Refresh(t.Context(), "refresh")
			require.ErrorIs(t, err, ErrMissingDPoPKey)
			assert.Nil(t, client.GetDPoPKey())
		})
	}
}

// TestClient_NilKeyOfAnotherSignerTypeIsMissing proves that a nil pointer of
// any signer type is a missing key, and not a key that fails when it signs.
func TestClient_NilKeyOfAnotherSignerTypeIsMissing(t *testing.T) {
	var none *pointerKey
	config := &ClientConfig{Region: "us-east-1", TokenEndpointOverride: "http://127.0.0.1:0/token"}

	client, err := NewClientWithProofKey(config, none)
	require.NoError(t, err)
	require.NotPanics(t, func() {
		_, err = client.Refresh(t.Context(), "refresh")
	})
	require.ErrorIs(t, err, ErrMissingDPoPKey)
}

// TestCheckProofKey_RefusesAProofWithoutAUsableKey proves that a proof whose
// key cannot be read, or can be read in two ways, never passes for a proof of
// any key, with and without an expected one.
func TestCheckProofKey_RefusesAProofWithoutAUsableKey(t *testing.T) {
	key, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	thumbprint, err := Thumbprint(&key.PrivateKey.PublicKey)
	require.NoError(t, err)
	proof, err := key.GenerateProof(&oidc.DPoPProofOptions{HTTPMethod: "POST", HTTPUri: "https://example.com/token"})
	require.NoError(t, err)

	jwk := key.PublicJWK()
	point, err := key.PrivateKey.PublicKey.Bytes()
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	header := func(kty, crv, x, y string) string {
		return fmt.Sprintf(`{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":%q,"crv":%q,"x":%q,"y":%q}}`, kty, crv, x, y)
	}
	// with adds members to the front of a header and of its good key.
	with := func(inHeader, inKey string) string {
		return fmt.Sprintf(`{%s"typ":"dpop+jwt","alg":"ES256","jwk":{%s"kty":"EC","crv":"P-256","x":%q,"y":%q}}`,
			inHeader, inKey, jwk.X, jwk.Y)
	}
	// broken puts a line break, as a JSON escape, into a coordinate.
	broken := func(coordinate, lineBreak string) string {
		return strings.Replace(with("", ""), coordinate, coordinate[:8]+lineBreak+coordinate[8:], 1)
	}
	proofWith := func(header string) string { return encode([]byte(header)) + ".e30.c2ln" }

	for name, good := range map[string]string{
		"a real proof":                 proof,
		"only the key":                 proofWith(header("EC", "P-256", jwk.X, jwk.Y)),
		"names written with an escape": proofWith(strings.Replace(with("", ""), `"kty"`, `"\u006bty"`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, checkProofKey(good, thumbprint))
			require.NoError(t, checkProofKey(good, ""))
		})
	}

	for name, bad := range map[string]string{
		"empty":                       proofWith(""),
		"not JSON":                    proofWith("header"),
		"not an object":               proofWith("null"),
		"text after the object":       proofWith(with("", "") + "{}"),
		"no key":                      proofWith(`{"typ":"dpop+jwt","alg":"ES256"}`),
		"key is not an object":        proofWith(`{"typ":"dpop+jwt","alg":"ES256","jwk":"key"}`),
		"another key type":            proofWith(header("OKP", "P-256", jwk.X, jwk.Y)),
		"another curve":               proofWith(header("EC", "P-384", jwk.X, jwk.Y)),
		"X is not base64":             proofWith(header("EC", "P-256", "*", jwk.Y)),
		"Y is not base64":             proofWith(header("EC", "P-256", jwk.X, "*")),
		"X is not a string":           proofWith(strings.Replace(with("", ""), `"`+jwk.X+`"`, "1", 1)),
		"not on the curve":            proofWith(header("EC", "P-256", jwk.X, jwk.X)),
		"X of 31 and Y of 33 bytes":   proofWith(header("EC", "P-256", encode(point[1:32]), encode(point[32:]))),
		"X of 33 and Y of 31 bytes":   proofWith(header("EC", "P-256", encode(point[1:34]), encode(point[34:]))),
		"key twice":                   proofWith(with(`"jwk":{},`, "")),
		"unknown header name twice":   proofWith(with(`"a":1,"a":2,`, "")),
		"X twice":                     proofWith(with("", `"x":"AA",`)),
		"X twice, once in an escape":  proofWith(with("", `"\u0078":"AA",`)),
		"key in capitals too":         proofWith(with(`"JWK":{},`, "")),
		"key only in capitals":        proofWith(strings.Replace(with("", ""), `"jwk"`, `"JWK"`, 1)),
		"X in capitals too":           proofWith(with("", `"X":"AA",`)),
		"X only in capitals":          proofWith(strings.Replace(with("", ""), `"x"`, `"X"`, 1)),
		"key type with a Kelvin sign": proofWith(with("", "\"\u212aty\":\"EC\",")),
		"header is not base64":        "*." + proof,
		"line break in the header":    proof[:8] + "\n" + proof[8:],
		"CR in X":                     proofWith(broken(jwk.X, `\r`)),
		"LF in X":                     proofWith(broken(jwk.X, `\n`)),
		"CR in Y":                     proofWith(broken(jwk.Y, `\r`)),
		"LF in Y":                     proofWith(broken(jwk.Y, `\n`)),
		"unknown header name":         proofWith(with(`"kid":"1",`, "")),
		"unknown key name":            proofWith(with("", `"use":"sig",`)),
		"kid and KID in the header":   proofWith(with(`"kid":"1","KID":"2",`, "")),
		"kid and KID in the key":      proofWith(with("", `"kid":"1","KID":"2",`)),
		"another type":                proofWith(strings.Replace(with("", ""), "dpop+jwt", "JWT", 1)),
		"type is an object":           proofWith(strings.Replace(with("", ""), `"dpop+jwt"`, `{"d":"AA"}`, 1)),
		"another algorithm":           proofWith(strings.Replace(with("", ""), "ES256", "ES384", 1)),
		"algorithm is an array":       proofWith(strings.Replace(with("", ""), `"ES256"`, `[{"d":"AA"}]`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, checkProofKey(bad, thumbprint), ErrInvalidDPoPPublicKey)
			require.ErrorIs(t, checkProofKey(bad, ""), ErrInvalidDPoPPublicKey)
		})
	}
}

// mapKey, sliceKey and chanKey are signers of the other kinds that can be nil.
type (
	mapKey   map[string]ProofKey
	sliceKey []ProofKey
	chanKey  chan ProofKey
)

func (mapKey) GenerateProof(*oidc.DPoPProofOptions) (string, error)   { return "", nil }
func (sliceKey) GenerateProof(*oidc.DPoPProofOptions) (string, error) { return "", nil }
func (chanKey) GenerateProof(*oidc.DPoPProofOptions) (string, error)  { return "", nil }

func TestPresentKey(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	for name, key := range map[string]ProofKey{
		"software key":         software,
		"pointer signer":       &pointerKey{key: software},
		"signer not a pointer": opaqueKey{software},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, key, presentKey(key))
		})
	}
	t.Run("function signer", func(t *testing.T) {
		// Functions do not compare equal.
		assert.True(t, presentKey(funcKey(software.GenerateProof)) != nil)
	})

	for name, key := range map[string]ProofKey{
		"untyped nil":             nil,
		"nil software key":        (*oidc.DPoPKey)(nil),
		"nil of a pointer signer": (*pointerKey)(nil),
		"nil function":            funcKey(nil),
		"nil map":                 mapKey(nil),
		"nil slice":               sliceKey(nil),
		"nil channel":             chanKey(nil),
	} {
		t.Run(name, func(t *testing.T) {
			// Compared with ==: assert.Nil also accepts a typed nil.
			assert.True(t, presentKey(key) == nil)
		})
	}
}
