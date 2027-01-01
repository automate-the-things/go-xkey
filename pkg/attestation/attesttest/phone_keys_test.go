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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// unwritableDir is a state directory the phone cannot save to: a regular
// file stands where the directory should be.
func unwritableDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	return path
}

// requireRefusal checks a handler refused the request with the given
// JSON-RPC error code, which is what the desktop reads.
func requireRefusal(t *testing.T, err error, code int) {
	t.Helper()
	var refusal *rpcRefusal
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, code, refusal.code)
}

func TestPhoneHandlers_RefuseParamsThatDoNotDecode(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	p := NewPhone(t, nil)
	bad := &pairingproto.Request{Method: "any", Params: "not an object"}
	handlers := map[string]func(*pairingproto.Request, *exchangeSession) (any, error){
		"generateKey": p.generateKey,
		"sign":        p.sign,
		"loadKey":     p.loadKey,
		"deleteKey":   p.deleteKey,
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			res, err := h(bad, nil)
			require.Nil(t, res)
			requireRefusal(t, err, pairingproto.ErrorCodeInvalidParams)
		})
	}
	_, err := p.confirmPairing(bad, &exchangeSession{})
	require.Error(t, err)
	require.Nil(t, p.PairedDesktop(), "a confirm that does not decode pairs nothing")
}

func TestPhoneGenerateKey_RefusesAnEmptyCredentialID(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	p := NewPhone(t, nil)
	_, err := p.generateKey(pairingproto.NewRequest(pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{Algorithm: pairingproto.COSEAlgES256}), nil)
	requireRefusal(t, err, pairingproto.ErrorCodeInvalidParams)
	require.Zero(t, p.CredentialCount())
}

func TestPhone_ReportsAStateItCannotSave(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
	p := NewPhone(t, dak)
	credID := []byte("cred")
	_, err := p.generateKey(pairingproto.NewRequest(pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{CredentialID: credID, Algorithm: pairingproto.COSEAlgES256}), nil)
	require.NoError(t, err)

	p.dir = unwritableDir(t)

	// A failed save is an error, not a refusal: the session ends rather than
	// the desktop believing the phone kept what it could not.
	var refusal *rpcRefusal
	_, err = p.generateKey(pairingproto.NewRequest(pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{CredentialID: []byte("other"), Algorithm: pairingproto.COSEAlgES256}), nil)
	require.Error(t, err)
	require.NotErrorAs(t, err, &refusal)

	_, err = p.deleteKey(pairingproto.NewRequest(pairingproto.MethodDeleteKey,
		&pairingproto.DeleteKeyParams{CredentialID: credID}), nil)
	require.Error(t, err)
	require.NotErrorAs(t, err, &refusal)

	res, err := p.confirmPairing(pairingproto.NewRequest(pairingproto.MethodPairingConfirm,
		&pairingproto.PairingConfirmParams{PublicKeyHex: "ab"}), &exchangeSession{initiatorPub: []byte("desktop")})
	require.Error(t, err)
	require.Nil(t, res, "the phone does not confirm a pairing it could not save")
}

func TestPhoneKeys_PersistFailureKeepsState(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	dak := NewDAK(t, nil, GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, AttestedBootState())
	p := NewPhone(t, dak)
	kept, other := []byte("kept"), []byte("other")
	_, err := p.generateKey(pairingproto.NewRequest(pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{CredentialID: kept, Algorithm: pairingproto.COSEAlgES256}), nil)
	require.NoError(t, err)
	before, refusal := p.credential(kept)
	require.Nil(t, refusal)
	require.NoError(t, p.recordPairing([]byte("desktop"), []byte("fingerprint")))

	p.dir = unwritableDir(t)

	_, err = p.generateKey(pairingproto.NewRequest(pairingproto.MethodGenerateKey,
		&pairingproto.GenerateKeyParams{CredentialID: other, Algorithm: pairingproto.COSEAlgES256}), nil)
	require.Error(t, err)
	_, refusal = p.credential(other)
	require.NotNil(t, refusal, "a credential that was not saved must not exist")

	_, err = p.deleteKey(pairingproto.NewRequest(pairingproto.MethodDeleteKey,
		&pairingproto.DeleteKeyParams{CredentialID: kept}), nil)
	require.Error(t, err)
	after, refusal := p.credential(kept)
	require.Nil(t, refusal, "a credential whose deletion was not saved must still exist")
	require.Same(t, before, after)
	require.Equal(t, 1, p.CredentialCount())

	require.Error(t, p.recordPairing([]byte("intruder"), []byte("changed")))
	require.Equal(t, []byte("desktop"), p.PairedDesktop())
	known, fingerprint := p.recogniseStored([]byte("desktop"))
	require.True(t, known)
	require.Equal(t, []byte("fingerprint"), fingerprint)
}

func TestRPCRefusal_NamesItsCodeAndMessage(t *testing.T) {
	err := &rpcRefusal{code: pairingproto.ErrorCodeKeyNotFound, message: "key not found"}
	require.Contains(t, err.Error(), "key not found")
	require.Contains(t, err.Error(), "refused (")
}

func TestParseCOSEES256_RefusesWhatIsNotAnES256Key(t *testing.T) {
	coord := make([]byte, p256CoordLen)
	enc := func(m map[int]any) []byte {
		raw, err := cbor.Marshal(m)
		require.NoError(t, err)
		return raw
	}
	cases := map[string]struct {
		key  []byte
		want string
	}{
		"not CBOR": {[]byte{0xff}, "COSE key:"},
		"OKP key": {enc(map[int]any{coseKeyKty: 1, coseKeyAlg: -8, coseKeyCrv: 6, coseKeyX: coord}),
			"not ES256"},
		"short X": {enc(map[int]any{coseKeyKty: coseKtyEC2, coseKeyAlg: pairingproto.COSEAlgES256,
			coseKeyCrv: coseCrvP256, coseKeyX: coord[:31], coseKeyY: coord}), "not 32 bytes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCOSEES256(tc.key)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, VerifyCredentialSignature(tc.key, []byte("data"), []byte("sig")), tc.want)
		})
	}
}

func TestSignES256_GivesALowSSignatureThatVerifies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cose, err := encodeCOSEES256(&key.PublicKey)
	require.NoError(t, err)
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)

	// Half of all raw ECDSA signatures have a high S, so 64 of them reach
	// the normalisation all but certainly.
	data := []byte("client data")
	for i := 0; i < 64; i++ {
		sig, err := signES256(key, data)
		require.NoError(t, err)
		var parsed ecdsaSignature
		_, err = asn1.Unmarshal(sig, &parsed)
		require.NoError(t, err)
		require.LessOrEqual(t, parsed.S.Cmp(half), 0, "S must be in the low half, as WebAuthn requires")
		require.NoError(t, VerifyCredentialSignature(cose, data, sig))
	}
}
