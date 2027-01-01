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

package pairing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// recordingBarrier keeps what it was given to seal: the slice itself, to see
// that the caller wiped it, and a copy, to look for it elsewhere.
type recordingBarrier struct {
	xorTestBarrier
	given []byte
	plain []byte
}

func (b *recordingBarrier) Encrypt(plaintext []byte) ([]byte, error) {
	b.given = plaintext
	b.plain = bytes.Clone(plaintext)
	return b.xorTestBarrier.Encrypt(plaintext)
}

// brokenLinkKeyTPM is a TPM that cannot make a key, as one that was never
// provisioned.
type brokenLinkKeyTPM struct{ LinkKeyTPM }

var errBrokenLinkKeyTPM = errors.New("test: no storage root key")

func (brokenLinkKeyTPM) SSRKAttributes() (*xkms.KeyAttributes, error) {
	return nil, errBrokenLinkKeyTPM
}

func openTestLinkKey(t *testing.T, store *LinkKeyStore, record *LinkKeyRecord) *LinkKey {
	t.Helper()
	key, err := store.Open(record)
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	return key
}

func TestLinkKey_SealedUnderTheBarrier(t *testing.T) {
	barrier := &recordingBarrier{xorTestBarrier: xorTestBarrier{key: 0x5A}}
	store := &LinkKeyStore{Barrier: barrier}
	record, err := store.Create("")
	require.NoError(t, err)
	assert.Equal(t, LinkKeyHeldByBarrier, record.HeldBy)
	assert.Empty(t, record.TPMPrivateBlob)

	require.Len(t, barrier.plain, 32, "the private value of a P-256 key")
	assert.Equal(t, make([]byte, 32), barrier.given, "the private value is wiped after sealing")
	asYAML, err := yaml.Marshal(record)
	require.NoError(t, err)
	asJSON, err := json.Marshal(record)
	require.NoError(t, err)
	cert, err := base64.StdEncoding.DecodeString(record.Certificate)
	require.NoError(t, err)
	sealed, err := base64.StdEncoding.DecodeString(record.SealedKey)
	require.NoError(t, err)
	for _, stored := range [][]byte{asYAML, asJSON, cert, sealed} {
		assert.NotContains(t, string(stored), string(barrier.plain))
		assert.NotContains(t, string(stored), base64.StdEncoding.EncodeToString(barrier.plain))
		assert.NotContains(t, string(stored), hex.EncodeToString(barrier.plain))
	}

	var readBack LinkKeyRecord
	require.NoError(t, yaml.Unmarshal(asYAML, &readBack))
	key := openTestLinkKey(t, store, &readBack)
	assert.Equal(t, LinkKeyHeldByBarrier, key.HeldBy())
	assert.Equal(t, cert, key.Certificate().Raw)
	digest := sha256.Sum256([]byte("signing input"))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(key.Certificate().PublicKey.(*ecdsa.PublicKey), digest[:], signature))
}

func TestLinkKey_NoBarrierAsksForOne(t *testing.T) {
	record, err := (&LinkKeyStore{}).Create("")
	require.ErrorIs(t, err, ErrLinkKeyBarrierRequired)
	assert.Nil(t, record)

	record, err = (&LinkKeyStore{TPM: brokenLinkKeyTPM{}}).Create("")
	require.ErrorIs(t, err, ErrLinkKeyBarrierRequired)
	require.ErrorIs(t, err, errBrokenLinkKeyTPM, "the error says why the TPM does not hold the key")
	assert.Nil(t, record)

	sealed, err := (&LinkKeyStore{Barrier: xorTestBarrier{key: 1}}).Create("")
	require.NoError(t, err)
	_, err = (&LinkKeyStore{}).Open(sealed)
	require.ErrorIs(t, err, ErrLinkKeyBarrierRequired)
}

func TestLinkKey_EachPairingHasItsOwn(t *testing.T) {
	store := &LinkKeyStore{Barrier: xorTestBarrier{key: 0x5A}}
	var keys [2]*LinkKey
	for i := range keys {
		record, err := store.Create("")
		require.NoError(t, err)
		keys[i] = openTestLinkKey(t, store, record)

		spki, err := x509.MarshalPKIXPublicKey(keys[i].Public())
		require.NoError(t, err)
		sum := sha256.Sum256(spki)
		assert.Equal(t, hex.EncodeToString(sum[:]), keys[i].Pin())
	}
	assert.False(t, keys[0].Public().(*ecdsa.PublicKey).Equal(keys[1].Public()))
	assert.NotEqual(t, keys[0].Pin(), keys[1].Pin())
}

func TestLinkKey_TypeIsAParameter(t *testing.T) {
	store := &LinkKeyStore{Barrier: xorTestBarrier{key: 0x5A}}
	curveOf := func(pub crypto.PublicKey) elliptic.Curve {
		if k, ok := pub.(*ecdsa.PublicKey); ok {
			return k.Curve
		}
		return nil
	}
	for _, tc := range []struct {
		asked, made LinkKeyType
		curve       elliptic.Curve
	}{
		{"", LinkKeyECDSAP256, elliptic.P256()},
		{LinkKeyECDSAP256, LinkKeyECDSAP256, elliptic.P256()},
		{LinkKeyECDSAP384, LinkKeyECDSAP384, elliptic.P384()},
		{LinkKeyEd25519, LinkKeyEd25519, nil},
	} {
		t.Run("type "+string(tc.asked), func(t *testing.T) {
			record, err := store.Create(tc.asked)
			require.NoError(t, err)
			assert.Equal(t, tc.made, record.Type)
			key := openTestLinkKey(t, store, record)
			assert.Equal(t, tc.curve, curveOf(key.Public()))
			if tc.curve == nil {
				assert.IsType(t, ed25519.PublicKey{}, key.Public())
			}
			require.NoError(t, key.Certificate().CheckSignature(
				key.Certificate().SignatureAlgorithm, key.Certificate().RawTBSCertificate, key.Certificate().Signature))
		})
	}

	record, err := store.Create("rsa-1024")
	require.ErrorIs(t, err, ErrLinkKeyTypeUnsupported)
	assert.Nil(t, record)
	_, err = store.Open(&LinkKeyRecord{Type: "rsa-1024"})
	require.ErrorIs(t, err, ErrLinkKeyTypeUnsupported)
}

func TestLinkKey_FIPSRefusesATypeThatIsNotApproved(t *testing.T) {
	notApproved := linkKeySpec{keyType: "not-approved"}
	require.NoError(t, notApproved.permit(false))
	err := notApproved.permit(true)
	require.ErrorIs(t, err, ErrLinkKeyTypeNotApproved)
	var typeErr *LinkKeyTypeError
	require.ErrorAs(t, err, &typeErr)
	assert.Equal(t, LinkKeyType("not-approved"), typeErr.Type)

	def, err := linkKeySpecOf("")
	require.NoError(t, err)
	require.NoError(t, def.permit(true), "the default is approved")
}

func TestLinkKey_TPMThatCannotMakeItLeavesItToTheBarrier(t *testing.T) {
	var log bytes.Buffer
	store := &LinkKeyStore{
		TPM:     brokenLinkKeyTPM{},
		Barrier: xorTestBarrier{key: 0x5A},
		Logger:  slog.New(slog.NewTextHandler(&log, nil)),
	}
	record, err := store.Create("")
	require.NoError(t, err)
	assert.Equal(t, LinkKeyHeldByBarrier, record.HeldBy)
	assert.Contains(t, log.String(), errBrokenLinkKeyTPM.Error())
}

func TestLinkKey_FailedSealLeavesNoKey(t *testing.T) {
	barrier := &recordingBarrier{xorTestBarrier: xorTestBarrier{sealedFail: true}}
	record, err := (&LinkKeyStore{Barrier: barrier}).Create("")
	require.ErrorIs(t, err, ErrLinkKeySealFailed)
	require.ErrorIs(t, err, errBarrierSealedForTest)
	assert.Nil(t, record)
	assert.Equal(t, make([]byte, 32), barrier.given, "the private value is wiped when sealing fails")
	assert.NotContains(t, err.Error(), hex.EncodeToString(barrier.plain))
}

func TestLinkKey_DestroyWipesAndStopsSigning(t *testing.T) {
	store := &LinkKeyStore{Barrier: xorTestBarrier{key: 0x5A}}
	for _, keyType := range []LinkKeyType{LinkKeyECDSAP256, LinkKeyEd25519} {
		t.Run(string(keyType), func(t *testing.T) {
			record, err := store.Create(keyType)
			require.NoError(t, err)
			key, err := store.Open(record)
			require.NoError(t, err)
			inMemory := key.signer

			key.Destroy()
			key.Destroy()
			switch k := inMemory.(type) {
			case *ecdsa.PrivateKey:
				for _, word := range (*ecdsaPrivateValue)(k).D.Bits() {
					assert.Zero(t, word)
				}
			case ed25519.PrivateKey:
				assert.Equal(t, make([]byte, ed25519.PrivateKeySize), []byte(k))
			default:
				t.Fatalf("unexpected signer %T", inMemory)
			}
			_, err = key.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
			require.ErrorIs(t, err, ErrLinkKeyDestroyed)
		})
	}
}

func TestLinkKey_OpenRefusesABadRecord(t *testing.T) {
	store := &LinkKeyStore{Barrier: xorTestBarrier{key: 0x5A}}
	good, err := store.Create("")
	require.NoError(t, err)
	other, err := store.Create("")
	require.NoError(t, err)

	_, err = store.Open(nil)
	require.ErrorIs(t, err, ErrLinkKeyRecordInvalid)

	for name, tc := range map[string]struct {
		change func(*LinkKeyRecord)
		want   error
	}{
		"certificate of another key":   {func(r *LinkKeyRecord) { r.Certificate = other.Certificate }, ErrLinkKeyRecordInvalid},
		"certificate not base64":       {func(r *LinkKeyRecord) { r.Certificate = "%" }, ErrLinkKeyRecordInvalid},
		"certificate not DER":          {func(r *LinkKeyRecord) { r.Certificate = "AAAA" }, ErrLinkKeyRecordInvalid},
		"sealed key not base64":        {func(r *LinkKeyRecord) { r.SealedKey = "%" }, ErrLinkKeyRecordInvalid},
		"sealed key of another length": {func(r *LinkKeyRecord) { r.SealedKey = "AAAA" }, ErrLinkKeyRecordInvalid},
		"key of another type":          {func(r *LinkKeyRecord) { r.Type = LinkKeyEd25519 }, ErrLinkKeyRecordInvalid},
		"unknown holder":               {func(r *LinkKeyRecord) { r.HeldBy = "" }, ErrLinkKeyRecordInvalid},
		"held by a TPM that is absent": {func(r *LinkKeyRecord) { r.HeldBy = LinkKeyHeldByTPM }, ErrLinkKeyTPMRequired},
	} {
		t.Run(name, func(t *testing.T) {
			record := *good
			tc.change(&record)
			key, err := store.Open(&record)
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, key)
		})
	}

	_, err = (&LinkKeyStore{Barrier: xorTestBarrier{sealedFail: true}}).Open(good)
	require.ErrorIs(t, err, ErrLinkKeyUnsealFailed)
}
