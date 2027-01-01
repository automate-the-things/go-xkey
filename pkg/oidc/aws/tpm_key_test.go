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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

var errTestTPM = errors.New("the TPM does not answer")

// testTPMKeys keeps named keys in memory in place of a TPM.
type testTPMKeys struct {
	curve   elliptic.Curve
	keys    map[string]*testTPMSigner
	opened  []string
	failure error
}

// testTPMSigner signs a whole message, as a TPM key does.
type testTPMSigner struct {
	key     *ecdsa.PrivateKey
	failure error
}

func (s *testTPMSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s *testTPMSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("a proof is signed as a message")
}

func (s *testTPMSigner) SignMessage(random io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	if s.failure != nil {
		return nil, s.failure
	}
	digest := sha256.Sum256(msg)
	return ecdsa.SignASN1(random, s.key, digest[:])
}

func newTestTPMKeys() *testTPMKeys {
	return &testTPMKeys{curve: elliptic.P256(), keys: map[string]*testTPMSigner{}}
}

func (k *testTPMKeys) MakeKey(_ context.Context, name string) (crypto.MessageSigner, error) {
	if k.failure != nil {
		return nil, k.failure
	}
	key, err := ecdsa.GenerateKey(k.curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	k.keys[name] = &testTPMSigner{key: key}
	return k.keys[name], nil
}

func (k *testTPMKeys) OpenKey(_ context.Context, name string) (crypto.MessageSigner, error) {
	k.opened = append(k.opened, name)
	if k.failure != nil {
		return nil, k.failure
	}
	return k.keys[name], nil
}

func (k *testTPMKeys) DeleteKey(_ context.Context, name string) error {
	delete(k.keys, name)
	return nil
}

// requireTPMUnavailable checks that err is the typed error of a TPM key.
func requireTPMUnavailable(t *testing.T, err, cause error) {
	t.Helper()
	var unavailable *KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, KeyKindTPM, unavailable.Kind)
	require.ErrorIs(t, err, cause)
}

func testProofOptions() *oidc.DPoPProofOptions {
	return &oidc.DPoPProofOptions{HTTPMethod: "POST", HTTPUri: "https://signin.example/v1/token"}
}

func TestTPMKeyHolder_FindsTheLoginKeyByItsName(t *testing.T) {
	keys := newTestTPMKeys()
	login, err := newLoginKey(t.Context(), NewTPMKeyHolder(keys))
	require.NoError(t, err)
	assert.Equal(t, KeyKindTPM, login.kind)
	assert.Nil(t, login.software)
	assert.True(t, IsTPMKeyName(login.ref), login.ref)
	require.Contains(t, keys.keys, login.ref)

	held, err := NewTPMKeyHolder(keys).RefreshKey(t.Context(), login.ref)
	require.NoError(t, err)
	for _, key := range []ProofKey{login.key, held.Key} {
		proof, err := key.GenerateProof(testProofOptions())
		require.NoError(t, err)
		require.NoError(t, checkProofKey(proof, login.thumbprint))
	}
}

func TestTPMKeyHolder_EachLoginMakesItsOwnKey(t *testing.T) {
	keys := newTestTPMKeys()
	holder := NewTPMKeyHolder(keys)
	first, err := newLoginKey(t.Context(), holder)
	require.NoError(t, err)
	second, err := newLoginKey(t.Context(), holder)
	require.NoError(t, err)

	assert.NotEqual(t, first.ref, second.ref)
	assert.NotEqual(t, first.thumbprint, second.thumbprint)
	assert.Len(t, keys.keys, 2)
}

func TestTPMKeyHolder_FailuresAreTyped(t *testing.T) {
	keys := newTestTPMKeys()
	holder := NewTPMKeyHolder(keys)
	login, err := newLoginKey(t.Context(), holder)
	require.NoError(t, err)

	keys.keys[login.ref].failure = errTestTPM
	_, err = login.key.GenerateProof(testProofOptions())
	requireTPMUnavailable(t, err, errTestTPM)

	keys.failure = errTestTPM
	_, err = newLoginKey(t.Context(), holder)
	requireTPMUnavailable(t, err, errTestTPM)
	_, err = holder.RefreshKey(t.Context(), login.ref)
	requireTPMUnavailable(t, err, errTestTPM)

	keys.failure = nil
	delete(keys.keys, login.ref)
	_, err = holder.RefreshKey(t.Context(), login.ref)
	requireTPMUnavailable(t, err, ErrMissingDPoPKey)
}

func TestTPMKeyHolder_DeletesAKeyItCannotUse(t *testing.T) {
	keys := newTestTPMKeys()
	keys.curve = elliptic.P384()

	_, _, err := NewTPMKeyHolder(keys).LoginKey(t.Context())

	require.ErrorIs(t, err, ErrDPoPKeyUnavailable)
	assert.Empty(t, keys.keys)
}

// TestTPMKeyHolder_OpensNoOtherKey proves that a reference that is not one of
// this package's names does not reach the TPM.
func TestTPMKeyHolder_OpensNoOtherKey(t *testing.T) {
	keys := newTestTPMKeys()
	for _, ref := range []string{
		"",
		"held-key-1",
		"oidc-aws-dpop-",
		"oidc-aws-dpop-ABC",
		"oidc-aws-dpop-../../ABCDEFGHIJKLMNOPQRST",
		"oidc-aws-dpop-abcdefghijklmnopqrstuvwxyz",
		"oidc-aws-dpop-ABCDEFGHIJKLM/OPQRSTUVWXYZ",
		"x-oidc-aws-dpop-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	} {
		_, err := NewTPMKeyHolder(keys).RefreshKey(t.Context(), ref)
		requireTPMUnavailable(t, err, ErrNotTPMKeyName)
	}
	assert.Empty(t, keys.opened)
}
