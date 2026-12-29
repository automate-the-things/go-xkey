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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
)

// testProof is a DPoP proof a test can spoil before or after it is signed.
type testProof struct {
	header map[string]any
	claims map[string]any
	// sign makes the signature segment's bytes; nil signs as ES256 does.
	sign func(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte
}

// newTestProof returns a proof the provider accepts for key and nonce.
func newTestProof(t *testing.T, key *ecdsa.PrivateKey, endpoint, nonce string) *testProof {
	t.Helper()
	point, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	return &testProof{
		header: map[string]any{
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": map[string]any{
				"kty": "EC",
				"crv": "P-256",
				"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
				"y":   base64.RawURLEncoding.EncodeToString(point[33:]),
			},
		},
		claims: map[string]any{
			"jti":   rand.Text(),
			"htm":   http.MethodPost,
			"htu":   endpoint,
			"iat":   time.Now().Unix(),
			"nonce": nonce,
		},
	}
}

// encode signs the proof with key and returns its compact form.
func (p *testProof) encode(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	header, err := json.Marshal(p.header)
	require.NoError(t, err)
	claims, err := json.Marshal(p.claims)
	require.NoError(t, err)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	sign := p.sign
	if sign == nil {
		sign = signRS
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sign(t, key, digest[:]))
}

// signRS signs digest as JWS ES256 does: r and s, 32 bytes each.
func signRS(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	require.NoError(t, err)
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature
}

// postToken sends a token request with the given DPoP headers and returns the
// status, the parsed answer and the nonce the provider sent.
func postToken(t *testing.T, endpoint string, form url.Values, proofs ...string) (int, *TokenResponse, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, proof := range proofs {
		req.Header.Add("DPoP", proof)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, resp.Body.Close()) }()
	var raw RawTokenResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&raw))
	data, err := json.Marshal(raw)
	require.NoError(t, err)
	parsed, err := ParseTokenResponse(data)
	require.NoError(t, err)
	return resp.StatusCode, parsed, resp.Header.Get(DPoPNonceHeader)
}

// TestProvider_RefusesABadProof proves the test provider the login tests rest
// on: it accepts a correct proof, and refuses each proof that differs from it
// in one way, for that reason. Every case refreshes with the same token, which
// a refused request leaves usable, so the last request is accepted.
func TestProvider_RefusesABadProof(t *testing.T) {
	provider := awstest.NewProvider(t)
	endpoint := provider.TokenEndpoint()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	refreshToken, err := provider.IssueRefreshToken(&key.PublicKey)
	require.NoError(t, err)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}

	// The first request learns the nonce, and its jti is spent by it.
	first := newTestProof(t, key, endpoint, "")
	delete(first.claims, "nonce")
	status, answer, nonce := postToken(t, endpoint, refresh, first.encode(t, key))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "use_dpop_nonce", answer.Error)
	require.NotEmpty(t, nonce)

	lastRefusal := func(t *testing.T) awstest.Refusal {
		t.Helper()
		requests := provider.Requests()
		return requests[len(requests)-1].Refusal
	}
	require.Equal(t, awstest.RefusedNonce, lastRefusal(t))

	tests := []struct {
		name  string
		key   *ecdsa.PrivateKey // nil is the key the refresh token is bound to
		spoil func(p *testProof)
		want  awstest.Refusal
		code  string
	}{
		{name: "wrong typ", spoil: func(p *testProof) { p.header["typ"] = "JWT" }, want: awstest.RefusedType},
		{name: "wrong alg", spoil: func(p *testProof) { p.header["alg"] = "none" }, want: awstest.RefusedAlgorithm},
		{name: "private key in jwk", spoil: func(p *testProof) {
			p.header["jwk"].(map[string]any)["d"] = "AQ"
		}, want: awstest.RefusedKey},
		{name: "point not on the curve", spoil: func(p *testProof) {
			jwk := p.header["jwk"].(map[string]any)
			jwk["y"] = jwk["x"]
		}, want: awstest.RefusedKey},
		{name: "bad signature", spoil: func(p *testProof) {
			p.sign = func(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
				signature := signRS(t, key, digest)
				signature[63] ^= 1
				return signature
			}
		}, want: awstest.RefusedSignature},
		{name: "signature by a key other than jwk", spoil: func(p *testProof) {
			p.sign = func(t *testing.T, _ *ecdsa.PrivateKey, digest []byte) []byte {
				return signRS(t, otherKey, digest)
			}
		}, want: awstest.RefusedSignature},
		{name: "DER signature", spoil: func(p *testProof) {
			p.sign = func(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
				signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
				require.NoError(t, err)
				return signature
			}
		}, want: awstest.RefusedSignature},
		{name: "wrong htm", spoil: func(p *testProof) { p.claims["htm"] = http.MethodGet }, want: awstest.RefusedHTM},
		{name: "wrong htu", spoil: func(p *testProof) { p.claims["htu"] = endpoint + "/other" }, want: awstest.RefusedHTU},
		{name: "stale iat", spoil: func(p *testProof) {
			p.claims["iat"] = time.Now().Add(-time.Hour).Unix()
		}, want: awstest.RefusedIssuedAt},
		{name: "iat in the future", spoil: func(p *testProof) {
			p.claims["iat"] = time.Now().Add(time.Hour).Unix()
		}, want: awstest.RefusedIssuedAt},
		{name: "missing jti", spoil: func(p *testProof) { delete(p.claims, "jti") }, want: awstest.RefusedNoIdentifier},
		{name: "reused jti", spoil: func(p *testProof) { p.claims["jti"] = first.claims["jti"] }, want: awstest.RefusedReplay},
		{name: "missing nonce", spoil: func(p *testProof) { delete(p.claims, "nonce") }, want: awstest.RefusedNonce, code: "use_dpop_nonce"},
		{name: "wrong nonce", spoil: func(p *testProof) { p.claims["nonce"] = "other" }, want: awstest.RefusedNonce, code: "use_dpop_nonce"},
		{name: "refresh by another key", key: otherKey, want: awstest.RefusedRefreshHolder, code: "invalid_grant"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := tt.key
			if signer == nil {
				signer = key
			}
			proof := newTestProof(t, signer, endpoint, nonce)
			if tt.spoil != nil {
				tt.spoil(proof)
			}
			status, answer, _ := postToken(t, endpoint, refresh, proof.encode(t, signer))
			assert.Equal(t, http.StatusBadRequest, status)
			code := tt.code
			if code == "" {
				code = "invalid_dpop_proof"
			}
			assert.Equal(t, code, answer.Error)
			assert.Equal(t, tt.want, lastRefusal(t))
		})
	}

	t.Run("no proof", func(t *testing.T) {
		status, answer, _ := postToken(t, endpoint, refresh)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_dpop_proof", answer.Error)
		assert.Equal(t, awstest.RefusedNoProof, lastRefusal(t))
	})
	t.Run("two proofs", func(t *testing.T) {
		status, _, _ := postToken(t, endpoint, refresh,
			newTestProof(t, key, endpoint, nonce).encode(t, key),
			newTestProof(t, key, endpoint, nonce).encode(t, key))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, awstest.RefusedNoProof, lastRefusal(t))
	})
	t.Run("not a JWS", func(t *testing.T) {
		status, _, _ := postToken(t, endpoint, refresh, "not-a-proof")
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, awstest.RefusedMalformed, lastRefusal(t))
	})

	status, answer, _ = postToken(t, endpoint, refresh, newTestProof(t, key, endpoint, nonce).encode(t, key))
	require.Equal(t, http.StatusOK, status, "the unspoiled proof is accepted: %s", lastRefusal(t))
	assert.True(t, answer.HasCredentials())
	assert.NotEqual(t, refreshToken, answer.RefreshToken, "the refresh token is rotated")

	status, answer, _ = postToken(t, endpoint, refresh, newTestProof(t, key, endpoint, nonce).encode(t, key))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", answer.Error)
	assert.Equal(t, awstest.RefusedRefreshToken, lastRefusal(t), "a rotated refresh token is spent")
}
