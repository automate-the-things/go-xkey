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

package awstest_test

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

// object is a JSON object a test can spoil before it is signed.
type object = map[string]any

// answer is what the provider sent back for one token request.
type answer struct {
	status      int
	contentType string
	nonce       string

	AccessToken struct {
		AccessKeyID     string    `json:"access_key_id"`
		SecretAccessKey string    `json:"secret_access_key"`
		SessionToken    string    `json:"session_token"`
		Expiration      time.Time `json:"expiration"`
	} `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

// client is a DPoP client of one provider, holding one key.
type client struct {
	provider *awstest.Provider
	key      *ecdsa.PrivateKey
	nonce    string
}

// newKey returns a new P-256 key.
func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// newClient returns a client that has already learned the provider's nonce.
func newClient(t *testing.T, provider *awstest.Provider) *client {
	t.Helper()
	c := &client{provider: provider, key: newKey(t)}
	challenge := c.post(t, codeGrant(), c.proof(t, nil))
	require.Equal(t, "use_dpop_nonce", challenge.Error)
	require.NotEmpty(t, challenge.nonce)
	c.nonce = challenge.nonce
	return c
}

// thumbprint returns the thumbprint of the client's key.
func (c *client) thumbprint(t *testing.T) string {
	t.Helper()
	thumbprint, err := awstest.Thumbprint(&c.key.PublicKey)
	require.NoError(t, err)
	return thumbprint
}

// proof returns a signed proof that is correct but for what spoil changes in
// its header and claims. A nil spoil changes nothing.
func (c *client) proof(t *testing.T, spoil func(header, claims object)) string {
	t.Helper()
	point, err := c.key.PublicKey.Bytes()
	require.NoError(t, err)
	header := object{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": object{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(point[33:]),
		},
	}
	claims := object{
		"jti":   rand.Text(),
		"htm":   http.MethodPost,
		"htu":   c.provider.TokenEndpoint(),
		"iat":   time.Now().Unix(),
		"nonce": c.nonce,
	}
	if spoil != nil {
		spoil(header, claims)
	}
	return c.sign(t, segment(t, header)+"."+segment(t, claims))
}

// sign returns input with its ES256 signature appended.
func (c *client) sign(t *testing.T, input string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	require.NoError(t, err)
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// segment encodes v as one segment of a compact JWS.
func segment(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(data)
}

// post sends a token request with one DPoP header for each proof.
func (c *client) post(t *testing.T, form url.Values, proofs ...string) answer {
	t.Helper()
	return c.send(t, http.MethodPost, form, proofs...)
}

func (c *client) send(t *testing.T, method string, form url.Values, proofs ...string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, c.provider.TokenEndpoint(), strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, proof := range proofs {
		req.Header.Add("DPoP", proof)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, resp.Body.Close()) }()
	got := answer{
		status:      resp.StatusCode,
		contentType: resp.Header.Get("Content-Type"),
		nonce:       resp.Header.Get("DPoP-Nonce"),
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	return got
}

// lastRequest returns the provider's record of the latest request.
func (c *client) lastRequest(t *testing.T) awstest.Request {
	t.Helper()
	requests := c.provider.Requests()
	require.NotEmpty(t, requests)
	return requests[len(requests)-1]
}

// requireRefused checks that got and the provider's record of it are the
// refusal want, answered with the OAuth error code.
func (c *client) requireRefused(t *testing.T, got answer, want awstest.Refusal, code string) {
	t.Helper()
	record := c.lastRequest(t)
	require.Equal(t, want, record.Refusal)
	assert.False(t, record.Accepted())
	assert.Empty(t, record.AccessKeyID)
	assert.Equal(t, http.StatusBadRequest, got.status)
	assert.Equal(t, code, got.Error)
	assert.Equal(t, string(want), got.Description)
	assert.Empty(t, got.AccessToken.AccessKeyID, "a refused request is given no credentials")
	assert.Empty(t, got.RefreshToken, "a refused request is given no refresh token")
}

func codeGrant() url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {"code"}, "code_verifier": {"verifier"}}
}

func refreshGrant(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

// TestProvider_AnswersALoginAndItsRefreshes follows one client from the nonce
// challenge through the code exchange and two refreshes.
func TestProvider_AnswersALoginAndItsRefreshes(t *testing.T) {
	provider := awstest.NewProvider(t)
	c := newClient(t, provider)

	forms := []func(token string) url.Values{
		func(string) url.Values { return codeGrant() },
		refreshGrant,
		refreshGrant,
	}
	var token string
	tokens := map[string]bool{}
	accessKeys := map[string]bool{}
	for _, form := range forms {
		got := c.post(t, form(token), c.proof(t, nil))
		require.Equal(t, http.StatusOK, got.status, got.Description)
		assert.Equal(t, "application/json", got.contentType)
		assert.Equal(t, c.nonce, got.nonce)
		assert.Equal(t, "DPoP", got.TokenType)
		assert.Equal(t, 3600, got.ExpiresIn)
		assert.NotEmpty(t, got.AccessToken.SecretAccessKey)
		assert.NotEmpty(t, got.AccessToken.SessionToken)
		assert.WithinDuration(t, time.Now().Add(time.Hour), got.AccessToken.Expiration, time.Minute)

		record := c.lastRequest(t)
		assert.True(t, record.Accepted())
		assert.Equal(t, got.AccessToken.AccessKeyID, record.AccessKeyID)
		token = got.RefreshToken
		tokens[token] = true
		accessKeys[record.AccessKeyID] = true
	}
	assert.Len(t, tokens, len(forms), "every answer rotates the refresh token")
	assert.Len(t, accessKeys, len(forms), "every answer has its own access key ID")

	var grants []string
	for _, request := range provider.Requests() {
		grants = append(grants, request.GrantType)
	}
	assert.Equal(t, []string{"authorization_code", "authorization_code", "refresh_token", "refresh_token"}, grants)
	assert.Equal(t, []string{c.thumbprint(t)}, provider.Thumbprints())
}

// TestProvider_RefusesAProof changes one thing at a time in a proof that is
// signed after the change, so that only the change can be what is refused.
func TestProvider_RefusesAProof(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	other := newKey(t)

	jwk := func(name string, value any) func(header, claims object) {
		return func(header, _ object) { header["jwk"].(object)[name] = value }
	}
	member := func(name string, value any) func(header, claims object) {
		return func(header, _ object) { header[name] = value }
	}
	claim := func(name string, value any) func(header, claims object) {
		return func(_, claims object) { claims[name] = value }
	}
	tests := []struct {
		name  string
		spoil func(header, claims object)
		want  awstest.Refusal
		code  string // empty is invalid_dpop_proof
		// verified says that the signature was good, so the key is recorded.
		verified bool
	}{
		{name: "typ of another token", spoil: member("typ", "JWT"), want: awstest.RefusedType},
		{name: "alg none", spoil: member("alg", "none"), want: awstest.RefusedAlgorithm},
		{name: "alg with another hash", spoil: member("alg", "ES384"), want: awstest.RefusedAlgorithm},
		{name: "jwk that is no object", spoil: member("jwk", "key"), want: awstest.RefusedMalformed},
		{name: "jwk of another type", spoil: jwk("kty", "RSA"), want: awstest.RefusedKey},
		{name: "jwk on another curve", spoil: jwk("crv", "P-384"), want: awstest.RefusedKey},
		{name: "jwk with the private key", spoil: jwk("d", "AQ"), want: awstest.RefusedKey},
		{name: "jwk x that is not base64url", spoil: jwk("x", "%"), want: awstest.RefusedKey},
		{name: "jwk y that is not base64url", spoil: jwk("y", "%"), want: awstest.RefusedKey},
		{name: "jwk x that is short", spoil: jwk("x", "AQ"), want: awstest.RefusedKey},
		{name: "jwk point off the curve", spoil: jwk("y", base64.RawURLEncoding.EncodeToString(make([]byte, 32))), want: awstest.RefusedKey},
		{name: "jwk of a key that did not sign", spoil: func(header, _ object) {
			point, err := other.PublicKey.Bytes()
			require.NoError(t, err)
			header["jwk"].(object)["x"] = base64.RawURLEncoding.EncodeToString(point[1:33])
			header["jwk"].(object)["y"] = base64.RawURLEncoding.EncodeToString(point[33:])
		}, want: awstest.RefusedSignature},
		{name: "claim of the wrong JSON type", spoil: claim("iat", "now"), want: awstest.RefusedMalformed, verified: true},
		{name: "another method", spoil: claim("htm", http.MethodGet), want: awstest.RefusedHTM, verified: true},
		{name: "another endpoint", spoil: claim("htu", "https://example.invalid/v1/token"), want: awstest.RefusedHTU, verified: true},
		{name: "old iat", spoil: claim("iat", time.Now().Add(-2*time.Minute).Unix()), want: awstest.RefusedIssuedAt, verified: true},
		{name: "future iat", spoil: claim("iat", time.Now().Add(3*time.Minute).Unix()), want: awstest.RefusedIssuedAt, verified: true},
		{name: "empty jti", spoil: claim("jti", ""), want: awstest.RefusedNoIdentifier, verified: true},
		{name: "another nonce", spoil: claim("nonce", "other"), want: awstest.RefusedNonce, code: "use_dpop_nonce", verified: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code := tt.code
			if code == "" {
				code = "invalid_dpop_proof"
			}
			c.requireRefused(t, c.post(t, codeGrant(), c.proof(t, tt.spoil)), tt.want, code)
			if tt.verified {
				assert.Equal(t, c.thumbprint(t), c.lastRequest(t).Thumbprint)
			} else {
				assert.Empty(t, c.lastRequest(t).Thumbprint)
			}
		})
	}
	assert.Equal(t, []string{c.thumbprint(t)}, c.provider.Thumbprints(), "only a key that signed is listed")
	assert.Equal(t, http.StatusOK, c.post(t, codeGrant(), c.proof(t, nil)).status, "the unspoiled proof is accepted")
}

// TestProvider_RefusesAProofThatIsNoJWS covers the DPoP headers no signed
// proof can produce.
// TestProvider_RefusesAMiscapitalizedMember sends signed proofs in which one
// required member has the right value under a name in the wrong case. JOSE and
// JWT names are case-sensitive, so each is refused as if it were missing.
func TestProvider_RefusesAMiscapitalizedMember(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	inHeader := func(header, _ object) object { return header }
	inKey := func(header, _ object) object { return header["jwk"].(object) }
	inClaims := func(_, claims object) object { return claims }

	tests := []struct {
		member string
		in     func(header, claims object) object
		want   awstest.Refusal
		code   string // empty is invalid_dpop_proof
	}{
		{member: "typ", in: inHeader, want: awstest.RefusedType},
		{member: "alg", in: inHeader, want: awstest.RefusedAlgorithm},
		{member: "jwk", in: inHeader, want: awstest.RefusedKey},
		{member: "kty", in: inKey, want: awstest.RefusedKey},
		{member: "crv", in: inKey, want: awstest.RefusedKey},
		{member: "x", in: inKey, want: awstest.RefusedKey},
		{member: "y", in: inKey, want: awstest.RefusedKey},
		{member: "htm", in: inClaims, want: awstest.RefusedHTM},
		{member: "htu", in: inClaims, want: awstest.RefusedHTU},
		{member: "iat", in: inClaims, want: awstest.RefusedIssuedAt},
		{member: "jti", in: inClaims, want: awstest.RefusedNoIdentifier},
		{member: "nonce", in: inClaims, want: awstest.RefusedNonce, code: "use_dpop_nonce"},
	}
	for _, tt := range tests {
		t.Run(tt.member, func(t *testing.T) {
			code := tt.code
			if code == "" {
				code = "invalid_dpop_proof"
			}
			proof := c.proof(t, func(header, claims object) {
				members := tt.in(header, claims)
				members[strings.ToUpper(tt.member)] = members[tt.member]
				delete(members, tt.member)
			})
			c.requireRefused(t, c.post(t, codeGrant(), proof), tt.want, code)
		})
	}
}

// TestProvider_RefusesACriticalParameter sends signed proofs that say a header
// parameter must be understood. The provider supports none, and RFC 7515
// section 4.1.11 allows neither an empty list nor another JSON type.
func TestProvider_RefusesACriticalParameter(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	tests := []struct {
		name string
		crit any
	}{
		{name: "unsupported parameter", crit: []string{"example"}},
		{name: "empty list", crit: []string{}},
		{name: "null", crit: nil},
		{name: "not a list", crit: "example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proof := c.proof(t, func(header, _ object) {
				header["crit"] = tt.crit
				header["example"] = true
			})
			c.requireRefused(t, c.post(t, codeGrant(), proof), awstest.RefusedCritical, "invalid_dpop_proof")
		})
	}

	got := c.post(t, codeGrant(), c.proof(t, func(header, _ object) { header["example"] = true }))
	assert.Equal(t, http.StatusOK, got.status, "a parameter not listed in crit is ignored")
}

func TestProvider_RefusesAProofThatIsNoJWS(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	good := c.proof(t, nil)
	parts := strings.Split(good, ".")

	tests := []struct {
		name   string
		proofs []string
		want   awstest.Refusal
	}{
		{name: "no header", want: awstest.RefusedNoProof},
		{name: "empty header", proofs: []string{""}, want: awstest.RefusedNoProof},
		{name: "two headers", proofs: []string{c.proof(t, nil), c.proof(t, nil)}, want: awstest.RefusedNoProof},
		{name: "two segments", proofs: []string{parts[0] + "." + parts[1]}, want: awstest.RefusedMalformed},
		{name: "four segments", proofs: []string{good + ".AQ"}, want: awstest.RefusedMalformed},
		{name: "header not base64url", proofs: []string{"%." + parts[1] + "." + parts[2]}, want: awstest.RefusedMalformed},
		{name: "header not an object", proofs: []string{segment(t, "x") + "." + parts[1] + "." + parts[2]}, want: awstest.RefusedMalformed},
		{name: "claims not an object", proofs: []string{c.sign(t, parts[0]+"."+segment(t, "x"))}, want: awstest.RefusedMalformed},
		{name: "claims changed after signing", proofs: []string{parts[0] + "." + segment(t, object{}) + "." + parts[2]}, want: awstest.RefusedSignature},
		{name: "signature not base64url", proofs: []string{parts[0] + "." + parts[1] + ".%"}, want: awstest.RefusedSignature},
		{name: "signature cut short", proofs: []string{parts[0] + "." + parts[1] + "." + parts[2][:43]}, want: awstest.RefusedSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.requireRefused(t, c.post(t, codeGrant(), tt.proofs...), tt.want, "invalid_dpop_proof")
		})
	}
	assert.Equal(t, http.StatusOK, c.post(t, codeGrant(), good).status, "the proof the cases were cut from is accepted")
}

// TestProvider_RefusesAReplay proves a proof is good for one request.
func TestProvider_RefusesAReplay(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	proof := c.proof(t, nil)
	require.Equal(t, http.StatusOK, c.post(t, codeGrant(), proof).status)
	c.requireRefused(t, c.post(t, codeGrant(), proof), awstest.RefusedReplay, "invalid_dpop_proof")
}

// TestProvider_RefusesAnotherMethod proves the endpoint answers POST only,
// even with a proof made for the method that was used.
func TestProvider_RefusesAnotherMethod(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	proof := c.proof(t, func(_, claims object) { claims["htm"] = http.MethodPut })
	c.requireRefused(t, c.send(t, http.MethodPut, codeGrant(), proof), awstest.RefusedMethod, "invalid_request")
}

// TestProvider_RefusesAGrant sends grants that are wrong under a proof that is
// right.
func TestProvider_RefusesAGrant(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	without := func(name string) url.Values {
		form := codeGrant()
		form.Del(name)
		return form
	}
	tests := []struct {
		name string
		form url.Values
		want awstest.Refusal
		code string
	}{
		{name: "no grant type", form: without("grant_type"), want: awstest.RefusedGrant, code: "invalid_request"},
		{name: "unsupported grant type", form: url.Values{"grant_type": {"client_credentials"}}, want: awstest.RefusedGrant, code: "invalid_request"},
		{name: "no code", form: without("code"), want: awstest.RefusedGrant, code: "invalid_request"},
		{name: "no code verifier", form: without("code_verifier"), want: awstest.RefusedGrant, code: "invalid_request"},
		{name: "unknown refresh token", form: refreshGrant("unknown"), want: awstest.RefusedRefreshToken, code: "invalid_grant"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.requireRefused(t, c.post(t, tt.form, c.proof(t, nil)), tt.want, tt.code)
			assert.Equal(t, tt.form.Get("grant_type"), c.lastRequest(t).GrantType)
		})
	}
}

// TestProvider_BindsARefreshTokenToItsKey proves a refresh token serves its
// own key once, and that another key's attempt neither works nor spends it.
func TestProvider_BindsARefreshTokenToItsKey(t *testing.T) {
	provider := awstest.NewProvider(t)
	holder := newClient(t, provider)
	thief := newClient(t, provider)
	token, err := provider.IssueRefreshToken(&holder.key.PublicKey)
	require.NoError(t, err)

	thief.requireRefused(t, thief.post(t, refreshGrant(token), thief.proof(t, nil)),
		awstest.RefusedRefreshHolder, "invalid_grant")

	got := holder.post(t, refreshGrant(token), holder.proof(t, nil))
	require.Equal(t, http.StatusOK, got.status, got.Description)
	holder.requireRefused(t, holder.post(t, refreshGrant(token), holder.proof(t, nil)),
		awstest.RefusedRefreshToken, "invalid_grant")

	assert.Equal(t, []string{holder.thumbprint(t), thief.thumbprint(t)}, provider.Thumbprints(),
		"each key once, in the order first seen")
}

// TestProvider_RequestsReturnsACopy proves a test cannot change the record.
func TestProvider_RequestsReturnsACopy(t *testing.T) {
	c := newClient(t, awstest.NewProvider(t))
	c.provider.Requests()[0].Refusal = ""
	assert.Equal(t, awstest.RefusedNonce, c.provider.Requests()[0].Refusal)
}

// TestThumbprint_MatchesRFC9449 uses the key and the jkt that RFC 9449 prints
// (sections 4.1 and 6.1), which no code of this repository made.
func TestThumbprint_MatchesRFC9449(t *testing.T) {
	coordinate := func(encoded string) []byte {
		data, err := base64.RawURLEncoding.DecodeString(encoded)
		require.NoError(t, err)
		return data
	}
	point := append([]byte{4}, coordinate("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs")...)
	point = append(point, coordinate("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	require.NoError(t, err)

	thumbprint, err := awstest.Thumbprint(key)
	require.NoError(t, err)
	assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", thumbprint)
}

// TestThumbprint_RefusesAKeyTheProviderCannotVerify covers a missing key, a key
// without a curve, another curve, a P-256 key that has no point and a point that
// is not on P-256; no refresh token is issued for any of them.
func TestThumbprint_RefusesAKeyTheProviderCannotVerify(t *testing.T) {
	provider := awstest.NewProvider(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	noCurve := p256.PublicKey
	noCurve.Curve = nil
	// The coordinates of a P-224 point do not solve the equation of P-256.
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	offCurve := p224.PublicKey
	offCurve.Curve = elliptic.P256()

	tests := []struct {
		name string
		key  *ecdsa.PublicKey
		want string
	}{
		{name: "nil", key: nil, want: "the key is nil or has no curve"},
		{name: "no curve", key: &noCurve, want: "the key is nil or has no curve"},
		{name: "P-384", key: &p384.PublicKey, want: "key is on P-384, not P-256"},
		{name: "P-224", key: &p224.PublicKey, want: "key is on P-224, not P-256"},
		// The curve name is right and there is a point: only encoding it fails.
		{name: "off the curve", key: &offCurve, want: "encoding the public key: P256 point not on curve"},
		{name: "P-256 without a point", key: &ecdsa.PublicKey{Curve: elliptic.P256()}, want: "key has no point"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := awstest.Thumbprint(tt.key)
			assert.ErrorContains(t, err, tt.want)
			token, err := provider.IssueRefreshToken(tt.key)
			assert.ErrorContains(t, err, tt.want)
			assert.Empty(t, token)
		})
	}
}
