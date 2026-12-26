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

// Package awstest provides a local stand-in for the AWS sign-in token
// endpoint that verifies the DPoP proof (RFC 9449) of every request, so a
// test of a login or a refresh fails when the proof is wrong rather than
// only when no answer comes back.
//
// It uses the standard library only and does not import pkg/oidc/aws, so
// that package's own tests can use it, and it shares no code with the client
// it checks.
package awstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// tokenPath is the path of the token endpoint, as on AWS.
	tokenPath = "/v1/token"

	// proofLifetime bounds how far a proof's iat may be from now.
	proofLifetime = time.Minute

	// coordinateSize is the length of a P-256 field element in bytes.
	coordinateSize = 32
)

// Refusal says why the provider refused a request. The zero value means the
// request was accepted.
type Refusal string

// The reasons the provider refuses a request for.
const (
	RefusedMethod        Refusal = "request is not a POST"
	RefusedNoProof       Refusal = "not exactly one DPoP header"
	RefusedMalformed     Refusal = "proof is not a compact JWS"
	RefusedType          Refusal = "typ is not dpop+jwt"
	RefusedAlgorithm     Refusal = "alg is not ES256"
	RefusedCritical      Refusal = "crit names a parameter that is not supported"
	RefusedKey           Refusal = "jwk is not a public P-256 key"
	RefusedSignature     Refusal = "signature does not verify as r and s"
	RefusedHTM           Refusal = "htm is not the request method"
	RefusedHTU           Refusal = "htu is not the token endpoint"
	RefusedIssuedAt      Refusal = "iat is missing or not fresh"
	RefusedNoIdentifier  Refusal = "jti is missing"
	RefusedReplay        Refusal = "jti was used before"
	RefusedNonce         Refusal = "nonce is missing or not the provider's"
	RefusedGrant         Refusal = "grant is incomplete or not supported"
	RefusedRefreshToken  Refusal = "refresh token is unknown or already used"
	RefusedRefreshHolder Refusal = "refresh token is bound to another key"
)

// oauthError returns the OAuth 2.0 error code the provider answers r with.
func (r Refusal) oauthError() string {
	switch r {
	case RefusedMethod, RefusedGrant:
		return "invalid_request"
	case RefusedNonce:
		return "use_dpop_nonce"
	case RefusedRefreshToken, RefusedRefreshHolder:
		return "invalid_grant"
	default:
		return "invalid_dpop_proof"
	}
}

// Request records one request the provider answered.
type Request struct {
	// GrantType is the grant_type the request asked for.
	GrantType string

	// Thumbprint is the RFC 7638 thumbprint of the key that signed the
	// proof. It is empty when no signature verified.
	Thumbprint string

	// Refusal is empty for an accepted request.
	Refusal Refusal

	// AccessKeyID is the access key ID an accepted request was given; no
	// two requests are given the same one.
	AccessKeyID string
}

// Accepted reports whether the provider answered the request with
// credentials.
func (r Request) Accepted() bool {
	return r.Refusal == ""
}

// Provider is a token endpoint that verifies DPoP proofs.
type Provider struct {
	server *httptest.Server
	nonce  string

	mu            sync.Mutex
	requests      []Request
	usedIDs       map[string]struct{}
	refreshHolder map[string]string // refresh token to key thumbprint
}

// NewProvider starts a provider on loopback that stops with the test.
func NewProvider(t testing.TB) *Provider {
	t.Helper()
	p := &Provider{
		nonce:         rand.Text(),
		usedIDs:       make(map[string]struct{}),
		refreshHolder: make(map[string]string),
	}
	mux := http.NewServeMux()
	mux.HandleFunc(tokenPath, p.handleToken)
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

// TokenEndpoint returns the URL of the token endpoint, which is also the only
// htu the provider accepts.
func (p *Provider) TokenEndpoint() string {
	return p.server.URL + tokenPath
}

// IssueRefreshToken returns a refresh token bound to key, as a login made
// before the test would have left behind.
func (p *Provider) IssueRefreshToken(key *ecdsa.PublicKey) (string, error) {
	thumbprint, err := Thumbprint(key)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.issueRefreshToken(thumbprint), nil
}

// Requests returns every request answered so far, in order.
func (p *Provider) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

// Thumbprints returns the distinct keys that signed a verified proof, whether
// or not the request was then accepted, in the order they were first seen.
func (p *Provider) Thumbprints() []string {
	var seen []string
	for _, r := range p.Requests() {
		if r.Thumbprint != "" && !slices.Contains(seen, r.Thumbprint) {
			seen = append(seen, r.Thumbprint)
		}
	}
	return seen
}

// Thumbprint returns the RFC 7638 thumbprint of a P-256 public key.
func Thumbprint(key *ecdsa.PublicKey) (string, error) {
	if key == nil || key.Curve == nil {
		return "", errors.New("awstest: the key is nil or has no curve")
	}
	if key.Curve != elliptic.P256() {
		return "", fmt.Errorf("awstest: key is on %s, not P-256", key.Params().Name)
	}
	// Bytes panics on a key that was never given a point.
	if *key == (ecdsa.PublicKey{Curve: key.Curve}) {
		return "", errors.New("awstest: key has no point")
	}
	point, err := key.Bytes()
	if err != nil {
		return "", fmt.Errorf("awstest: encoding the public key: %w", err)
	}
	return thumbprint(point[1:1+coordinateSize], point[1+coordinateSize:]), nil
}

// thumbprint hashes the required members of the key's JWK in the order and
// form RFC 7638 fixes.
func thumbprint(x, y []byte) string {
	enc := base64.RawURLEncoding
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + enc.EncodeToString(x) +
		`","y":"` + enc.EncodeToString(y) + `"}`))
	return enc.EncodeToString(sum[:])
}

// tokenResponse is the AWS sign-in token response: access_token is an object
// holding the credentials.
type tokenResponse struct {
	AccessToken  accessToken `json:"access_token"`
	TokenType    string      `json:"token_type"`
	ExpiresIn    int         `json:"expires_in"`
	RefreshToken string      `json:"refresh_token"`
}

type accessToken struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Expiration      string `json:"expiration"`
}

type errorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// handleToken answers one token request and records it.
func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	record := Request{GrantType: r.PostFormValue("grant_type")}
	record.Thumbprint, record.Refusal = p.checkProof(r)
	if record.Accepted() {
		record.Refusal = p.checkGrant(r, record.Thumbprint)
	}

	status := http.StatusOK
	var body any
	if record.Accepted() {
		record.AccessKeyID = fmt.Sprintf("ASIAAWSTEST%09d", len(p.requests))
		body = tokenResponse{
			AccessToken: accessToken{
				AccessKeyID:     record.AccessKeyID,
				SecretAccessKey: "awstestSecret",
				SessionToken:    "awstestSession",
				Expiration:      time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			},
			TokenType:    "DPoP",
			ExpiresIn:    int(time.Hour.Seconds()),
			RefreshToken: p.issueRefreshToken(record.Thumbprint),
		}
	} else {
		status = http.StatusBadRequest
		body = errorResponse{Error: record.Refusal.oauthError(), ErrorDescription: string(record.Refusal)}
	}
	p.requests = append(p.requests, record)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("DPoP-Nonce", p.nonce)
	w.WriteHeader(status)
	// A client that hung up is seen by the test as its own failed request.
	_ = json.NewEncoder(w).Encode(body)
}

// issueRefreshToken returns a new refresh token bound to the key with the
// given thumbprint. The caller holds p.mu.
func (p *Provider) issueRefreshToken(holder string) string {
	token := rand.Text()
	p.refreshHolder[token] = holder
	return token
}

// checkGrant checks the grant of a request whose proof verified, and uses up
// the refresh token of an accepted refresh. The caller holds p.mu.
func (p *Provider) checkGrant(r *http.Request, holder string) Refusal {
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		if r.PostFormValue("code") == "" || r.PostFormValue("code_verifier") == "" {
			return RefusedGrant
		}
		return ""
	case "refresh_token":
		token := r.PostFormValue("refresh_token")
		bound, ok := p.refreshHolder[token]
		if !ok {
			return RefusedRefreshToken
		}
		if bound != holder {
			return RefusedRefreshHolder
		}
		delete(p.refreshHolder, token)
		return ""
	default:
		return RefusedGrant
	}
}

// proofHeader is the JOSE header of a DPoP proof.
type proofHeader struct {
	Type      string
	Algorithm string
	// Critical is the raw crit member, empty when the header has none.
	Critical json.RawMessage
	Key      proofKey
}

// UnmarshalJSON decodes the header by the exact names of its members.
func (h *proofHeader) UnmarshalJSON(data []byte) error {
	return decodeMembers(data, map[string]any{
		"typ":  &h.Type,
		"alg":  &h.Algorithm,
		"crit": &h.Critical,
		"jwk":  &h.Key,
	})
}

// proofKey is the JWK of a DPoP proof. D is the private key, which a proof
// must not hold.
type proofKey struct {
	KeyType string
	Curve   string
	X       string
	Y       string
	D       string
}

// UnmarshalJSON decodes the key by the exact names of its members.
func (k *proofKey) UnmarshalJSON(data []byte) error {
	return decodeMembers(data, map[string]any{
		"kty": &k.KeyType,
		"crv": &k.Curve,
		"x":   &k.X,
		"y":   &k.Y,
		"d":   &k.D,
	})
}

// proofClaims is the payload of a DPoP proof.
type proofClaims struct {
	ID       string
	Method   string
	URI      string
	IssuedAt int64
	Nonce    string
}

// UnmarshalJSON decodes the claims by the exact names of their members.
func (c *proofClaims) UnmarshalJSON(data []byte) error {
	return decodeMembers(data, map[string]any{
		"jti":   &c.ID,
		"htm":   &c.Method,
		"htu":   &c.URI,
		"iat":   &c.IssuedAt,
		"nonce": &c.Nonce,
	})
}

// decodeMembers decodes the members of a JSON object into the values given
// under their names; a member that is absent leaves its value alone. Names are
// compared exactly, as JOSE and JWT require: encoding/json would let "HTM"
// fill a field named "htm".
func decodeMembers(data []byte, values map[string]any) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for name, value := range values {
		member, ok := members[name]
		if !ok {
			continue
		}
		if err := json.Unmarshal(member, value); err != nil {
			return fmt.Errorf("member %q: %w", name, err)
		}
	}
	return nil
}

// checkProof verifies the DPoP proof of r and returns the thumbprint of the
// key that signed it, also for a proof refused after its signature verified.
// The caller holds p.mu.
func (p *Provider) checkProof(r *http.Request) (string, Refusal) {
	if r.Method != http.MethodPost {
		return "", RefusedMethod
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || proofs[0] == "" {
		return "", RefusedNoProof
	}
	parts := strings.Split(proofs[0], ".")
	if len(parts) != 3 {
		return "", RefusedMalformed
	}

	var header proofHeader
	if !decodeSegment(parts[0], &header) {
		return "", RefusedMalformed
	}
	if header.Type != "dpop+jwt" {
		return "", RefusedType
	}
	if header.Algorithm != "ES256" {
		return "", RefusedAlgorithm
	}
	// No extension is supported, so whatever crit holds is refused.
	if len(header.Critical) != 0 {
		return "", RefusedCritical
	}
	key, ok := header.Key.publicKey()
	if !ok {
		return "", RefusedKey
	}
	if !verifySignature(key, parts[0]+"."+parts[1], parts[2]) {
		return "", RefusedSignature
	}
	holder, err := Thumbprint(key)
	if err != nil {
		return "", RefusedKey
	}

	var claims proofClaims
	if !decodeSegment(parts[1], &claims) {
		return holder, RefusedMalformed
	}
	return holder, p.checkClaims(claims, r.Method)
}

// checkClaims checks the claims of a proof whose signature verified. The
// caller holds p.mu.
func (p *Provider) checkClaims(claims proofClaims, method string) Refusal {
	if claims.Method != method {
		return RefusedHTM
	}
	if claims.URI != p.TokenEndpoint() {
		return RefusedHTU
	}
	if time.Since(time.Unix(claims.IssuedAt, 0)).Abs() > proofLifetime {
		return RefusedIssuedAt
	}
	if claims.ID == "" {
		return RefusedNoIdentifier
	}
	if _, used := p.usedIDs[claims.ID]; used {
		return RefusedReplay
	}
	p.usedIDs[claims.ID] = struct{}{}
	if claims.Nonce != p.nonce {
		return RefusedNonce
	}
	return ""
}

// publicKey returns the key k describes, or false unless k is a public P-256
// key with full-length coordinates of a point on the curve.
func (k proofKey) publicKey() (*ecdsa.PublicKey, bool) {
	if k.KeyType != "EC" || k.Curve != "P-256" || k.D != "" {
		return nil, false
	}
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != coordinateSize || len(y) != coordinateSize {
		return nil, false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	return key, err == nil
}

// verifySignature checks a JWS ES256 signature: r and s, each as long as a
// field element, over the SHA-256 digest of the signing input.
func verifySignature(key *ecdsa.PublicKey, signingInput, signature string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(raw) != 2*coordinateSize {
		return false
	}
	digest := sha256.Sum256([]byte(signingInput))
	r := new(big.Int).SetBytes(raw[:coordinateSize])
	s := new(big.Int).SetBytes(raw[coordinateSize:])
	return ecdsa.Verify(key, digest[:], r, s)
}

// decodeSegment decodes one base64url JSON segment of a compact JWS into v.
func decodeSegment(segment string, v any) bool {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	return err == nil && json.Unmarshal(data, v) == nil
}
