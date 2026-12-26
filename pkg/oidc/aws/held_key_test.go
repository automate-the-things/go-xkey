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
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
)

// countingTransport counts the requests that reach it and answers none.
type countingTransport struct {
	requests atomic.Int32
}

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.requests.Add(1)
	return nil, errors.New("no server")
}

// tokenCalls are the two operations that sign a proof.
var tokenCalls = map[string]func(ctx context.Context, client *Client) error{
	"exchange": func(ctx context.Context, client *Client) error {
		_, err := client.Exchange(ctx, "code", &AuthCodeOptions{CodeVerifier: "verifier"})
		return err
	},
	"refresh": func(ctx context.Context, client *Client) error {
		_, _, err := RefreshCredentials(ctx, client, "refresh")
		return err
	},
}

// newCountingClient returns a client that signs with key, and the transport
// that counts its requests.
func newCountingClient(t *testing.T, key ProofKey) (*Client, *countingTransport) {
	t.Helper()
	transport := &countingTransport{}
	client, err := NewClientWithProofKey(&ClientConfig{
		Region:     "us-east-1",
		HTTPClient: &http.Client{Transport: transport},
	}, key)
	require.NoError(t, err)
	return client, transport
}

// TestLogin_SignerOfAnotherKeySendsNoTokenRequest proves that a holder that
// names another public key than its signer proves ends the login before AWS
// can bind a refresh token to the wrong key.
func TestLogin_SignerOfAnotherKeySendsNoTokenRequest(t *testing.T) {
	signer, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	other, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	provider := awstest.NewProvider(t)
	callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}

	result, err := Login(t.Context(), LoginOptions{
		Region:                "us-east-1",
		Callback:              callback,
		TokenEndpointOverride: provider.TokenEndpoint(),
		Timeout:               10 * time.Second,
		KeyHolder: newHardwareHolder(KeyKindTPM, &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{
			Key: opaqueKey{signer}, PublicKey: &other.PrivateKey.PublicKey,
		}}),
	}, func(authURL string) {
		deliverCallback(t, callback, authURL, "test-code", "")
	})

	require.ErrorIs(t, err, ErrTokenExchangeFailed)
	require.ErrorIs(t, err, ErrDPoPKeyMismatch)
	assert.Nil(t, result)
	assert.Empty(t, provider.Requests())
}

// TestClient_ProofWithAPrivateMemberIsNotSent proves that a proof whose key
// holds more than its public half reaches no server, for a client that expects
// no particular key, and that the error does not repeat the member's value.
func TestClient_ProofWithAPrivateMemberIsNotSent(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	jwk := software.PublicJWK()

	for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "D", "\\u0064"} {
		header := fmt.Sprintf(`{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":%q,"y":%q,"%s":"c2VjcmV0"}}`,
			jwk.X, jwk.Y, member)
		proof := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.c2ln"
		for name, call := range tokenCalls {
			t.Run(member+" "+name, func(t *testing.T) {
				provider := awstest.NewProvider(t)
				client, err := NewClientWithProofKey(&ClientConfig{
					Region:                "us-east-1",
					TokenEndpointOverride: provider.TokenEndpoint(),
				}, funcKey(func(*oidc.DPoPProofOptions) (string, error) { return proof, nil }))
				require.NoError(t, err)

				err = call(t.Context(), client)
				require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
				assert.NotContains(t, err.Error(), "c2VjcmV0")
				assert.Empty(t, provider.Requests())
			})
		}
	}
}

// TestProofThatDoesNotDecodeIsNotQuoted proves that the error of a proof whose
// header does not decode holds no text of the proof: the decoder's own error
// quotes the name of a repeated member.
func TestProofThatDoesNotDecodeIsNotQuoted(t *testing.T) {
	const marked = "marked-c2VjcmV0"
	twice := fmt.Sprintf(`"%s":1,"%s":2`, marked, marked)

	for name, header := range map[string]string{
		"twice in the header":     `{"typ":"dpop+jwt","alg":"ES256",` + twice + `}`,
		"twice in the key":        `{"typ":"dpop+jwt","alg":"ES256","jwk":{` + twice + `}}`,
		"twice deep in a member":  `{"typ":"dpop+jwt","alg":"ES256","jwk":{"x":[{` + twice + `}]}}`,
		"broken after the member": `{"typ":"dpop+jwt","` + marked + `":{"a":?}}`,
	} {
		proof := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.c2ln"
		for operation, call := range tokenCalls {
			t.Run(name+" "+operation, func(t *testing.T) {
				client, transport := newCountingClient(t, funcKey(func(*oidc.DPoPProofOptions) (string, error) {
					return proof, nil
				}))

				err := call(t.Context(), client)
				require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
				var decoding *jsontext.SyntacticError
				require.NotErrorAs(t, err, &decoding)
				wrapped := fmt.Errorf("wrapped: %w", err)
				for _, text := range []string{err.Error(), wrapped.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%+v", wrapped)} {
					assert.NotContains(t, text, marked)
				}
				assert.Zero(t, transport.requests.Load())
			})
		}
	}
}

// TestProofWithAKeyInAnotherMemberIsNotSent proves that a login and a refresh
// send no request when the header of a proof holds a private key outside its
// jwk, however deep.
func TestProofWithAKeyInAnotherMemberIsNotSent(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	jwk := software.PublicJWK()
	const private = `{"kty":"EC","crv":"P-256","d":"c2VjcmV0"}`

	for name, members := range map[string]struct{ inHeader, inKey string }{
		"header member":               {inHeader: `"kid":` + private + `,`},
		"deep in an object":           {inHeader: `"ext":{"a":{"b":` + private + `}},`},
		"deep in an array":            {inHeader: `"x5c":[[1,` + private + `]],`},
		"deep in a member of the key": {inKey: `"use":{"a":[` + private + `]},`},
	} {
		header := fmt.Sprintf(`{%s"typ":"dpop+jwt","alg":"ES256","jwk":{%s"kty":"EC","crv":"P-256","x":%q,"y":%q}}`,
			members.inHeader, members.inKey, jwk.X, jwk.Y)
		proof := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.c2ln"
		key := funcKey(func(*oidc.DPoPProofOptions) (string, error) { return proof, nil })

		t.Run("login "+name, func(t *testing.T) {
			transport := &countingTransport{}
			callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}
			result, err := Login(t.Context(), LoginOptions{
				Region:     "us-east-1",
				Callback:   callback,
				HTTPClient: &http.Client{Transport: transport},
				Timeout:    10 * time.Second,
				KeyHolder: newHardwareHolder(KeyKindTPM, &fakeHolder{ref: "key-1", key: &HeldKey{
					Key: key, PublicKey: &software.PrivateKey.PublicKey,
				}}),
			}, func(authURL string) {
				deliverCallback(t, callback, authURL, "test-code", "")
			})
			require.ErrorIs(t, err, ErrTokenExchangeFailed)
			require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
			assert.NotContains(t, err.Error(), "c2VjcmV0")
			assert.Nil(t, result)
			assert.Zero(t, transport.requests.Load())
		})

		t.Run("refresh "+name, func(t *testing.T) {
			client, transport := newCountingClient(t, key)
			_, _, err := RefreshCredentials(t.Context(), client, "refresh")
			require.ErrorIs(t, err, ErrRefreshFailed)
			require.ErrorIs(t, err, ErrInvalidDPoPPublicKey)
			assert.NotContains(t, err.Error(), "c2VjcmV0")
			assert.Zero(t, transport.requests.Load())
		})
	}
}

// TestLogin_AnotherKeyAfterTheNonceChallengeIsNotSent proves that the proof of
// each attempt is checked, not only the first: a signer that changes its key
// once the endpoint asks for a nonce gets no second request out.
func TestLogin_AnotherKeyAfterTheNonceChallengeIsNotSent(t *testing.T) {
	expected, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	other, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	thumbprint, err := awstest.Thumbprint(&expected.PrivateKey.PublicKey)
	require.NoError(t, err)
	provider := awstest.NewProvider(t)
	callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}
	key := funcKey(func(opts *oidc.DPoPProofOptions) (string, error) {
		if opts.Nonce == "" {
			return expected.GenerateProof(opts)
		}
		return other.GenerateProof(opts)
	})

	result, err := Login(t.Context(), LoginOptions{
		Region:                "us-east-1",
		Callback:              callback,
		TokenEndpointOverride: provider.TokenEndpoint(),
		Timeout:               10 * time.Second,
		KeyHolder: newHardwareHolder(KeyKindTPM, &fakeHolder{ref: "key-1", key: &HeldKey{
			Key: key, PublicKey: &expected.PrivateKey.PublicKey,
		}}),
	}, func(authURL string) {
		deliverCallback(t, callback, authURL, "test-code", "")
	})

	require.ErrorIs(t, err, ErrTokenExchangeFailed)
	require.ErrorIs(t, err, ErrDPoPKeyMismatch)
	assert.Nil(t, result)
	requests := provider.Requests()
	require.Len(t, requests, 1)
	assert.Equal(t, awstest.RefusedNonce, requests[0].Refusal)
	assert.Equal(t, thumbprint, requests[0].Thumbprint)
}

// TestRefresh_NeedsTheKeyOfTheLogin proves that the refresh token of a login is
// of use only to a client that signs with the key the login was made with.
func TestRefresh_NeedsTheKeyOfTheLogin(t *testing.T) {
	signer, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	other, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	provider := awstest.NewProvider(t)
	callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}

	result, err := Login(t.Context(), LoginOptions{
		Region:                "us-east-1",
		Callback:              callback,
		TokenEndpointOverride: provider.TokenEndpoint(),
		Timeout:               10 * time.Second,
		KeyHolder: newHardwareHolder(KeyKindTPM, &fakeHolder{ref: "key-1", key: &HeldKey{
			Key: opaqueKey{signer}, PublicKey: &signer.PrivateKey.PublicKey,
		}}),
	}, func(authURL string) {
		deliverCallback(t, callback, authURL, "test-code", "")
	})
	require.NoError(t, err)

	refresh := func(key *oidc.DPoPKey) (awstest.Request, error) {
		client, err := NewClientWithProofKey(&ClientConfig{
			Region:                "us-east-1",
			TokenEndpointOverride: provider.TokenEndpoint(),
		}, opaqueKey{key})
		require.NoError(t, err)
		_, _, err = RefreshCredentials(t.Context(), client, result.TokenResponse.RefreshToken)
		requests := provider.Requests()
		return requests[len(requests)-1], err
	}

	last, err := refresh(other)
	require.ErrorIs(t, err, ErrRefreshFailed)
	assert.Equal(t, awstest.RefusedRefreshHolder, last.Refusal)

	last, err = refresh(signer)
	require.NoError(t, err)
	assert.True(t, last.Accepted())
	assert.Equal(t, result.KeyThumbprint, last.Thumbprint)
}

// TestClient_ProofMadeAsTheContextEndsIsNotSent proves that a proof is dropped
// when the context ended before the signer returned it.
func TestClient_ProofMadeAsTheContextEndsIsNotSent(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	for name, call := range tokenCalls {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, transport := newCountingClient(t, funcKey(func(opts *oidc.DPoPProofOptions) (string, error) {
				cancel()
				return software.GenerateProof(opts)
			}))

			require.ErrorIs(t, call(ctx, client), context.Canceled)
			assert.Zero(t, transport.requests.Load())
		})
	}
}

// TestClient_EndedContextAsksNoSigner proves that nobody is asked to approve a
// proof for an operation that is already over.
func TestClient_EndedContextAsksNoSigner(t *testing.T) {
	for name, call := range tokenCalls {
		t.Run(name, func(t *testing.T) {
			asked := false
			client, transport := newCountingClient(t, funcKey(func(*oidc.DPoPProofOptions) (string, error) {
				asked = true
				return "", nil
			}))
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			require.ErrorIs(t, call(ctx, client), context.Canceled)
			assert.False(t, asked)
			assert.Zero(t, transport.requests.Load())
		})
	}
}

// TestDeviceFailsWhileItSigns proves that a caller can tell which device failed
// and why, when the failure comes only with the proof, and that no token
// request is sent.
func TestDeviceFailsWhileItSigns(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	outOfRange := errors.New("phone is out of range")
	key := funcKey(func(*oidc.DPoPProofOptions) (string, error) {
		return "", &KeyUnavailableError{Kind: KeyKindPhone, Cause: outOfRange}
	})
	requireDeviceError := func(t *testing.T, err, operation error) {
		t.Helper()
		require.ErrorIs(t, err, operation)
		require.ErrorIs(t, err, ErrDPoPKeyUnavailable)
		require.ErrorIs(t, err, outOfRange)
		var unavailable *KeyUnavailableError
		require.ErrorAs(t, err, &unavailable)
		assert.Equal(t, KeyKindPhone, unavailable.Kind)
	}

	t.Run("exchange", func(t *testing.T) {
		provider := awstest.NewProvider(t)
		callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}
		result, err := Login(t.Context(), LoginOptions{
			Region:                "us-east-1",
			Callback:              callback,
			TokenEndpointOverride: provider.TokenEndpoint(),
			Timeout:               10 * time.Second,
			KeyHolder: newHardwareHolder(KeyKindPhone, &fakeHolder{kind: KeyKindPhone, ref: "key-1", key: &HeldKey{
				Key: key, PublicKey: &software.PrivateKey.PublicKey,
			}}),
		}, func(authURL string) {
			deliverCallback(t, callback, authURL, "test-code", "")
		})
		requireDeviceError(t, err, ErrTokenExchangeFailed)
		assert.Nil(t, result)
		assert.Empty(t, provider.Requests())
	})

	t.Run("refresh", func(t *testing.T) {
		provider := awstest.NewProvider(t)
		client, err := NewClientWithProofKey(&ClientConfig{
			Region:                "us-east-1",
			TokenEndpointOverride: provider.TokenEndpoint(),
		}, key)
		require.NoError(t, err)
		_, _, err = RefreshCredentials(t.Context(), client, "refresh")
		requireDeviceError(t, err, ErrRefreshFailed)
		assert.Empty(t, provider.Requests())
	})
}
