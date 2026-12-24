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
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
)

// stoppableKey is a ContextProofKey that waits for a device that never
// answers, and counts the calls that ended with their context.
type stoppableKey struct {
	ProofKey
	stopped atomic.Int32
}

func (k *stoppableKey) GenerateProofContext(ctx context.Context, _ *oidc.DPoPProofOptions) (string, error) {
	<-ctx.Done()
	k.stopped.Add(1)
	return "", ctx.Err()
}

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
		KeyHolder: &fakeHolder{kind: KeyKindTPM, ref: "key-1", key: &HeldKey{
			Key: opaqueKey{signer}, PublicKey: &other.PrivateKey.PublicKey,
		}},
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

// TestRefresh_ChecksTheExpectedThumbprint proves that a refresh signs only
// with the key its client expects.
func TestRefresh_ChecksTheExpectedThumbprint(t *testing.T) {
	signer, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	other, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)
	provider := awstest.NewProvider(t)
	token, err := provider.IssueRefreshToken(&signer.PrivateKey.PublicKey)
	require.NoError(t, err)

	refresh := func(expected *oidc.DPoPKey) error {
		thumbprint, err := Thumbprint(&expected.PrivateKey.PublicKey)
		require.NoError(t, err)
		client, err := NewClientWithProofKey(&ClientConfig{
			Region:                "us-east-1",
			TokenEndpointOverride: provider.TokenEndpoint(),
			KeyThumbprint:         thumbprint,
		}, opaqueKey{signer})
		require.NoError(t, err)
		_, _, err = RefreshCredentials(t.Context(), client, token)
		return err
	}

	err = refresh(other)
	require.ErrorIs(t, err, ErrRefreshFailed)
	require.ErrorIs(t, err, ErrDPoPKeyMismatch)
	assert.Empty(t, provider.Requests())

	require.NoError(t, refresh(signer))
	assert.NotEmpty(t, provider.Requests())
}

// TestClient_BlockedSignerReturnsWhenTheContextEnds proves that a signer that
// does not answer holds up neither operation, and that its late proof is
// dropped. The bubble fails the test when a goroutine stays blocked.
func TestClient_BlockedSignerReturnsWhenTheContextEnds(t *testing.T) {
	software, err := oidc.GenerateDPoPKey()
	require.NoError(t, err)

	for name, call := range tokenCalls {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var late atomic.Bool
				client, transport := newCountingClient(t, funcKey(func(opts *oidc.DPoPProofOptions) (string, error) {
					<-release
					late.Store(true)
					return software.GenerateProof(opts)
				}))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				returned := make(chan error, 1)
				go func() { returned <- call(ctx, client) }()

				synctest.Wait()
				assert.Empty(t, returned)
				cancel()
				require.ErrorIs(t, <-returned, context.Canceled)
				assert.False(t, late.Load())

				close(release)
				synctest.Wait()
				assert.True(t, late.Load())
				assert.Zero(t, transport.requests.Load())
			})
		})
	}
}

// TestClient_ContextReachesTheSigner proves that a signer that takes a context
// gets the one of the operation, and so stops with it.
func TestClient_ContextReachesTheSigner(t *testing.T) {
	for name, call := range tokenCalls {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := &stoppableKey{}
				client, transport := newCountingClient(t, key)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()

				require.ErrorIs(t, call(ctx, client), context.DeadlineExceeded)
				synctest.Wait()
				assert.EqualValues(t, 1, key.stopped.Load())
				assert.Zero(t, transport.requests.Load())
			})
		})
	}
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
			synctest.Test(t, func(t *testing.T) {
				var asked atomic.Bool
				client, transport := newCountingClient(t, funcKey(func(*oidc.DPoPProofOptions) (string, error) {
					asked.Store(true)
					return "", nil
				}))
				ctx, cancel := context.WithCancel(t.Context())
				cancel()

				require.ErrorIs(t, call(ctx, client), context.Canceled)
				// A signer on its own goroutine would run by now.
				synctest.Wait()
				assert.False(t, asked.Load())
				assert.Zero(t, transport.requests.Load())
			})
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
			KeyHolder: &fakeHolder{kind: KeyKindPhone, ref: "key-1", key: &HeldKey{
				Key: key, PublicKey: &software.PrivateKey.PublicKey,
			}},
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
