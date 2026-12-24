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
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws/awstest"
)

// TestLogin_ProofVerifiedByTheProvider proves that the proofs of a login and
// of the refreshes after it verify at the token endpoint, all signed by the
// one key the login returns.
func TestLogin_ProofVerifiedByTheProvider(t *testing.T) {
	provider := awstest.NewProvider(t)
	callback := oidc.Callback{Host: "127.0.0.1", Port: freeLoopbackPort(t)}

	result, err := Login(t.Context(), LoginOptions{
		Region:                "us-east-1",
		Callback:              callback,
		TokenEndpointOverride: provider.TokenEndpoint(),
		Timeout:               10 * time.Second,
	}, func(authURL string) {
		deliverCallback(t, callback, authURL, "test-code", "")
	})
	require.NoError(t, err)
	require.True(t, result.TokenResponse.HasCredentials())

	client, err := NewClient(&ClientConfig{
		Region:                "us-east-1",
		TokenEndpointOverride: provider.TokenEndpoint(),
	}, result.DPoPKey)
	require.NoError(t, err)

	// The second refresh uses the token the first one was given.
	refreshToken := result.TokenResponse.RefreshToken
	for range 2 {
		tokens, next, err := RefreshCredentials(context.Background(), client, refreshToken)
		require.NoError(t, err)
		assert.True(t, tokens.HasCredentials())
		assert.NotEqual(t, refreshToken, next)
		refreshToken = next
	}

	thumbprint, err := awstest.Thumbprint(&result.DPoPKey.PrivateKey.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, []string{thumbprint}, provider.Thumbprints())

	var accepted []string
	for _, request := range provider.Requests() {
		if request.Accepted() {
			accepted = append(accepted, request.GrantType)
			continue
		}
		assert.Equal(t, awstest.RefusedNonce, request.Refusal, "only the nonce challenge refuses a request")
	}
	assert.Equal(t, []string{"authorization_code", "refresh_token", "refresh_token"}, accepted)
}
