// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"
)

// newRotateTestClient returns a mock client whose vault has the one
// passphrase factor f-1.
func newRotateTestClient(t *testing.T) *mockPasswordStoreClient {
	t.Helper()
	mock := newVaultTestClient(t)
	mock.vaultStatusResp = &transport.PasswordVaultStatusResponse{
		Initialized: true,
		Factors:     []transport.PasswordVaultFactor{{ID: "f-1", Factor: "passphrase", Label: "laptop"}},
	}
	return mock
}

func TestPasswordVaultRotate_NoNewPassphraseSendsNothing(t *testing.T) {
	mock := newRotateTestClient(t)

	out, err := runPasswordVault(t, mock, "rotate", "--factor-id", "f-1")
	require.ErrorIs(t, err, ErrPasswordMissingPassphrase)
	assert.Nil(t, mock.lastRotateReq)
	assert.NotContains(t, out, "Vault factor rotated")
}

func TestPasswordVaultRotate_ServerRefuses(t *testing.T) {
	// The second factor is one the vault does not have: the server decides.
	for _, factorID := range []string{"f-1", "f-unknown"} {
		t.Run(factorID, func(t *testing.T) {
			mock := newRotateTestClient(t)
			mock.vaultEnrollErr = errVaultServer
			t.Setenv("XKEY_VAULT_PASSPHRASE", "rotated phrase")

			out, err := runPasswordVault(t, mock, "rotate", "--factor-id", factorID)
			require.ErrorIs(t, err, ErrPasswordVaultRotateFailed)
			require.ErrorIs(t, err, errVaultServer)
			require.NotNil(t, mock.lastRotateReq)
			assert.Equal(t, factorID, mock.lastRotateReq.FactorID)
			assert.NotContains(t, out, "Vault factor rotated")
		})
	}
}

func TestPasswordVaultRecover_NewFactorCannotBePrepared(t *testing.T) {
	mock := newVaultTestClient(t)
	t.Setenv("XKEY_VAULT_RECOVERY_CODE", "OLD-CODE")
	original := localKeyBackends
	localKeyBackends = func(*cobra.Command) (vaulttoken.Lookup, error) { return nil, errNoBackendHere }
	t.Cleanup(func() { localKeyBackends = original })

	out, err := runPasswordVault(t, mock, "recover", "--key-factor", "tpm", "--key-backend", "tpm2", "--key-id", "vault-tpm")
	require.ErrorIs(t, err, ErrPasswordVaultRecoverFailed)
	require.ErrorIs(t, err, errNoBackendHere)
	assert.Nil(t, mock.lastRecoverReq)
	assert.NotContains(t, out, "Vault recovered")
}
