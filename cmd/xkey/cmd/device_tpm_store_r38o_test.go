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
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

var (
	errR38oWithStore    = errors.New("r38o: the TPM does not open over the store")
	errR38oWithoutStore = errors.New("r38o: the TPM does not open")
)

// r38oStubAttestationTPM makes the attestation TPM fail to open over a store
// and answer without one with tpm and err. It returns the number of opens.
func r38oStubAttestationTPM(t *testing.T, tpm xkms.TrustedPlatformModule, err error) *int {
	t.Helper()
	t.Setenv("XKEY_DATA_DIR", t.TempDir())
	opens := 0
	original := newAttestationTPM
	newAttestationTPM = func(params *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
		opens++
		if params.Backend != nil {
			return nil, errR38oWithStore
		}
		return tpm, err
	}
	t.Cleanup(func() { newAttestationTPM = original })
	return &opens
}

func TestInitTPMForAttestation_OpensWithoutAStoreThatFailsTheTPM(t *testing.T) {
	tpm := &c704dClosingTPM{}
	opens := r38oStubAttestationTPM(t, tpm, nil)

	got, storeErr, err := initTPMForAttestation("", "", true, discardLogger())

	require.NoError(t, err, "attestation does not depend on the store")
	require.NotNil(t, got)
	require.ErrorIs(t, storeErr, errR38oWithStore, "enrollment reports the first error")
	require.Equal(t, 2, *opens)
	require.NoError(t, got.Close())
	require.True(t, tpm.closed)
}

func TestInitTPMForAttestation_ReportsTheTPMWhenTheStoreIsNotTheReason(t *testing.T) {
	opens := r38oStubAttestationTPM(t, nil, errR38oWithoutStore)

	got, storeErr, err := initTPMForAttestation("", "", true, discardLogger())

	require.ErrorIs(t, err, errR38oWithoutStore)
	require.NoError(t, storeErr)
	require.Nil(t, got)
	require.Equal(t, 2, *opens, "the TPM is tried once without the store")
}
