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
	"encoding/json"
	"errors"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// r38oEnrollCode asks bridge for an enrollment package and returns the code
// of the error on the wire.
func r38oEnrollCode(t *testing.T, bridge *pairing.Bridge) int {
	t.Helper()
	resp := bridge.HandleRequest(t.Context(),
		pairingproto.NewRequest(pairingproto.MethodRemoteGetTCGCSRIDevID, &pairingproto.RemoteGetTCGCSRIDevIDParams{}))
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	answer := decodeListenResponse(t, raw)
	require.NotNil(t, answer.Error)
	return answer.Error.Code
}

// A store that does not open and a data directory that is not there both
// reach the phone as a TPM this host cannot use, and attestation works.
func TestListenBridge_StoreFailureHasItsCodeOnTheWire(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T)
	}{
		{name: "store will not open", setup: func(t *testing.T) { t.Setenv("XKEY_DATA_DIR", c704dFileBlocker(t)) }},
		{name: "no data directory", setup: func(t *testing.T) {
			original := enrollmentDataDir
			enrollmentDataDir = func(string) (string, error) { return "", errors.New("r38o: no data directory") }
			t.Cleanup(func() { enrollmentDataDir = original })
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolatedListenHome(t)
			c704dStubAttestationTPM(t, attestQuoteTPM{}, nil)
			tt.setup(t)

			tpm, storeErr, err := initTPMForAttestation("", "", true, discardLogger())
			require.NoError(t, err)
			attestor, err := pairing.NewLaptopAttestor(&pairing.LaptopAttestorConfig{
				Mode: pairing.AttestationModeTPM2, TPM: tpm, Logger: discardLogger(),
			})
			require.NoError(t, err)
			_, err = attestor.GenerateAttestation(attestNonce())
			require.NoError(t, err, "attestation works without the store")

			enroller, closer, enrollErr := resolveListenEnroller(true, tpm, storeErr, "", "", discardLogger())
			require.Nil(t, closer)
			bridgeCfg, collaborators := buildListenBridgeConfig(&cobra.Command{}, discardLogger(),
				&XKMSdBridgeConfig{Enabled: true}, testListenDevice, enroller, enrollErr, nil)
			defer collaborators.Close()
			bridge, err := pairing.NewBridge(&baseSDKClient{}, bridgeCfg)
			require.NoError(t, err)
			require.Equal(t, pairingproto.ErrorCodeAttestFailed, r38oEnrollCode(t, bridge))
		})
	}
}
