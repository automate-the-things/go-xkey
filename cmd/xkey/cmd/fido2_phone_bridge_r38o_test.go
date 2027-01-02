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

//go:build ble

package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// r38oQuoteTPM attests and records that it was closed.
type r38oQuoteTPM struct {
	attestQuoteTPM
	closed bool
}

func (m *r38oQuoteTPM) Close() error {
	m.closed = true
	return nil
}

// The bridge of "xkey fido2" attests from the TPM it enrolls from. A store
// that fails costs it enrollment only.
func TestNewPhoneBridge_StoreFailureLeavesAttestation(t *testing.T) {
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
			tt.setup(t)
			device := filepath.Join(t.TempDir(), "tpmrm0")
			require.NoError(t, os.WriteFile(device, nil, 0o600))
			tpm := &r38oQuoteTPM{}
			original := openPhoneBridgeTPM
			openPhoneBridgeTPM = func(cfg *pairing.TPMEnrollerConfig) (pairing.TPMEnrollerCloser, error) {
				require.Empty(t, cfg.StoreDir, "the second open has no store")
				require.Equal(t, device, cfg.Device)
				return tpm, nil
			}
			t.Cleanup(func() { openPhoneBridgeTPM = original })

			cfg := &XKMSdBridgeConfig{Enabled: true, TPMEnrollment: true, TPMDevice: device}
			bridge, collaborators, closer, err := newPhoneBridge(&baseSDKClient{}, &cobra.Command{}, testListenDevice, cfg, nil, discardLogger())
			require.NoError(t, err)
			defer collaborators.Close()

			nonce := attestNonce()
			raw, err := json.Marshal(bridge.HandleRequest(t.Context(),
				pairingproto.NewRequest(pairingproto.MethodRemoteAttestDevice, &pairingproto.RemoteAttestDeviceParams{Nonce: nonce})))
			require.NoError(t, err)
			checkAttestAnswer(t, raw, nonce, 0, device)
			require.Equal(t, pairingproto.ErrorCodeAttestFailed, r38oEnrollCode(t, bridge))

			require.NotNil(t, closer, "the bridge owns the TPM it opened")
			require.NoError(t, closer.Close())
			require.True(t, tpm.closed)
		})
	}
}
