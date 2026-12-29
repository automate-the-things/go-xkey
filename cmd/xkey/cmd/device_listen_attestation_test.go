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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/phone"
)

// TestRunDeviceListen_AttestDeviceAnswers sends remote.attestDevice to the
// handler "xkey device listen" gives its peripheral, while the TPM is open,
// and checks the answer on each TPM state.
func TestRunDeviceListen_AttestDeviceAnswers(t *testing.T) {
	for _, tt := range attestTPMCases() {
		t.Run(tt.name, func(t *testing.T) {
			device := tt.setup(t)
			nonce := attestNonce()
			var raw []byte
			original := newBLEPeripheral
			newBLEPeripheral = func(cfg *phone.BLEPeripheralConfig) (*phone.BLEPeripheral, error) {
				raw = askAttestDevice(t, cfg.RequestHandler, nonce)
				return nil, phone.ErrBLEUnavailable
			}
			t.Cleanup(func() { newBLEPeripheral = original })

			pairedListenDevice(t)
			cmd := listenCommand(t)
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "auto"))
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "50ms"))
			if device != "" {
				require.NoError(t, setFlagForTest(t, cmd.Flags(), "tpm-device", device))
			}

			err := runDeviceListen(cmd, nil)
			require.ErrorIs(t, err, ErrDeviceBLEUnavailable)
			require.NotNil(t, raw, "the peripheral was built with the handler")
			checkAttestAnswer(t, raw, nonce, tt.wantCode, device)
		})
	}
}
