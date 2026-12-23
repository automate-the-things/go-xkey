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
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// attestNonce is the 32-byte nonce the attestation tests send.
func attestNonce() []byte {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
	}
	return nonce
}

// checkAttestAnswer checks the wire JSON of a remote.attestDevice answer:
// a tpm2 quote with no bootStateVerified field when wantCode is 0, otherwise
// an error with that code, no result, and no mention of devicePath.
func checkAttestAnswer(t *testing.T, raw []byte, nonce []byte, wantCode int, devicePath string) {
	t.Helper()
	var wire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &wire))
	resp := decodeListenResponse(t, raw)

	if wantCode != 0 {
		require.NotNil(t, resp.Error)
		assert.Equal(t, wantCode, resp.Error.Code)
		assert.NotContains(t, wire, "result", "an error answer has no result")
		if devicePath != "" {
			assert.NotContains(t, string(raw), devicePath, "the device path stays in the log")
		}
		return
	}

	require.Nil(t, resp.Error)
	result, err := pairingproto.DecodeResult[pairingproto.RemoteAttestDeviceResult](resp)
	require.NoError(t, err)
	assert.Equal(t, "tpm2", result.Format)
	assert.Equal(t, nonce, result.Nonce)
	assert.Equal(t, []byte("quoted"), result.QuoteData)
	assert.Equal(t, []byte("signature"), result.QuoteSignature)

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(wire["result"], &fields))
	assert.NotContains(t, fields, "bootStateVerified", "xkey cannot verify a boot state")
}

// TestNewPhoneBridge_AttestDeviceAnswers sends remote.attestDevice to the
// bridge "xkey fido2" builds for a phone and checks the answer with a TPM,
// with no TPM, and with a TPM that will not open.
func TestNewPhoneBridge_AttestDeviceAnswers(t *testing.T) {
	tests := []struct {
		name     string
		fakeTPM  bool
		enroll   bool
		device   func(t *testing.T) string
		wantCode int
	}{
		{name: "a TPM", fakeTPM: true, enroll: true},
		{
			name: "no device node", enroll: true,
			device:   func(t *testing.T) string { return filepath.Join(t.TempDir(), "tpmrm0") },
			wantCode: pairingproto.ErrorCodeAttestUnsupported,
		},
		{
			name: "a device that will not open", enroll: true,
			device:   func(t *testing.T) string { return t.TempDir() },
			wantCode: pairingproto.ErrorCodeAttestFailed,
		},
		{name: "enrollment off", wantCode: pairingproto.ErrorCodeAttestUnsupported},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolatedListenHome(t)
			if tt.fakeTPM {
				original := resolvePhoneBridgeEnroller
				resolvePhoneBridgeEnroller = func(bool, xkms.TrustedPlatformModule, string, string, *slog.Logger) (pairing.TPMEnroller, io.Closer, error) {
					return attestQuoteTPM{}, nil, nil
				}
				t.Cleanup(func() { resolvePhoneBridgeEnroller = original })
			}
			cfg := &XKMSdBridgeConfig{Enabled: true, TPMEnrollment: tt.enroll}
			if tt.device != nil {
				cfg.TPMDevice = tt.device(t)
			}

			bridge, collaborators, closer, err := newPhoneBridge(&baseSDKClient{}, &cobra.Command{}, testListenDevice, cfg, discardLogger())
			require.NoError(t, err)
			t.Cleanup(func() {
				collaborators.Close()
				if closer != nil {
					_ = closer.Close()
				}
			})

			nonce := attestNonce()
			resp := bridge.HandleRequest(t.Context(),
				pairingproto.NewRequest(pairingproto.MethodRemoteAttestDevice, &pairingproto.RemoteAttestDeviceParams{Nonce: nonce}))
			raw, err := json.Marshal(resp)
			require.NoError(t, err)
			checkAttestAnswer(t, raw, nonce, tt.wantCode, cfg.TPMDevice)
		})
	}
}
