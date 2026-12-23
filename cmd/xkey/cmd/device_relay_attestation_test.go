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
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/phone"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// closableAttestTPM is attestQuoteTPM with the Close the commands call when
// they release the TPM they opened.
type closableAttestTPM struct {
	attestQuoteTPM
}

func (closableAttestTPM) Close() error { return nil }

// attestNonce is the 32-byte nonce the attestation tests send.
func attestNonce() []byte {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
	}
	return nonce
}

// askAttestDevice sends remote.attestDevice to handler and returns the wire
// answer.
func askAttestDevice(t *testing.T, handler phone.PeripheralRequestHandler, nonce []byte) []byte {
	t.Helper()
	raw, err := handler.HandleRequest(context.Background(),
		mustEncodeRequest(t, pairingproto.MethodRemoteAttestDevice, &pairingproto.RemoteAttestDeviceParams{Nonce: nonce}))
	require.NoError(t, err)
	return raw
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

// attestTPMCase is one TPM state the command-line pairing paths answer
// remote.attestDevice from.
type attestTPMCase struct {
	name string
	// setup stubs the TPM open and returns the --tpm-device value ("" for
	// the default).
	setup    func(t *testing.T) string
	wantCode int
}

// attestTPMCases are the TPM states listen and relay are tested with: a
// TPM, no device node, and a device node that will not open.
func attestTPMCases() []attestTPMCase {
	return []attestTPMCase{
		{name: "a TPM", setup: func(t *testing.T) string {
			c704dStubAttestationTPM(t, closableAttestTPM{}, nil)
			return ""
		}},
		{name: "no device node", wantCode: pairingproto.ErrorCodeAttestUnsupported, setup: func(t *testing.T) string {
			c704dStubAttestationTPM(t, nil, errC704dTPMOpenFailed)
			return filepath.Join(t.TempDir(), "tpmrm0")
		}},
		{name: "a device that will not open", wantCode: pairingproto.ErrorCodeAttestFailed, setup: func(t *testing.T) string {
			c704dStubAttestationTPM(t, nil, errC704dTPMOpenFailed)
			device := filepath.Join(t.TempDir(), "tpmrm0")
			require.NoError(t, os.WriteFile(device, nil, 0o600))
			return device
		}},
	}
}

// TestRunDeviceRelay_AttestDeviceAnswers sends remote.attestDevice to the
// handler "xkey device relay" gives its server, while the TPM is open, and
// checks the answer on each TPM state.
func TestRunDeviceRelay_AttestDeviceAnswers(t *testing.T) {
	errNoServer := errors.New("no server in this test")
	for _, tt := range attestTPMCases() {
		t.Run(tt.name, func(t *testing.T) {
			device := tt.setup(t)
			nonce := attestNonce()
			var raw []byte
			original := newTCPPairingServer
			newTCPPairingServer = func(cfg *phone.TCPPairingConfig) (*phone.TCPPairingServer, error) {
				raw = askAttestDevice(t, cfg.RequestHandler, nonce)
				return nil, errNoServer
			}
			t.Cleanup(func() { newTCPPairingServer = original })

			cmd, _ := pairedRelayCommand(t, "0s")
			require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "auto"))
			if device != "" {
				require.NoError(t, setFlagForTest(t, cmd.Flags(), "tpm-device", device))
			}

			err := runDeviceRelay(cmd, nil)
			if !relayOutsideFIPS(t, err) {
				return
			}
			require.ErrorIs(t, err, ErrDeviceRelayStartFailed)
			require.NotNil(t, raw, "the server was built with the handler")
			checkAttestAnswer(t, raw, nonce, tt.wantCode, device)
		})
	}
}

var _ xkms.TrustedPlatformModule = closableAttestTPM{}
