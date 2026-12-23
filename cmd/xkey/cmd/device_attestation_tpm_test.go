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
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// attestQuoteTPM answers the TPM calls the attestation answer makes with a
// fixed quote; any other call panics on the nil embedded interface.
type attestQuoteTPM struct {
	xkms.TrustedPlatformModule
}

func (attestQuoteTPM) Quote(_ []uint, nonce []byte) (xkms.Quote, error) {
	return xkms.Quote{Quoted: []byte("quoted"), Signature: []byte("signature"), Nonce: nonce}, nil
}

func (attestQuoteTPM) IAKCertificate() (*x509.Certificate, error) { return nil, nil }

func (attestQuoteTPM) EKCertificate() (*x509.Certificate, error) { return nil, nil }

func (attestQuoteTPM) FixedProperties() (*xkms.PropertiesFixed, error) { return nil, nil }

func TestAttestationTPMOpenErr(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "tpmrm0")
	require.NoError(t, os.WriteFile(present, nil, 0o600))
	cause := errors.New("open: permission denied")

	assert.NoError(t, attestationTPMOpenErr(present, nil), "no open error, nothing to report")

	err := attestationTPMOpenErr(filepath.Join(dir, "missing"), cause)
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured, "no device node is no TPM")
	assert.NotErrorIs(t, err, pairingproto.ErrTPMUnavailable)

	err = attestationTPMOpenErr(present, cause)
	assert.ErrorIs(t, err, pairingproto.ErrTPMUnavailable, "a device node that will not open is a TPM xkey cannot reach")
	assert.ErrorIs(t, err, cause, "the cause is kept for the log")
}

func TestAttestationTPMOpenErr_EmptyPathIsTheDefaultDevice(t *testing.T) {
	var statted string
	orig := statAttestationTPM
	statAttestationTPM = func(name string) (os.FileInfo, error) {
		statted = name
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { statAttestationTPM = orig })

	err := attestationTPMOpenErr("", errors.New("no such device"))
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
	assert.Equal(t, defaultTPMDevice, statted)
}

func TestAttestationModeLine(t *testing.T) {
	unavailable := &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMUnavailable, Cause: errors.New("denied")}
	assert.Equal(t, "Attestation mode: TPM2 (hardware)",
		attestationModeLine(pairing.AttestationModeAuto, attestQuoteTPM{}, nil))
	assert.Equal(t, "Attestation mode: none (no TPM evidence)",
		attestationModeLine(pairing.AttestationModeAuto, nil, pairingproto.ErrTPMNotConfigured))
	assert.Contains(t, attestationModeLine(pairing.AttestationModeAuto, nil, unavailable), "cannot open")
	assert.Contains(t, attestationModeLine(pairing.AttestationModeSoftware, nil, nil), "Attestation mode: none (no TPM evidence")
	for _, mode := range []pairing.AttestationMode{pairing.AttestationModeAuto, pairing.AttestationModeSoftware} {
		assert.NotContains(t, attestationModeLine(mode, nil, nil), "software attestation")
	}
}

// TestListenHandler_AttestDeviceAnswers drives remote.attestDevice through
// the handler listen and relay share, once per mode, and checks the JSON as
// it is sent to the phone.
func TestListenHandler_AttestDeviceAnswers(t *testing.T) {
	unavailable := &pairingproto.SentinelCauseError{
		Sentinel: pairingproto.ErrTPMUnavailable,
		Cause:    errors.New("open /dev/tpmrm0: permission denied"),
	}
	tests := []struct {
		name     string
		tpm      xkms.TrustedPlatformModule
		openErr  error
		mode     pairing.AttestationMode
		wantCode int // 0: a result
	}{
		{name: "auto with a TPM", tpm: attestQuoteTPM{}, mode: pairing.AttestationModeAuto},
		{name: "tpm2 with a TPM", tpm: attestQuoteTPM{}, mode: pairing.AttestationModeTPM2},
		{name: "software with a TPM", tpm: attestQuoteTPM{}, mode: pairing.AttestationModeSoftware, wantCode: pairingproto.ErrorCodeAttestUnsupported},
		{name: "auto without a TPM", mode: pairing.AttestationModeAuto, openErr: pairingproto.ErrTPMNotConfigured, wantCode: pairingproto.ErrorCodeAttestUnsupported},
		{name: "auto without an open error", mode: pairing.AttestationModeAuto, wantCode: pairingproto.ErrorCodeAttestUnsupported},
		{name: "tpm2 without a TPM", mode: pairing.AttestationModeTPM2, wantCode: pairingproto.ErrorCodeAttestUnsupported},
		{name: "software without a TPM", mode: pairing.AttestationModeSoftware, wantCode: pairingproto.ErrorCodeAttestUnsupported},
		{name: "auto with a TPM that will not open", mode: pairing.AttestationModeAuto, openErr: unavailable, wantCode: pairingproto.ErrorCodeAttestFailed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, err := newListenRequestHandler(discardLogger(), tt.tpm, tt.openErr, tt.mode, nil)
			require.NoError(t, err)

			nonce := make([]byte, 32)
			for i := range nonce {
				nonce[i] = byte(0x40 + i)
			}
			raw, err := handler.HandleRequest(t.Context(),
				mustEncodeRequest(t, pairingproto.MethodRemoteAttestDevice, &pairingproto.RemoteAttestDeviceParams{Nonce: nonce}))
			require.NoError(t, err)

			var wire map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &wire))
			resp := decodeListenResponse(t, raw)

			if tt.wantCode != 0 {
				require.NotNil(t, resp.Error)
				assert.Equal(t, tt.wantCode, resp.Error.Code)
				assert.NotContains(t, wire, "result", "an error answer has no result")
				assert.NotContains(t, resp.Error.Message, "/dev/tpmrm0", "the cause stays in the log")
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
		})
	}
}
