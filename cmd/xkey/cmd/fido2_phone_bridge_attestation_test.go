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
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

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
				resolvePhoneBridgeEnroller = func(bool, xkms.TrustedPlatformModule, error, string, string, *slog.Logger) (pairing.TPMEnroller, io.Closer, error) {
					return attestQuoteTPM{}, nil, nil
				}
				t.Cleanup(func() { resolvePhoneBridgeEnroller = original })
			}
			cfg := &XKMSdBridgeConfig{Enabled: true, TPMEnrollment: tt.enroll}
			if tt.device != nil {
				cfg.TPMDevice = tt.device(t)
			}

			bridge, collaborators, closer, err := newPhoneBridge(&baseSDKClient{}, &cobra.Command{}, testListenDevice, cfg, nil, discardLogger())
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
