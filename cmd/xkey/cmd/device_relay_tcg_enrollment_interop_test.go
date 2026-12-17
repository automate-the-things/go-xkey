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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// The enrollment proof itself (TCP pairing, then the four enrollment
// requests from the handset through the relay to a bridge over a software
// TPM) is pkg/pairing's TestBridge_TCGEnrollmentInterop_PairedOverTCP. What
// is left here is what only this package can test: that the relay's
// unexported dispatcher, listenRequestHandler, hands the phone's enrollment
// requests to the bridge with their ID and generation intact.

const relayTCGFixtureDir = "../../../pkg/pairing/testdata/tcg-enrollment"

func TestListenRequestHandler_TCGEnrollmentInterop_DispatchesToBridge(t *testing.T) {
	var codes map[string]int
	codesJSON, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, "error-codes.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(codesJSON, &codes))

	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	methods := []string{
		pairingproto.MethodRemoteGetTCGCSRIDevID,
		pairingproto.MethodRemoteActivateCredential,
		pairingproto.MethodRemoteGetAttestationQuote,
		pairingproto.MethodRemoteStoreEnrollmentCerts,
	}

	// The two refusals only the bridge can give: no TPM configured, and a
	// TPM that could not be opened. A dispatcher that answered these
	// methods itself, or dropped them, could give neither.
	for _, tc := range []struct {
		name string
		cfg  *pairing.BridgeConfig
		code string
	}{
		{"no TPM", &pairing.BridgeConfig{Logger: logger}, "ATTESTATION_UNSUPPORTED"},
		{"TPM unreachable", &pairing.BridgeConfig{Logger: logger, TPMOpenErr: os.ErrPermission}, "ATTESTATION_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, err := pairing.NewBridge(&baseSDKClient{}, tc.cfg)
			require.NoError(t, err)
			handler, err := newListenRequestHandler(logger, nil, pairing.AttestationModeSoftware, bridge)
			require.NoError(t, err)

			for i, method := range methods {
				params, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, method+".request.json"))
				require.NoError(t, err)
				// Each request has its own nonzero generation, far from
				// its ID, so an echo of one as the other is caught.
				id, generation := uint64(i+1), uint64(0x7e57_0000+3*(i+1))
				request, err := json.Marshal(&pairingproto.Request{
					JSONRPC:    pairingproto.JSONRPCVersion,
					ID:         id,
					Generation: generation,
					Method:     method,
					Params:     json.RawMessage(params),
				})
				require.NoError(t, err)

				reply, err := handler.HandleRequest(context.Background(), request)
				require.NoError(t, err)
				var resp pairingproto.Response
				require.NoError(t, json.Unmarshal(reply, &resp))
				assert.Equal(t, id, resp.ID, "%s: the relay must echo the request's ID", method)
				assert.Equal(t, generation, resp.Generation, "%s: the relay must echo the request's generation, not its ID", method)
				require.NotNil(t, resp.Error, "%s: %s must fail", tc.name, method)
				assert.Empty(t, resp.Result)
				assert.Equal(t, codes[tc.code], resp.Error.Code, "%s: %s must answer the bridge's %s", tc.name, method, tc.code)
			}
		})
	}
}
