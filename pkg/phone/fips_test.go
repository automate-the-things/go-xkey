// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package phone

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
)

// noiseOutsideFIPS reports whether the calling test can run a Noise session in
// this process. The Noise static key is X25519, which crypto/ecdh refuses
// under GODEBUG=fips140=only (owner ruling 116: refuse what the stdlib
// refuses), so there it asserts the typed refusal, re-runs the test under
// fips140=off and returns false; the caller then returns.
func noiseOutsideFIPS(t *testing.T) bool {
	t.Helper()
	_, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: true})
	if !fipstest.OutsideFIPSAfterRefusal(t, err, bootstrap.ErrNoiseFIPSUnsupported) {
		return false
	}
	require.NoError(t, err)
	return true
}

// TestNewTCPPairingServer_SurfacesTheX25519Refusal pins the generated-key
// path: under fips140=only the stdlib's X25519 refusal must stay visible
// behind ErrTCPServerStartFailed instead of being replaced by it. The config
// opts in to TCP (SPEC row phone-tcp-opt-in), so the opt-in refusal cannot
// mask the X25519 one: it is the only config field set.
func TestNewTCPPairingServer_SurfacesTheX25519Refusal(t *testing.T) {
	srv, err := NewTCPPairingServer(&TCPPairingConfig{TCPOptIn: tcpOptInForTest()})
	if err != nil {
		require.ErrorIs(t, err, ErrTCPServerStartFailed)
	}
	if !fipstest.OutsideFIPSAfterRefusal(t, err, nil) {
		return
	}
	require.NoError(t, err)
	require.ErrorIs(t, srv.Stop(), ErrTCPServerNotRunning)
}
