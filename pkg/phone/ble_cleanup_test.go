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

package phone

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// boolCleanupBLE is a plainBLETransport with the earlier form of
// CleanStaleBlueZEntry, which reports whether an entry was removed.
type boolCleanupBLE struct {
	*plainBLETransport
}

func (b *boolCleanupBLE) CleanStaleBlueZEntry(address string) bool {
	return b.fake.RemoveStaleBlueZEntry(address)
}

// boolCleanupOptionalBLE is a boolCleanupBLE with the optional methods.
type boolCleanupOptionalBLE struct {
	*boolCleanupBLE
}

func (b *boolCleanupOptionalBLE) ConnectUnconfirmed(ctx context.Context, address string) error {
	return b.fake.ConnectUnconfirmed(ctx, address)
}

func (b *boolCleanupOptionalBLE) KeepTrust() { b.fake.KeepTrust() }

// TestNewPhoneKeyBackendWithTransport_CleanupForms proves a transport with
// either form of CleanStaleBlueZEntry gets the Bluetooth steps, and that the
// phone is scanned again unless the transport reports that nothing was removed.
func TestNewPhoneKeyBackendWithTransport_CleanupForms(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const saved = "11:22:33:44:55:66"
	noResult := func(p *plainBLETransport) pairingproto.Transport { return p }
	boolResult := func(p *plainBLETransport) pairingproto.Transport { return &boolCleanupBLE{p} }
	tests := []struct {
		name       string
		transport  func(*plainBLETransport) pairingproto.Transport
		staleEntry bool
		wantScans  int
	}{
		{name: "no result", transport: noResult, wantScans: 2},
		{name: "bool, entry removed", transport: boolResult, staleEntry: true, wantScans: 2},
		{name: "bool, nothing removed", transport: boolResult, wantScans: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeBLETransport{scanResults: []ScanResult{{Address: saved}}, staleEntry: tc.staleEntry}
			transport := tc.transport(&plainBLETransport{Transport: fake, fake: fake})
			backend := newBLEConnectFixtureOver(t, &PhoneKeyBackendConfig{
				TrustNewDevices: true,
				DeviceAddress:   saved,
			}, transport, fake, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			require.NoError(t, backend.Connect(ctx))
			scans, attempts, cleans, _ := fake.snapshot()
			assert.Equal(t, tc.wantScans, scans, "scans")
			assert.Equal(t, []string{saved}, cleans, "cleaned addresses")
			assert.Equal(t, []connectAttempt{{address: saved, bonded: saved}}, attempts)
			assert.Equal(t, saved, backend.ConnectedAddress())
		})
	}
}

// TestNewPhoneKeyBackendWithTransport_BoolCleanupKeepsOptionalMethods proves
// the optional methods of a transport with the earlier form are still used.
func TestNewPhoneKeyBackendWithTransport_BoolCleanupKeepsOptionalMethods(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const saved = "11:22:33:44:55:66"
	phoneKey, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(phoneKey.Destroy)
	desktopSide, phoneSide := newPipeTransports()
	fake := &fakeBLETransport{inner: desktopSide} // no scan finds the phone
	transport := &boolCleanupOptionalBLE{&boolCleanupBLE{&plainBLETransport{Transport: fake, fake: fake}}}
	backend, err := NewPhoneKeyBackendWithTransport(&PhoneKeyBackendConfig{
		ExpectedRemoteStatic: phoneKey.PublicBytes(), // only a proved phone keeps the trust
		DeviceAddress:        saved,
		Logger:               slog.New(slog.DiscardHandler),
	}, transport)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	paired := make(chan *bootstrap.NoiseSession, 1)
	go func() { paired <- runKeyedResponder(t, phoneSide, phoneKey) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))
	waitFor(t, paired, "the phone's side of the handshake")
	assert.Equal(t, saved, backend.ConnectedAddress())
	assert.True(t, fake.trustKept(), "a phone that proved the pinned key keeps the trust")

	bleTransport, ok := asBLECapable(transport)
	require.True(t, ok)
	assert.Implements(t, (*interface{ KeepTrust() })(nil), optionalBLE(bleTransport))
}

// TestBoolCleanupAdapter_CleanStaleBlueZEntry proves the form without a result
// reaches the transport too.
func TestBoolCleanupAdapter_CleanStaleBlueZEntry(t *testing.T) {
	t.Parallel()

	const saved = "11:22:33:44:55:66"
	fake := &fakeBLETransport{}
	bleTransport, ok := asBLECapable(&boolCleanupBLE{&plainBLETransport{Transport: fake, fake: fake}})
	require.True(t, ok)
	bleTransport.CleanStaleBlueZEntry(saved)
	_, _, cleans, _ := fake.snapshot()
	assert.Equal(t, []string{saved}, cleans)
}
