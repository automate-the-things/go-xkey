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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainBLETransport is a Bluetooth transport of a caller that implements only
// the methods of BLECapableTransport. They are spelled out: when the interface
// changes, this type does not meet it any more.
type plainBLETransport struct {
	pairingproto.Transport
	fake *fakeBLETransport
}

func (p *plainBLETransport) Scan(ctx context.Context) ([]ScanResult, error) { return p.fake.Scan(ctx) }

func (p *plainBLETransport) ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error {
	return p.fake.ConnectWithBondedAddress(ctx, address, bondedAddress)
}

func (p *plainBLETransport) Disconnect() error { return p.fake.Disconnect() }

func (p *plainBLETransport) ConnectedAddress() string { return p.fake.ConnectedAddress() }

func (p *plainBLETransport) CleanStaleBlueZEntry(address string) {
	p.fake.CleanStaleBlueZEntry(address)
}

func (p *plainBLETransport) DisconnectAndRemove() error { return p.fake.DisconnectAndRemove() }

// newPlainBLEFixture is newBLEConnectFixture over a plainBLETransport.
func newPlainBLEFixture(t *testing.T, cfg *PhoneKeyBackendConfig, fake *fakeBLETransport, failFirst int) *PhoneKeyBackend {
	t.Helper()
	plain := &plainBLETransport{Transport: fake, fake: fake}
	return newBLEConnectFixtureOver(t, cfg, plain, fake, failFirst)
}

// TestPhoneKeyBackend_ConnectBLE_PlainTransport proves a transport without the
// optional interfaces is used over Bluetooth. It cannot tell whether the
// cleanup removed the entry, so the phone is scanned again after it.
func TestPhoneKeyBackend_ConnectBLE_PlainTransport(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const saved = "11:22:33:44:55:66"
	fake := &fakeBLETransport{scanResults: []ScanResult{{Address: saved}}}
	backend := newPlainBLEFixture(t, &PhoneKeyBackendConfig{
		TrustNewDevices: true,
		DeviceAddress:   saved,
	}, fake, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(t, backend.Connect(ctx))
	scans, attempts, cleans, removes := fake.snapshot()
	assert.Equal(t, 2, scans, "scans")
	assert.Equal(t, []string{saved}, cleans, "cleaned addresses")
	assert.Equal(t, []connectAttempt{{address: saved, bonded: saved}}, attempts)
	assert.Zero(t, removes)
	assert.Equal(t, saved, backend.ConnectedAddress())
}

// unconfirmedBLETransport is a fakeBLETransport that also implements
// UnconfirmedConnector and counts its calls.
type unconfirmedBLETransport struct {
	*fakeBLETransport
	unconfirmed atomic.Int32
}

func (u *unconfirmedBLETransport) ConnectUnconfirmed(ctx context.Context, address string) error {
	u.unconfirmed.Add(1)
	return u.ConnectWithBondedAddress(ctx, address, address)
}

func (f *fakeBLETransport) disconnects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disconnectCalls
}

// TestPhoneKeyBackend_ConnectBLE_RecoveryFollowsTheScan proves the entry of the
// saved address is only disconnected when the scan of the attempt found no
// phone, and that a phone the scan did find is recovered with a removal.
func TestPhoneKeyBackend_ConnectBLE_RecoveryFollowsTheScan(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const (
		saved   = "11:22:33:44:55:66"
		rotated = "66:55:44:33:22:11"
	)
	at := func(address string) []ScanResult { return []ScanResult{{Address: address}} }
	tests := []struct {
		name            string
		scans           [][]ScanResult // the last one repeats
		scanErr         error
		staleEntry      bool
		failConnect     bool
		failHandshake   bool
		wantUnconfirmed int
		wantDisconnects int
		wantRemoves     int
	}{
		{name: "nothing found, connect fails", scans: [][]ScanResult{nil}, failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1},
		{name: "nothing found, handshake fails", scans: [][]ScanResult{nil}, failHandshake: true, wantUnconfirmed: 2, wantDisconnects: 1},
		{name: "scan fails, connect fails", scanErr: errFakeConnect, failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1},
		{name: "found, connect fails", scans: [][]ScanResult{at(saved)}, failConnect: true, wantRemoves: 1},
		{name: "found, handshake fails", scans: [][]ScanResult{at(saved)}, failHandshake: true, wantRemoves: 1},
		{name: "found at another address, connect fails", scans: [][]ScanResult{at(rotated)}, failConnect: true, wantRemoves: 1},
		{
			name: "gone after the cleanup, connect fails", scans: [][]ScanResult{at(saved), nil}, staleEntry: true,
			failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1,
		},
		{
			name: "found again after a failure", scans: [][]ScanResult{nil, at(saved)},
			failConnect: true, wantUnconfirmed: 1, wantDisconnects: 1,
		},
	}
	for _, tc := range tests {
		for _, plain := range []bool{false, true} {
			name := tc.name
			if plain {
				name += ", plain transport"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				fake := &fakeBLETransport{scanErr: tc.scanErr, staleEntry: tc.staleEntry}
				if n := len(tc.scans); n > 0 {
					fake.scanQueue, fake.scanResults = tc.scans[:n-1], tc.scans[n-1]
				}
				if tc.failConnect {
					fake.connectErrs = []error{errFakeConnect}
				}
				failFirst := 0
				if tc.failHandshake {
					failFirst = 1
				}
				cfg := &PhoneKeyBackendConfig{TrustNewDevices: true, DeviceAddress: saved}
				transport := &unconfirmedBLETransport{fakeBLETransport: fake}
				var backend *PhoneKeyBackend
				if plain {
					backend = newPlainBLEFixture(t, cfg, fake, failFirst)
				} else {
					backend = newBLEConnectFixtureOver(t, cfg, transport, fake, failFirst)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				require.NoError(t, backend.Connect(ctx))
				_, attempts, _, removes := fake.snapshot()
				assert.Len(t, attempts, 2, "connect attempts")
				assert.Equal(t, tc.wantRemoves, removes, "removes")
				assert.Equal(t, tc.wantDisconnects, fake.disconnects(), "disconnects")
				if !plain {
					assert.Equal(t, tc.wantUnconfirmed, int(transport.unconfirmed.Load()), "unconfirmed connects")
				}
			})
		}
	}
}
