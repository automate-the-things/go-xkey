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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainBLETransport is a Bluetooth transport of a caller that implements only
// the methods of BLECapableTransport. They are spelled out: when the interface
// changes, this type does not meet it any more. Its recovery from a failed
// connect removes the entry of the address inside that connect.
type plainBLETransport struct {
	pairingproto.Transport
	fake *fakeBLETransport

	mu      sync.Mutex
	removed []string // the addresses whose entry a failed connect removed
}

func (p *plainBLETransport) removedEntries() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.removed...)
}

func (p *plainBLETransport) Scan(ctx context.Context) ([]ScanResult, error) { return p.fake.Scan(ctx) }

func (p *plainBLETransport) ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error {
	err := p.fake.ConnectWithBondedAddress(ctx, address, bondedAddress)
	if err != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.removed = append(p.removed, address)
	}
	return err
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

// TestPhoneKeyBackend_ConnectBLE_PlainTransportKeepsTheSavedEntry proves a
// transport that removes entries while it connects is not asked to connect to
// the saved address when no scan found the phone there.
func TestPhoneKeyBackend_ConnectBLE_PlainTransportKeepsTheSavedEntry(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const saved = "11:22:33:44:55:66"
	for _, tc := range []struct {
		name    string
		scanErr error
	}{
		{name: "nothing found"},
		{name: "scan fails", scanErr: errFakeConnect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeBLETransport{
				scanErr:     tc.scanErr,
				connectErrs: []error{errFakeConnect, errFakeConnect, errFakeConnect},
			}
			plain := &plainBLETransport{Transport: fake, fake: fake}
			backend := newBLEConnectFixtureOver(t, &PhoneKeyBackendConfig{
				TrustNewDevices: true,
				DeviceAddress:   saved,
			}, plain, fake, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			err := backend.Connect(ctx)
			assert.Empty(t, plain.removedEntries(), "removed entries")
			require.ErrorIs(t, err, ErrDeviceNotFound)
			scans, attempts, _, removes := fake.snapshot()
			assert.Equal(t, 3, scans, "scans")
			assert.Empty(t, attempts, "connect attempts")
			assert.Zero(t, removes, "removes")
			assert.Zero(t, fake.disconnects(), "disconnects")
		})
	}
}

// TestPhoneKeyBackend_ConnectBLE_SkippedConnectKeepsTheLink proves a scan miss
// leaves the link of a plain transport alone, as no connection was tried, and
// that a later scan still finds the phone.
func TestPhoneKeyBackend_ConnectBLE_SkippedConnectKeepsTheLink(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	t.Parallel()

	const (
		saved  = "11:22:33:44:55:66"
		linked = "66:55:44:33:22:11"
	)
	for _, tc := range []struct {
		name         string
		found        []ScanResult // by the last scan
		wantErr      error
		wantLink     string
		wantAttempts int
	}{
		{name: "never found", wantErr: ErrDeviceNotFound, wantLink: linked},
		{name: "found by the last scan", found: []ScanResult{{Address: linked}}, wantLink: linked, wantAttempts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeBLETransport{
				scanQueue:     [][]ScanResult{nil, nil},
				scanResults:   tc.found,
				connectedAddr: linked, // the caller's transport has a link already
			}
			backend := newPlainBLEFixture(t, &PhoneKeyBackendConfig{
				TrustNewDevices: true,
				DeviceAddress:   saved,
			}, fake, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			require.ErrorIs(t, backend.Connect(ctx), tc.wantErr)
			scans, attempts, _, removes := fake.snapshot()
			assert.Equal(t, 3, scans, "scans")
			assert.Len(t, attempts, tc.wantAttempts, "connect attempts")
			assert.Zero(t, fake.disconnects(), "disconnects")
			assert.Zero(t, removes, "removes")
			assert.Equal(t, tc.wantLink, fake.ConnectedAddress(), "link")
		})
	}
}

// ConnectUnconfirmed makes the fake an UnconfirmedConnector, as BLETransport is.
func (f *fakeBLETransport) ConnectUnconfirmed(ctx context.Context, address string) error {
	return f.ConnectWithBondedAddress(ctx, address, address)
}

// unconfirmedBLETransport is a fakeBLETransport that counts the calls of
// ConnectUnconfirmed.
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
// phone, and that a phone the scan did find is recovered with a removal. A
// plain transport connects only to a phone the scan found, and an attempt that
// did not connect needs no recovery.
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
	type outcome struct {
		err                            error
		attempts, disconnects, removes int
	}
	notFound := &outcome{err: ErrDeviceNotFound} // no connection was tried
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
		wantPlain       *outcome // of the plain transport, when it differs
	}{
		{name: "nothing found, connect fails", scans: [][]ScanResult{nil}, failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1, wantPlain: notFound},
		{name: "nothing found, handshake fails", scans: [][]ScanResult{nil}, failHandshake: true, wantUnconfirmed: 2, wantDisconnects: 1, wantPlain: notFound},
		{name: "scan fails, connect fails", scanErr: errFakeConnect, failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1, wantPlain: notFound},
		{name: "found, connect fails", scans: [][]ScanResult{at(saved)}, failConnect: true, wantRemoves: 1},
		{name: "found, handshake fails", scans: [][]ScanResult{at(saved)}, failHandshake: true, wantRemoves: 1},
		{name: "found at another address, connect fails", scans: [][]ScanResult{at(rotated)}, failConnect: true, wantRemoves: 1},
		{
			name: "gone after the cleanup, connect fails", scans: [][]ScanResult{at(saved), nil}, staleEntry: true,
			failConnect: true, wantUnconfirmed: 2, wantDisconnects: 1, wantPlain: notFound,
		},
		{
			name: "found again after a failure", scans: [][]ScanResult{nil, at(saved)},
			failConnect: true, wantUnconfirmed: 1, wantDisconnects: 1,
			wantPlain: &outcome{attempts: 2, removes: 1},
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

				want := outcome{attempts: 2, disconnects: tc.wantDisconnects, removes: tc.wantRemoves}
				if plain && tc.wantPlain != nil {
					want = *tc.wantPlain
				}
				require.ErrorIs(t, backend.Connect(ctx), want.err)
				_, attempts, _, removes := fake.snapshot()
				assert.Len(t, attempts, want.attempts, "connect attempts")
				assert.Equal(t, want.removes, removes, "removes")
				assert.Equal(t, want.disconnects, fake.disconnects(), "disconnects")
				if !plain {
					assert.Equal(t, tc.wantUnconfirmed, int(transport.unconfirmed.Load()), "unconfirmed connects")
				}
			})
		}
	}
}
