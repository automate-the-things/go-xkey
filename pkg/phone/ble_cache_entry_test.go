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
