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
	"context"
	"errors"
	"os"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// scanPairingTransport is a pairing transport whose scan and connect results
// are fixed by the test.
type scanPairingTransport struct {
	*attesttest.MemTransport
	scan       []phone.ScanResult
	scanErr    error
	connectErr error
	connected  string
}

func (s *scanPairingTransport) Scan(context.Context) ([]phone.ScanResult, error) {
	return s.scan, s.scanErr
}

func (s *scanPairingTransport) ScanAll(context.Context) ([]phone.ScanResult, error) {
	return s.scan, s.scanErr
}

func (s *scanPairingTransport) Connect(_ context.Context, address string) error {
	s.connected = address
	return s.connectErr
}

func (s *scanPairingTransport) Disconnect() error { return nil }

// scanPairSeams installs pairing seams around transport and returns a
// pointer to the number of saves.
func scanPairSeams(t *testing.T, transport *scanPairingTransport, transportErr error, existing *DevicesConfig) *int {
	t.Helper()
	xkeyconfig.SetConfigDir(t.TempDir())
	t.Cleanup(xkeyconfig.ResetConfigDir)
	withLoadedConfig(t, xkeyconfig.DefaultConfig())

	if transport != nil && transport.MemTransport == nil {
		initiator, _ := attesttest.NewMemTransportPair()
		transport.MemTransport = initiator
	}
	saves := 0
	previous := pairSeams
	t.Cleanup(func() { pairSeams = previous })
	pairSeams = pairingSeams{
		newTransport: func(*phone.BLETransportConfig) (pairingTransport, error) {
			if transportErr != nil {
				return nil, transportErr
			}
			return transport, nil
		},
		loadDevices: func() (*DevicesConfig, error) {
			if existing == nil {
				return nil, os.ErrNotExist
			}
			return existing, nil
		},
		saveDevices: func(*DevicesConfig) error {
			saves++
			return nil
		},
		loadTrust: func() (*xkms.AndroidDeviceTrust, error) {
			return nil, errors.New("no trust in this test")
		},
		openBarrier: func(*cobra.Command) (pairing.NoiseKeyBarrier, func(), error) {
			return nil, func() {}, nil
		},
	}
	return &saves
}

func autoPairCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := pairCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "device", ""))
	return cmd
}

func TestRunDevicePair_BLEUnavailableMapsToSentinel(t *testing.T) {
	saves := scanPairSeams(t, nil, phone.ErrBLEUnavailable, nil)
	err := runDevicePair(pairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceBLEUnavailable)
	assert.Zero(t, *saves)
}

func TestRunDevicePair_TransportFailureIsWrapped(t *testing.T) {
	scanPairSeams(t, nil, errors.New("adapter exploded"), nil)
	err := runDevicePair(pairCommand(t), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize Bluetooth")
	assert.Contains(t, err.Error(), "adapter exploded")
}

func TestRunDevicePair_ConfigLoadFailureIsRefused(t *testing.T) {
	scanPairSeams(t, &scanPairingTransport{}, nil, nil)
	pairSeams.loadDevices = func() (*DevicesConfig, error) { return nil, errors.New("corrupt") }
	err := runDevicePair(pairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceConfigLoadFailed)
}

func TestRunDevicePair_BarrierOpenFailureIsReturned(t *testing.T) {
	scanPairSeams(t, &scanPairingTransport{}, nil, nil)
	sentinel := errors.New("barrier refused")
	pairSeams.openBarrier = func(*cobra.Command) (pairing.NoiseKeyBarrier, func(), error) {
		return nil, nil, sentinel
	}
	err := runDevicePair(pairCommand(t), nil)
	require.ErrorIs(t, err, sentinel)
}

func TestRunDevicePair_NamedScanFailureIsWrapped(t *testing.T) {
	scanPairSeams(t, &scanPairingTransport{scanErr: errors.New("radio busy")}, nil, nil)
	err := runDevicePair(pairCommand(t), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan failed")
}

func TestRunDevicePair_NamedDeviceNotAmongScanned(t *testing.T) {
	transport := &scanPairingTransport{scan: []phone.ScanResult{
		{Address: "AA:AA:AA:AA:AA:AA", LocalName: "Other Phone"},
	}}
	saves := scanPairSeams(t, transport, nil, nil)
	err := runDevicePair(pairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceNotFound)
	assert.Empty(t, transport.connected)
	assert.Zero(t, *saves)
}

func TestRunDevicePair_AutoScanFailureIsWrapped(t *testing.T) {
	scanPairSeams(t, &scanPairingTransport{scanErr: errors.New("radio busy")}, nil, nil)
	err := runDevicePair(autoPairCommand(t), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan failed")
}

func TestRunDevicePair_AutoScanFindsNothing(t *testing.T) {
	scanPairSeams(t, &scanPairingTransport{}, nil, nil)
	err := runDevicePair(autoPairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceNoDevicesFound)
}

func TestRunDevicePair_AlreadyPairedWithoutConfirmationIsRefused(t *testing.T) {
	transport := &scanPairingTransport{scan: []phone.ScanResult{
		{Address: "AA:BB:CC:DD:EE:FF", LocalName: "Test Pixel"},
	}}
	existing := &DevicesConfig{Devices: []PairedDevice{{Name: "Test Pixel", Address: "AA:BB:CC:DD:EE:FF"}}}
	saves := scanPairSeams(t, transport, nil, existing)
	withEmptyStdin(t)

	err := runDevicePair(autoPairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceAlreadyPaired)
	assert.Empty(t, transport.connected)
	assert.Zero(t, *saves)
}

func TestRunDevicePair_MultipleDevicesDefaultToFirstAndValidateItsName(t *testing.T) {
	transport := &scanPairingTransport{scan: []phone.ScanResult{
		{Address: "AA:AA:AA:AA:AA:AA", LocalName: "bad\x00name"},
		{Address: "BB:BB:BB:BB:BB:BB", LocalName: "Second"},
	}}
	scanPairSeams(t, transport, nil, nil)
	withEmptyStdin(t)

	err := runDevicePair(autoPairCommand(t), nil)
	require.ErrorIs(t, err, ErrDeviceNameInvalid)
	assert.Empty(t, transport.connected)
}

func TestRunDevicePair_ConnectFailureIsWrapped(t *testing.T) {
	transport := &scanPairingTransport{
		scan:       []phone.ScanResult{{Address: "AA:BB:CC:DD:EE:FF", LocalName: "Test Pixel"}},
		connectErr: errors.New("link lost"),
	}
	saves := scanPairSeams(t, transport, nil, nil)

	err := runDevicePair(pairCommand(t), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection failed")
	assert.Equal(t, "AA:BB:CC:DD:EE:FF", transport.connected)
	assert.Zero(t, *saves)
}
