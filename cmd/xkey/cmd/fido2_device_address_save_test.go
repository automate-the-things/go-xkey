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

//go:build ble

package cmd

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// movedPhoneLink is the Bluetooth link to a phone that now advertises address.
type movedPhoneLink struct {
	*attesttest.MemTransport
	address   string
	connected bool
	onAddress func() // runs when the address of the connected phone is first read
}

func (l *movedPhoneLink) Scan(context.Context) ([]phone.ScanResult, error) {
	return []phone.ScanResult{{Address: l.address}}, nil
}

func (l *movedPhoneLink) ConnectWithBondedAddress(_ context.Context, address, _ string) error {
	if address != l.address {
		return errors.New("no phone at " + address)
	}
	l.connected = true
	return nil
}

func (l *movedPhoneLink) Disconnect() error {
	l.connected = false
	return nil
}

func (l *movedPhoneLink) ConnectedAddress() string {
	if !l.connected {
		return ""
	}
	if onAddress := l.onAddress; onAddress != nil {
		l.onAddress = nil
		onAddress()
	}
	return l.address
}

func (l *movedPhoneLink) CleanStaleBlueZEntry(string) {}

func (l *movedPhoneLink) DisconnectAndRemove() error { return l.Disconnect() }

// A phone that changed its address stays connected and usable when its new
// address cannot be saved, and the failure is logged.
func TestCreateFIDO2PhoneKeyBackend_AddressNotSaved(t *testing.T) {
	_, phoneDevice, record := pairedSignerPhone(t)
	resetViperForTest(t)
	const newAddress = "AA:BB:CC:DD:EE:99"
	require.NotEqual(t, newAddress, record.Address)
	devicesFile, err := getDevicesConfigPath()
	require.NoError(t, err)

	// The phone answers the live attestation and one request after it.
	initiator, responder := attesttest.NewMemTransportPair()
	served := make(chan error, 1)
	phoneDevice.Serve(t.Context(), t, responder, true, 2, served)
	link := &movedPhoneLink{
		MemTransport: initiator,
		address:      newAddress,
		// A directory in the place of the file makes the save fail, also for
		// root. The live attestation still reads the file, so it goes only once
		// the phone has passed.
		onAddress: func() {
			assert.NoError(t, os.Remove(devicesFile))
			assert.NoError(t, os.Mkdir(devicesFile, 0o700))
		},
	}
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			return phone.NewPhoneKeyBackendWithTransport(cfg, link)
		},
	})

	var logs bytes.Buffer
	backend, err := createFIDO2PhoneKeyBackend(&FIDO2Config{PhoneDevice: record.Name},
		slog.New(slog.NewTextHandler(&logs, nil)))
	require.NoError(t, err, "a failed save must not end the connection")
	t.Cleanup(func() { assert.NoError(t, backend.Close()) })

	connected, ok := backend.(*phone.PhoneKeyBackend)
	require.True(t, ok)
	assert.True(t, connected.IsConnected())
	assert.Equal(t, newAddress, connected.ConnectedAddress())
	_, publicKey, err := backend.GenerateCredentialKey(pairingproto.COSEAlgES256, []byte("credential"))
	require.NoError(t, err, "the connection must serve requests")
	assert.NotEmpty(t, publicKey)
	require.NoError(t, <-served, "phone responder failed")

	saveErr := saveDevicesConfig(&DevicesConfig{})
	require.Error(t, saveErr, "the devices file must not be writable")
	assert.Contains(t, logs.String(),
		`level=WARN msg="failed to save updated phone config" error=`+strconv.Quote(saveErr.Error()))
	assert.NotContains(t, logs.String(), "phone config updated with new address")
	assert.DirExists(t, devicesFile)
}
