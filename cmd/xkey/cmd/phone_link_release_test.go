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

//go:build ble && !softphone

package cmd

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/phone"
)

// TestReleaseBuildPhoneLinkIgnoresTheSoftphoneAddress: in a build without
// the softphone tag, XKEY_SOFTPHONE_ADDR selects nothing. The link is
// Bluetooth (or Bluetooth's unavailability), and nothing dials the address.
func TestReleaseBuildPhoneLinkIgnoresTheSoftphoneAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan struct{}, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	t.Setenv("XKEY_SOFTPHONE_ADDR", listener.Addr().String())

	transport, err := openPhoneTransport(&phone.BLETransportConfig{ScanTimeout: time.Second, Logger: discardLogger()})
	if err == nil {
		_, isBLE := transport.(*phone.BLETransport)
		assert.True(t, isBLE, "a release build's link must be Bluetooth, got %T", transport)
		require.NoError(t, transport.Close())
	}

	select {
	case <-accepted:
		t.Fatal("a release build dialled XKEY_SOFTPHONE_ADDR")
	case <-time.After(200 * time.Millisecond):
	}
}
