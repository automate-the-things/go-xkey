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
	"log/slog"
	"net"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFIDO2DeviceClose_EndsTheCDPConnection closes a device whose CDP bridge
// started. The read loop of the client reports its end in the log, and Close
// returns after that.
func TestFIDO2DeviceClose_EndsTheCDPConnection(t *testing.T) {
	isolatedBackupHome(t)
	chrome := newFakeChrome(t)
	addr, err := net.ResolveTCPAddr("tcp", chrome.srv.Listener.Addr().String())
	require.NoError(t, err)

	var logs lockedBuffer
	d := testCDPDevice(authenticator.NewMemoryStorage())
	d.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d.cfg.SocketPath = filepath.Join(privateTempDir(t), "xkey-test.sock")
	d.cfg.CDPHost, d.cfg.CDPPort = addr.IP.String(), addr.Port

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.initSupplementarySubsystems(ctx)
	require.NotNil(t, d.cdpBridge, "the bridge must have started")
	require.NotContains(t, logs.String(), "CDP read loop exiting")

	require.NoError(t, d.Close())
	assert.Contains(t, logs.String(), "CDP read loop exiting")
	assert.Nil(t, d.cdpBridge)

	require.NoError(t, d.Close(), "a second Close has nothing left to close")
}
