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

package main

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A build without USB support refuses a USB run before the static key is
// loaded: a malformed key cannot hide the reason.
func TestSetupProbe_USBWithoutTheTagIsRefused(t *testing.T) {
	probeHomes(t, tcpOff, "")
	t.Setenv("XKEY_PROBE_STATIC_KEY", "not base64 !!")

	out, err := setupForTest(t, "-transport", "usb")
	require.ErrorIs(t, err, errUSBNotBuilt)
	var setup *SetupError
	require.ErrorAs(t, err, &setup)
	assert.Equal(t, "usb transport", setup.Step)
	assert.Empty(t, out, "the key must not be loaded before the refusal")

	tr, err := openUSBTransport(context.Background(), probeArgs{transport: transportUSB})
	require.ErrorIs(t, err, errUSBNotBuilt)
	assert.Nil(t, tr)
}

func TestProbeMain_USBWithoutTheTagExitsNonZero(t *testing.T) {
	probeHomes(t, tcpOn, "")
	var out bytes.Buffer
	code := probeMain(context.Background(), []string{"-transport", "usb"}, &out, slog.New(slog.DiscardHandler))
	assert.Equal(t, 1, code)
	assert.Equal(t, "FAIL setup: usb transport: built without USB support\n", out.String())
}
