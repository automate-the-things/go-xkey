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

//go:build linux

package cmd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/uhid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func discardFIDO2Device(dev *uhid.Device) *fido2Device {
	return &fido2Device{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), uhidDevice: dev}
}

// runEventLoop runs the loop with a bound, so a loop that never returns
// fails the test instead of hanging it.
func runEventLoop(t *testing.T, ctx context.Context, d *fido2Device) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- d.eventLoop(ctx) }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("eventLoop did not return")
		return nil
	}
}

// A UHID device that is not open (never created, or closed by Close) ends
// the loop cleanly instead of polling it forever.
func TestFIDO2EventLoop_StopsWhenTheUHIDDeviceIsNotOpen(t *testing.T) {
	d := discardFIDO2Device(&uhid.Device{})

	require.NoError(t, runEventLoop(t, context.Background(), d))
}

// A cancelled context stops the loop before it reads, with the context's
// error.
func TestFIDO2EventLoop_StopsOnACancelledContext(t *testing.T) {
	d := discardFIDO2Device(&uhid.Device{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := runEventLoop(t, ctx, d)

	assert.True(t, errors.Is(err, context.Canceled), "err = %v", err)
}

// Close closes the UHID device and drops it, so a loop still holding the
// device sees it closed and a second Close is a no-op.
func TestFIDO2DeviceClose_ClosesTheUHIDDevice(t *testing.T) {
	dev := &uhid.Device{}
	d := discardFIDO2Device(dev)

	require.NoError(t, d.Close())
	assert.Nil(t, d.uhidDevice)

	_, err := dev.ReadOutput()
	assert.ErrorIs(t, err, uhid.ErrDeviceNotOpen)
	require.NoError(t, runEventLoop(t, context.Background(), discardFIDO2Device(dev)))
	require.NoError(t, d.Close())
}

// Without a CDP bridge there is nothing to sync to: the call returns at
// once and leaves the device without a bridge.
func TestFIDO2SyncCredentialsToCDP_WithoutABridgeDoesNothing(t *testing.T) {
	d := discardFIDO2Device(nil)

	d.syncCredentialsToCDP(context.Background())

	assert.Nil(t, d.cdpBridge)
}
