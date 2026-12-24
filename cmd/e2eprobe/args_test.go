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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcpoptin"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
)

// SPEC row phone-tcp-opt-in: the probe refuses TCP by default and is
// enabled by the config key or by --enable-tcp.
func TestParseProbeArgs_TCPOptIn(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		keyEnabled bool
		addr       string
		enabled    bool
	}{
		{"refused by default", nil, false, "localhost:8444", false},
		{"refused by default with an address", []string{"10.0.0.2:8444"}, false, "10.0.0.2:8444", false},
		{"enabled by flag", []string{"--enable-tcp", "10.0.0.2:8444"}, false, "10.0.0.2:8444", true},
		{"enabled by key", []string{"10.0.0.2:8444"}, true, "10.0.0.2:8444", true},
		{"enabled by both", []string{"-enable-tcp"}, true, "localhost:8444", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probeHomes(t, "", "")
			got, err := parseProbeArgs(tc.args)
			require.NoError(t, err)
			assert.Equal(t, tc.addr, got.addr)

			cfg := xkeyconfig.DefaultConfig()
			cfg.Phone.TCPTransportEnabled = tc.keyEnabled
			enabled, err := tcpTransportEnabled(cfg, got.enableTCP, slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			assert.Equal(t, tc.enabled, enabled)

			// What the probe hands the constructor: refused unless opted in.
			tr, err := pairing.NewTCPTransport(&pairing.TCPTransportConfig{Address: got.addr, TCPEnabled: enabled})
			if tc.enabled {
				require.NoError(t, err)
				require.NoError(t, tr.Close())
			} else {
				require.ErrorIs(t, err, pairing.ErrTCPTransportDisabled)
			}
		})
	}
}

func TestParseProbeArgs_RejectsBadArguments(t *testing.T) {
	_, err := parseProbeArgs([]string{"--no-such-flag"})
	require.Error(t, err)
	_, err = parseProbeArgs([]string{"a:1", "b:2"})
	require.Error(t, err)
}

func TestParseProbeArgs_TransportDefaultsToTCP(t *testing.T) {
	want := probeArgs{
		transport: "tcp", addr: "localhost:8444",
		usbEnumTimeout: 10 * time.Second, usbOpenTimeout: 60 * time.Second,
	}
	for _, argv := range [][]string{nil, {"-transport", "tcp"}} {
		got, err := parseProbeArgs(argv)
		require.NoError(t, err)
		assert.Equal(t, want, got, "argv %v", argv)
	}
}

func TestParseProbeArgs_USBFlags(t *testing.T) {
	for _, dash := range []string{"-", "--"} {
		got, err := parseProbeArgs([]string{
			dash + "transport", "usb", dash + "usb-serial", "R5CT1234",
			dash + "usb-open-timeout", "90s", dash + "usb-enum-timeout=5s",
		})
		require.NoError(t, err)
		assert.Equal(t, probeArgs{
			transport: "usb", usbSerial: "R5CT1234",
			usbOpenTimeout: 90 * time.Second, usbEnumTimeout: 5 * time.Second,
		}, got)
	}

	// The timeouts bound separate waits: neither limits the other.
	got, err := parseProbeArgs([]string{"-transport", "usb", "-usb-enum-timeout", "2m", "-usb-open-timeout", "1s"})
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, got.usbEnumTimeout)
	assert.Equal(t, time.Second, got.usbOpenTimeout)
}

// An argument of the other transport is refused by name, never ignored.
func TestParseProbeArgs_RejectsWrongTransportCombinations(t *testing.T) {
	cases := []struct {
		name  string
		args  []string
		names []string
	}{
		{"unknown transport", []string{"-transport", "ble"}, []string{"-transport", `"ble"`, "tcp", "usb"}},
		{"empty transport", []string{"-transport", ""}, []string{"-transport", "tcp", "usb"}},
		{"serial by default over tcp", []string{"-usb-serial", "A"}, []string{"-usb-serial", "-transport tcp"}},
		{"serial with tcp", []string{"-transport", "tcp", "-usb-serial", "A"}, []string{"-usb-serial", "-transport tcp"}},
		{"open timeout with tcp", []string{"-usb-open-timeout", "60s"}, []string{"-usb-open-timeout", "-transport tcp"}},
		{"enum timeout with tcp", []string{"-usb-enum-timeout", "10s"}, []string{"-usb-enum-timeout", "-transport tcp"}},
		{"enable-tcp with usb", []string{"-transport", "usb", "--enable-tcp"}, []string{"--enable-tcp", "-transport usb"}},
		{"enable-tcp=false with usb", []string{"-transport", "usb", "--enable-tcp=false"}, []string{"--enable-tcp", "-transport usb"}},
		{"address with usb", []string{"-transport", "usb", "10.0.0.2:8444"}, []string{"10.0.0.2:8444", "-transport usb"}},
		{"both with usb", []string{"-transport", "usb", "--enable-tcp", "a:1"}, []string{"--enable-tcp", "a:1", "-transport usb"}},
		{"zero open timeout", []string{"-transport", "usb", "-usb-open-timeout", "0"}, []string{"-usb-open-timeout"}},
		{"negative open timeout", []string{"-transport", "usb", "-usb-open-timeout", "-1s"}, []string{"-usb-open-timeout"}},
		{"zero enum timeout", []string{"-transport", "usb", "-usb-enum-timeout", "0"}, []string{"-usb-enum-timeout"}},
		{"negative enum timeout", []string{"-transport", "usb", "-usb-enum-timeout", "-1s"}, []string{"-usb-enum-timeout"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProbeArgs(tc.args)
			var msg *MessageError
			require.ErrorAs(t, err, &msg)
			assert.Zero(t, got)
			for _, name := range tc.names {
				assert.Contains(t, msg.Msg, name)
			}
		})
	}
}

func TestProbeMain_ArgumentErrorExitsNonZero(t *testing.T) {
	probeHomes(t, tcpOff, "")
	var out bytes.Buffer
	code := probeMain(context.Background(), []string{"-transport", "usb", tcpoptin.Flag}, &out, slog.New(slog.DiscardHandler))
	assert.Equal(t, 1, code)
	assert.Contains(t, out.String(), "FAIL setup: arguments: ")
	assert.Contains(t, out.String(), tcpoptin.Flag)
	assert.Contains(t, out.String(), "-transport usb")
}
