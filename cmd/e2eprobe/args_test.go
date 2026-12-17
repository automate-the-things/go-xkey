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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		source     string
	}{
		{"refused by default", nil, false, "localhost:8444", false, ""},
		{"refused by default with an address", []string{"10.0.0.2:8444"}, false, "10.0.0.2:8444", false, ""},
		{"enabled by flag", []string{"--enable-tcp", "10.0.0.2:8444"}, false, "10.0.0.2:8444", true, "flag --enable-tcp"},
		{"enabled by key", []string{"10.0.0.2:8444"}, true, "10.0.0.2:8444", true, "config phone.tcp_transport_enabled"},
		{"flag wins the source", []string{"-enable-tcp"}, true, "localhost:8444", true, "flag --enable-tcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProbeArgs(tc.args, tc.keyEnabled)
			require.NoError(t, err)
			assert.Equal(t, tc.addr, got.addr)
			assert.Equal(t, tc.enabled, got.tcpEnabled)
			assert.Equal(t, tc.source, got.tcpSource)

			// What the probe hands the constructor: refused unless opted in.
			tr, err := pairing.NewTCPTransport(&pairing.TCPTransportConfig{Address: got.addr, TCPEnabled: got.tcpEnabled})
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
	_, err := parseProbeArgs([]string{"--no-such-flag"}, false)
	require.Error(t, err)
	_, err = parseProbeArgs([]string{"a:1", "b:2"}, false)
	require.Error(t, err)
}
