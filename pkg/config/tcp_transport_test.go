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

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SPEC row phone-tcp-opt-in: phone.tcp_transport_enabled defaults to false.
func TestDefaultConfig_TCPTransportOffByDefault(t *testing.T) {
	cfg := DefaultConfig()
	assert.False(t, cfg.Phone.TCPTransportEnabled, "the TCP transport is opt-in")
}

// TestLoadFromPath_TCPTransportEnabled_FileThenEnvironment proves the key is
// read from the file and from XKEY_PHONE_TCP_TRANSPORT_ENABLED, and that an
// omitted key keeps the default (off).
func TestLoadFromPath_TCPTransportEnabled_FileThenEnvironment(t *testing.T) {
	dir := t.TempDir()

	omitted := filepath.Join(dir, "omitted.yaml")
	require.NoError(t, os.WriteFile(omitted, []byte("phone:\n  relay_listen_address: 127.0.0.1:8444\n"), 0600))
	fromDefault, err := LoadFromPath(omitted)
	require.NoError(t, err)
	assert.False(t, fromDefault.Phone.TCPTransportEnabled)

	enabled := filepath.Join(dir, "enabled.yaml")
	require.NoError(t, os.WriteFile(enabled, []byte("phone:\n  tcp_transport_enabled: true\n"), 0600))
	fromFile, err := LoadFromPath(enabled)
	require.NoError(t, err)
	assert.True(t, fromFile.Phone.TCPTransportEnabled)

	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "true")
	fromEnv, err := LoadFromPath(omitted)
	require.NoError(t, err)
	assert.True(t, fromEnv.Phone.TCPTransportEnabled)
}
