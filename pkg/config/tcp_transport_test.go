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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SPEC row phone-tcp-opt-in: phone.tcp_transport_enabled defaults to false,
// and both policy fields default to the safe zero values.
func TestDefaultConfig_TCPTransportOffByDefault(t *testing.T) {
	cfg := DefaultConfig()
	assert.False(t, cfg.Phone.TCPTransportEnabled, "the TCP transport is opt-in")
	assert.False(t, DefaultPolicy().PhoneAllowTCPTransport)
	assert.False(t, DefaultPolicy().LockPhoneTransportPolicy)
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

// The two new policy fields are part of the canonical JSON a sealed policy
// is signed over, so adding them changes the signed bytes: a sealed policy
// must be re-sealed after upgrade (documented in docs/phone/transport.md).
func TestPolicyCanonicalJSON_CarriesThePhoneTransportPolicy(t *testing.T) {
	p := DefaultPolicy()
	p.PhoneAllowTCPTransport = true
	p.LockPhoneTransportPolicy = true

	raw, err := PolicyCanonicalJSON(p)
	require.NoError(t, err)
	s := string(raw)
	assert.Contains(t, s, `"phone_allow_tcp_transport":true`)
	assert.Contains(t, s, `"lock_phone_transport_policy":true`)
	assert.Less(t, strings.Index(s, `"lock_phone_sync_policy"`), strings.Index(s, `"phone_allow_tcp_transport"`))
	assert.Less(t, strings.Index(s, `"phone_allow_tcp_transport"`), strings.Index(s, `"lock_phone_transport_policy"`))
}
