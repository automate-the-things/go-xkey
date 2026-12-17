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

	"github.com/automate-the-things/go-xkey/pkg/xhome"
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


// A non-boolean phone.tcp_transport_enabled is refused at load, before the
// weakly typed decoder could read a nonzero number as true, from the file the
// relay and the probe read (LoadFromHome) and from an explicit path alike.
func TestLoad_TCPTransportEnabled_RejectsANonBoolean(t *testing.T) {
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "")
	for _, value := range []string{"8444", "1", "0", "1.5", "yes", "[true]"} {
		t.Run(value, func(t *testing.T) {
			home := &xhome.Home{Root: t.TempDir()}
			yaml := []byte("phone:\n  tcp_transport_enabled: " + value + "\n")
			require.NoError(t, os.WriteFile(home.ConfigPath(), yaml, 0600))

			cfg, err := LoadFromHome(home)
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), "phone.tcp_transport_enabled must be true or false")

			cfg, err = LoadFromPath(home.ConfigPath())
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, cfg)
		})
	}
}

// The environment value is a string: one that does not parse as a boolean is
// refused rather than decoded.
func TestLoad_TCPTransportEnabled_RejectsANonBooleanEnvironmentValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte("phone: {}\n"), 0600))
	t.Setenv("XKEY_PHONE_TCP_TRANSPORT_ENABLED", "8444")
	cfg, err := LoadFromPath(path)
	require.ErrorIs(t, err, ErrConfigInvalid)
	assert.Nil(t, cfg)
}
