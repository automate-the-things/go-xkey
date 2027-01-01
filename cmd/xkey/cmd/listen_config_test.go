// Copyright (C) 2026 Jeremy Hahn
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
)

// withListenerConfig installs a loaded configuration carrying the given
// listener addresses for the test.
func withListenerConfig(t *testing.T, listen, relay string) {
	t.Helper()
	cfg := xkeyconfig.DefaultConfig()
	cfg.Agent.ListenAddress = listen
	cfg.Phone.RelayListenAddress = relay
	previous := loadedConfig
	loadedConfig = cfg
	t.Cleanup(func() { loadedConfig = previous })
}

// flagCmd returns a command carrying one string flag with an empty default.
func flagCmd(flag string) *cobra.Command {
	cmd := &cobra.Command{Use: "listen-test"}
	cmd.Flags().String(flag, "", "")
	return cmd
}

// TestListenerAddresses_BuiltInDefaultsWhenNothingLoaded proves that with no
// configuration loaded and no flag, each resolver yields the built-in
// default, which is the value the command bound before (#140).
func TestListenerAddresses_BuiltInDefaultsWhenNothingLoaded(t *testing.T) {
	previous := loadedConfig
	loadedConfig = nil
	t.Cleanup(func() { loadedConfig = previous })

	assert.Equal(t, ":9443", agentListenAddress(flagCmd("listen")))
	assert.Equal(t, "127.0.0.1:8444", relayListenAddress(flagCmd("listen")),
		"the relay's built-in default is loopback-only (go-xkms#1306)")
}

// TestListenerAddresses_ConfigurationOverridesDefaults proves that the
// loaded agent and phone sections win over the built-in defaults, and that
// an empty configured value falls back to the built-in default rather than
// binding "".
func TestListenerAddresses_ConfigurationOverridesDefaults(t *testing.T) {
	withListenerConfig(t, "10.0.0.5:9443", "10.0.0.5:8444")
	assert.Equal(t, "10.0.0.5:9443", agentListenAddress(flagCmd("listen")))
	assert.Equal(t, "10.0.0.5:8444", relayListenAddress(flagCmd("listen")))

	withListenerConfig(t, "", "")
	assert.Equal(t, ":9443", agentListenAddress(flagCmd("listen")))
	assert.Equal(t, "127.0.0.1:8444", relayListenAddress(flagCmd("listen")),
		"the relay's built-in default is loopback-only (go-xkms#1306)")
}

// TestListenerAddresses_FlagOverridesConfiguration proves that a flag the
// user set wins over the loaded section, and that a command without the
// flag still resolves the section.
func TestListenerAddresses_FlagOverridesConfiguration(t *testing.T) {
	withListenerConfig(t, "10.0.0.5:9443", "10.0.0.5:8444")

	cmd := flagCmd("listen")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "listen", "[::1]:9443"))
	assert.Equal(t, "[::1]:9443", agentListenAddress(cmd))
	assert.Equal(t, "[::1]:9443", relayListenAddress(cmd))

	bare := &cobra.Command{Use: "bare"}
	assert.Equal(t, "10.0.0.5:9443", agentListenAddress(bare))
	assert.Equal(t, "10.0.0.5:8444", relayListenAddress(bare))
}

// TestAgentTLSFiles_FlagOverConfiguration proves each --tls-* flag the user
// set wins over its agent.tls_* key, and an unset flag resolves the key.
func TestAgentTLSFiles_FlagOverConfiguration(t *testing.T) {
	withListenerConfig(t, "", "")
	loadedConfig.Agent.TLSCertFile = "/etc/xkey/server.pem"
	loadedConfig.Agent.TLSKeyFile = "/etc/xkey/server-key.pem"
	loadedConfig.Agent.TLSCAFile = "/etc/xkey/agents-ca.pem"

	cmd := &cobra.Command{Use: "tls-test"}
	for _, flag := range []string{"tls-cert", "tls-key", "tls-ca"} {
		cmd.Flags().String(flag, "", "")
	}
	certFile, keyFile, caFile := agentTLSFiles(cmd)
	assert.Equal(t, "/etc/xkey/server.pem", certFile)
	assert.Equal(t, "/etc/xkey/server-key.pem", keyFile)
	assert.Equal(t, "/etc/xkey/agents-ca.pem", caFile)

	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tls-cert", "flag.pem"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tls-ca", "flag-ca.pem"))
	certFile, keyFile, caFile = agentTLSFiles(cmd)
	assert.Equal(t, "flag.pem", certFile)
	assert.Equal(t, "/etc/xkey/server-key.pem", keyFile)
	assert.Equal(t, "flag-ca.pem", caFile)

	withListenerConfig(t, "", "")
	certFile, keyFile, caFile = agentTLSFiles(&cobra.Command{Use: "bare"})
	assert.Empty(t, certFile)
	assert.Empty(t, keyFile)
	assert.Empty(t, caFile)
}

// TestListenerCommands_RegisterTheirFlagsWithConfigurationDefaults proves the
// real commands carry the flags with an empty default, so an unset flag
// means "from configuration" rather than a literal.
func TestListenerCommands_RegisterTheirFlagsWithConfigurationDefaults(t *testing.T) {
	for _, tc := range []struct {
		cmd  *cobra.Command
		flag string
	}{
		{agentStartCmd, "listen"},
		{deviceRelayCmd, "listen"},
	} {
		f := tc.cmd.Flags().Lookup(tc.flag)
		require.NotNil(t, f, "%s --%s", tc.cmd.Use, tc.flag)
		assert.Equal(t, "", f.DefValue, "%s --%s", tc.cmd.Use, tc.flag)
		assert.Contains(t, f.Usage, "host:port")
	}
}
