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

package cmd

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadTestConfigFile writes content to a config file and loads it as the root
// command does for --config.
func loadTestConfigFile(t *testing.T, content string) {
	t.Helper()
	isolateConfigFlags(t)
	previousLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	cfgFile = filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(cfgFile, []byte(content), 0o600))
	require.NoError(t, initConfig())
}

// xkmsdConnectionYAML is an xkmsd section that names the test xkmsd at
// address, to which a test adds the settings it is about.
func xkmsdConnectionYAML(address string) string {
	cfg := testBridgeConfig(address)
	return "xkmsd:\n" +
		"  address: " + cfg.Address + "\n" +
		"  tls_ca_file: " + cfg.TLSCAFile + "\n" +
		"  tls_cert_file: " + cfg.TLSCertFile + "\n" +
		"  tls_key_file: " + cfg.TLSKeyFile + "\n"
}

func TestLoadXKMSdBridgeConfig_FromConfigFile(t *testing.T) {
	loadTestConfigFile(t, `xkmsd:
  enabled: true
  protocol: unix
  address: /run/xkms/test.sock
  connect_timeout: 3s
  request_timeout: 45s
  tls_ca_file: /etc/xkey/ca.pem
  tls_cert_file: /etc/xkey/client.pem
  tls_key_file: /etc/xkey/client-key.pem
  sharing:
    allowed_backends: [tpm2, software]
    denied_backends: [vault]
  tpm:
    enrollment: true
    device: /dev/tpmrm9
    pcr_bank: sha384
`)

	assert.Equal(t, &XKMSdBridgeConfig{
		Enabled:         true,
		Protocol:        "unix",
		Address:         "/run/xkms/test.sock",
		ConnectTimeout:  3 * time.Second,
		RequestTimeout:  45 * time.Second,
		TLSCAFile:       "/etc/xkey/ca.pem",
		TLSCertFile:     "/etc/xkey/client.pem",
		TLSKeyFile:      "/etc/xkey/client-key.pem",
		AllowedBackends: []string{"tpm2", "software"},
		DeniedBackends:  []string{"vault"},
		TPMEnrollment:   true,
		TPMDevice:       "/dev/tpmrm9",
		TPMPCRBank:      "sha384",
	}, loadXKMSdBridgeConfig())
}

func TestLoadXKMSdBridgeConfig_EnvironmentOverridesConfigFile(t *testing.T) {
	t.Setenv("XKEY_XKMSD_ENABLED", "true")
	t.Setenv("XKEY_XKMSD_REQUEST_TIMEOUT", "7s")
	t.Setenv("XKEY_XKMSD_SHARING_DENIED_BACKENDS", "vault,tpm2")
	loadTestConfigFile(t, "xkmsd:\n  enabled: false\n  request_timeout: 45s\n")

	cfg := loadXKMSdBridgeConfig()
	assert.True(t, cfg.Enabled)
	assert.Equal(t, 7*time.Second, cfg.RequestTimeout)
	assert.Equal(t, []string{"vault", "tpm2"}, cfg.DeniedBackends)
}

func TestLoadXKMSdBridgeConfig_UnnamedSettingsKeepTheirDefaults(t *testing.T) {
	loadTestConfigFile(t, "log:\n  level: info\n")

	cfg := loadXKMSdBridgeConfig()
	assert.Equal(t, &XKMSdBridgeConfig{}, cfg)
	cfg.applyDefaults()
	assert.Equal(t, &XKMSdBridgeConfig{
		Protocol:       defaultXKMSdProtocol,
		Address:        defaultXKMSdAddress,
		ConnectTimeout: defaultXKMSdConnectTimeout,
		RequestTimeout: defaultXKMSdRequestTimeout,
	}, cfg)
}

// A config file that cannot be read stops every command before it runs.
func TestInitConfig_UnreadableXKMSdSettingsFail(t *testing.T) {
	isolateConfigFlags(t)
	loadedConfig = nil
	cfgFile = filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(cfgFile, []byte("xkmsd:\n  enabled: perhaps\n"), 0o600))

	var configErr *ConfigError
	require.ErrorAs(t, initConfig(), &configErr)
	assert.Nil(t, loadedConfig, "no defaults stand in for the file")
}

// The xkmsd clients name a socket as unix:///path in xkmsd.address; the
// bridge reads the same key.
func TestDialXKMSd_AddressWithUnixScheme(t *testing.T) {
	address, _ := startTestXKMSd(t)
	cfg := testBridgeConfig(address)
	cfg.Address = "unix://" + cfg.Address

	client, err := dialXKMSd(cfg, discardLogger())
	require.NoError(t, err)
	require.NoError(t, client.Close())
}

// connect_timeout from the config file bounds the dial.
func TestDialXKMSd_UsesConfiguredConnectTimeout(t *testing.T) {
	address, _ := startTestXKMSd(t)
	loadTestConfigFile(t, xkmsdConnectionYAML(address)+"  connect_timeout: 1ns\n")

	_, err := dialXKMSd(loadXKMSdBridgeConfig(), discardLogger())
	require.ErrorIs(t, err, ErrXKMSdConnectionFailed)
	require.ErrorContains(t, err, context.DeadlineExceeded.Error())
}

// TestDialXKMSd_Success dials a real, in-process xkmsd unix-socket gRPC
// server over TLS (the same harness ca/cert tests use) with the client
// certificate it admits, proving dialXKMSd's "unix" protocol path actually
// connects rather than only being exercised through a stub.
func TestDialXKMSd_Success(t *testing.T) {
	address, _ := startTestXKMSd(t)

	client, err := dialXKMSd(testBridgeConfig(address), discardLogger())
	require.NoError(t, err)
	require.NotNil(t, client)
	defer func() { _ = client.Close() }()
}

// TestDialXKMSd_NoClientCertificateRefused proves xkmsd's TLS socket refuses
// a caller that presents no client certificate.
func TestDialXKMSd_NoClientCertificateRefused(t *testing.T) {
	address, _ := startTestXKMSd(t)
	cfg := testBridgeConfig(address)
	cfg.TLSCertFile = ""
	cfg.TLSKeyFile = ""

	_, err := dialXKMSd(cfg, discardLogger())
	require.ErrorIs(t, err, ErrXKMSdConnectionFailed)
}

// TestDialXKMSd_UnreadableClientCertificate proves a client certificate
// that cannot be loaded fails before any dial, with the typed cause.
func TestDialXKMSd_UnreadableClientCertificate(t *testing.T) {
	cfg := &XKMSdBridgeConfig{
		Protocol:    "unix",
		Address:     privateTempDir(t) + "/xkmsd.sock",
		TLSCertFile: t.TempDir() + "/absent-cert.pem",
		TLSKeyFile:  t.TempDir() + "/absent-key.pem",
	}

	_, err := dialXKMSd(cfg, discardLogger())
	require.ErrorIs(t, err, ErrXKMSdConnectionFailed)
	require.ErrorIs(t, err, ErrXKMSdTLSConfigFailed)
}

// testBridgeConfig returns a bridge configuration for the harness server at
// address, carrying the TLS material startTestXKMSd published.
func testBridgeConfig(address string) *XKMSdBridgeConfig {
	return &XKMSdBridgeConfig{
		Protocol:       "unix",
		Address:        strings.TrimPrefix(address, "unix://"),
		ConnectTimeout: 5 * time.Second,
		TLSCAFile:      os.Getenv(envXKMSdTLSCA),
		TLSCertFile:    os.Getenv(envXKMSdTLSCert),
		TLSKeyFile:     os.Getenv(envXKMSdTLSKey),
	}
}

// TestDialXKMSd_NoServer proves the connection-failure path wraps
// ErrXKMSdConnectionFailed when nothing is listening on the socket.
func TestDialXKMSd_NoServer(t *testing.T) {
	_, cleanup := startTestXKMSd(t)
	cleanup()

	cfg := &XKMSdBridgeConfig{
		Protocol:       "unix",
		Address:        privateTempDir(t) + "/no-such.sock",
		ConnectTimeout: 2 * time.Second,
	}

	_, err := dialXKMSd(cfg, discardLogger())
	require.ErrorIs(t, err, ErrXKMSdConnectionFailed)
}

// TestDialXKMSd_UnsupportedProtocol proves the protocol dispatch itself is
// covered end to end, not only createXKMSdClient in isolation.
func TestDialXKMSd_UnsupportedProtocol(t *testing.T) {
	cfg := &XKMSdBridgeConfig{Protocol: "websocket", Address: "ws://localhost"}

	_, err := dialXKMSd(cfg, discardLogger())
	require.ErrorIs(t, err, ErrXKMSdConnectionFailed)
	require.ErrorIs(t, err, ErrXKMSdUnsupportedProtocol)
}
