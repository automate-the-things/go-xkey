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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
	noisebootstrap "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// executeTrustBootstrap writes text to a configuration file and runs
// `xkey --config <file> trust bootstrap` with args. The data directory is a
// temp dir and no xkmsd endpoint is set.
func executeTrustBootstrap(t *testing.T, text string, args ...string) (string, error) {
	t.Helper()
	resetCommandFlagsForTest(t, RootCmd)
	isolateXKMSdEndpoint(t)
	t.Setenv("XKEY_HOME", t.TempDir())
	previousHome := resolvedHome
	t.Cleanup(func() { resolvedHome = previousHome })

	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))

	var out bytes.Buffer
	RootCmd.SetOut(&out)
	RootCmd.SetErr(&out)
	t.Cleanup(func() {
		RootCmd.SetOut(os.Stdout)
		RootCmd.SetErr(os.Stderr)
		RootCmd.SetArgs(nil)
	})
	RootCmd.SetArgs(append([]string{"--config", path, "trust", "bootstrap", "--timeout", "20s"}, args...))
	err := RootCmd.Execute()
	return out.String(), err
}

// bundleHandler serves bundle at the bootstrap path.
func bundleHandler(bundle []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ca/bootstrap" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(bundle)
	})
}

// startBundleServer serves bundle over loopback HTTP and returns the URL.
func startBundleServer(t *testing.T, bundle []byte) string {
	t.Helper()
	srv := httptest.NewServer(bundleHandler(bundle))
	t.Cleanup(srv.Close)
	return srv.URL
}

// startPinnedBundleServer serves bundle over HTTPS and returns the URL and
// the pin of its self-signed certificate.
func startPinnedBundleServer(t *testing.T, bundle []byte) (serverURL, pin string) {
	t.Helper()
	cert, leaf := newTestServerCertificate(t)
	srv := httptest.NewUnstartedServer(bundleHandler(bundle))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, spkipin.ComputeSPKIPin(leaf)
}

// startCountingListener accepts TCP connections, closes each one at once and
// counts them.
func startCountingListener(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	connections := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	return listener.Addr().String(), connections
}

// requireStoredCertificates checks that the trust store at dir holds want
// certificates.
func requireStoredCertificates(t *testing.T, dir string, want int) {
	t.Helper()
	require.DirExists(t, dir)
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	count, err := store.Count()
	require.NoError(t, err)
	require.Equal(t, want, count)
}

// staticBundle is a Noise bundle provider that serves fixed PEM data.
type staticBundle []byte

func (b staticBundle) CABundle() ([]byte, error) { return b, nil }

// TestTrustBootstrap_ConfigFileDirect: the direct method fetches from the
// server the file names and imports into the store the file names. The file's
// method order leaves out the noise method, which the file also sets up.
func TestTrustBootstrap_ConfigFileDirect(t *testing.T) {
	serverURL := startBundleServer(t, newTestCertificatePEM(t, "Direct Config CA"))
	noiseAddr, noiseConnections := startCountingListener(t)
	storeDir := filepath.Join(t.TempDir(), "configured-store")

	out, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [direct]
    server_url: %q
    noise:
      server_addr: %q
      server_key: %q
    direct:
      server_url: %q
`, storeDir, serverURL, noiseAddr, hex.EncodeToString(make([]byte, 32)), serverURL))
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 1")
	requireStoredCertificates(t, storeDir, 1)
	assert.NoDirExists(t, filepath.Join(os.Getenv("XKEY_DATA_DIR"), trustDataSubdir))
	assert.Zero(t, noiseConnections.Load(), "the noise method is not in method_order")
}

// TestTrustBootstrap_ConfigFileSPKI: the server's certificate is accepted
// only by the pin in the file.
func TestTrustBootstrap_ConfigFileSPKI(t *testing.T) {
	serverURL, pin := startPinnedBundleServer(t, newTestCertificatePEM(t, "SPKI Config CA"))
	_, otherLeaf := newTestServerCertificate(t)

	run := func(t *testing.T, pin string) (string, string, error) {
		storeDir := filepath.Join(t.TempDir(), "trust")
		out, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [spki]
    server_url: %q
    spki:
      server_url: %q
      pin_sha256: %q
`, storeDir, serverURL, serverURL, pin))
		return storeDir, out, err
	}

	t.Run("the pin of the server", func(t *testing.T) {
		storeDir, out, err := run(t, pin)
		require.NoError(t, err)
		assert.Contains(t, out, "Certificates imported: 1")
		requireStoredCertificates(t, storeDir, 1)
	})
	t.Run("the pin of another server", func(t *testing.T) {
		storeDir, _, err := run(t, spkipin.ComputeSPKIPin(otherLeaf))
		require.ErrorIs(t, err, ErrTrustBootstrapFailed)
		assert.NoDirExists(t, storeDir)
	})
}

// TestTrustBootstrap_ConfigFileNoise: the handshake completes only with the
// address and the static key of the server, and both come from the file.
func TestTrustBootstrap_ConfigFileNoise(t *testing.T) {
	key, err := noiseproto.GenerateStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	srv, err := noisebootstrap.NewServer(&noisebootstrap.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		StaticKey:  key,
		CABundler:  staticBundle(newTestCertificatePEM(t, "Noise Config CA")),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, srv.Stop(ctx))
	})

	storeDir := filepath.Join(t.TempDir(), "trust")
	out, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [noise]
    server_url: https://kms.example.invalid
    noise:
      server_addr: %q
      server_key: %q
`, storeDir, srv.Addr().String(), hex.EncodeToString(key.PublicBytes())))
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 1")
	requireStoredCertificates(t, storeDir, 1)
}

// TestTrustBootstrap_ConfigFileDANE: the method asks the DNS server of the
// file for the host name of the file. The DNS server answers SERVFAIL, so the
// bootstrap ends without a bundle.
func TestTrustBootstrap_ConfigFileDANE(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	queries := make(chan []byte, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte(nil), buf[:n]...)
			select {
			case queries <- append([]byte(nil), reply...):
			default:
			}
			if n > 3 {
				reply[2] |= 0x80 // response
				reply[3] = 0x02  // SERVFAIL
				_, _ = conn.WriteTo(reply, addr)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})

	_, err = executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [dane]
    per_method_timeout: 5s
    server_url: https://kms.example.invalid
    dane:
      server_url: https://kms.example.invalid
      hostname: danehost.example.invalid
      dns_server: %q
`, filepath.Join(t.TempDir(), "trust"), conn.LocalAddr().String()))
	require.ErrorIs(t, err, ErrTrustBootstrapFailed)
	select {
	case query := <-queries:
		assert.Contains(t, string(query), "\x08danehost\x07example\x07invalid\x00")
	default:
		t.Fatal("the bootstrap did not ask the DNS server of the configuration file")
	}
}

// TestTrustBootstrap_MethodFlagWinsOverConfigFile: --method replaces the
// method order of the file.
func TestTrustBootstrap_MethodFlagWinsOverConfigFile(t *testing.T) {
	serverURL := startBundleServer(t, newTestCertificatePEM(t, "Method Flag CA"))
	noiseAddr, noiseConnections := startCountingListener(t)
	text := fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [noise]
    server_url: %q
    noise:
      server_addr: %q
      server_key: %q
    direct:
      server_url: %q
`, filepath.Join(t.TempDir(), "trust"), serverURL, noiseAddr, hex.EncodeToString(bytes.Repeat([]byte{9}, 32)), serverURL)

	out, err := executeTrustBootstrap(t, text, "--method", "direct")
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 1")
	assert.Zero(t, noiseConnections.Load(), "--method direct must not try noise")

	cfg, err := buildBootstrapConfig(&cobra.Command{})
	require.NoError(t, err)
	assert.Equal(t, []bootstrap.Mode{bootstrap.ModeNoise}, cfg.MethodOrder,
		"without the flag the file's order applies")
}

// TestTrustBootstrap_ConfigFileRefusals: a setting of the file the bootstrap
// cannot use is an error that names it.
func TestTrustBootstrap_ConfigFileRefusals(t *testing.T) {
	for _, tt := range []struct {
		name, setting, key string
		want               error
	}{
		{"per-method timeout", "per_method_timeout: soon",
			"trust.bootstrap.per_method_timeout", ErrTrustInvalidPerMethodTimeout},
		{"method server URL", "spki: {server_url: https://other.example.invalid}",
			"trust.bootstrap.spki.server_url", ErrTrustServerURLConflict},
		{"method order", "method_order: [carrier-pigeon]",
			"carrier-pigeon", ErrTrustInvalidMethod},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  bootstrap:
    server_url: https://kms.example.invalid
    %s
`, tt.setting))
			require.ErrorIs(t, err, ErrTrustBootstrapFailed)
			require.ErrorIs(t, err, tt.want)
			assert.Contains(t, err.Error(), tt.key)
		})
	}
}

// loadedBootstrapConfig loads text as the configuration file and returns the
// bootstrap.Config built from it. The command that loads the file stops at its
// unknown method, before it opens a connection.
func loadedBootstrapConfig(t *testing.T, text string) *bootstrap.Config {
	t.Helper()
	_, err := executeTrustBootstrap(t, text, "--method", "carrier-pigeon")
	require.ErrorIs(t, err, ErrTrustInvalidMethod)
	cfg, err := buildBootstrapConfig(&cobra.Command{})
	require.NoError(t, err)
	return cfg
}

// enabledMethods lists the methods that have a section in cfg.
func enabledMethods(cfg *bootstrap.Config) []string {
	var methods []string
	if cfg.DANE != nil {
		methods = append(methods, "dane")
	}
	if cfg.Noise != nil {
		methods = append(methods, "noise")
	}
	if cfg.SPKI != nil {
		methods = append(methods, "spki")
	}
	if cfg.Direct != nil {
		methods = append(methods, "direct")
	}
	return methods
}

// TestTrustBootstrap_ConfigFileAddressWhiteSpace: an address of only white
// space is a missing one and does not enable its method. White space around an
// address is dropped.
func TestTrustBootstrap_ConfigFileAddressWhiteSpace(t *testing.T) {
	const (
		serverURL = "https://kms.example.invalid"
		noiseAddr = "kms.example.invalid:8445"
		blank     = " \t\n "
	)
	// file returns a configuration with one method section.
	file := func(shared, method, key, address string) string {
		return fmt.Sprintf("trust:\n  bootstrap:\n    server_url: %q\n    %s: {%s: %q}\n",
			shared, method, key, address)
	}

	for _, tt := range []struct{ method, key, address string }{
		{"dane", "server_url", serverURL},
		{"noise", "server_addr", noiseAddr},
		{"spki", "server_url", serverURL},
		{"direct", "server_url", serverURL},
	} {
		t.Run(tt.method+" blank", func(t *testing.T) {
			cfg := loadedBootstrapConfig(t, file(serverURL, tt.method, tt.key, blank))
			assert.Empty(t, enabledMethods(cfg))
			assert.Equal(t, serverURL, cfg.ServerURL)
		})
		t.Run(tt.method+" padded", func(t *testing.T) {
			cfg := loadedBootstrapConfig(t,
				file(blank+serverURL+blank, tt.method, tt.key, blank+tt.address+blank))
			assert.Equal(t, []string{tt.method}, enabledMethods(cfg))
			assert.Equal(t, serverURL, cfg.ServerURL)
			if cfg.Noise != nil {
				assert.Equal(t, noiseAddr, cfg.Noise.ServerAddr)
			}
		})
	}

	t.Run("shared blank", func(t *testing.T) {
		cfg := loadedBootstrapConfig(t, file(blank, "noise", "server_addr", noiseAddr))
		assert.Empty(t, cfg.ServerURL)
		assert.Equal(t, noiseAddr, bootstrapServer(cfg))
	})
}

// TestTrustBootstrap_ConfigFileWithoutSection: without the section the
// bootstrap has no method to use, and the store stays under the data
// directory.
func TestTrustBootstrap_ConfigFileWithoutSection(t *testing.T) {
	_, err := executeTrustBootstrap(t, "log:\n  level: warn\n")
	require.ErrorIs(t, err, ErrTrustBootstrapFailed)
	require.ErrorIs(t, err, bootstrap.ErrModeNotConfigured)

	dir, err := trustStoreDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(os.Getenv("XKEY_DATA_DIR"), trustDataSubdir), dir)
}

// TestTrustSettings_NoConfigurationLoaded: a command that runs before a
// configuration is loaded sees an empty trust section.
func TestTrustSettings_NoConfigurationLoaded(t *testing.T) {
	isolateXKMSdEndpoint(t)
	assert.Equal(t, xkeyconfig.TrustConfig{}, trustSettings())
}
