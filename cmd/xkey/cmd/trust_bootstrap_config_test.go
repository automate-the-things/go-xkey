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
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	"github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
	noisebootstrap "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// executeTrustBootstrap writes text to a configuration file and runs
// `xkey --config <file> trust bootstrap` with args. The data directory is a
// temp dir and no xkmsd endpoint is set.
func executeTrustBootstrap(t *testing.T, text string, args ...string) (string, error) {
	t.Helper()
	return executeWithConfigFile(t, text, append([]string{"trust", "bootstrap", "--timeout", "20s"}, args...)...)
}

// executeWithConfigFile writes text to a configuration file and runs
// `xkey --config <file>` with args, as executeTrustBootstrap does.
func executeWithConfigFile(t *testing.T, text string, args ...string) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	return executeWithConfigPath(t, path, args...)
}

// executeWithConfigPath runs `xkey --config <path>` with args, as
// executeTrustBootstrap does.
func executeWithConfigPath(t *testing.T, path string, args ...string) (string, error) {
	t.Helper()
	resetCommandFlagsForTest(t, RootCmd)
	isolateXKMSdEndpoint(t)
	t.Setenv("XKEY_HOME", t.TempDir())
	previousHome := resolvedHome
	t.Cleanup(func() { resolvedHome = previousHome })

	var out bytes.Buffer
	RootCmd.SetOut(&out)
	RootCmd.SetErr(&out)
	t.Cleanup(func() {
		RootCmd.SetOut(os.Stdout)
		RootCmd.SetErr(os.Stderr)
		RootCmd.SetArgs(nil)
	})
	RootCmd.SetArgs(append([]string{"--config", path}, args...))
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

// startBundleServer serves bundle over loopback HTTPS and returns the URL.
// The test process trusts the certificate of the server until t ends.
func startBundleServer(t *testing.T, bundle []byte) string {
	t.Helper()
	srv := httptest.NewTLSServer(bundleHandler(bundle))
	t.Cleanup(srv.Close)
	trustServerCertificate(t, srv.Certificate())
	return srv.URL
}

// trustServerCertificate makes the default HTTP transport of the test process
// verify servers against cert, in place of the roots of the system, until t
// ends.
func trustServerCertificate(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	previous := http.DefaultTransport
	transport := previous.(*http.Transport).Clone()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = previous
		transport.CloseIdleConnections()
	})
}

// trustStoreContent returns the content of every file below dir by its path.
func trustStoreContent(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		files[path] = string(content)
		return err
	}))
	return files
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

// requireStoredSource checks that every certificate of the trust store at dir
// has the source a bootstrap from host records.
func requireStoredSource(t *testing.T, dir, host string) {
	t.Helper()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	certs, err := store.Certificates()
	require.NoError(t, err)
	require.NotEmpty(t, certs)
	for _, cert := range certs {
		meta, err := store.Metadata(truststore.Fingerprint(cert))
		require.NoError(t, err)
		require.Equal(t, "platform:"+host, meta.Source)
	}
}

// startNoiseServer serves bundle over Noise and returns the address and the
// hex-encoded static key of the server.
func startNoiseServer(t *testing.T, bundle []byte) (addr, serverKey string) {
	t.Helper()
	key, err := noiseproto.GenerateStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	srv, err := noisebootstrap.NewServer(&noisebootstrap.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		StaticKey:  key,
		CABundler:  staticBundle(bundle),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, srv.Stop(ctx))
	})
	return srv.Addr().String(), hex.EncodeToString(key.PublicBytes())
}

// fixedNoisePublicKey is a well-formed Noise public key (RFC 7748, section
// 6.1) for the cases that need one in the file and make no handshake: no key
// can be generated under GODEBUG=fips140=only.
const fixedNoisePublicKey = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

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
	requireStoredSource(t, storeDir, strings.TrimPrefix(serverURL, "https://"))
	assert.NoDirExists(t, filepath.Join(os.Getenv("XKEY_DATA_DIR"), trustDataSubdir))
	assert.Zero(t, noiseConnections.Load(), "the noise method is not in method_order")
}

// TestTrustBootstrap_ConfigFileDirectUnknownCertificate: the direct method
// refuses a server whose certificate the process does not trust.
func TestTrustBootstrap_ConfigFileDirectUnknownCertificate(t *testing.T) {
	serverURL, _ := startPinnedBundleServer(t, newTestCertificatePEM(t, "Unknown Server CA"))
	storeDir := filepath.Join(t.TempDir(), "trust")
	_, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [direct]
    server_url: %q
    direct: {server_url: %q}
`, storeDir, serverURL, serverURL))
	require.ErrorIs(t, err, ErrTrustBootstrapFailed)
	assert.NoDirExists(t, storeDir)
}

// TestTrustBootstrap_RefusesServerURLNotHTTPS: an http server URL stops each
// method before it connects, and the trust store keeps its content. The server
// answers every method that would ask it.
func TestTrustBootstrap_RefusesServerURLNotHTTPS(t *testing.T) {
	var connections atomic.Int32
	srv := httptest.NewUnstartedServer(bundleHandler(newTestCertificatePEM(t, "Plain Server CA")))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	storeDir := filepath.Join(t.TempDir(), "trust")
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: storeDir})
	require.NoError(t, err)
	_, err = store.ImportPEM(newTestCertificatePEM(t, "Existing CA"), truststore.BootstrapImportOptions("existing"))
	require.NoError(t, err)
	require.NoError(t, store.Close())
	before := trustStoreContent(t, storeDir)
	require.NotEmpty(t, before)

	sections := map[string]string{
		"dane":   "dane: {server_url: %q, hostname: kms.example.invalid, dns_server: \"127.0.0.1:1\"}",
		"noise":  "noise: {server_addr: %q, server_key: \"" + hex.EncodeToString(bytes.Repeat([]byte{9}, 32)) + "\"}",
		"spki":   "spki: {server_url: %q, pin_sha256: \"" + hex.EncodeToString(make([]byte, 32)) + "\"}",
		"direct": "direct: {server_url: %q}",
	}
	refused := func(t *testing.T, key, text string, args ...string) {
		t.Helper()
		_, err := executeTrustBootstrap(t, text, args...)
		require.ErrorIs(t, err, ErrTrustBootstrapFailed)
		require.ErrorIs(t, err, ErrTrustServerURLNotHTTPS)
		assert.Contains(t, err.Error(), key)
		assert.NotContains(t, err.Error(), srv.URL)
		assert.Zero(t, connections.Load(), "the bootstrap connected to the server")
		assert.Equal(t, before, trustStoreContent(t, storeDir))
	}

	for method, section := range sections {
		methodURL := srv.URL
		if method == "noise" {
			methodURL = srv.Listener.Addr().String()
		}
		section = fmt.Sprintf(section, methodURL)

		t.Run(method+"/shared URL", func(t *testing.T) {
			refused(t, "trust.bootstrap.server_url", fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    server_url: %q
    %s
`, storeDir, srv.URL, section), "--method", method)
		})
		if method == "noise" {
			continue
		}
		t.Run(method+"/method URL", func(t *testing.T) {
			refused(t, "trust.bootstrap."+method+".server_url", fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [%s]
    server_url: https://kms.example.invalid
    %s
`, storeDir, method, section))
		})
	}

	// The noise method does not use the shared URL, so it would connect.
	t.Run("noise/shared URL without a host", func(t *testing.T) {
		refused(t, "trust.bootstrap.server_url", fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [noise]
    server_url: https:/missing-host
    %s
`, storeDir, fmt.Sprintf(sections["noise"], srv.Listener.Addr().String())))
	})
	t.Run("noise/URL of another method without a host", func(t *testing.T) {
		refused(t, "trust.bootstrap.direct.server_url", fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [noise, direct]
    direct: {server_url: "https:/missing-host"}
    %s
`, storeDir, fmt.Sprintf(sections["noise"], srv.Listener.Addr().String())))
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("XKEY_TRUST_BOOTSTRAP_SERVER_URL", srv.URL)
		t.Setenv("XKEY_TRUST_BOOTSTRAP_DIRECT_SERVER_URL", srv.URL)
		refused(t, "trust.bootstrap.server_url", fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [direct]
    server_url: https://kms.example.invalid
    direct: {server_url: https://kms.example.invalid}
`, storeDir))
	})
}

// TestBuildBootstrapConfig_ServerURLScheme: only https is accepted, in any
// case, and only with a host name.
func TestBuildBootstrapConfig_ServerURLScheme(t *testing.T) {
	for _, tt := range []struct {
		url     string
		refused bool
	}{
		{"https://kms.example.invalid", false},
		{"HTTPS://kms.example.invalid", false},
		{"", false},
		{"http://kms.example.invalid", true},
		{"HTTP://kms.example.invalid", true},
		{" http://kms.example.invalid", true},
		{"ftp://kms.example.invalid", true},
		{"//kms.example.invalid", true},
		{"kms.example.invalid:8443", true},
		{"https://kms.example.invalid/%zz", true},
		{"https:/kms.example.invalid", true},
		{"https:kms.example.invalid", true},
		{"https:///kms.example.invalid", true},
		{"https://:8443", true},
		{"https://", true},
	} {
		t.Run(tt.url, func(t *testing.T) {
			resetViperForTest(t)
			setTrustConfig(t, "trust.bootstrap.server_url", tt.url)
			_, err := buildBootstrapConfig(&cobra.Command{})
			if tt.refused {
				require.ErrorIs(t, err, ErrTrustServerURLNotHTTPS)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestBuildBootstrapConfig_WhiteSpace: a value of only white space is not set,
// and the white space around a value reaches no method.
func TestBuildBootstrapConfig_WhiteSpace(t *testing.T) {
	build := func(t *testing.T, values map[string]string) *bootstrap.Config {
		t.Helper()
		resetViperForTest(t)
		for key, value := range values {
			setTrustConfig(t, "trust.bootstrap."+key, value)
		}
		cfg, err := buildBootstrapConfig(&cobra.Command{})
		require.NoError(t, err)
		return cfg
	}

	t.Run("only white space", func(t *testing.T) {
		assert.Equal(t, &bootstrap.Config{Mode: bootstrap.ModeAuto}, build(t, map[string]string{
			"server_url":        " \t",
			"dane.server_url":   " ",
			"noise.server_addr": "\t ",
			"spki.server_url":   " \n",
			"direct.server_url": "  ",
		}))
	})
	t.Run("around the values", func(t *testing.T) {
		const serverURL = "https://kms.example.invalid"
		assert.Equal(t, &bootstrap.Config{
			Mode:      bootstrap.ModeAuto,
			ServerURL: serverURL,
			DANE:      &bootstrap.DANEConfig{Hostname: "kms.example.invalid", DNSServer: "192.0.2.1:53"},
			Noise:     &bootstrap.NoiseConfig{ServerAddr: "kms.example.invalid:8445", ServerStaticKey: "server-key"},
			SPKI:      &bootstrap.SPKIConfig{Pin: "server-pin"},
			Direct:    &bootstrap.DirectConfig{},
		}, build(t, map[string]string{
			"server_url":        " " + serverURL + "\n",
			"dane.server_url":   serverURL + " ",
			"dane.hostname":     " kms.example.invalid",
			"dane.dns_server":   "192.0.2.1:53 ",
			"noise.server_addr": "\tkms.example.invalid:8445",
			"noise.server_key":  "server-key ",
			"spki.server_url":   "\t" + serverURL,
			"spki.pin_sha256":   " server-pin ",
			"direct.server_url": serverURL + "\t",
		}))
	})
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
//
// Under GODEBUG=fips140=only the command refuses Noise: the error says so and
// blames no server, the server is not contacted, and nothing is stored.
func TestTrustBootstrap_ConfigFileNoise(t *testing.T) {
	const config = `trust:
  store_path: %q
  bootstrap:
    method_order: [noise]
    server_url: https://kms.example.invalid
    noise:
      server_addr: %q
      server_key: %q
`
	if fips140.Enforced() {
		addr, connections := startCountingListener(t)
		storeDir := filepath.Join(t.TempDir(), "trust")
		_, err := executeTrustBootstrap(t, fmt.Sprintf(config, storeDir, addr, fixedNoisePublicKey))
		require.ErrorIs(t, err, ErrTrustBootstrapFailed)
		require.NotErrorIs(t, err, ErrTrustServerIdentity)
		var failed *truststrap.AggregateError
		require.ErrorAs(t, err, &failed)
		require.Len(t, failed.Attempts, 1)
		require.ErrorIs(t, failed.Attempts[0].Err, bootstrap.ErrNoiseFIPSUnsupported)
		assert.Zero(t, connections.Load())
		assert.NoDirExists(t, storeDir)
	}
	if !noiseOutsideFIPS(t) {
		return
	}
	addr, serverKey := startNoiseServer(t, newTestCertificatePEM(t, "Noise Config CA"))

	storeDir := filepath.Join(t.TempDir(), "trust")
	out, err := executeTrustBootstrap(t, fmt.Sprintf(config, storeDir, addr, serverKey))
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 1")
	requireStoredCertificates(t, storeDir, 1)
	requireStoredSource(t, storeDir, addr)
}

// TestTrustBootstrap_BundleWithoutCertificates: a fetched bundle that is empty
// or holds no certificate is an error for the local store and for a server; no
// store is created and the server is not contacted.
//
// Only Noise hands over an empty bundle, so that case leaves
// GODEBUG=fips140=only.
func TestTrustBootstrap_BundleWithoutCertificates(t *testing.T) {
	noCertificate := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("no certificate")})
	spki := func(t *testing.T) string {
		serverURL, pin := startPinnedBundleServer(t, noCertificate)
		return fmt.Sprintf("method_order: [spki]\n    server_url: %q\n    spki: {server_url: %q, pin_sha256: %q}",
			serverURL, serverURL, pin)
	}
	noise := func(t *testing.T) string {
		addr, serverKey := startNoiseServer(t, nil)
		return fmt.Sprintf("method_order: [noise]\n    server_url: https://kms.example.invalid\n    noise: {server_addr: %q, server_key: %q}",
			addr, serverKey)
	}
	for _, tt := range []struct {
		name    string
		noise   bool
		section func(t *testing.T) string
	}{
		{"empty", true, noise},
		{"no certificate block", false, spki},
	} {
		for _, toServer := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, server %t", tt.name, toServer), func(t *testing.T) {
				if tt.noise && !noiseOutsideFIPS(t) {
					return
				}
				storeDir := filepath.Join(t.TempDir(), "trust")
				addr, connections := startCountingListener(t)
				var args []string
				if toServer {
					args = []string{"--xkmsd-url", "https://" + addr}
				}
				out, err := executeTrustBootstrap(t, fmt.Sprintf("trust:\n  store_path: %q\n  bootstrap:\n    %s\n",
					storeDir, tt.section(t)), args...)
				require.ErrorIs(t, err, ErrTrustBootstrapFailed)
				require.ErrorIs(t, err, ErrTrustNoCertificates)
				assert.NotContains(t, out, "Certificates imported")
				assert.NoDirExists(t, storeDir)
				assert.Zero(t, connections.Load())
			})
		}
	}
}

// TestTrustBootstrap_DirectRefusesBundleWithoutCertificates: the direct method
// refuses such a bundle while it fetches, and no store is created.
func TestTrustBootstrap_DirectRefusesBundleWithoutCertificates(t *testing.T) {
	for name, bundle := range map[string][]byte{
		"empty":                nil,
		"no certificate block": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("no certificate")}),
	} {
		t.Run(name, func(t *testing.T) {
			serverURL := startBundleServer(t, bundle)
			storeDir := filepath.Join(t.TempDir(), "trust")
			_, err := executeTrustBootstrap(t, fmt.Sprintf("trust:\n  store_path: %q\n  bootstrap:\n    method_order: [direct]\n    server_url: %q\n    direct: {server_url: %q}\n",
				storeDir, serverURL, serverURL))
			require.ErrorIs(t, err, ErrTrustBootstrapFailed)
			var failed *truststrap.AggregateError
			require.ErrorAs(t, err, &failed)
			require.Len(t, failed.Attempts, 1)
			require.ErrorIs(t, failed.Attempts[0].Err, truststrap.ErrDirectFetchFailed)
			assert.NoDirExists(t, storeDir)
		})
	}
}

// TestTrustBootstrap_CertificateThatDoesNotParse: the import refuses a
// certificate block that does not parse; the bundle is not reported as one
// without certificates.
func TestTrustBootstrap_CertificateThatDoesNotParse(t *testing.T) {
	serverURL, pin := startPinnedBundleServer(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}))
	storeDir := filepath.Join(t.TempDir(), "trust")
	_, err := executeTrustBootstrap(t, fmt.Sprintf("trust:\n  store_path: %q\n  bootstrap:\n    method_order: [spki]\n    server_url: %q\n    spki: {server_url: %q, pin_sha256: %q}\n",
		storeDir, serverURL, serverURL, pin))
	require.ErrorIs(t, err, ErrTrustAddFailed)
	require.ErrorIs(t, err, truststore.ErrInvalidCertificate)
	require.NotErrorIs(t, err, ErrTrustNoCertificates)
}

// TestTrustBootstrap_SecondRunSkips: a bundle whose certificates are all
// present succeeds and reports how many were skipped.
func TestTrustBootstrap_SecondRunSkips(t *testing.T) {
	serverURL := startBundleServer(t, newTestCertificatePEM(t, "Second Run CA"))
	storeDir := filepath.Join(t.TempDir(), "trust")
	config := fmt.Sprintf("trust:\n  store_path: %q\n  bootstrap:\n    method_order: [direct]\n    server_url: %q\n    direct: {server_url: %q}\n",
		storeDir, serverURL, serverURL)

	out, err := executeTrustBootstrap(t, config)
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 1")

	out, err = executeTrustBootstrap(t, config)
	require.NoError(t, err)
	assert.Contains(t, out, "Certificates imported: 0")
	assert.Contains(t, out, "Certificates skipped (already present): 1")
	requireStoredCertificates(t, storeDir, 1)
}

// TestTrustBootstrap_SourceOfTheMethodThatSucceeded: with two methods set up,
// the source is the server of the one that returned the bundle, also when
// another method was tried first.
//
// Only the cases that try Noise leave GODEBUG=fips140=only.
func TestTrustBootstrap_SourceOfTheMethodThatSucceeded(t *testing.T) {
	noiseBundle := newTestCertificatePEM(t, "Noise Source CA")
	serverURL := startBundleServer(t, newTestCertificatePEM(t, "Direct Source CA"))
	closedAddr, _ := startCountingListener(t)
	directAddr := strings.TrimPrefix(serverURL, "https://")
	const unreachableAddr = "127.0.0.1:1"

	for _, tt := range []struct {
		name, order, serverURL string
		noiseAddr              string // empty: a running Noise server
		noiseUnused            bool   // the bootstrap ends before it tries Noise
		want                   string // empty: the running Noise server
	}{
		{"noise first", "[noise, direct]", serverURL, "", false, ""},
		{"default order", "[]", serverURL, "", false, ""},
		{"direct first", "[direct, noise]", serverURL, "", true, directAddr},
		{"direct after noise failed", "[noise, direct]", serverURL, unreachableAddr, false, directAddr},
		{"noise after direct failed", "[direct, noise]", "https://" + closedAddr, "", false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			noiseAddr, noiseKey := unreachableAddr, fixedNoisePublicKey
			if !tt.noiseUnused || !fips140.Enforced() {
				if !noiseOutsideFIPS(t) {
					return
				}
				noiseAddr, noiseKey = startNoiseServer(t, noiseBundle)
			}
			if tt.noiseAddr != "" {
				noiseAddr = tt.noiseAddr
			}
			want := tt.want
			if want == "" {
				want = noiseAddr
			}
			storeDir := filepath.Join(t.TempDir(), "trust")
			_, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: %s
    server_url: %q
    noise: {server_addr: %q, server_key: %q}
    direct: {server_url: %q}
`, storeDir, tt.order, tt.serverURL, noiseAddr, noiseKey, tt.serverURL))
			require.NoError(t, err)
			requireStoredCertificates(t, storeDir, 1)
			requireStoredSource(t, storeDir, want)
		})
	}
}

// TestFetchBootstrapBundle_Errors: the errors name every method tried, and an
// ended context stops the bootstrap before the next method.
func TestFetchBootstrapBundle_Errors(t *testing.T) {
	assert.Len(t, defaultBootstrapOrder, len(truststrap.DefaultMethodOrder))
	for i, method := range truststrap.DefaultMethodOrder {
		assert.Equal(t, string(method), string(defaultBootstrapOrder[i]))
	}

	addr, connections := startCountingListener(t)
	cfg := &bootstrap.Config{
		Mode:      bootstrap.ModeAuto,
		ServerURL: "https://" + addr,
		Noise:     &bootstrap.NoiseConfig{ServerAddr: "127.0.0.1:1", ServerStaticKey: hex.EncodeToString(bytes.Repeat([]byte{9}, 32))},
		Direct:    &bootstrap.DirectConfig{},
	}
	_, _, err := fetchBootstrapBundle(t.Context(), cfg)
	require.ErrorIs(t, err, truststrap.ErrAllMethodsFailed)
	var failed *truststrap.AggregateError
	require.ErrorAs(t, err, &failed)
	require.Len(t, failed.Attempts, 2)
	assert.Equal(t, truststrap.MethodNoise, failed.Attempts[0].Method)
	assert.Equal(t, truststrap.MethodDirect, failed.Attempts[1].Method)

	before := connections.Load()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = fetchBootstrapBundle(ctx, cfg)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, before, connections.Load())
}

// newFilledTrustStore returns a trust store directory that holds one
// certificate, and its content.
func newFilledTrustStore(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "trust")
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: dir})
	require.NoError(t, err)
	_, err = store.ImportPEM(newTestCertificatePEM(t, "Existing CA"), truststore.BootstrapImportOptions("existing"))
	require.NoError(t, err)
	require.NoError(t, store.Close())
	content := trustStoreContent(t, dir)
	require.NotEmpty(t, content)
	return dir, content
}

// startTLSAServer answers every DNS query with one validated TLSA record: trust
// anchor, public key, SHA-256 and digest.
func startTLSAServer(t *testing.T, digest []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			nameEnd := bytes.IndexByte(buf[12:n], 0)
			if n < 17 || nameEnd < 0 {
				continue
			}
			questionEnd := 12 + nameEnd + 5
			// One question and one answer: a response with recursion and the
			// AD flag.
			reply := append([]byte{buf[0], buf[1], 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:questionEnd]...)
			reply = append(reply, 0xc0, 12, 0, 52, 0, 1, 0, 0, 0, 60, 0, byte(3+len(digest)), 2, 1, 1)
			_, _ = conn.WriteTo(append(reply, digest...), addr)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().String()
}

// TestTrustBootstrap_IdentityMismatchStops: a server that contradicts the
// identity in the file ends the bootstrap. The direct method, which would
// accept the same server, is not tried, and the store keeps its content.
//
// Only the cases that need Noise leave GODEBUG=fips140=only.
func TestTrustBootstrap_IdentityMismatchStops(t *testing.T) {
	bundle := newTestCertificatePEM(t, "Mismatch CA")
	serverURL := startBundleServer(t, bundle)
	_, otherLeaf := newTestServerCertificate(t)
	otherPin := spkipin.ComputeSPKIPin(otherLeaf)
	otherDigest, err := hex.DecodeString(otherPin)
	require.NoError(t, err)

	for _, tt := range []struct {
		name, method, section string
		noiseKey              string // of the "noise" method, whose section the case writes itself
		cause                 error
	}{
		{"SPKI pin of another server", "spki",
			fmt.Sprintf("spki: {server_url: %q, pin_sha256: %q}", serverURL, otherPin), "",
			spkipin.ErrSPKIPinMismatch},
		{"malformed SPKI pin", "spki",
			fmt.Sprintf("spki: {server_url: %q, pin_sha256: %q}", serverURL, otherPin[1:]), "",
			spkipin.ErrInvalidPinFormat},
		{"TLSA record of another server", "dane",
			fmt.Sprintf("dane: {server_url: %q, hostname: localhost, dns_server: %q}", serverURL, startTLSAServer(t, otherDigest)), "",
			dane.ErrTLSAVerificationFailed},
		{"Noise key of another server", "noise", "", fixedNoisePublicKey,
			noisebootstrap.ErrHandshakeFailed},
		{"malformed Noise key", "noise", "", "abcd",
			bootstrap.ErrSuiteKeyInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			section := tt.section
			if tt.method == "noise" {
				if !noiseOutsideFIPS(t) {
					return
				}
				noiseAddr, _ := startNoiseServer(t, bundle)
				section = fmt.Sprintf("noise: {server_addr: %q, server_key: %q}", noiseAddr, tt.noiseKey)
			}
			storeDir, before := newFilledTrustStore(t)
			_, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [%s, direct]
    server_url: %q
    direct: {server_url: %q}
    %s
`, storeDir, tt.method, serverURL, serverURL, section))
			require.ErrorIs(t, err, ErrTrustBootstrapFailed)
			require.ErrorIs(t, err, ErrTrustServerIdentity)
			var failed *truststrap.AggregateError
			require.ErrorAs(t, err, &failed)
			require.Len(t, failed.Attempts, 1)
			require.ErrorIs(t, failed.Attempts[0].Err, tt.cause)
			assert.Equal(t, before, trustStoreContent(t, storeDir))
		})
	}
}

// TestIdentityNotProven_NoAnswer: a server that cannot be reached, or does not
// answer in time, contradicts nothing.
func TestIdentityNotProven_NoAnswer(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0") // connects and never answers
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })

	for name, addr := range map[string]string{"unreachable": "127.0.0.1:1", "silent": silent.Addr().String()} {
		t.Run(name, func(t *testing.T) {
			_, _, err := fetchBootstrapBundle(t.Context(), &bootstrap.Config{
				Mode:             bootstrap.ModeAuto,
				PerMethodTimeout: 200 * time.Millisecond,
				Noise:            &bootstrap.NoiseConfig{ServerAddr: addr, ServerStaticKey: hex.EncodeToString(bytes.Repeat([]byte{9}, 32))},
			})
			require.ErrorIs(t, err, truststrap.ErrAllMethodsFailed)
			var failed *truststrap.AggregateError
			require.ErrorAs(t, err, &failed)
			require.Len(t, failed.Attempts, 1)
			require.NotErrorIs(t, err, ErrTrustServerIdentity)
		})
	}
}

// TestTrustBootstrap_Redirect: a redirect of the https server to http ends the
// bootstrap. The http address gets a connection at most, and nothing over it;
// the store keeps its content. A redirect to https is followed.
func TestTrustBootstrap_Redirect(t *testing.T) {
	bundle := newTestCertificatePEM(t, "Redirect CA")
	received := make(chan []byte, 16)
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := plain.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			received <- buf[:n]
			if n > 0 {
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(bundle), bundle)
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = plain.Close()
		<-done
	})

	var target atomic.Pointer[string]
	cert, leaf := newTestServerCertificate(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			_, _ = w.Write(bundle)
			return
		}
		http.Redirect(w, r, *target.Load(), http.StatusFound)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	trustServerCertificate(t, leaf)
	pin := spkipin.ComputeSPKIPin(leaf)
	digest, err := hex.DecodeString(pin)
	require.NoError(t, err)

	sections := map[string]string{
		"direct": fmt.Sprintf("direct: {server_url: %q}", srv.URL),
		"spki":   fmt.Sprintf("spki: {server_url: %q, pin_sha256: %q}", srv.URL, pin),
		"dane":   fmt.Sprintf("dane: {server_url: %q, hostname: localhost, dns_server: %q}", srv.URL, startTLSAServer(t, digest)),
	}
	run := func(t *testing.T, method, storeDir, location string) error {
		t.Helper()
		target.Store(&location)
		_, err := executeTrustBootstrap(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    method_order: [%s]
    server_url: %q
    %s
`, storeDir, method, srv.URL, sections[method]))
		return err
	}
	for method := range sections {
		t.Run(method+" to http", func(t *testing.T) {
			storeDir, before := newFilledTrustStore(t)
			err := run(t, method, storeDir, "http://"+plain.Addr().String()+"/v1/ca/bootstrap")
			require.ErrorIs(t, err, ErrTrustBootstrapFailed)
			require.ErrorIs(t, err, ErrTrustUnencryptedRedirect)
			assert.Equal(t, before, trustStoreContent(t, storeDir))
			select {
			case request := <-received:
				assert.Empty(t, request, "the bootstrap sent a request over http")
			case <-time.After(10 * time.Second):
				t.Fatal("the redirect was not followed as far as the connection")
			}
		})
	}
	t.Run("direct to https", func(t *testing.T) {
		storeDir := filepath.Join(t.TempDir(), "trust")
		require.NoError(t, run(t, "direct", storeDir, srv.URL+"/moved"))
		requireStoredCertificates(t, storeDir, 1)
	})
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
		{"list for a text", "per_method_timeout: [7s, 8s]",
			"trust.bootstrap.per_method_timeout", ErrTrustInvalidBootstrapSettings},
		{"number for a text", "per_method_timeout: 0",
			"trust.bootstrap.per_method_timeout", ErrTrustInvalidBootstrapSettings},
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

// TestTrustList_BootstrapSettingOfWrongType: a command that does not read the
// bootstrap settings works with a file that holds a wrong one.
func TestTrustList_BootstrapSettingOfWrongType(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), "trust")
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: storeDir})
	require.NoError(t, err)
	_, err = store.AddPEM(newTestCertificatePEM(t, "Listed CA"))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	out, err := executeWithConfigFile(t, fmt.Sprintf(`trust:
  store_path: %q
  bootstrap:
    per_method_timeout: [7s, 8s]
`, storeDir), "trust", "list")
	require.NoError(t, err)
	assert.Contains(t, out, "Listed CA")
}

// TestTrustStorePath_RelativeInConfigFile: runs from two working directories
// open the same store, the one next to the configuration file, however
// --config names the file.
func TestTrustStorePath_RelativeInConfigFile(t *testing.T) {
	root := t.TempDir()
	configDir, first, second := filepath.Join(root, "config"), filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, dir := range []string{configDir, first, second} {
		require.NoError(t, os.Mkdir(dir, 0o700))
	}
	path := filepath.Join(configDir, "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte("trust:\n  store_path: stores/trust\n"), 0o600))
	certPath := filepath.Join(root, "ca.pem")
	require.NoError(t, os.WriteFile(certPath, newTestCertificatePEM(t, "Relative Store CA"), 0o600))

	t.Chdir(first)
	_, err := executeWithConfigPath(t, path, "trust", "add", certPath)
	require.NoError(t, err)

	t.Chdir(second)
	out, err := executeWithConfigPath(t, filepath.Join("..", "config", "xkey.yaml"), "trust", "list")
	require.NoError(t, err)
	assert.Contains(t, out, "Relative Store CA")

	requireStoredCertificates(t, filepath.Join(configDir, "stores", "trust"), 1)
	assert.NoDirExists(t, filepath.Join(first, "stores"))
	assert.NoDirExists(t, filepath.Join(second, "stores"))
}

// TestTrustStorePath_RelativeInEnvironment: a relative path from the
// environment opens no store.
func TestTrustStorePath_RelativeInEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XKEY_TRUST_STORE_PATH", "stores/trust")
	_, err := executeWithConfigFile(t, "log:\n  level: warn\n", "trust", "list")
	require.ErrorIs(t, err, ErrTrustStoreOpen)
	require.ErrorIs(t, err, xkeyconfig.ErrTrustStorePathRelative)
	assert.NoDirExists(t, filepath.Join(dir, "stores"))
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
