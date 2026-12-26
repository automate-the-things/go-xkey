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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	guiapp "github.com/automate-the-things/go-xkey/pkg/gui"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubACMETPM satisfies sdkacme.ACMETPMModule; the fake client never calls it.
type stubACMETPM struct {
	sdkacme.ACMETPMModule
}

type tpmStubRecord struct {
	opened, released bool
	dataDir, device  string
	module           *stubACMETPM
}

func stubACMETPMModule(t *testing.T) *tpmStubRecord {
	t.Helper()
	rec := &tpmStubRecord{module: &stubACMETPM{}}
	prev := openACMETPMModuleFunc
	openACMETPMModuleFunc = func(_ *slog.Logger, dataDir, device string) (sdkacme.ACMETPMModule, func() error, error) {
		rec.opened, rec.dataDir, rec.device = true, dataDir, device
		return rec.module, func() error { rec.released = true; return nil }, nil
	}
	t.Cleanup(func() { openACMETPMModuleFunc = prev })
	return rec
}

func TestACMEEnrollCallsClientWithConfig(t *testing.T) {
	env := newACMETestEnv(t)
	tpm := stubACMETPMModule(t)
	_, idevid := writeTestCert(t)
	_, iak := writeTestCert(t)
	_, ca := writeTestCert(t)
	env.fake.enrollResult = &sdkacme.ACMEEnrollmentResult{
		IDevIDCertificate: idevid, IAKCertificate: iak, Chain: []*x509.Certificate{ca},
	}
	args := append([]string{"enroll", "--challenge", sdkacme.ACMEChallengeTypeEnroll01, "--ip", "192.0.2.7",
		"--port", "9443", "--listen-host", "0.0.0.0", "--common-name", "dev-1",
		"--timeout", "45s", "--tpm-device", "/dev/tpmrm0", "--data-dir", "/tmp/xk"}, env.common()...)
	out, err := env.run(t, args...)
	if err != nil {
		t.Fatalf("enroll: %v (%s)", err, out)
	}
	want := &sdkacme.ACMEEnrollmentConfig{
		Challenge: sdkacme.ACMEChallengeTypeEnroll01, IPAddress: "192.0.2.7", TPMModule: tpm.module,
		Port: "9443", ListenHost: "0.0.0.0", CommonName: "dev-1", Timeout: 45 * time.Second,
	}
	if !reflect.DeepEqual(env.fake.enrollConfig, want) {
		t.Fatalf("config = %+v, want %+v", env.fake.enrollConfig, want)
	}
	if tpm.device != "/dev/tpmrm0" || tpm.dataDir != "/tmp/xk" || !tpm.released {
		t.Fatalf("tpm module = %+v", tpm)
	}
	rest := []byte(out)
	for _, c := range []*x509.Certificate{idevid, iak, ca} {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || string(block.Bytes) != string(c.Raw) {
			t.Fatalf("output is not idevid, iak, chain PEM: %q", out)
		}
	}
	env.assertNoKeyMaterial(t, out)
}

func TestACMEEnrollDeviceAttestNeedsNoIPAndWritesOutDir(t *testing.T) {
	env := newACMETestEnv(t)
	stubACMETPMModule(t)
	_, cert := writeTestCert(t)
	// device-attest-01 runs DeviceAttest, which the fake answers with
	// endorseCert; its one certificate is written as attested.pem.
	env.fake.endorseCert = cert
	dir := filepath.Join(t.TempDir(), "out")
	args := append([]string{"enroll", "--challenge", sdkacme.ACMEChallengeTypeDeviceAttest01, "--common-name", "device-1", "--out-dir", dir}, env.common()...)
	out, err := env.run(t, args...)
	if err != nil {
		t.Fatalf("enroll: %v (%s)", err, out)
	}
	if env.fake.enrollConfig != nil {
		t.Fatal("device-attest-01 ran EnrollDevice")
	}
	cfg := env.fake.endorseConfig
	if cfg == nil || cfg.IPAddress != "" || cfg.Port != "8080" || cfg.Timeout != 30*time.Second {
		t.Fatalf("config = %+v", cfg)
	}
	data, err := os.ReadFile(filepath.Join(dir, "attested.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(data); block == nil || string(block.Bytes) != string(cert.Raw) {
		t.Fatal("attested.pem does not hold the device-attest-01 certificate")
	}
	for _, name := range []string{"idevid.pem", "iak.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s written for a device-attest-01 certificate: %v", name, err)
		}
	}
	env.assertNoKeyMaterial(t, out+string(data))
}

func TestACMEEnrollErrors(t *testing.T) {
	env := newACMETestEnv(t)
	tpm := stubACMETPMModule(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"missing challenge", []string{"enroll", "--ip", "192.0.2.7"}, "--challenge"},
		{"unknown challenge", []string{"enroll", "--challenge", "http-01", "--ip", "192.0.2.7"}, "http-01"},
		{"enroll-01 without ip", []string{"enroll", "--challenge", sdkacme.ACMEChallengeTypeEnroll01}, "--ip"},
		{"endorse-01 without ip", []string{"enroll", "--challenge", sdkacme.ACMEChallengeTypeEndorse01}, "--ip"},
		{"device-attest-01 without common name", []string{"enroll", "--challenge", sdkacme.ACMEChallengeTypeDeviceAttest01}, "--common-name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.fake.enrollConfig = nil
			tpm.opened = false
			_, err := env.run(t, append(tc.args, env.common()...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if env.fake.enrollConfig != nil || tpm.opened {
				t.Fatal("client or TPM reached on a failed check")
			}
		})
	}
}

// TestOpenACMETPMModule_RefusedConfigFile checks that a config file that
// cannot be reached, or holds a refused setting, stops the enrollment before
// the TPM is opened, with the config load error and its cause.
func TestOpenACMETPMModule_RefusedConfigFile(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.Symlink(loop, loop))
	refused := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(refused, []byte("tpm:\n  platform-pcrs: [7, 16]\n"), 0o600))

	savedFile, savedOpen := cfgFile, newTPM2
	t.Cleanup(func() { cfgFile, newTPM2 = savedFile, savedOpen })
	newTPM2 = func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
		t.Error("the TPM must not be opened")
		return nil, xkms.ErrTPMNotInitialized
	}

	for name, tt := range map[string]struct {
		path  string
		cause error
	}{
		"loop of symbolic links": {path: loop, cause: syscall.ELOOP},
		"refused PCR set":        {path: refused, cause: xkms.ErrTPMPlatformPCRResettable},
	} {
		t.Run(name, func(t *testing.T) {
			cfgFile = tt.path

			// The device only has to exist: it is never opened.
			module, release, err := openACMETPMModule(slog.New(slog.DiscardHandler), t.TempDir(), t.TempDir())
			assert.ErrorIs(t, err, guiapp.ErrConfigLoad)
			assert.ErrorIs(t, err, tt.cause)
			assert.Nil(t, module)
			assert.Nil(t, release)
		})
	}
}

// TestACMEEnroll_RefusedConfigFile runs the real command: the root command
// loads the config file before the enrollment does, and its error matches the
// same config load error and cause, with the message it always had.
func TestACMEEnroll_RefusedConfigFile(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.Symlink(loop, loop))
	refused := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(refused, []byte("tpm:\n  platform-pcrs: [7, 16]\n"), 0o600))

	env := newACMETestEnv(t)
	tpm := stubACMETPMModule(t)

	for name, tt := range map[string]struct {
		path  string
		cause error
	}{
		"loop of symbolic links": {path: loop, cause: syscall.ELOOP},
		"refused PCR set":        {path: refused, cause: xkms.ErrTPMPlatformPCRResettable},
	} {
		t.Run(name, func(t *testing.T) {
			isolateProvisionEnv(t)
			isolateConfigFlags(t)
			resetCommandFlagsForTest(t, RootCmd)
			savedHome, savedExplicit := resolvedHome, logLevelExplicit
			t.Cleanup(func() {
				resolvedHome, logLevelExplicit = savedHome, savedExplicit
				RootCmd.SetArgs(nil)
			})

			RootCmd.SetArgs(append([]string{"acme", "enroll", "--config", tt.path,
				"--challenge", sdkacme.ACMEChallengeTypeEnroll01, "--ip", "192.0.2.7",
				"--data-dir", t.TempDir()}, env.common()...))
			err := RootCmd.Execute()

			var configErr *ConfigError
			require.ErrorAs(t, err, &configErr)
			assert.ErrorIs(t, err, guiapp.ErrConfigLoad)
			assert.ErrorIs(t, err, tt.cause)
			assert.Equal(t, "config load_config failed: "+configErr.Err.Error(), err.Error())
			assert.False(t, tpm.opened, "the TPM must not be opened")
			assert.Nil(t, env.fake.enrollConfig, "the ACME client must not be reached")
		})
	}
}

// TestConfigError_OnlyLoadMatchesErrConfigLoad guards old behaviour: the other
// operations of ConfigError match their cause alone, as before.
func TestConfigError_OnlyLoadMatchesErrConfigLoad(t *testing.T) {
	err := &ConfigError{Operation: "open_log_file", Path: "/tmp/x.log", Err: os.ErrPermission}
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.NotErrorIs(t, err, guiapp.ErrConfigLoad)
}

// TestConfigError_LoadUnwrapsToTheStoredError proves that a load error matches
// the sentinel without a wrapper around its cause: Unwrap gives back the very
// error that was stored.
func TestConfigError_LoadUnwrapsToTheStoredError(t *testing.T) {
	cause := &os.PathError{Op: "open", Path: "/tmp/xkey.yaml", Err: os.ErrPermission}
	var err error = &ConfigError{Operation: opLoadConfig, Err: cause}

	assert.Same(t, cause, errors.Unwrap(err))
	assert.ErrorIs(t, err, guiapp.ErrConfigLoad)
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.NotErrorIs(t, err, os.ErrNotExist)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	assert.Same(t, cause, pathErr)
}
