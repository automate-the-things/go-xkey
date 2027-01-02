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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openBarrierBackend is openBarrier for a test that holds the password. An
// empty password is no password.
func openBarrierBackend(password, dataDir, tpmDevice string) (xkms.StorageBackend, error) {
	return openBarrier(barrierPassword{
		resolve: func() (string, error) { return password, nil },
		given:   func() bool { return password != "" },
	}, dataDir, tpmDevice)
}

// writeBarrierPasswordFile returns the path of a password file with content.
func writeBarrierPasswordFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "barrier.pw")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// The TPM counts every failed authorization, so an empty password never
// reaches a tpm2 barrier that has one.
func TestResolveSecretStoreBackend_TPM2BarrierRefusesAnEmptyPassword(t *testing.T) {
	dir, home := isolateBarrier(t), t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	tpm := withTPM2Barrier(t, home, dir, testSSHBarrierPassword)

	for name, content := range map[string]string{
		"empty file":       "",
		"empty first line": "\n" + testSSHBarrierPassword + "\n",
		"blank first line": " \t\n",
	} {
		t.Run(name, func(t *testing.T) {
			tpm.unseals = nil
			cmd, _ := sshTestCmd(t)
			require.NoError(t, cmd.Flags().Set("barrier-password-file", writeBarrierPasswordFile(t, content)))
			backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
			requireNoBarrierPassword(t, err)
			assert.False(t, opened)
			assert.Nil(t, backend)
			assert.Empty(t, tpm.unseals)
		})
	}
}

// initFIDO2TPM2Barrier makes a tpm2 barrier where xkey fido2 opens one, with
// password unless it is empty.
func initFIDO2TPM2Barrier(t *testing.T, password string) *fakeBarrierTPM {
	t.Helper()
	home := isolatedBackupHome(t)
	t.Setenv(xhome.EnvHome, "") // a set one wins over HOME
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	dataDir := backupTestDataDir(home)
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	return withTPM2Barrier(t, home, dataDir, password)
}

// The TPM opens a barrier without a password alone: the daemon starts with no
// password source, and does not read one it was given.
func TestNewFIDO2Device_TPM2BarrierWithoutPassword(t *testing.T) {
	tests := []struct {
		name   string
		file   func(t *testing.T) string
		warned bool
	}{
		{name: "no password source", file: func(*testing.T) string { return "" }},
		{
			name:   "password file does not exist",
			file:   func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent.pw") },
			warned: true,
		},
		{
			name:   "password file is empty",
			file:   func(t *testing.T) string { return writeBarrierPasswordFile(t, "") },
			warned: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpm := initFIDO2TPM2Barrier(t, "")
			log := captureDefaultLog(t)
			cfg := barrierDeviceConfig(t, "software")
			cfg.BarrierPassword = ""
			cfg.BarrierPasswordFile = tt.file(t)

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.NoError(t, err)
			defer func() { assert.NoError(t, device.Close()) }()
			requireTestPasskeySigns(t, device.auth, registerTestPasskey(t, device.auth))
			assert.Equal(t, []string{""}, tpm.unseals)
			if tt.warned {
				assert.Contains(t, log.String(), unusedBarrierPasswordWarning)
			} else {
				assert.NotContains(t, log.String(), unusedBarrierPasswordWarning)
			}
		})
	}
}

// A daemon whose barrier needs a password it does not get refuses to start,
// and the TPM sees no try.
func TestNewFIDO2Device_BarrierPasswordRequired(t *testing.T) {
	barriers := map[string]func(t *testing.T) *fakeBarrierTPM{
		"tpm2": func(t *testing.T) *fakeBarrierTPM { return initFIDO2TPM2Barrier(t, fido2TestBarrierPassword) },
		"passphrase": func(t *testing.T) *fakeBarrierTPM {
			initFIDO2TestBarrier(t)
			return &fakeBarrierTPM{}
		},
	}
	files := map[string]func(t *testing.T) string{
		"no password source": func(*testing.T) string { return "" },
		"missing file":       func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent.pw") },
		"empty first line": func(t *testing.T) string {
			return writeBarrierPasswordFile(t, "\n"+fido2TestBarrierPassword+"\n")
		},
	}
	for barrier, initBarrier := range barriers {
		for source, file := range files {
			t.Run(barrier+"/"+source, func(t *testing.T) {
				tpm := initBarrier(t)
				cfg := barrierDeviceConfig(t, "software")
				cfg.BarrierPassword = ""
				cfg.BarrierPasswordFile = file(t)

				device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

				require.ErrorIs(t, err, ErrFIDO2StorageCreationFailed)
				require.ErrorIs(t, err, ErrFIDO2BarrierPasswordRequired)
				require.NotErrorIs(t, err, ErrFIDO2BarrierUnsealFailed)
				assert.Nil(t, device)
				assert.Empty(t, tpm.unseals)
			})
		}
	}
}

// A password file that can be read only once opens a tpm2 barrier for the
// credential records and the key store together.
func TestNewFIDO2Device_TPM2BarrierPasswordFileReadOnce(t *testing.T) {
	tpm := initFIDO2TPM2Barrier(t, fido2TestBarrierPassword)
	cfg := barrierDeviceConfig(t, "software")
	cfg.BarrierPassword = ""
	cfg.BarrierPasswordFile = readOncePasswordFile(t, fido2TestBarrierPassword)

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

	require.NoError(t, err)
	defer func() { assert.NoError(t, device.Close()) }()
	requireTestPasskeySigns(t, device.auth, registerTestPasskey(t, device.auth))
	assert.Equal(t, []string{fido2TestBarrierPassword}, tpm.unseals)
	assert.Empty(t, cfg.barrierFilePassword, "the configuration must not keep the password")
}

// fido2CommandLineConfig is the configuration "xkey fido2 args" builds, with a
// daemon that asks nobody for a touch.
func fido2CommandLineConfig(t *testing.T, args ...string) *FIDO2Config {
	t.Helper()
	resetViperForTest(t)
	// An override that another test left would hide the flag.
	for _, key := range []string{"storage", "backend", "attestation", "barrier_password_stdin", "barrier_password_file", "set_pin_stdin", "pin_stdin", "pin_file"} {
		viper.Set("fido2."+key, nil)
	}
	t.Cleanup(func() {
		fido2Cmd.Flags().VisitAll(func(flag *pflag.Flag) {
			if flag.Changed {
				assert.NoError(t, flag.Value.Set(flag.DefValue))
				flag.Changed = false
			}
		})
	})
	require.NoError(t, fido2Cmd.ParseFlags(args))
	cfg, err := buildFIDO2Config()
	require.NoError(t, err)
	cfg.SerialNumber = generateFIDO2SerialNumber()
	cfg.NotifyType = "none"
	cfg.RequireTouch = false
	return cfg
}

// countStdinReads makes standard input give data and err, and returns how
// often it was read.
func countStdinReads(t *testing.T, data string, err error) *int {
	t.Helper()
	reads := 0
	saved := stdinReader
	t.Cleanup(func() { stdinReader = saved })
	stdinReader = func() ([]byte, error) {
		reads++
		return []byte(data), err
	}
	return &reads
}

// The TPM opens the barrier alone: a daemon started with
// --barrier-password-stdin does not wait for an input nobody gives.
func TestFIDO2CommandLine_StdinIsNotReadForABarrierWithoutPassword(t *testing.T) {
	tpm := initFIDO2TPM2Barrier(t, "")
	log := captureDefaultLog(t)
	saved := stdinReader
	t.Cleanup(func() { stdinReader = saved })
	stdinReader = func() ([]byte, error) {
		t.Error("standard input was read")
		return nil, io.EOF
	}
	cfg := fido2CommandLineConfig(t, "--storage", "barrier", "--barrier-password-stdin")
	require.True(t, cfg.lazyBarrierPassword().given(), "the source is known without reading it")

	device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

	require.NoError(t, err)
	defer func() { assert.NoError(t, device.Close()) }()
	requireTestPasskeySigns(t, device.auth, registerTestPasskey(t, device.auth))
	assert.Equal(t, []string{""}, tpm.unseals)
	assert.Contains(t, log.String(), unusedBarrierPasswordWarning)
}

// A barrier that needs a password reads standard input when it is opened, and
// once for the credential records and the key store together. Standard input
// comes before the environment and the file.
func TestFIDO2CommandLine_StdinIsReadOnceWhenTheBarrierAsks(t *testing.T) {
	for name, initBarrier := range map[string]func(t *testing.T){
		"tpm2":       func(t *testing.T) { initFIDO2TPM2Barrier(t, fido2TestBarrierPassword) },
		"passphrase": initFIDO2TestBarrier,
	} {
		t.Run(name, func(t *testing.T) {
			initBarrier(t)
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			t.Setenv("XKEY_BARRIER_PASSWORD", "another-password")
			reads := countStdinReads(t, fido2TestBarrierPassword+"\n", nil)
			cfg := fido2CommandLineConfig(t, "--storage", "barrier", "--barrier-password-stdin",
				"--barrier-password-file", filepath.Join(t.TempDir(), "absent.pw"))
			require.Zero(t, *reads, "building the configuration must not read standard input")

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.NoError(t, err)
			defer func() { assert.NoError(t, device.Close()) }()
			requireTestPasskeySigns(t, device.auth, registerTestPasskey(t, device.auth))
			assert.Equal(t, 1, *reads)
			assert.Nil(t, cfg.barrierStdin, "the configuration must not keep the password")
		})
	}
}

// Standard input that fails or is empty stops the start: it is neither "no
// password" nor a reason to try the next source.
func TestFIDO2CommandLine_FailedStdinStopsTheStart(t *testing.T) {
	for name, tt := range map[string]struct {
		data string
		err  error
		want error
	}{
		"read fails": {data: "partial", err: io.ErrUnexpectedEOF, want: ErrBarrierPasswordStdinRead},
		"empty":      {data: "\n", want: ErrBarrierPasswordStdinEmpty},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := initFIDO2TPM2Barrier(t, fido2TestBarrierPassword)
			reads := countStdinReads(t, tt.data, tt.err)
			cfg := fido2CommandLineConfig(t, "--storage", "barrier", "--barrier-password-stdin",
				"--barrier-password-file", writeBarrierPasswordFile(t, fido2TestBarrierPassword+"\n"))

			device, err := newFIDO2Device(t.Context(), cfg, discardLogger())

			require.ErrorIs(t, err, ErrFIDO2BarrierPasswordRequired)
			require.ErrorIs(t, err, tt.want)
			assert.NotContains(t, err.Error(), "partial")
			assert.Nil(t, device)
			assert.Empty(t, tpm.unseals)
			assert.Equal(t, 1, *reads)
		})
	}
}

// A repeated question gets the first answer, a failure too, without a second
// read.
func TestFIDO2BarrierStdin_RepeatsItsResult(t *testing.T) {
	reads := countStdinReads(t, "", io.ErrUnexpectedEOF)
	password := fido2CommandLineConfig(t, "--barrier-password-stdin").lazyBarrierPassword()
	for range 2 {
		_, err := password.resolve()
		require.ErrorIs(t, err, ErrBarrierPasswordStdinRead)
	}
	assert.Equal(t, 1, *reads)
}

// With --barrier-password-stdin, what standard input holds is the barrier
// password: no PIN is taken from it.
func TestFIDO2CommandLine_NoPINFromTheBarrierPasswordInput(t *testing.T) {
	t.Setenv(pinEnvVar, "")
	reads := countStdinReads(t, fido2TestBarrierPassword+"\n", nil)
	log := captureDefaultLog(t)

	cfg := fido2CommandLineConfig(t, "--barrier-password-stdin", "--set-pin-stdin")
	assert.Nil(t, cfg.PIN)
	assert.Contains(t, log.String(), ErrFIDO2BarrierPasswordOnStdin.Error())

	cfg = fido2CommandLineConfig(t, "--barrier-password-stdin", "--set-pin-stdin=false", "--pin-stdin")
	assert.Nil(t, cfg.PlatformSRKPIN)
	require.ErrorIs(t, cfg.PlatformSRKPINErr, ErrFIDO2PlatformSRKPIN)
	require.ErrorIs(t, cfg.PlatformSRKPINErr, ErrFIDO2BarrierPasswordOnStdin)
	assert.Zero(t, *reads)
}
