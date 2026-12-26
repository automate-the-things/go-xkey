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

//go:build tpm_simulator

package cmd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

// keepOpen is the closer the barrier code receives for the shared simulator:
// the test owns the simulator and closes it in cleanup.
type keepOpen struct{}

func (keepOpen) Close() error { return nil }

// useBarrierTPMSimulator points the barrier commands at one in-memory TPM
// simulator, provisioned with the Platform SRK `xkey setup` enrolls and held
// open for the whole test: the simulator is reset on every open, so a PIN
// sealed by one open could never be released by the next.
func useBarrierTPMSimulator(t *testing.T) {
	t.Helper()
	useTPMSimulator(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	opened, err := openTPMWithKeyStore(logger, t.TempDir(), "")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, opened.Close()) })
	require.NoError(t, opened.TPM().Provision(nil))
	cfg := xkms.DefaultTPMConfig
	require.NoError(t, xkmstest.EnrollPlatformSRK(opened.TPM(), &cfg))

	savedOpen := openBarrierPresealTPM
	openBarrierPresealTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer, error) {
		return opened.TPM(), keepOpen{}, nil
	}
	t.Cleanup(func() { openBarrierPresealTPM = savedOpen })
}

// TestInitBarrierPKCS11_SealsThePINAndSavesTheToken proves init seals the
// PIN where every later unseal releases it, and saves the token it names.
func TestInitBarrierPKCS11_SealsThePINAndSavesTheToken(t *testing.T) {
	useBarrierTPMSimulator(t)
	usePKCS11Barrier(t, "/usr/lib/softhsm/libsofthsm2.so", "xkey-barrier")
	pipeBarrier(t, "1234")
	dataDir := t.TempDir()

	require.NoError(t, initBarrierPKCS11(context.Background(), io.Discard, "pkcs11", dataDir))

	store, closeStore, err := openBarrierPreseal(dataDir, "")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeStore()) })
	pin, err := store.Get(context.Background(), xkms.PresealPKCS11PIN)
	require.NoError(t, err)
	require.Equal(t, []byte("1234"), pin)

	loaded, err := config.LoadFromHome(GetHome())
	require.NoError(t, err)
	require.Equal(t, config.BarrierPKCS11Config{Library: "/usr/lib/softhsm/libsofthsm2.so", Token: "xkey-barrier"}, *loaded.Barrier.PKCS11)
}

// TestInitBarrierPKCS11_SecondProcessReadsTheToken proves init saves the token
// where the next process with the same home and flags reads it, and saves no
// value of the environment.
func TestInitBarrierPKCS11_SecondProcessReadsTheToken(t *testing.T) {
	barrierConfigTargets(t, func(t *testing.T, target string) {
		useBarrierTPMSimulator(t)
		setBarrierFlagForTest(t, &barrierPKCS11Library, "/nonexistent/libpkcs11.so")
		setBarrierFlagForTest(t, &barrierPKCS11Token, "xkey-barrier")
		t.Setenv("XKEY_LOG_LEVEL", "debug")
		startBarrierProcess(t)
		pipeBarrier(t, "1234")
		dataDir := t.TempDir()
		require.NoError(t, initBarrierPKCS11(t.Context(), io.Discard, "pkcs11", dataDir))

		barrierPKCS11Library, barrierPKCS11Token = "", ""
		t.Setenv("XKEY_LOG_LEVEL", "")
		startBarrierProcess(t)
		require.Equal(t, "warn", loadedConfig.Log.Level)
		require.Equal(t, config.BarrierPKCS11Config{Library: "/nonexistent/libpkcs11.so", Token: "xkey-barrier"}, *loadedConfig.Barrier.PKCS11)

		// The build gets as far as the module the saved settings name.
		_, _, err := buildPKCS11BarrierStrategy(t.Context(), dataDir, "")
		var buildErr *BarrierError
		require.ErrorAs(t, err, &buildErr)
		require.Equal(t, "assemble_strategy", buildErr.Operation)
	})
}

// TestInitBarrierPKCS11_DamagedConfigIsAnError proves a config file that does
// not load stops init, stays as it was, and leaves the loaded token unchanged.
func TestInitBarrierPKCS11_DamagedConfigIsAnError(t *testing.T) {
	useBarrierTPMSimulator(t)
	usePKCS11Barrier(t, "/usr/lib/softhsm/libsofthsm2.so", "xkey-barrier")
	const damaged = "log: [\n"
	require.NoError(t, os.WriteFile(GetHome().ConfigPath(), []byte(damaged), 0o600))
	pipeBarrier(t, "1234")

	err := initBarrierPKCS11(t.Context(), io.Discard, "pkcs11", t.TempDir())
	require.ErrorIs(t, err, config.ErrConfigLoadFailed)

	after, err := os.ReadFile(GetHome().ConfigPath())
	require.NoError(t, err)
	require.Equal(t, damaged, string(after))
	require.Equal(t, config.DefaultConfig().Barrier.PKCS11, loadedConfig.Barrier.PKCS11)
}

// TestBuildPKCS11BarrierStrategy_WithoutASealedPINFailsClosed proves a
// configured token whose PIN was never sealed is refused with the store's
// typed error, not a login attempt with no PIN.
func TestBuildPKCS11BarrierStrategy_WithoutASealedPINFailsClosed(t *testing.T) {
	useBarrierTPMSimulator(t)
	usePKCS11Barrier(t, "/usr/lib/softhsm/libsofthsm2.so", "xkey-barrier")
	loadedConfig.Barrier.PKCS11 = &config.BarrierPKCS11Config{Library: barrierPKCS11Library, Token: barrierPKCS11Token}

	strategy, closer, err := buildPKCS11BarrierStrategy(context.Background(), t.TempDir(), "")
	require.Nil(t, strategy)
	require.Nil(t, closer)
	var notFound *xkms.PresealNotFoundError
	require.ErrorAs(t, err, &notFound)
}
