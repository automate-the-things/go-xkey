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

package gui

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/testutil/vaulttest/vaultservice"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/sdk/go/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"
)

func TestDataDir_EnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	want := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", want+"/sub/..//")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, want, dir, "the directory of the variable, cleaned")
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm())
	assert.NoDirExists(t, filepath.Join(home, "data"), "the directory in the home is left alone")
}

func TestDataDir_WithoutEnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", "")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "data"), dir)
	assert.DirExists(t, dir)
}

func TestDataDir_EnvironmentVariableNamesAFile(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	file := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	t.Setenv("XKEY_DATA_DIR", file)

	_, err := dataDir()
	var pathErr *os.PathError
	assert.ErrorAs(t, err, &pathErr)
}

// Start-up warns once, naming both directories, when the variable leaves the
// data in the home behind, and stays quiet otherwise.
func TestApp_Startup_WarnsOfDataLeftInTheHome(t *testing.T) {
	const message = `level=WARN msg="data directory is empty`
	for name, tc := range map[string]struct {
		oldData, newData, noVariable bool
		want                         int
	}{
		"old holds data, new is empty": {oldData: true, want: 1},
		"both hold data":               {oldData: true, newData: true},
		"both are empty":               {},
		"variable is not set":          {oldData: true, noVariable: true},
	} {
		t.Run(name, func(t *testing.T) {
			app, _, _ := windowedApp(t)
			logs := captureLog(app)
			app.config.SetupComplete = false
			app.config.AppLockOnScreenLock = false
			home, moved := t.TempDir(), t.TempDir()
			t.Setenv("XKEY_HOME", home)
			t.Setenv("XKEY_DATA_DIR", moved)
			if tc.noVariable {
				t.Setenv("XKEY_DATA_DIR", "")
			}
			old := filepath.Join(home, "data")
			require.NoError(t, os.Mkdir(old, 0700))
			if tc.oldData {
				require.NoError(t, os.WriteFile(filepath.Join(old, "kept"), []byte("x"), 0600))
			}
			if tc.newData {
				require.NoError(t, os.WriteFile(filepath.Join(moved, "present"), []byte("x"), 0600))
			}

			app.startup(app.ctx)

			logs.mu.Lock()
			text := logs.buf.String()
			logs.mu.Unlock()
			require.Equal(t, tc.want, strings.Count(text, message))
			if tc.want > 0 {
				assert.Contains(t, text, " data_dir="+moved)
				assert.Contains(t, text, " home_data_dir="+old)
				assert.FileExists(t, filepath.Join(old, "kept"), "nothing is moved")
				assert.NoFileExists(t, filepath.Join(moved, "kept"), "nothing is copied")
			}
		})
	}
}

// A vault key factor enrolled in the app opens the vault from the key store
// `xkey password unlock --key` reads, with only XKEY_DATA_DIR set. The CLI
// command cannot be called here (its package imports this one), so the unlock
// takes the steps of its openLocalKeyBackends and keyUnlockSource: the barrier
// of the variable's directory, the key store in it, and vaulttoken.Find.
func TestApp_VaultKeyFactor_OpensFromTheKeyStoreOfTheCLI(t *testing.T) {
	const password = "test-password"
	app, _, _ := windowedApp(t)
	app.config.SetupComplete = false
	app.config.AppLockOnScreenLock = false
	home, moved := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XKEY_HOME", "")
	t.Setenv("XKEY_DATA_DIR", moved)
	t.Setenv("XKMS_DENY_HARDWARE_TPM", "1")
	t.Cleanup(xkmssdk.Reset)

	app.startup(app.ctx)
	require.NoError(t, app.barrierService.Initialize(password, string(xkmssdk.StrategyPassphrase)))
	require.NoError(t, app.initializeDataDir())
	appKeys, err := xkmssdk.GetBackend("software")
	require.NoError(t, err)
	_, err = appKeys.GenerateECDSA(t.Context(), &types.KeyAttributes{
		CN: "vault", KeyType: types.KeyTypeEncryption, StoreType: appKeys.Type(),
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)

	server, err := embedded.New(vaultservice.New(t).Service)
	require.NoError(t, err)
	alice := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: vaultservice.Tenant})
	app.staticPWService.SetContext(alice)
	app.staticPWService.SetClient(server)
	_, err = app.staticPWService.EnrollKeyFactor(vaulttoken.FactorTPM, "software", "vault", "", "laptop")
	require.NoError(t, err)
	require.NoError(t, server.PasswordStoreLock(alice))

	// The app is gone; a CLI process starts with the same environment.
	app.shutdown(context.Background())
	xkmssdk.Reset()
	barrier := services.NewBarrierService(t.TempDir(), lifecycleTestLogger())
	barrier.SetDataDir(moved)
	require.NoError(t, barrier.Unseal(password, string(xkmssdk.StrategyPassphrase)))
	keys, err := xkmssdk.NewStoragePrefixBackend(barrier.GetBackend(), "keys/")
	require.NoError(t, err)
	require.NoError(t, xkmssdk.AutoInitialize(&xkmssdk.AutoConfig{Datastore: keys, DefaultBackend: "software"}))

	status, err := server.PasswordVaultStatus(alice)
	require.NoError(t, err)
	require.False(t, status.Unlocked)
	cred, err := vaulttoken.Find(alice, xkmssdk.GetBackend, status.Factors)
	require.NoError(t, err, "the CLI finds the key of the factor")
	require.NoError(t, server.PasswordStoreUnlock(alice, &transport.PasswordStoreUnlockRequest{PasswordVaultCredential: cred}))
	status, err = server.PasswordVaultStatus(alice)
	require.NoError(t, err)
	assert.True(t, status.Unlocked)
	assert.NoDirExists(t, filepath.Join(home, ".xkey", "data"), "nothing is opened in the home")
}
