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
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenBarrierBackend_UnresolvableHomeIsError(t *testing.T) {
	dir := isolateBarrier(t)
	writeBarrierRootKey(t, dir, softwareRootKey)
	breakXKeyHome(t)

	backend, err := openBarrierBackend("correct-horse", dir, "")
	var resolveErr *xhome.ResolveError
	require.ErrorAs(t, err, &resolveErr)
	assert.Nil(t, backend)
}

func TestOpenBarrierBackend_UninitializedBarrierIsError(t *testing.T) {
	dir := isolateBarrier(t)
	t.Setenv(xhome.EnvHome, t.TempDir())

	backend, err := openBarrierBackend("correct-horse", dir, "")
	require.Error(t, err)
	assert.Nil(t, backend)
	assert.False(t, barrierRootKeyExists(dir), "opening must never create a root key")
}

// writeTPM2BarrierRootKey puts the root key of a tpm2 barrier under dataDir
// and names a TPM device that does not exist.
func writeTPM2BarrierRootKey(t *testing.T, dataDir string) {
	t.Helper()
	t.Setenv("TPM_DEVICE_PATH", filepath.Join(t.TempDir(), "no-tpm"))
	writeBarrierRootKey(t, dataDir, []byte(`{"strategy":"tpm2","sealed":"AAAA"}`))
}

func TestBarrierNeedsPassword(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rootKey string
		want    bool
	}{
		{"tpm2", `{"strategy":"tpm2","sealed":"AAAA"}`, false},
		{"software", `{"strategy":"software","sealed":"AAAA"}`, true},
		{"passphrase", `{"strategy":"passphrase","sealed":"AAAA"}`, true},
		{"no strategy", `{"sealed":"AAAA"}`, true},
		{"not JSON", "sealed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := isolateBarrier(t)
			writeBarrierRootKey(t, dir, []byte(tc.rootKey))
			assert.Equal(t, tc.want, barrierNeedsPassword(dir))
		})
	}
	t.Run("no root key", func(t *testing.T) {
		assert.True(t, barrierNeedsPassword(isolateBarrier(t)))
	})
}

func TestResolveSecretStoreBackend_TPM2BarrierAsksForNoPassword(t *testing.T) {
	dir := isolateBarrier(t)
	t.Setenv(xhome.EnvHome, t.TempDir())
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	writeTPM2BarrierRootKey(t, dir)

	open := func(cmd *cobra.Command) {
		t.Helper()
		backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
		require.ErrorIs(t, err, ErrBarrierStoreTPMUnavailable)
		require.NotErrorIs(t, err, ErrServeBarrierPasswordRequired)
		assert.False(t, opened)
		assert.Nil(t, backend)
	}

	cmd, _ := sshTestCmd(t)
	open(cmd)

	cmd, _ = sshTestCmd(t)
	password := countBarrierPasswordReads(t, cmd)
	open(cmd)
	assert.Zero(t, password.reads)
}

func TestResolveSecretStoreBackend_PassphraseBarrierAsksForThePasswordOnce(t *testing.T) {
	dir := isolateBarrier(t)
	home := t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	svc := services.NewBarrierService(home, slog.Default())
	svc.SetDataDir(dir)
	require.NoError(t, svc.Initialize(testSSHBarrierPassword, string(xkms.StrategyPassphrase)))
	require.NoError(t, svc.Seal())

	cmd, _ := sshTestCmd(t)
	_, _, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
	requireNoBarrierPassword(t, err)

	cmd, _ = sshTestCmd(t)
	password := countBarrierPasswordReads(t, cmd)
	backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
	require.NoError(t, err)
	assert.True(t, opened)
	require.NoError(t, backend.Close())
	assert.Equal(t, 1, password.reads)
}
