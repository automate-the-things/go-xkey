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
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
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

// errFakeTPMAuth is how fakeBarrierTPM refuses an unseal.
var errFakeTPMAuth = errors.New("fake TPM: authorization failed")

// fakeBarrierTPM seals like the TPM does: an object made with a password opens
// with that password only, and one made without opens without one only. It
// records the password of every unseal.
type fakeBarrierTPM struct {
	xkms.TrustedPlatformModule
	unseals []string
}

func (f *fakeBarrierTPM) CanSeal() bool { return true }

func (f *fakeBarrierTPM) Seal(_ context.Context, data []byte, opts *xkms.SealOptions) (*xkms.SealedData, error) {
	sealed := &xkms.SealedData{Ciphertext: bytes.Clone(data)}
	public := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{Buffer: make([]byte, 32)}),
	}
	if opts != nil && opts.Password != nil {
		sealed.TPMPrivate = bytes.Clone(opts.Password.Bytes())
	}
	if len(sealed.TPMPrivate) > 0 {
		public.ObjectAttributes.UserWithAuth = true
	} else {
		public.AuthPolicy = tpm2.TPM2BDigest{Buffer: make([]byte, 32)}
	}
	sealed.TPMPublic = tpm2.Marshal(public)
	return sealed, nil
}

func (f *fakeBarrierTPM) Unseal(_ context.Context, sealed *xkms.SealedData, opts *xkms.UnsealOptions) ([]byte, error) {
	var password []byte
	if opts != nil && opts.Password != nil {
		password = opts.Password.Bytes()
	}
	f.unseals = append(f.unseals, string(password))
	if !bytes.Equal(password, sealed.TPMPrivate) {
		return nil, errFakeTPMAuth
	}
	return bytes.Clone(sealed.Ciphertext), nil
}

// withTPM2Barrier makes a tpm2 barrier under dataDir, with password unless it
// is empty, and lets the direct unseal find the TPM that sealed it. The TPM
// device does not exist, so the auto-unseal policy opens nothing.
func withTPM2Barrier(t *testing.T, home, dataDir, password string) *fakeBarrierTPM {
	t.Helper()
	t.Setenv("TPM_DEVICE_PATH", filepath.Join(t.TempDir(), "no-tpm"))
	t.Setenv("XKEY_BARRIER_PASSWORD", "")
	tpm := &fakeBarrierTPM{}
	svc := services.NewBarrierService(home, slog.Default())
	svc.SetDataDir(dataDir)
	svc.SetTPMSealerFunc(func() xkms.Sealer { return tpm })
	require.NoError(t, svc.Initialize(password, string(xkms.StrategyTPM2)))
	require.NoError(t, svc.Seal())
	tpm.unseals = nil

	saved := openBarrierTPM
	openBarrierTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer) { return tpm, nil }
	t.Cleanup(func() { openBarrierTPM = saved })
	return tpm
}

const unusedBarrierPasswordWarning = "the given barrier password was not used"

func TestResolveSecretStoreBackend_TPM2BarrierWithoutPasswordOpens(t *testing.T) {
	dir, home := isolateBarrier(t), t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	tpm := withTPM2Barrier(t, home, dir, "")
	log := captureDefaultLog(t)

	open := func(t *testing.T, cmd *cobra.Command) {
		t.Helper()
		log.Reset()
		tpm.unseals = nil
		backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		require.NoError(t, err)
		assert.True(t, opened)
		require.NoError(t, backend.Close())
		assert.Equal(t, []string{""}, tpm.unseals)
	}

	t.Run("no password given", func(t *testing.T) {
		cmd, _ := sshTestCmd(t)
		password := countBarrierPasswordReads(t, cmd)
		open(t, cmd)
		assert.Zero(t, password.reads)
		assert.NotContains(t, log.String(), unusedBarrierPasswordWarning)
	})
	t.Run("password file given", func(t *testing.T) {
		cmd, _ := sshTestCmd(t)
		require.NoError(t, cmd.Flags().Set("barrier-password-file", writeTestPasswordFile(t)))
		open(t, cmd)
		assert.Contains(t, log.String(), unusedBarrierPasswordWarning)
	})
	t.Run("password on stdin given", func(t *testing.T) {
		cmd, _ := sshTestCmd(t)
		require.NoError(t, cmd.Flags().Set("barrier-password-stdin", "true"))
		open(t, cmd)
		assert.Contains(t, log.String(), unusedBarrierPasswordWarning)
	})
	t.Run("password in the environment", func(t *testing.T) {
		t.Setenv("XKEY_BARRIER_PASSWORD", testSSHBarrierPassword)
		cmd, _ := sshTestCmd(t)
		open(t, cmd)
		assert.Contains(t, log.String(), unusedBarrierPasswordWarning)
		assert.NotContains(t, log.String(), testSSHBarrierPassword)
	})
}

func TestResolveSecretStoreBackend_TPM2BarrierWithPassword(t *testing.T) {
	dir, home := isolateBarrier(t), t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	tpm := withTPM2Barrier(t, home, dir, testSSHBarrierPassword)

	t.Run("asks once and passes the password to the TPM", func(t *testing.T) {
		tpm.unseals = nil
		log := captureDefaultLog(t)
		cmd, _ := sshTestCmd(t)
		password := countBarrierPasswordReads(t, cmd)
		backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		require.NoError(t, err)
		assert.True(t, opened)
		require.NoError(t, backend.Close())
		assert.Equal(t, 1, password.reads)
		assert.Equal(t, []string{testSSHBarrierPassword}, tpm.unseals, "no try without the password")
		assert.NotContains(t, log.String(), unusedBarrierPasswordWarning)
	})
	t.Run("wrong password", func(t *testing.T) {
		tpm.unseals = nil
		t.Setenv("XKEY_BARRIER_PASSWORD", "not-the-password")
		cmd, _ := sshTestCmd(t)
		backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		require.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
		require.ErrorIs(t, err, errFakeTPMAuth)
		assert.False(t, opened)
		assert.Nil(t, backend)
		assert.Equal(t, []string{"not-the-password"}, tpm.unseals)
	})
	t.Run("no password", func(t *testing.T) {
		tpm.unseals = nil
		cmd, _ := sshTestCmd(t)
		_, _, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		requireNoBarrierPassword(t, err)
		assert.Empty(t, tpm.unseals)
	})
	t.Run("no TPM", func(t *testing.T) {
		saved := openBarrierTPM
		openBarrierTPM = probeTPMModule
		t.Cleanup(func() { openBarrierTPM = saved })
		cmd, _ := sshTestCmd(t)
		password := countBarrierPasswordReads(t, cmd)
		_, _, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
		require.ErrorIs(t, err, ErrBarrierStoreTPMUnavailable)
		require.NotErrorIs(t, err, ErrServeBarrierPasswordRequired)
		assert.Zero(t, password.reads)
	})
}

// TestOpenBarrierBackend_TPM2UsesTheGivenPassword opens a tpm2 barrier the way
// fido2 does, with a password it already holds.
func TestOpenBarrierBackend_TPM2UsesTheGivenPassword(t *testing.T) {
	dir, home := isolateBarrier(t), t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	tpm := withTPM2Barrier(t, home, dir, testSSHBarrierPassword)

	backend, err := openBarrierBackend(testSSHBarrierPassword, dir, "")
	require.NoError(t, err)
	require.NoError(t, backend.Close())
	assert.Equal(t, []string{testSSHBarrierPassword}, tpm.unseals)
}
