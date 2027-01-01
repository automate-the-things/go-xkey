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

package tpmparams

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHost(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("keeps the pkg/tpm2 defaults", func(t *testing.T) {
		params := Host("/dev/tpmrm0", "SHA-256", "", logger)
		require.NotNil(t, params.Config)
		assert.Same(t, logger, params.Logger)
		assert.Equal(t, "/dev/tpmrm0", params.Config.Device)
		assert.Equal(t, "SHA-256", params.Config.Hash)
		assert.False(t, params.Config.UseSimulator, "the device path must be taken")
		assert.NotEmpty(t, params.Config.PlatformPCRBank, "an empty PCR bank fails every EK read")
		assert.Equal(t, xkms.DefaultTPMConfig.PlatformPCRBank, params.Config.PlatformPCRBank)
		assert.Equal(t, xkms.DefaultTPMConfig.EK, params.Config.EK)
	})

	t.Run("applies a configured PCR bank", func(t *testing.T) {
		params := Host("/dev/tpmrm0", "SHA-256", "sha384", logger)
		assert.Equal(t, "sha384", params.Config.PlatformPCRBank)
	})

	t.Run("does not alias the defaults", func(t *testing.T) {
		params := Host("/tmp/other.sock", "SHA-256", "sha384", logger)
		assert.NotEqual(t, params.Config.Device, xkms.DefaultTPMConfig.Device)
		assert.NotEqual(t, "sha384", xkms.DefaultTPMConfig.PlatformPCRBank)
	})
}

// TestOpenStored_StoreFailureIsMarked proves a store that cannot open is
// reported as ErrStoreOpen before the TPM is touched, so attestation can
// still open the TPM without it.
func TestOpenStored_StoreFailureIsMarked(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	opened := false

	tpm, err := OpenStored(Host("/dev/tpmrm0", "SHA-256", "", slog.New(slog.NewTextHandler(io.Discard, nil))),
		filepath.Join(blocker, "tpm"),
		func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
			opened = true
			return nil, nil
		})

	require.ErrorIs(t, err, ErrStoreOpen)
	assert.Nil(t, tpm)
	assert.False(t, opened, "the TPM is not opened when its store will not open")
}


// closeTPM is a TPM whose only method a test calls is Close.
type closeTPM struct {
	xkms.TrustedPlatformModule
	closed int
	err    error
}

func (c *closeTPM) Close() error {
	c.closed++
	return c.err
}

// TestOpenStored_NoStoreDir proves an empty store directory opens the TPM
// with the caller's params untouched and returns it unwrapped.
func TestOpenStored_NoStoreDir(t *testing.T) {
	params := Host("/dev/tpmrm0", "SHA-256", "", nil)
	want := &closeTPM{}
	var got *xkms.TPMParams

	tpm, err := OpenStored(params, "", func(p *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
		got = p
		return want, nil
	})

	require.NoError(t, err)
	assert.Same(t, want, tpm)
	assert.Same(t, params, got)
	assert.Nil(t, params.Backend)
	assert.Nil(t, params.CertStore)
}

// TestOpenStored_OpenFailureClosesStore proves a TPM that will not open
// returns its error and no TPM, with the store closed here (a nil logger
// falls back to the default one).
func TestOpenStored_OpenFailureClosesStore(t *testing.T) {
	params := Host("/dev/tpmrm0", "SHA-256", "", nil)
	openErr := errors.New("no tpm")

	tpm, err := OpenStored(params, filepath.Join(t.TempDir(), "tpm"),
		func(p *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
			assert.NotNil(t, p.Backend, "the store's key backend is injected")
			assert.NotNil(t, p.CertStore, "the store's certificate store is injected")
			return nil, openErr
		})

	require.ErrorIs(t, err, openErr)
	assert.NotErrorIs(t, err, ErrStoreOpen)
	assert.Nil(t, tpm)
}

// TestOpenStored_TPMOwnsStore proves an opened TPM is returned with its
// error, and its Close closes the TPM and then the store.
func TestOpenStored_TPMOwnsStore(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	inner := &closeTPM{}
	warn := errors.New("opened with a warning")

	tpm, err := OpenStored(Host("/dev/tpmrm0", "SHA-256", "", logger), filepath.Join(t.TempDir(), "tpm"),
		func(*xkms.TPMParams) (xkms.TrustedPlatformModule, error) { return inner, warn })

	require.ErrorIs(t, err, warn)
	require.NotNil(t, tpm)
	assert.NotSame(t, inner, tpm, "the TPM is wrapped so it owns its store")
	require.NoError(t, tpm.Close())
	assert.Equal(t, 1, inner.closed)

	inner.err = errors.New("close failed")
	assert.ErrorIs(t, tpm.Close(), inner.err)
}
