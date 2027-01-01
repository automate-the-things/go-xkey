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
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
)

// TestOpenTPMModule_DeviceNotFound proves that a hardware-mode open against
// a device path that does not exist fails with the typed WrappedError
// introduced by the errors.New -> typed-error migration (#700), reachable
// with errors.As, rather than an untyped fmt.Errorf value.
func TestOpenTPMModule_DeviceNotFound(t *testing.T) {
	logger := slog.Default()
	dataDir := t.TempDir()
	missingDevice := filepath.Join(dataDir, "no-such-tpm-device")

	tpm, closer, err := openTPMModule(logger, dataDir, missingDevice)

	require.Error(t, err)
	assert.Nil(t, tpm)
	assert.Nil(t, closer)

	var devErr *localtpm.DeviceError
	require.True(t, errors.As(err, &devErr), "err = %v, want *localtpm.DeviceError", err)
	assert.Equal(t, missingDevice, devErr.Device)
	assert.Contains(t, err.Error(), missingDevice)
	assert.ErrorIs(t, err, fs.ErrNotExist, "the error unwraps to the os.Stat cause")
}

// bareTPM is a TPM without a platform key store. Its other methods are not
// called: the PIN backend selection asks for the key store alone.
type bareTPM struct {
	xkms.TrustedPlatformModule
}

func (bareTPM) PlatformKeyStore() xkms.PlatformKeyStorer { return nil }

// closeCounter counts the calls of its Close.
type closeCounter struct{ closed int }

func (c *closeCounter) Close() error {
	c.closed++
	return nil
}

// TestOpenPINService_ClosesTPM pins that the TPM connection a PIN service
// opened is closed exactly once: with the service, or at once when no service
// comes of it.
func TestOpenPINService_ClosesTPM(t *testing.T) {
	countTPM := func(t *testing.T) *closeCounter {
		t.Helper()
		counter := &closeCounter{}
		previous := openPINTPM
		openPINTPM = func(*slog.Logger, string, string) (xkms.TrustedPlatformModule, io.Closer, error) {
			return bareTPM{}, counter, nil
		}
		t.Cleanup(func() { openPINTPM = previous })
		return counter
	}

	t.Run("closed with the service", func(t *testing.T) {
		counter := countTPM(t)
		dir := isolatePIN(t)
		require.NoError(t, os.MkdirAll(pinStateDir(dir), 0700))

		svc, err := openPINService(dir)
		require.NoError(t, err)
		assert.Zero(t, counter.closed, "the service may still need the TPM")

		svc.Close()
		assert.Equal(t, 1, counter.closed)
	})

	t.Run("closed by the command", func(t *testing.T) {
		counter := countTPM(t)
		dir := isolatePIN(t)
		require.NoError(t, os.MkdirAll(pinStateDir(dir), 0700))

		_, _, err := readPINStatusFromDisk()
		require.NoError(t, err)
		assert.Equal(t, 1, counter.closed)
	})

	t.Run("closed when the governing backend is unavailable", func(t *testing.T) {
		counter := countTPM(t)
		dir := isolatePIN(t)
		require.NoError(t, xkms.SavePINStrategy(pinStateDir(dir), qrdbsdk.PINStrategyTPM2))

		_, err := openPINService(dir)
		var unavailable *xkms.PINProviderUnavailableError
		require.ErrorAs(t, err, &unavailable)
		assert.Equal(t, 1, counter.closed)
	})
}
