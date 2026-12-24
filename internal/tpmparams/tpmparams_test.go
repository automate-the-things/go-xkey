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
	"io"
	"log/slog"
	"slices"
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

// copyOf returns a pointer to a copy of *p, or nil when p is nil.
func copyOf[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// defaultKeyBlocks returns xkms.DefaultTPMConfig with key blocks, algorithm
// parameters and lists of its own, so that a write through one of the
// default's pointers or slices does not reach the copy. The default holds no
// secret, which could not be copied.
func defaultKeyBlocks(t *testing.T) xkms.TPMConfig {
	t.Helper()
	cfg := xkms.DefaultTPMConfig
	require.NotNil(t, cfg.EK)
	require.NotNil(t, cfg.SSRK)
	require.NotNil(t, cfg.PlatformSRK)
	require.NotNil(t, cfg.IAK)
	require.NotNil(t, cfg.IDevID)
	require.NotNil(t, cfg.LAK)
	for _, secret := range []*xkms.SecretValue{
		cfg.LockoutAuth, cfg.EK.HierarchyAuth, cfg.EK.Password, cfg.SSRK.HierarchyAuth,
		cfg.SSRK.Password, cfg.IAK.Password, cfg.IDevID.Password, cfg.LAK.Password,
	} {
		require.Nil(t, secret)
	}

	cfg.EK, cfg.SSRK, cfg.PlatformSRK = copyOf(cfg.EK), copyOf(cfg.SSRK), copyOf(cfg.PlatformSRK)
	cfg.IAK, cfg.IDevID, cfg.LAK = copyOf(cfg.IAK), copyOf(cfg.IDevID), copyOf(cfg.LAK)
	cfg.EK.RSAConfig, cfg.EK.ECCConfig = copyOf(cfg.EK.RSAConfig), copyOf(cfg.EK.ECCConfig)
	cfg.SSRK.RSAConfig, cfg.SSRK.ECCConfig = copyOf(cfg.SSRK.RSAConfig), copyOf(cfg.SSRK.ECCConfig)
	cfg.IAK.RSAConfig, cfg.IAK.ECCConfig = copyOf(cfg.IAK.RSAConfig), copyOf(cfg.IAK.ECCConfig)
	cfg.IDevID.RSAConfig, cfg.IDevID.ECCConfig = copyOf(cfg.IDevID.RSAConfig), copyOf(cfg.IDevID.ECCConfig)
	cfg.LAK.RSAConfig, cfg.LAK.ECCConfig = copyOf(cfg.LAK.RSAConfig), copyOf(cfg.LAK.ECCConfig)
	cfg.PlatformPCRs = slices.Clone(cfg.PlatformPCRs)
	cfg.GoldenPCRs = slices.Clone(cfg.GoldenPCRs)
	cfg.FileIntegrity = slices.Clone(cfg.FileIntegrity)
	return cfg
}

// TestHost_PinsKeyBlocks pins the key blocks a host TPM is opened with:
// go-xkms's defaults, and none of the "xkey tpm" commands' handles.
func TestHost_PinsKeyBlocks(t *testing.T) {
	want := defaultKeyBlocks(t) // before Host, which could write to the default
	config := Host("/dev/tpmrm0", "SHA-256", "", slog.New(slog.DiscardHandler)).Config
	require.NotNil(t, config)

	for name, block := range map[string]struct{ want, got any }{
		"EK":           {want.EK, config.EK},
		"SSRK":         {want.SSRK, config.SSRK},
		"Platform SRK": {want.PlatformSRK, config.PlatformSRK},
		"IAK":          {want.IAK, config.IAK},
		"IDevID":       {want.IDevID, config.IDevID},
		"LAK":          {want.LAK, config.LAK},
	} {
		require.NotNil(t, block.got, name)
		assert.Equal(t, block.want, block.got, name)
	}

	require.NotNil(t, config.IAK)
	assert.Equal(t, uint32(0x81020001), config.IAK.Handle)
	assert.Equal(t, "RSA", config.IAK.KeyAlgorithm)
	require.NotNil(t, config.LAK)
	assert.Equal(t, uint32(0x81020002), config.LAK.Handle)
	assert.Equal(t, "ECDSA", config.LAK.KeyAlgorithm)
}
