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
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"syscall"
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

// TestBuild_Profiles pins the configuration each profile starts from, and that
// the inputs change only what they name.
func TestBuild_Profiles(t *testing.T) {
	sdk := defaultKeyBlocks(t)
	sdk.UseSimulator = false

	t.Run("SDK", func(t *testing.T) {
		config, err := Build(Inputs{Profile: ProfileSDK})
		require.NoError(t, err)
		assert.Equal(t, &sdk, config)
	})

	cli := func() *xkms.TPMConfig {
		config := &xkms.TPMConfig{
			Hash: "SHA-256",
			EK:   &xkms.EKConfig{Handle: 0x81010001, KeyAlgorithm: "RSA"},
			SSRK: &xkms.SRKConfig{Handle: 0x81000001, KeyAlgorithm: "RSA"},
			IAK: &xkms.IAKConfig{
				Handle: 0x81010002, Hash: "SHA-256",
				KeyAlgorithm: "RSA", SignatureAlgorithm: "SHA256-RSA-PSS",
			},
			IDevID: &xkms.IDevIDConfig{
				Handle: 0x81020000, CertHandle: 0x01C90000, Hash: "SHA-256",
				KeyAlgorithm: "RSA", SignatureAlgorithm: "SHA256-RSA-PSS",
				Model: "xkey", Serial: "001",
			},
			LAK: &xkms.LAKConfig{
				Handle: 0x81010003, CertHandle: 0x01C00003, Hash: "SHA-256",
				KeyAlgorithm: "RSA", SignatureAlgorithm: "SHA256-RSA-PSS",
			},
		}
		config.PlatformPCRs = xkms.DefaultPlatformPCRs()
		config.PlatformPCRBank = xkms.PCRBankSHA256
		return config
	}

	t.Run("CLI", func(t *testing.T) {
		config, err := Build(Inputs{Profile: ProfileCLI})
		require.NoError(t, err)
		assert.Equal(t, cli(), config)
	})

	t.Run("CLI with inputs", func(t *testing.T) {
		auth := &xkms.SecretValue{Raw: "endorsement"}
		config, err := Build(Inputs{
			Profile:               ProfileCLI,
			Device:                "/dev/tpm-test",
			Hash:                  "SHA-384",
			PlatformPCRBank:       xkms.PCRBankSHA384,
			PlatformPCRs:          xkms.TPMPCRSet{7, 14},
			GoldenPCRs:            []uint{0, 7},
			HierarchyAuth:         auth,
			EKCertHandle:          0x01C0000A,
			IDevIDIdentityFromSDK: true,
		})
		require.NoError(t, err)

		want := cli()
		want.Device = "/dev/tpm-test"
		want.Hash = "SHA-384"
		want.PlatformPCRBank = xkms.PCRBankSHA384
		want.PlatformPCRs = xkms.TPMPCRSet{7, 14}
		want.GoldenPCRs = []uint{0, 7}
		want.EK.HierarchyAuth = auth
		want.EK.CertHandle = 0x01C0000A
		want.IDevID.Model, want.IDevID.Serial = sdk.IDevID.Model, sdk.IDevID.Serial
		assert.Equal(t, want, config)
	})

	t.Run("a base replaces the profile", func(t *testing.T) {
		base := xkms.TPMConfig{Device: "/dev/tpm-base"}
		config, err := Build(Inputs{Profile: ProfileCLI, Base: &base, Hash: "SHA-256"})
		require.NoError(t, err)
		assert.Equal(t, &xkms.TPMConfig{Device: "/dev/tpm-base", Hash: "SHA-256"}, config)
	})
}

// writeConfig writes a config file holding yaml and returns its path.
func writeConfig(t *testing.T, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkey.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	return path
}

// TestBuild_FileSection checks what the "tpm" section of a config file
// overrides, what it leaves alone, and the files that are refused.
func TestBuild_FileSection(t *testing.T) {
	defaults := defaultKeyBlocks(t)
	defaults.UseSimulator = false

	t.Run("nothing to merge", func(t *testing.T) {
		for name, path := range map[string]string{
			"missing file":   filepath.Join(t.TempDir(), "absent.yaml"),
			"no tpm section": writeConfig(t, "other:\n  key: value\n"),
		} {
			config, err := Build(Inputs{ConfigPath: path})
			require.NoError(t, err, name)
			assert.Equal(t, &defaults, config, name)
		}
	})

	t.Run("scalars, lists and the EK by field", func(t *testing.T) {
		config, err := Build(Inputs{
			Device: "/dev/tpm-input", // the file wins over an input
			ConfigPath: writeConfig(t, `
tpm:
  device: /dev/tpm-file
  hash: SHA-384
  entropy: true
  platform-pcrs: [7, 14]
  platform-pcr-bank: SHA-384
  golden-pcrs: [0, 7]
  ek:
    handle: 0x81010005
    hierarchy-auth: ""
`),
		})
		require.NoError(t, err)

		want := defaultKeyBlocks(t)
		want.UseSimulator = false
		want.Device = "/dev/tpm-file"
		want.Hash = "SHA-384"
		want.UseEntropy = true
		want.PlatformPCRs = xkms.TPMPCRSet{7, 14}
		want.PlatformPCRBank = "SHA-384"
		want.GoldenPCRs = []uint{0, 7}
		want.EK.Handle = 0x81010005
		assert.Equal(t, &want, config)
	})

	t.Run("whole blocks, and never the LAK", func(t *testing.T) {
		config, err := Build(Inputs{ConfigPath: writeConfig(t, `
tpm:
  ssrk: {handle: 0x81000011}
  platform-srk: {srk-handle: 0x81000012}
  iak: {handle: 0x81020011}
  idevid: {handle: 0x81020012, model: edge-gw}
  lak: {handle: 0x81020013, algorithm: RSA}
`)})
		require.NoError(t, err)

		want := defaultKeyBlocks(t)
		want.UseSimulator = false
		want.SSRK = &xkms.SRKConfig{Handle: 0x81000011}
		want.PlatformSRK = &xkms.PlatformSRKConfig{SRKHandle: 0x81000012}
		want.IAK = &xkms.IAKConfig{Handle: 0x81020011}
		want.IDevID = &xkms.IDevIDConfig{Handle: 0x81020012, Model: "edge-gw"}
		assert.Equal(t, &want, config)
	})

	t.Run("the simulator key is reported and ignored", func(t *testing.T) {
		var logs bytes.Buffer
		config, err := Build(Inputs{
			ConfigPath: writeConfig(t, "tpm:\n  simulator: true\n"),
			Logger:     slog.New(slog.NewTextHandler(&logs, nil)),
		})
		require.NoError(t, err)
		assert.False(t, config.UseSimulator)
		assert.Contains(t, logs.String(), "config key tpm.simulator is ignored")
	})

	t.Run("a file that cannot be reached", func(t *testing.T) {
		// A symbolic link to itself: the path exists and never resolves.
		path := filepath.Join(t.TempDir(), "xkey.yaml")
		require.NoError(t, os.Symlink(path, path))

		config, err := Build(Inputs{ConfigPath: path})
		assert.ErrorIs(t, err, syscall.ELOOP)
		assert.Nil(t, config, "the defaults never replace a file that exists")
	})

	t.Run("a symbolic link whose target is missing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "xkey.yaml")
		require.NoError(t, os.Symlink(filepath.Join(dir, "missing.yaml"), path))

		config, err := Build(Inputs{ConfigPath: path})
		var pathErr *fs.PathError
		require.ErrorAs(t, err, &pathErr)
		assert.Equal(t, path, pathErr.Path, "the error names the link")
		assert.ErrorIs(t, err, fs.ErrNotExist)
		assert.Nil(t, config, "the defaults never replace a file the operator linked")
	})

	// Guards old behaviour: this passes with and without the check for a
	// symbolic link whose target is missing.
	t.Run("an absent path keeps the defaults", func(t *testing.T) {
		config, err := Build(Inputs{ConfigPath: filepath.Join(t.TempDir(), "xkey.yaml")})
		require.NoError(t, err)

		want := defaultKeyBlocks(t)
		want.UseSimulator = false
		assert.Equal(t, &want, config)
	})

	t.Run("refused files", func(t *testing.T) {
		config, err := Build(Inputs{ConfigPath: writeConfig(t, "tpm:\n  platform-pcrs: [7, 16]\n")})
		assert.ErrorIs(t, err, xkms.ErrTPMPlatformPCRResettable)
		assert.Nil(t, config, "a refused set is never replaced by the default")

		config, err = Build(Inputs{ConfigPath: writeConfig(t, "{{{{not yaml")})
		assert.Error(t, err)
		assert.Nil(t, config)

		// A directory exists, and cannot be read as a file.
		config, err = Build(Inputs{ConfigPath: t.TempDir()})
		var pathErr *fs.PathError
		assert.ErrorAs(t, err, &pathErr)
		assert.Nil(t, config)
	})
}

// TestBuild_DetectedECCEK checks that an EK found at the ECC handle is opened
// as a P-256 key with its own certificate index, and that no other probe
// result changes an algorithm.
func TestBuild_DetectedECCEK(t *testing.T) {
	want := defaultKeyBlocks(t)
	want.UseSimulator = false

	for _, handle := range []uint32{0, 0x81010001} {
		config, err := Build(Inputs{DetectedEKHandle: handle})
		require.NoError(t, err)
		assert.Equal(t, &want, config, "handle %#x", handle)
	}

	want.EK.Handle = 0x81010002
	want.EK.KeyAlgorithm = "ECDSA"
	want.EK.RSAConfig = nil
	want.EK.ECCConfig = &xkms.ECCConfig{Curve: "P-256"}
	want.EK.CertHandle = 0x01C0000A
	config, err := Build(Inputs{DetectedEKHandle: 0x81010002})
	require.NoError(t, err)
	assert.Equal(t, &want, config)

	config, err = Build(Inputs{
		DetectedEKHandle: 0x81010002,
		ConfigPath:       writeConfig(t, "tpm:\n  ek: {handle: 0x81010001, algorithm: RSA}\n"),
	})
	require.NoError(t, err)
	assert.Equal(t, want.EK, config.EK, "the probe wins over the file")

	config, err = Build(Inputs{Base: &xkms.TPMConfig{}, DetectedEKHandle: 0x81010002})
	require.NoError(t, err)
	assert.Nil(t, config.EK, "a base without an EK block stays without one")
}

// TestBuild_DoesNotAliasDefaults checks that changing every key block and list
// of a built configuration changes neither xkms.DefaultTPMConfig nor a base.
func TestBuild_DoesNotAliasDefaults(t *testing.T) {
	want := defaultKeyBlocks(t)
	base := defaultKeyBlocks(t)
	base.GoldenPCRs = []uint{0, 7}
	base.FileIntegrity = []string{"/boot"}

	change := func(config *xkms.TPMConfig) {
		config.EK.Handle, config.EK.RSAConfig.KeySize = 1, 1
		config.SSRK.Handle, config.SSRK.RSAConfig.KeySize = 1, 1
		config.PlatformSRK.SRKHandle = 1
		config.IAK.Handle, config.IAK.RSAConfig.KeySize = 1, 1
		config.IDevID.Handle, config.IDevID.RSAConfig.KeySize = 1, 1
		config.LAK.Handle, config.LAK.ECCConfig.Curve = 1, "changed"
		for i := range config.PlatformPCRs {
			config.PlatformPCRs[i] = 1
		}
		for i := range config.GoldenPCRs {
			config.GoldenPCRs[i] = 1
		}
		for i := range config.FileIntegrity {
			config.FileIntegrity[i] = "changed"
		}
	}

	for name, in := range map[string]Inputs{
		"profile":      {Profile: ProfileSDK},
		"base":         {Base: &base},
		"detected EK":  {DetectedEKHandle: 0x81010001},
		"partial file": {ConfigPath: writeConfig(t, "tpm:\n  ek: {handle: 0x81010005}\n")},
	} {
		config, err := Build(in)
		require.NoError(t, err, name)
		change(config)
		assert.Equal(t, want, xkms.DefaultTPMConfig, name)
	}
	change(Host("/dev/tpmrm0", "SHA-256", "", nil).Config)
	assert.Equal(t, want, xkms.DefaultTPMConfig, "Host")

	wantBase := defaultKeyBlocks(t)
	wantBase.GoldenPCRs = []uint{0, 7}
	wantBase.FileIntegrity = []string{"/boot"}
	assert.Equal(t, wantBase, base)

	pcrs, golden := xkms.TPMPCRSet{7, 14}, []uint{0, 7}
	config, err := Build(Inputs{PlatformPCRs: pcrs, GoldenPCRs: golden})
	require.NoError(t, err)
	change(config)
	assert.Equal(t, xkms.TPMPCRSet{7, 14}, pcrs)
	assert.Equal(t, []uint{0, 7}, golden)
}
