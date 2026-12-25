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

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	require.NotNil(t, cfg)

	// All top-level sections should be populated (non-zero where defaults exist).
	// FIDO2.Storage and FIDO2.DeviceName are deliberately left empty by
	// DefaultConfig -- see the FIDO2Config{} literal's comment -- so they are
	// not asserted non-empty here.
	assert.NotEmpty(t, cfg.Backend.Default)
	assert.NotEmpty(t, cfg.FIDO2.Attestation)
	assert.NotEmpty(t, cfg.TPM.Device)
	assert.NotEmpty(t, cfg.Log.Level)
	assert.NotEmpty(t, cfg.GUI.Theme)
	assert.Greater(t, cfg.GUI.WindowWidth, 0)
	assert.Greater(t, cfg.GUI.WindowHeight, 0)
	assert.Greater(t, cfg.GUI.ClipboardTimeout, 0)

	// Policy section should be populated via DefaultPolicy.
	assert.Greater(t, cfg.Policy.MinPINLength, 0)
	assert.Greater(t, cfg.Policy.PolicyVersion, 0)

	// DefaultConfig must pass Validate.
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestDefaultConfigFieldValues(t *testing.T) {
	cfg := DefaultConfig()
	require.NotNil(t, cfg)

	assert.Equal(t, "software", cfg.Backend.Default)
	assert.Equal(t, "system", cfg.GUI.Theme)
	assert.Equal(t, 1024, cfg.GUI.WindowWidth)
	assert.Equal(t, 768, cfg.GUI.WindowHeight)
	assert.Equal(t, "info", cfg.Log.Level)
	assert.Empty(t, cfg.FIDO2.Storage)
	assert.Equal(t, "packed", cfg.FIDO2.Attestation)
	assert.Empty(t, cfg.FIDO2.DeviceName)
	assert.Equal(t, "software", cfg.PIV.Backend)
	assert.Equal(t, "/dev/tpmrm0", cfg.PIV.TPMDevice)
	assert.Equal(t, "/usr/lib/softhsm/libsofthsm2.so", cfg.PIV.PKCS11Library)
	assert.Equal(t, "/dev/tpmrm0", cfg.TPM.Device)
	assert.Equal(t, 30, cfg.GUI.ClipboardTimeout)
	assert.True(t, cfg.GUI.Notifications)
	assert.True(t, cfg.GUI.AutoTray)
	assert.True(t, cfg.GUI.FIDO2AuthEnabled)
	assert.False(t, cfg.Device.TrustNewDevices)
	assert.Equal(t, 30*time.Second, cfg.Device.ScanTimeout)
}

// TestValidate_ZeroDeviceScanTimeout proves a zero device.scan_timeout is
// rejected: a silently-zeroed scan bound would make `device pair` and
// `device scan` fail every BLE operation instantly instead of waiting.
func TestValidate_ZeroDeviceScanTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Device.ScanTimeout = 0

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "device.scan_timeout")
}

// TestValidate_NegativeDeviceScanTimeout proves a negative
// device.scan_timeout is rejected the same way a zero one is.
func TestValidate_NegativeDeviceScanTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Device.ScanTimeout = -5 * time.Second

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "device.scan_timeout")
}

// TestValidate_DeviceTrustNewDevicesTrue proves that turning on
// trust_new_devices is, by itself, a valid configuration -- Validate rejects
// malformed values, not this deliberately permissive one.
func TestValidate_DeviceTrustNewDevicesTrue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Device.TrustNewDevices = true

	assert.NoError(t, cfg.Validate())
}

func TestValidate_ValidConfig(t *testing.T) {
	cfg := DefaultConfig()
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_InvalidLogLevel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Log.Level = "invalid"

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "log.level")
}

func TestValidate_InvalidBackend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backend.Default = "invalid"

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "backend.default")
}

func TestValidate_InvalidPIVBackend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PIV.Backend = "invalid"

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "piv.backend")
}

func TestValidate_EmptyPolicySandboxPolicyAllowed(t *testing.T) {
	cfg := DefaultConfig()
	require.Empty(t, cfg.Policy.APIExplorerSandboxPolicy, "DefaultPolicy leaves this field unset")

	assert.NoError(t, cfg.Validate())
}

// TestValidate_PolicySandboxPolicyDangerousComboRejected locks in that the
// enterprise policy plane -- opt-in and security-authoritative, unlike the
// far more widely persisted gui.GUIConfig field of the same name -- fails
// the config outright rather than silently normalizing a dangerous value
// (go-xkms#1274).
func TestValidate_PolicySandboxPolicyDangerousComboRejected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.APIExplorerSandboxPolicy = "allow-same-origin allow-scripts"

	err := cfg.Validate()

	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "policy.api_explorer_sandbox_policy")
}

func TestValidate_PolicySandboxPolicyForbiddenDirectiveRejected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.APIExplorerSandboxPolicy = "allow-forms allow-modals"

	err := cfg.Validate()

	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "policy.api_explorer_sandbox_policy")
}

func TestValidate_PolicySandboxPolicySafeValueAccepted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Policy.APIExplorerSandboxPolicy = SafeDefaultAPIExplorerSandboxPolicy

	assert.NoError(t, cfg.Validate())
}

func TestValidate_EmptyPIVBackend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PIV.Backend = ""

	assert.NoError(t, cfg.Validate())
}

func TestValidate_InvalidPIVStorage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PIV.Storage = "invalid"

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "piv.storage")
}

func TestValidate_AllValidPIVBackends(t *testing.T) {
	for _, backend := range []string{"software", "tpm2", "pkcs11"} {
		t.Run(backend, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.PIV.Backend = backend
			assert.NoError(t, cfg.Validate())
		})
	}
}

func TestValidate_AllValidPIVStorageTypes(t *testing.T) {
	for _, storage := range []string{"file", "tpm2", "pkcs11"} {
		t.Run(storage, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.PIV.Storage = storage
			assert.NoError(t, cfg.Validate())
		})
	}
}

func TestValidate_NegativeClipboardTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GUI.ClipboardTimeout = -1

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "clipboard_timeout")
}

func TestValidate_ZeroWindowWidth(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GUI.WindowWidth = 0

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "window_width")
}

func TestValidate_ZeroWindowHeight(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GUI.WindowHeight = 0

	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "window_height")
}

func TestValidate_EmptyLogLevel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Log.Level = ""

	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_EmptyBackend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backend.Default = ""

	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_AllValidLogLevels(t *testing.T) {
	levels := []string{"trace", "debug", "info", "warn", "error"}
	for _, level := range levels {
		t.Run(level, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Log.Level = level

			err := cfg.Validate()
			assert.NoError(t, err)
		})
	}
}

func TestValidate_AllValidBackends(t *testing.T) {
	backends := []string{"software", "tpm2", "pkcs11", "phone"}
	for _, backend := range backends {
		t.Run(backend, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Backend.Default = backend

			err := cfg.Validate()
			assert.NoError(t, err)
		})
	}
}

// trustConfigYAML sets the store path and every bootstrap key.
const trustConfigYAML = `trust:
  store_path: /srv/xkey/trust
  bootstrap:
    method_order: [spki, direct]
    per_method_timeout: 7s
    server_url: https://kms.example.invalid
    dane:
      server_url: https://dane.example.invalid
      hostname: dane.example.invalid
      dns_server: 192.0.2.1:53
    noise:
      server_addr: noise.example.invalid:9443
      server_key: server-key
    spki:
      server_url: https://spki.example.invalid
      pin_sha256: cGlu
    direct:
      server_url: https://direct.example.invalid
`

// trustConfigValue is the trust section trustConfigYAML describes, with the
// defaults for the keys it leaves out.
func trustConfigValue() TrustConfig {
	defaults := DefaultConfig().Trust
	return TrustConfig{
		Roots:       defaults.Roots,
		SystemTrust: defaults.SystemTrust,
		StorePath:   "/srv/xkey/trust",
		Bootstrap: TrustBootstrapConfig{
			MethodOrder:      []string{"spki", "direct"},
			PerMethodTimeout: "7s",
			ServerURL:        "https://kms.example.invalid",
			DANE: TrustBootstrapDANEConfig{
				ServerURL: "https://dane.example.invalid",
				Hostname:  "dane.example.invalid",
				DNSServer: "192.0.2.1:53",
			},
			Noise: TrustBootstrapNoiseConfig{
				ServerAddr: "noise.example.invalid:9443",
				ServerKey:  "server-key",
			},
			SPKI: TrustBootstrapSPKIConfig{
				ServerURL: "https://spki.example.invalid",
				PinSHA256: "cGlu",
			},
			Direct: TrustBootstrapDirectConfig{ServerURL: "https://direct.example.invalid"},
		},
	}
}

// loadConfigText writes text to a configuration file and loads it.
func loadConfigText(t *testing.T, text string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	cfg, err := LoadFromPath(path)
	require.NoError(t, err)
	return cfg
}

func TestLoadFromPath_TrustSection(t *testing.T) {
	assert.Equal(t, trustConfigValue(), loadConfigText(t, trustConfigYAML).Trust)
}

// TestLoadFromPath_WithoutTrustSection: a file that names no trust setting
// loads the defaults, which leave the store path and the bootstrap empty.
func TestLoadFromPath_WithoutTrustSection(t *testing.T) {
	trust := loadConfigText(t, "log:\n  level: warn\n").Trust
	assert.Equal(t, DefaultConfig().Trust, trust)
	assert.Empty(t, trust.StorePath)
	assert.Equal(t, TrustBootstrapConfig{}, trust.Bootstrap)
}

// TestLoadFromPath_TrustEnvironment: the trust settings follow the loader's
// rule for every setting, where XKEY_ and the key win over the file.
func TestLoadFromPath_TrustEnvironment(t *testing.T) {
	t.Setenv("XKEY_TRUST_STORE_PATH", "/env/trust")
	t.Setenv("XKEY_TRUST_BOOTSTRAP_METHOD_ORDER", "noise,dane")
	t.Setenv("XKEY_TRUST_BOOTSTRAP_NOISE_SERVER_ADDR", "env.example.invalid:9443")

	trust := loadConfigText(t, trustConfigYAML).Trust
	assert.Equal(t, "/env/trust", trust.StorePath)
	assert.Equal(t, []string{"noise", "dane"}, trust.Bootstrap.MethodOrder)
	assert.Equal(t, "env.example.invalid:9443", trust.Bootstrap.Noise.ServerAddr)
	assert.Equal(t, "https://kms.example.invalid", trust.Bootstrap.ServerURL)
}

// TestTrustConfig_ResolveStorePath: a relative path in the file starts from
// the directory of the file. One from the environment, or in a configuration
// that no file was read for, is an error of the path and not of the load.
func TestTrustConfig_ResolveStorePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	load := func(t *testing.T, name, storePath string) TrustConfig {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o700))
		require.NoError(t, os.WriteFile(name, []byte("trust:\n  store_path: "+storePath+"\n"), 0o600))
		cfg, err := LoadFromPath(name)
		require.NoError(t, err)
		return cfg.Trust
	}
	for _, tt := range []struct{ name, file, storePath, want string }{
		{"not set", filepath.Join(dir, "a", "xkey.yaml"), `""`, ""},
		{"absolute", filepath.Join(dir, "b", "xkey.yaml"), "/srv/trust", "/srv/trust"},
		{"relative", filepath.Join(dir, "c", "xkey.yaml"), "stores/trust", filepath.Join(dir, "c", "stores", "trust")},
		{"parent", filepath.Join(dir, "d", "xkey.yaml"), "../trust", filepath.Join(dir, "trust")},
		{"relative file name", filepath.Join("e", "xkey.yaml"), "trust", filepath.Join(dir, "e", "trust")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := load(t, tt.file, tt.storePath).ResolveStorePath()
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
	t.Run("relative from the environment", func(t *testing.T) {
		t.Setenv("XKEY_TRUST_STORE_PATH", "env/trust")
		_, err := load(t, filepath.Join(dir, "f", "xkey.yaml"), "file/trust").ResolveStorePath()
		require.ErrorIs(t, err, ErrTrustStorePathRelative)
	})
	t.Run("absolute from the environment", func(t *testing.T) {
		t.Setenv("XKEY_TRUST_STORE_PATH", "/env/trust")
		got, err := load(t, filepath.Join(dir, "g", "xkey.yaml"), "file/trust").ResolveStorePath()
		require.NoError(t, err)
		assert.Equal(t, "/env/trust", got)
	})
	t.Run("no file", func(t *testing.T) {
		_, err := TrustConfig{StorePath: "trust"}.ResolveStorePath()
		require.ErrorIs(t, err, ErrTrustStorePathRelative)
	})
}

// TestLoadFromPath_TrustUnparsableTimeout: the bootstrap refuses a timeout it
// cannot parse; loading the file for any other command does not.
func TestLoadFromPath_TrustUnparsableTimeout(t *testing.T) {
	cfg := loadConfigText(t, "trust:\n  bootstrap:\n    per_method_timeout: soon\n")
	assert.Equal(t, "soon", cfg.Trust.Bootstrap.PerMethodTimeout)
}

// TestLoadFromPath_TrustBootstrapWrongType: a value of the wrong type in
// trust.bootstrap does not fail the load. The section reports it, the rest of
// the file is loaded, and saving the configuration keeps it.
func TestLoadFromPath_TrustBootstrapWrongType(t *testing.T) {
	for _, tt := range []struct{ name, section, key string }{
		{"list for a text", "{per_method_timeout: [7s, secret-value]}", "trust.bootstrap.per_method_timeout"},
		{"map for a text", "{server_url: {host: secret-value}}", "trust.bootstrap.server_url"},
		{"map for a list", "{method_order: {first: secret-value}}", "trust.bootstrap.method_order"},
		{"list in a method", "{noise: {server_addr: [secret-value, b]}}", "trust.bootstrap.noise.server_addr"},
		{"text for a method", "{direct: secret-value}", "trust.bootstrap.direct"},
		{"text for the section", "secret-value", "trust.bootstrap"},
		{"list for the section", "[secret-value]", "trust.bootstrap"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := loadConfigText(t, "log:\n  level: warn\ntrust:\n  store_path: /srv/xkey/trust\n  bootstrap: "+tt.section+"\n")
			assert.Equal(t, "warn", cfg.Log.Level)
			assert.Equal(t, "/srv/xkey/trust", cfg.Trust.StorePath)
			require.ErrorContains(t, cfg.Trust.Bootstrap.DecodeError(), tt.key)
			assert.NotContains(t, cfg.Trust.Bootstrap.DecodeError().Error(), "secret-value")

			data, err := yaml.Marshal(cfg)
			require.NoError(t, err)
			assert.Contains(t, string(data), "secret-value")
			require.ErrorContains(t, loadConfigText(t, string(data)).Trust.Bootstrap.DecodeError(), tt.key)
		})
	}
	assert.NoError(t, loadConfigText(t, trustConfigYAML).Trust.Bootstrap.DecodeError())
}

// TestLoadFromPath_TrustBootstrapScalarsNotConverted: a number or a truth
// value where trust.bootstrap has a text is reported and not turned into one,
// and an empty setting is one that is not set.
func TestLoadFromPath_TrustBootstrapScalarsNotConverted(t *testing.T) {
	for _, tt := range []struct{ section, key string }{
		{"{per_method_timeout: 0}", "trust.bootstrap.per_method_timeout"},
		{"{per_method_timeout: 7.25}", "trust.bootstrap.per_method_timeout"},
		{"{server_url: true}", "trust.bootstrap.server_url"},
		{"{spki: {pin_sha256: 1234567}}", "trust.bootstrap.spki.pin_sha256"},
		{"{noise: {server_key: 1234567}}", "trust.bootstrap.noise.server_key"},
		{"{method_order: 1234567}", "trust.bootstrap.method_order"},
		{"{method_order: [spki, 1234567]}", "trust.bootstrap.method_order[1]"},
	} {
		t.Run(tt.section, func(t *testing.T) {
			err := loadConfigText(t, "trust:\n  bootstrap: "+tt.section+"\n").Trust.Bootstrap.DecodeError()
			require.ErrorContains(t, err, tt.key)
			assert.NotContains(t, err.Error(), "1234567")
		})
	}
	for _, section := range []string{
		"", "{per_method_timeout: }", "{method_order: }", "{direct: }", `{per_method_timeout: ""}`,
	} {
		t.Run("empty "+section, func(t *testing.T) {
			bootstrap := loadConfigText(t, "trust:\n  bootstrap: "+section+"\n").Trust.Bootstrap
			require.NoError(t, bootstrap.DecodeError())
			assert.Empty(t, bootstrap.PerMethodTimeout)
			assert.Empty(t, bootstrap.MethodOrder)
		})
	}
}

// TestLoadFromPath_WrongTypeElsewhere: a wrong type outside trust.bootstrap
// still fails the load.
func TestLoadFromPath_WrongTypeElsewhere(t *testing.T) {
	for _, text := range []string{
		"trust:\n  store_path: [a, b]\n",
		"log:\n  level: [a, b]\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
		_, err := LoadFromPath(path)
		require.ErrorIs(t, err, ErrConfigLoadFailed, text)
	}
}

func TestTrustConfigYAMLRoundtrip(t *testing.T) {
	original := DefaultConfig()
	original.Trust = trustConfigValue()

	data, err := yaml.Marshal(original)
	require.NoError(t, err)
	loaded := loadConfigText(t, string(data)).Trust
	assert.Equal(t, original.Trust.StorePath, loaded.StorePath)
	assert.Equal(t, original.Trust.Bootstrap, loaded.Bootstrap)
}

func TestConfigYAMLRoundtrip(t *testing.T) {
	_ = t.TempDir() // prove we use tmpdir; marshaling is in-memory

	original := DefaultConfig()

	// Set some non-default fields to exercise more coverage.
	original.FIDO2.RPIDHash = true
	original.FIDO2.AlwaysUV = true
	original.FIDO2.ResidentKey = true
	original.FIDO2.ConformanceMode = true
	original.FIDO2.Extensions = map[string]bool{"hmac-secret": true}
	original.TPM.SRKHandle = 0x81000001
	original.GUI.StartMinimized = true
	original.GUI.RememberPosition = true
	original.GUI.WindowX = 100
	original.GUI.WindowY = 200
	original.State.SetupComplete = true
	original.State.StorageType = "barrier"
	original.State.BarrierInitialized = true
	original.State.BarrierStrategy = "password"
	original.State.Mode = "personal"

	// Set backends config with local, remote, and defaults.
	original.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{
				ID:       "sw-1",
				Category: "software",
				Name:     "Software Backend",
			},
			{
				ID:       "tpm-1",
				Category: "tpm2",
				Name:     "TPM Backend",
				TPM2: &TPM2BackendConfig{
					Device: "/dev/tpmrm0",
				},
			},
		},
		Remote: []RemoteBackendConfig{
			{
				ID:          "xkms-1",
				Name:        "Remote XKMS",
				Address:     "https://xkms.example.com:8443",
				Protocol:    "grpc",
				TLSEnabled:  true,
				SPKIPin:     "sha256//abc123",
				AutoConnect: true,
			},
		},
		Defaults: map[string]string{
			"fido2":     "sw-1",
			"passwords": "tpm-1",
		},
	}

	// Marshal to YAML.
	data, err := yaml.Marshal(original)
	require.NoError(t, err)
	require.NotEmpty(t, data)

	// Unmarshal back.
	var restored Config
	err = yaml.Unmarshal(data, &restored)
	require.NoError(t, err)

	// Compare all fields.
	assert.Equal(t, original.Backend.Default, restored.Backend.Default)
	assert.Equal(t, original.FIDO2.Storage, restored.FIDO2.Storage)
	assert.Equal(t, original.FIDO2.Attestation, restored.FIDO2.Attestation)
	assert.Equal(t, original.FIDO2.DeviceName, restored.FIDO2.DeviceName)
	assert.Equal(t, original.FIDO2.RPIDHash, restored.FIDO2.RPIDHash)
	assert.Equal(t, original.FIDO2.AlwaysUV, restored.FIDO2.AlwaysUV)
	assert.Equal(t, original.FIDO2.ResidentKey, restored.FIDO2.ResidentKey)
	assert.Equal(t, original.FIDO2.ConformanceMode, restored.FIDO2.ConformanceMode)
	assert.Equal(t, original.FIDO2.Extensions, restored.FIDO2.Extensions)
	assert.Equal(t, original.TPM.Device, restored.TPM.Device)
	assert.Equal(t, original.TPM.SRKHandle, restored.TPM.SRKHandle)
	assert.Equal(t, original.Log.Level, restored.Log.Level)
	assert.Equal(t, original.GUI.Theme, restored.GUI.Theme)
	assert.Equal(t, original.GUI.AutoTray, restored.GUI.AutoTray)
	assert.Equal(t, original.GUI.Notifications, restored.GUI.Notifications)
	assert.Equal(t, original.GUI.ClipboardTimeout, restored.GUI.ClipboardTimeout)
	assert.Equal(t, original.GUI.WindowWidth, restored.GUI.WindowWidth)
	assert.Equal(t, original.GUI.WindowHeight, restored.GUI.WindowHeight)
	assert.Equal(t, original.GUI.StartMinimized, restored.GUI.StartMinimized)
	assert.Equal(t, original.GUI.RememberPosition, restored.GUI.RememberPosition)
	assert.Equal(t, original.GUI.WindowX, restored.GUI.WindowX)
	assert.Equal(t, original.GUI.WindowY, restored.GUI.WindowY)
	assert.Equal(t, original.GUI.FIDO2AuthEnabled, restored.GUI.FIDO2AuthEnabled)
	assert.Equal(t, original.State.SetupComplete, restored.State.SetupComplete)
	assert.Equal(t, original.State.StorageType, restored.State.StorageType)
	assert.Equal(t, original.State.BarrierInitialized, restored.State.BarrierInitialized)
	assert.Equal(t, original.State.BarrierStrategy, restored.State.BarrierStrategy)
	assert.Equal(t, original.State.Mode, restored.State.Mode)

	// Backends fields survive the round-trip.
	require.Len(t, restored.Backends.Local, 2)
	assert.Equal(t, "sw-1", restored.Backends.Local[0].ID)
	assert.Equal(t, "software", restored.Backends.Local[0].Category)
	assert.Equal(t, "Software Backend", restored.Backends.Local[0].Name)
	assert.Equal(t, "tpm-1", restored.Backends.Local[1].ID)
	assert.Equal(t, "tpm2", restored.Backends.Local[1].Category)
	require.NotNil(t, restored.Backends.Local[1].TPM2)
	assert.Equal(t, "/dev/tpmrm0", restored.Backends.Local[1].TPM2.Device)

	require.Len(t, restored.Backends.Remote, 1)
	assert.Equal(t, "xkms-1", restored.Backends.Remote[0].ID)
	assert.Equal(t, "https://xkms.example.com:8443", restored.Backends.Remote[0].Address)
	assert.Equal(t, "grpc", restored.Backends.Remote[0].Protocol)
	assert.True(t, restored.Backends.Remote[0].TLSEnabled)
	assert.Equal(t, "sha256//abc123", restored.Backends.Remote[0].SPKIPin)
	assert.True(t, restored.Backends.Remote[0].AutoConnect)

	assert.Equal(t, "sw-1", restored.Backends.Defaults["fido2"])
	assert.Equal(t, "tpm-1", restored.Backends.Defaults["passwords"])

	// Policy fields survive the round-trip.
	assert.Equal(t, original.Policy.MinPINLength, restored.Policy.MinPINLength)
	assert.Equal(t, original.Policy.RequireSOPIN, restored.Policy.RequireSOPIN)
	assert.Equal(t, original.Policy.RequireUserPIN, restored.Policy.RequireUserPIN)
	assert.Equal(t, original.Policy.RequireEncryptedStorage, restored.Policy.RequireEncryptedStorage)
	assert.Equal(t, original.Policy.StorageType, restored.Policy.StorageType)
	assert.Equal(t, original.Policy.PolicyVersion, restored.Policy.PolicyVersion)

	// Restored config must also pass validation.
	err = restored.Validate()
	assert.NoError(t, err)
}

func TestValidate_ValidMode(t *testing.T) {
	modes := []string{"personal", "enterprise"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.State.Mode = mode
			err := cfg.Validate()
			assert.NoError(t, err)
		})
	}
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.State.Mode = "invalid"
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "state.mode")
}

func TestValidate_EmptyMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.State.Mode = ""
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_BackendsLocal(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "sw-1", Category: "software", Name: "Software 1"},
			{ID: "tpm-1", Category: "tpm2", Name: "TPM 1"},
		},
	}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_BackendsLocalEmptyID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "", Category: "software", Name: "No ID"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "id must not be empty")
}

func TestValidate_BackendsLocalDuplicateID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "dup", Category: "software", Name: "First"},
			{ID: "dup", Category: "tpm2", Name: "Second"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "duplicate")
}

func TestValidate_BackendsLocalInvalidCategory(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "bad-cat", Category: "invalid", Name: "Bad Category"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "category")
}

func TestValidate_BackendsPKCS11EmptyLibrary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{
				ID: "pkcs11-bad", Category: "pkcs11", Name: "Bad PKCS11",
				PKCS11: &PKCS11BackendConfig{LibraryPath: ""},
			},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "library_path")
}

func TestValidate_BackendsRemote(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Remote: []RemoteBackendConfig{
			{ID: "xkms-1", Name: "Server 1", Address: "https://xkms.example.com:8443", Protocol: "rest"},
		},
	}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_BackendsRemoteEmptyID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Remote: []RemoteBackendConfig{
			{ID: "", Name: "No ID", Address: "https://example.com"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "id must not be empty")
}

func TestValidate_BackendsRemoteEmptyAddress(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Remote: []RemoteBackendConfig{
			{ID: "no-addr", Name: "No Address", Address: ""},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "address must not be empty")
}

func TestValidate_BackendsRemoteInvalidProtocol(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Remote: []RemoteBackendConfig{
			{ID: "bad-proto", Name: "Bad Proto", Address: "https://example.com", Protocol: "ftp"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "protocol")
}

func TestValidate_BackendsDefaultsUnknownBackend(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "sw-1", Category: "software", Name: "Software 1"},
		},
		Defaults: map[string]string{
			"fido2": "nonexistent",
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "unknown backend")
}

func TestValidate_BackendsDefaultsValid(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "sw-1", Category: "software", Name: "Software 1"},
		},
		Defaults: map[string]string{
			"fido2":     "sw-1",
			"passwords": "sw-1",
		},
	}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_BackendsCrossTypeDuplicate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Backends = BackendsConfig{
		Local: []LocalBackendConfig{
			{ID: "dup-id", Category: "software", Name: "Local"},
		},
		Remote: []RemoteBackendConfig{
			{ID: "dup-id", Name: "Remote", Address: "https://example.com"},
		},
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrConfigInvalid))
	assert.Contains(t, err.Error(), "duplicate")
}

func TestDefaultConfig_PopulatesSoftwareBackend(t *testing.T) {
	cfg := DefaultConfig()

	require.Len(t, cfg.Backends.Local, 1)
	assert.Equal(t, "software", cfg.Backends.Local[0].ID)
	assert.Equal(t, "software", cfg.Backends.Local[0].Category)
	assert.Equal(t, "Local software", cfg.Backends.Local[0].Name)
}
