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
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// useBarrierHome makes a temporary directory the xKey home, with no --config
// file, and returns it. The test fails if the desktop app's config file, which
// barrier init never writes, is not byte for byte the same at its end.
func useBarrierHome(t *testing.T) *xhome.Home {
	t.Helper()
	home := &xhome.Home{Root: t.TempDir()}
	setBarrierFlagForTest(t, &resolvedHome, home)
	setBarrierFlagForTest(t, &cfgFile, "")

	config.SetConfigDir(t.TempDir())
	desktop := config.ConfigPath()
	content := "# the desktop app's file\nlog:\n  level: error\n"
	require.NoError(t, os.WriteFile(desktop, []byte(content), 0o600))
	t.Cleanup(func() {
		config.ResetConfigDir()
		after, err := os.ReadFile(desktop)
		require.NoError(t, err)
		assert.Equal(t, content, string(after), "barrier init changed the desktop app's file")
	})
	return home
}

// startBarrierProcess loads the config as a new xkey process does.
func startBarrierProcess(t *testing.T) {
	t.Helper()
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })
	setBarrierFlagForTest(t, &loadedConfig, nil)
	require.NoError(t, initConfig())
}

// executeBarrierInit runs barrier init with args as the command line does.
func executeBarrierInit(t *testing.T, args ...string) error {
	t.Helper()
	resetCommandFlagsForTest(t, barrierInitCmd)
	cmd := &cobra.Command{RunE: runBarrierInit, SilenceErrors: true, SilenceUsage: true}
	cmd.Flags().AddFlagSet(barrierInitCmd.Flags())
	cmd.SetOut(io.Discard)
	cmd.SetContext(t.Context())
	cmd.SetArgs(args)
	return cmd.Execute()
}

// barrierConfigTargets calls test once with the home's config.yaml as the file
// the CLI reads and once with a --config file. The file holds log.level warn.
// With --config, the home's config.yaml must stay as it was.
func barrierConfigTargets(t *testing.T, test func(t *testing.T, target string)) {
	t.Helper()
	const content = "log:\n  level: warn\n"
	t.Run("home", func(t *testing.T) {
		target := useBarrierHome(t).ConfigPath()
		require.NoError(t, os.WriteFile(target, []byte(content), 0o600))
		test(t, target)
	})
	t.Run("config flag", func(t *testing.T) {
		homeFile := useBarrierHome(t).ConfigPath()
		homeContent := "# the home's file\nlog:\n  level: error\n"
		require.NoError(t, os.WriteFile(homeFile, []byte(homeContent), 0o600))
		target := filepath.Join(t.TempDir(), "custom.yaml")
		require.NoError(t, os.WriteFile(target, []byte(content), 0o600))
		setBarrierFlagForTest(t, &cfgFile, target)

		test(t, target)

		after, err := os.ReadFile(homeFile)
		require.NoError(t, err)
		assert.Equal(t, homeContent, string(after), "--config must leave the home's file alone")
	})
}

// TestBarrierInit_SecondProcessBuildsTheCloudStrategy proves that barrier init
// saves its cloud KMS settings where the next process with the same home and
// flags reads them, and that a value from the environment reaches the strategy
// of this run but not the file.
func TestBarrierInit_SecondProcessBuildsTheCloudStrategy(t *testing.T) {
	barrierConfigTargets(t, func(t *testing.T, target string) {
		isolateBarrier(t)
		var built []config.BarrierAWSKMSConfig
		errStop := errors.New("strategy settings recorded")
		withCloudKMSBuilder(t, xkms.StrategyAWSKMS, func(context.Context, string) (xkms.SealingStrategy, io.Closer, error) {
			built = append(built, *GetConfig().Barrier.CloudKMS.AWSKMS)
			return nil, nil, errStop
		})
		const envEndpoint = "https://env.example.test"
		t.Setenv("XKEY_BARRIER_CLOUD_KMS_AWS_KMS_ENDPOINT", envEndpoint)
		t.Setenv("XKEY_LOG_LEVEL", "debug")

		startBarrierProcess(t)
		pipeBarrier(t, "correct-horse", "correct-horse")
		require.ErrorIs(t, executeBarrierInit(t, "--strategy=aws_kms", "--aws-region=us-west-2"), errStop)
		require.Len(t, built, 1)
		assert.Equal(t, "us-west-2", built[0].Region)
		assert.Equal(t, envEndpoint, built[0].Endpoint, "this run uses the environment")

		saved, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.NotContains(t, string(saved), envEndpoint)

		t.Setenv("XKEY_BARRIER_CLOUD_KMS_AWS_KMS_ENDPOINT", "")
		t.Setenv("XKEY_LOG_LEVEL", "")
		startBarrierProcess(t)
		assert.Equal(t, "warn", loadedConfig.Log.Level, "the other settings of the file stay")
		_, _, err = buildCloudKMSBarrierStrategy(t.Context(), xkms.StrategyAWSKMS, t.TempDir())
		require.ErrorIs(t, err, errStop)
		require.Len(t, built, 2)
		assert.Equal(t, "us-west-2", built[1].Region)
		assert.Empty(t, built[1].Endpoint)
	})
}

// TestBarrierInit_RequiredSettingFromTheEnvironment proves that a required
// setting may come from the environment alone, and is then not saved.
func TestBarrierInit_RequiredSettingFromTheEnvironment(t *testing.T) {
	home := useBarrierHome(t)
	t.Setenv("XKEY_BARRIER_CLOUD_KMS_AWS_KMS_REGION", "eu-north-1")
	startBarrierProcess(t)

	require.NoError(t, persistBarrierCloudKMSConfig(&pflag.FlagSet{}, "aws_kms"))
	assert.Equal(t, "eu-north-1", loadedConfig.Barrier.CloudKMS.AWSKMS.Region)

	saved, err := os.ReadFile(home.ConfigPath())
	require.NoError(t, err)
	assert.NotContains(t, string(saved), "eu-north-1")
}

// TestSaveBarrierConfig_BadBaseFileIsAnError proves that a config file that is
// damaged or cannot be read stops the save and stays as it was.
func TestSaveBarrierConfig_BadBaseFileIsAnError(t *testing.T) {
	change := func(*config.BarrierSection) { t.Error("the change was applied to a file that did not load") }

	t.Run("damaged", func(t *testing.T) {
		barrierConfigTargets(t, func(t *testing.T, target string) {
			const damaged = "log: [\n"
			require.NoError(t, os.WriteFile(target, []byte(damaged), 0o600))

			require.ErrorIs(t, saveBarrierConfig(change), config.ErrConfigLoadFailed)

			after, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, damaged, string(after))
		})
	})

	t.Run("unreadable", func(t *testing.T) {
		barrierConfigTargets(t, func(t *testing.T, target string) {
			// A directory cannot be read as a file by any user, root included.
			require.NoError(t, os.Remove(target))
			require.NoError(t, os.Mkdir(target, 0o700))

			require.ErrorIs(t, saveBarrierConfig(change), config.ErrConfigLoadFailed)
			assert.DirExists(t, target)
		})
	})
}

func TestSaveBarrierConfig_NoHomeIsAnError(t *testing.T) {
	useBarrierHome(t)
	setBarrierFlagForTest(t, &resolvedHome, nil)

	require.ErrorIs(t, saveBarrierConfig(func(*config.BarrierSection) {}), errBarrierHomeNotResolved)
}

// TestPersistBarrierCloudKMSConfig_SaveFailureKeepsTheLoadedConfig proves that
// settings that could not be saved are not used either.
func TestPersistBarrierCloudKMSConfig_SaveFailureKeepsTheLoadedConfig(t *testing.T) {
	home := useBarrierHome(t)
	// The home is a link to a missing directory, which cannot be created.
	home.Root = filepath.Join(home.Root, "link")
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing"), home.Root))
	setBarrierFlagForTest(t, &loadedConfig, config.DefaultConfig())
	setBarrierFlagForTest(t, &barrierAWSRegion, "us-west-2")

	err := persistBarrierCloudKMSConfig(&pflag.FlagSet{}, "aws_kms")
	require.ErrorIs(t, err, config.ErrConfigDirCreate)
	assert.Equal(t, config.DefaultConfig().Barrier, loadedConfig.Barrier)
}

func TestRunBarrierInit_UnresolvableHomeIsError(t *testing.T) {
	assertBarrierRunnerReportsUnresolvableHome(t, runBarrierInit)
}

func TestRunBarrierInit_InvalidCloudKMSSettingsStopBeforeTouchingDisk(t *testing.T) {
	dir := isolateBarrier(t)
	barrierStrategy = "aws_kms"
	setBarrierFlagForTest(t, &loadedConfig, &config.Config{})
	setBarrierFlagForTest(t, &barrierAWSRegion, "")

	out, err := runBarrierCmd(t, runBarrierInit)
	require.ErrorIs(t, err, config.ErrBarrierCloudKMSConfigInvalid)
	assert.NotContains(t, out, "Barrier initialized successfully.")
	assert.False(t, barrierRootKeyExists(dir), "invalid settings must not leave a root key behind")
}

// presetBarrierCloudKMSConfig saves a config file whose cloud KMS section is
// section, makes it the loaded config, and returns the path of the file.
// configuredCloudKMS returns section without the empty provider sections and
// empty secret references that loading a config file fills in.
func configuredCloudKMS(section config.BarrierCloudKMSConfig) config.BarrierCloudKMSConfig {
	var out config.BarrierCloudKMSConfig
	if section.AWSKMS != nil {
		aws := *section.AWSKMS
		aws.SecretAccessKey = normalizeAmbientSecret(aws.SecretAccessKey)
		aws.SessionToken = normalizeAmbientSecret(aws.SessionToken)
		if aws != (config.BarrierAWSKMSConfig{}) {
			out.AWSKMS = &aws
		}
	}
	if section.GCPKMS != nil && *section.GCPKMS != (config.BarrierGCPKMSConfig{}) {
		out.GCPKMS = section.GCPKMS
	}
	if section.AzureKV != nil {
		azure := *section.AzureKV
		azure.ClientSecret = normalizeAmbientSecret(azure.ClientSecret)
		if azure != (config.BarrierAzureKVConfig{}) {
			out.AzureKV = &azure
		}
	}
	if section.Vault != nil {
		vault := *section.Vault
		vault.Token = normalizeAmbientSecret(vault.Token)
		if vault != (config.BarrierVaultConfig{}) {
			out.Vault = &vault
		}
	}
	return out
}

func presetBarrierCloudKMSConfig(t *testing.T, section config.BarrierCloudKMSConfig) string {
	t.Helper()
	path := useBarrierHome(t).ConfigPath()

	cfg := config.DefaultConfig()
	cfg.Barrier.CloudKMS = section
	require.NoError(t, config.SaveToPath(cfg, path))

	loaded, err := config.LoadFromPath(path)
	require.NoError(t, err)
	require.Equal(t, section, configuredCloudKMS(loaded.Barrier.CloudKMS), "the preset section must survive a save and a load")
	setBarrierFlagForTest(t, &loadedConfig, loaded)
	return path
}

// TestBarrierInit_KeepsCloudKMSConfig proves that barrier init changes only
// the cloud KMS settings its flags give, and none when it refuses to run.
func TestBarrierInit_KeepsCloudKMSConfig(t *testing.T) {
	t.Run("refused init saves nothing", func(t *testing.T) {
		isolateBarrier(t)
		pipeBarrier(t, "correct-horse", "correct-horse")
		_, err := runBarrierCmd(t, runBarrierInit)
		require.NoError(t, err)

		path := presetBarrierCloudKMSConfig(t, config.BarrierCloudKMSConfig{
			AWSKMS: &config.BarrierAWSKMSConfig{Region: "us-east-1", KeyID: "alias/preset"},
		})
		before, err := os.ReadFile(path)
		require.NoError(t, err)

		barrierStrategy = "aws_kms"
		setBarrierFlagForTest(t, &barrierAWSRegion, "us-west-2")
		_, err = runBarrierCmd(t, runBarrierInit)
		var barrierErr *BarrierError
		require.ErrorAs(t, err, &barrierErr)
		assert.Equal(t, "check_initialized", barrierErr.Operation)

		after, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, string(before), string(after))
		assert.Equal(t, "us-east-1", loadedConfig.Barrier.CloudKMS.AWSKMS.Region)
	})

	secret := func(name string) *xkms.SecretValue {
		return &xkms.SecretValue{Raw: "credential://" + name}
	}
	tests := []struct {
		name     string
		strategy string
		preset   config.BarrierCloudKMSConfig
		args     []string
		want     config.BarrierCloudKMSConfig
	}{
		{
			name:     "aws_kms",
			strategy: "aws_kms",
			preset: config.BarrierCloudKMSConfig{AWSKMS: &config.BarrierAWSKMSConfig{
				Region: "us-east-1", AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret("aws-secret"),
				SessionToken: secret("aws-session"), Endpoint: "https://kms.example.test", KeyID: "alias/preset",
			}},
			args: []string{"--aws-region=us-west-2"},
			want: config.BarrierCloudKMSConfig{AWSKMS: &config.BarrierAWSKMSConfig{
				Region: "us-west-2", AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret("aws-secret"),
				SessionToken: secret("aws-session"), Endpoint: "https://kms.example.test", KeyID: "alias/preset",
			}},
		},
		{
			name:     "aws_kms flag given empty clears the value",
			strategy: "aws_kms",
			preset: config.BarrierCloudKMSConfig{AWSKMS: &config.BarrierAWSKMSConfig{
				Region: "us-east-1", KeyID: "alias/preset",
			}},
			args: []string{"--aws-key-id="},
			want: config.BarrierCloudKMSConfig{AWSKMS: &config.BarrierAWSKMSConfig{Region: "us-east-1"}},
		},
		{
			name:     "gcp_kms",
			strategy: "gcp_kms",
			preset: config.BarrierCloudKMSConfig{GCPKMS: &config.BarrierGCPKMSConfig{
				ProjectID: "preset-project", LocationID: "us-east1", KeyRingID: "preset-ring", CredentialsFile: "/etc/xkey/gcp.json",
			}},
			args: []string{"--gcp-key-ring=new-ring"},
			want: config.BarrierCloudKMSConfig{GCPKMS: &config.BarrierGCPKMSConfig{
				ProjectID: "preset-project", LocationID: "us-east1", KeyRingID: "new-ring", CredentialsFile: "/etc/xkey/gcp.json",
			}},
		},
		{
			name:     "azure_kv",
			strategy: "azure_kv",
			preset: config.BarrierCloudKMSConfig{AzureKV: &config.BarrierAzureKVConfig{
				VaultURL: "https://localhost:8443/", TenantID: "tenant", ClientID: "client",
				ClientSecret: secret("azure-secret"), AllowLocalVaultURL: true,
			}},
			want: config.BarrierCloudKMSConfig{AzureKV: &config.BarrierAzureKVConfig{
				VaultURL: "https://localhost:8443/", TenantID: "tenant", ClientID: "client",
				ClientSecret: secret("azure-secret"), AllowLocalVaultURL: true,
			}},
		},
		{
			name:     "azure_kv flag given false turns the setting off",
			strategy: "azure_kv",
			preset: config.BarrierCloudKMSConfig{AzureKV: &config.BarrierAzureKVConfig{
				VaultURL: "https://localhost:8443/", AllowLocalVaultURL: true,
			}},
			args: []string{"--azure-vault-url=https://xkey-seal.vault.azure.net/", "--azure-allow-local-vault-url=false"},
			want: config.BarrierCloudKMSConfig{AzureKV: &config.BarrierAzureKVConfig{
				VaultURL: "https://xkey-seal.vault.azure.net/",
			}},
		},
		{
			name:     "vault",
			strategy: "vault",
			preset: config.BarrierCloudKMSConfig{Vault: &config.BarrierVaultConfig{
				Address: "https://old.example.com:8200", Token: secret("vault-token"), Namespace: "team", MountPath: "transit-xkey",
			}},
			args: []string{"--vault-address=https://new.example.com:8200"},
			want: config.BarrierCloudKMSConfig{Vault: &config.BarrierVaultConfig{
				Address: "https://new.example.com:8200", Token: secret("vault-token"), Namespace: "team", MountPath: "transit-xkey",
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateBarrier(t)
			// Without a builder the init stops after the settings are saved,
			// before it would contact the provider.
			withoutCloudKMSBuilder(t, strategyFlagToID[tt.strategy])
			path := presetBarrierCloudKMSConfig(t, tt.preset)
			pipeBarrier(t, "correct-horse", "correct-horse")

			err := executeBarrierInit(t, append([]string{"--strategy=" + tt.strategy}, tt.args...)...)
			require.ErrorContains(t, err, "built without -tags")

			loaded, err := config.LoadFromPath(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, configuredCloudKMS(loaded.Barrier.CloudKMS))
		})
	}
}
