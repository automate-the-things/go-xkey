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
	"io"
	"os"
	"path/filepath"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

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
	dir := t.TempDir()
	config.SetConfigDir(dir)
	t.Cleanup(config.ResetConfigDir)

	cfg := config.DefaultConfig()
	cfg.Barrier.CloudKMS = section
	require.NoError(t, config.Save(cfg))

	path := filepath.Join(dir, "xkey.yaml")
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

			resetCommandFlagsForTest(t, barrierInitCmd)
			cmd := &cobra.Command{RunE: runBarrierInit, SilenceErrors: true, SilenceUsage: true}
			cmd.Flags().AddFlagSet(barrierInitCmd.Flags())
			cmd.SetOut(io.Discard)
			cmd.SetContext(t.Context())
			cmd.SetArgs(append([]string{"--strategy=" + tt.strategy}, tt.args...))
			require.ErrorContains(t, cmd.Execute(), "built without -tags")

			loaded, err := config.LoadFromPath(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, configuredCloudKMS(loaded.Barrier.CloudKMS))
		})
	}
}
