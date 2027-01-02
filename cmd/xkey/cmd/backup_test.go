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

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/backup"
	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Parent command structure ---

func TestBackupCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupCmd)
	assert.Equal(t, "backup", backupCmd.Use)
	assert.NotEmpty(t, backupCmd.Short)
	assert.NotEmpty(t, backupCmd.Long)
}

// TestBackupTrustStoreFlag_Help: the help names the places the trust store
// comes from, in the order they are read.
func TestBackupTrustStoreFlag_Help(t *testing.T) {
	for _, cmd := range []*cobra.Command{backupCreateCmd, backupRestoreCmd} {
		assert.Regexp(t, `trust\.store_path.*\{xkey-home\}/data/trust`, cmd.Flags().Lookup("trust-store").Usage, cmd.Name())
	}
}

// --- Create command structure ---

func TestBackupCreateCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupCreateCmd)
	assert.Equal(t, "create", backupCreateCmd.Use)
	assert.NotEmpty(t, backupCreateCmd.Short)
	assert.NotEmpty(t, backupCreateCmd.Long)
	assert.NotNil(t, backupCreateCmd.RunE)
}

func TestBackupCreateCmd_Flags(t *testing.T) {
	flags := []string{"output", "password-stdin"}
	for _, name := range flags {
		t.Run(name, func(t *testing.T) {
			flag := backupCreateCmd.Flags().Lookup(name)
			assert.NotNil(t, flag, "flag %q should exist on create command", name)
		})
	}
}

func TestBackupCreateCmd_FlagDefaults(t *testing.T) {
	t.Run("output_default_empty", func(t *testing.T) {
		flag := backupCreateCmd.Flags().Lookup("output")
		require.NotNil(t, flag)
		assert.Equal(t, "", flag.DefValue)
	})

	t.Run("password_stdin_default_false", func(t *testing.T) {
		flag := backupCreateCmd.Flags().Lookup("password-stdin")
		require.NotNil(t, flag)
		assert.Equal(t, "false", flag.DefValue)
	})
}

func TestBackupCreateCmd_OutputShorthand(t *testing.T) {
	flag := backupCreateCmd.Flags().ShorthandLookup("o")
	assert.NotNil(t, flag, "output flag should have -o shorthand")
	assert.Equal(t, "output", flag.Name)
}

// --- Restore command structure ---

func TestBackupRestoreCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupRestoreCmd)
	assert.Equal(t, "restore <file>", backupRestoreCmd.Use)
	assert.NotEmpty(t, backupRestoreCmd.Short)
	assert.NotEmpty(t, backupRestoreCmd.Long)
	assert.NotNil(t, backupRestoreCmd.RunE)
}

func TestBackupRestoreCmd_Args(t *testing.T) {
	err := backupRestoreCmd.Args(backupRestoreCmd, []string{})
	assert.Error(t, err, "restore should require exactly 1 arg")

	err = backupRestoreCmd.Args(backupRestoreCmd, []string{"backup.xkb"})
	assert.NoError(t, err, "restore should accept exactly 1 arg")

	err = backupRestoreCmd.Args(backupRestoreCmd, []string{"a.xkb", "b.xkb"})
	assert.Error(t, err, "restore should reject more than 1 arg")
}

func TestBackupRestoreCmd_Flags(t *testing.T) {
	flags := []string{"password-stdin", "key-stdin"}
	for _, name := range flags {
		t.Run(name, func(t *testing.T) {
			flag := backupRestoreCmd.Flags().Lookup(name)
			assert.NotNil(t, flag, "flag %q should exist on restore command", name)
		})
	}
}

// --- List command structure ---

func TestBackupListCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupListCmd)
	assert.Equal(t, "list", backupListCmd.Use)
	assert.NotEmpty(t, backupListCmd.Short)
	assert.NotEmpty(t, backupListCmd.Long)
	assert.NotNil(t, backupListCmd.RunE)
}

func TestBackupListCmd_EmptyDir(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	var buf bytes.Buffer
	backupListCmd.SetOut(&buf)

	err := runBackupList(backupListCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "No backups found.")
}

func TestBackupListCmd_WithBackups(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	// Create the backup directory with some .xkb files
	backupDir := filepath.Join(tempDir, ".xkey", "backups")
	err := os.MkdirAll(backupDir, 0700)
	require.NoError(t, err)

	// Write test backup files
	files := []string{"backup-20250101-120000.xkb", "backup-20250201-090000.xkb"}
	for _, f := range files {
		err = os.WriteFile(filepath.Join(backupDir, f), []byte("test-data"), 0600)
		require.NoError(t, err)
	}

	// Write a non-backup file that should be excluded
	err = os.WriteFile(filepath.Join(backupDir, "notes.txt"), []byte("not a backup"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupListCmd.SetOut(&buf)

	err = runBackupList(backupListCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "Backups (2)")
	assert.Contains(t, output, "FILE")
	assert.Contains(t, output, "DATE")
	assert.Contains(t, output, "SIZE")
	assert.Contains(t, output, "backup-20250101-120000.xkb")
	assert.Contains(t, output, "backup-20250201-090000.xkb")
	assert.NotContains(t, output, "notes.txt")
}

func TestBackupListCmd_NonExistentDir(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	// Don't create the backup directory
	var buf bytes.Buffer
	backupListCmd.SetOut(&buf)

	err := runBackupList(backupListCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "No backups found.")
}

func TestBackupListCmd_OnlyNonXKBFiles(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	backupDir := filepath.Join(tempDir, ".xkey", "backups")
	err := os.MkdirAll(backupDir, 0700)
	require.NoError(t, err)

	// Write only non-.xkb files
	err = os.WriteFile(filepath.Join(backupDir, "readme.txt"), []byte("info"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupListCmd.SetOut(&buf)

	err = runBackupList(backupListCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "No backups found.")
}

// --- Contents command structure ---

func TestBackupContentsCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupContentsCmd)
	assert.Equal(t, "contents <file>", backupContentsCmd.Use)
	assert.NotEmpty(t, backupContentsCmd.Short)
	assert.NotEmpty(t, backupContentsCmd.Long)
	assert.NotNil(t, backupContentsCmd.RunE)
}

func TestBackupContentsCmd_Args(t *testing.T) {
	err := backupContentsCmd.Args(backupContentsCmd, []string{})
	assert.Error(t, err, "contents should require exactly 1 arg")

	err = backupContentsCmd.Args(backupContentsCmd, []string{"backup.xkb"})
	assert.NoError(t, err, "contents should accept exactly 1 arg")

	err = backupContentsCmd.Args(backupContentsCmd, []string{"a.xkb", "b.xkb"})
	assert.Error(t, err, "contents should reject more than 1 arg")
}

func TestBackupContentsCmd_Flags(t *testing.T) {
	flags := []string{"password-stdin", "key-stdin"}
	for _, name := range flags {
		t.Run(name, func(t *testing.T) {
			flag := backupContentsCmd.Flags().Lookup(name)
			assert.NotNil(t, flag, "flag %q should exist on contents command", name)
		})
	}
}

// --- Phone backup command structure ---

func TestBackupToDeviceCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupToDeviceCmd)
	assert.Equal(t, "to-device", backupToDeviceCmd.Use)
	assert.NotEmpty(t, backupToDeviceCmd.Short)
	assert.NotEmpty(t, backupToDeviceCmd.Long)
	assert.NotNil(t, backupToDeviceCmd.RunE)
}

func TestBackupToDeviceCmd_Flags(t *testing.T) {
	flags := []string{"device", "timeout"}
	for _, name := range flags {
		t.Run(name, func(t *testing.T) {
			flag := backupToDeviceCmd.Flags().Lookup(name)
			assert.NotNil(t, flag, "flag %q should exist on to-device command", name)
		})
	}
}

func TestBackupToDeviceCmd_FlagDefaults(t *testing.T) {
	t.Run("device_default_empty", func(t *testing.T) {
		flag := backupToDeviceCmd.Flags().Lookup("device")
		require.NotNil(t, flag)
		assert.Equal(t, "", flag.DefValue)
	})

	t.Run("timeout_default_60s", func(t *testing.T) {
		flag := backupToDeviceCmd.Flags().Lookup("timeout")
		require.NotNil(t, flag)
		assert.Equal(t, "1m0s", flag.DefValue)
	})
}

func TestBackupFromDeviceCmd_Structure(t *testing.T) {
	assert.NotNil(t, backupFromDeviceCmd)
	assert.Equal(t, "from-device", backupFromDeviceCmd.Use)
	assert.NotEmpty(t, backupFromDeviceCmd.Short)
	assert.NotEmpty(t, backupFromDeviceCmd.Long)
	assert.NotNil(t, backupFromDeviceCmd.RunE)
}

func TestBackupFromDeviceCmd_Flags(t *testing.T) {
	flags := []string{"device", "timeout"}
	for _, name := range flags {
		t.Run(name, func(t *testing.T) {
			flag := backupFromDeviceCmd.Flags().Lookup(name)
			assert.NotNil(t, flag, "flag %q should exist on from-device command", name)
		})
	}
}

func TestBackupFromDeviceCmd_FlagDefaults(t *testing.T) {
	t.Run("device_default_empty", func(t *testing.T) {
		flag := backupFromDeviceCmd.Flags().Lookup("device")
		require.NotNil(t, flag)
		assert.Equal(t, "", flag.DefValue)
	})

	t.Run("timeout_default_60s", func(t *testing.T) {
		flag := backupFromDeviceCmd.Flags().Lookup("timeout")
		require.NotNil(t, flag)
		assert.Equal(t, "1m0s", flag.DefValue)
	})
}

// --- Error tests ---

func TestBackupErrors(t *testing.T) {
	tests := []struct {
		err      error
		contains string
	}{
		{ErrBackupCreateFailed, "backup: creation failed"},
		{ErrBackupRestoreFailed, "backup: restore failed"},
		{ErrBackupDecryptFailed, "backup: decryption failed"},
		{ErrBackupKeyRequired, "backup: password (--password-stdin or XKEY_BACKUP_PASSWORD) or key (--key-stdin or XKEY_BACKUP_KEY) required"},
		{ErrBackupFileNotFound, "backup: file not found"},
		{ErrBackupToDeviceFailed, "backup: send to device failed"},
		{ErrBackupFromDeviceFailed, "backup: restore from device failed"},
	}

	for _, tc := range tests {
		t.Run(tc.contains, func(t *testing.T) {
			assert.NotNil(t, tc.err)
			assert.Equal(t, tc.contains, tc.err.Error())
			assert.Contains(t, tc.err.Error(), "backup:")
		})
	}
}

func TestBackupErrors_AreDistinct(t *testing.T) {
	errs := []error{
		ErrBackupCreateFailed,
		ErrBackupRestoreFailed,
		ErrBackupDecryptFailed,
		ErrBackupKeyRequired,
		ErrBackupFileNotFound,
		ErrBackupToDeviceFailed,
		ErrBackupFromDeviceFailed,
	}

	for i := 0; i < len(errs); i++ {
		for j := i + 1; j < len(errs); j++ {
			assert.NotEqual(t, errs[i].Error(), errs[j].Error(),
				"errors at index %d and %d should be distinct", i, j)
		}
	}
}

// --- Helper function tests ---

func TestBackupFormatSizeEdgeCases(t *testing.T) {
	// formatSize is defined in migrate.go; additional edge cases for backup context
	tests := []struct {
		name     string
		bytes    int64
		expected string
	}{
		{"zero_bytes", 0, "0B"},
		{"boundary_kb", 1024, "1.0K"},
		{"boundary_mb", 1048576, "1.0M"},
		{"boundary_gb", 1073741824, "1.0G"},
		{"just_under_kb", 1023, "1023B"},
		{"just_under_mb", 1048575, "1024.0K"},
		{"fractional_kb", 1536, "1.5K"},
		{"fractional_mb", 1572864, "1.5M"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := formatSize(tc.bytes)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestGetBackupDir(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)

	dir, err := getBackupDir()
	require.NoError(t, err)

	expected := filepath.Join(tempDir, ".xkey", "backups")
	assert.Equal(t, expected, dir)
}

// TestBackupCommands_NoPasswordValueFlag pins go-xkms#1202: no backup
// command accepts the password as a flag value, which every other process on
// the host could read through 'ps'.
func TestBackupCommands_NoPasswordValueFlag(t *testing.T) {
	for _, cmd := range []*cobra.Command{
		backupCreateCmd, backupRestoreCmd, backupContentsCmd,
		backupToDeviceCmd, backupFromDeviceCmd,
	} {
		t.Run(cmd.Name(), func(t *testing.T) {
			assert.Nil(t, cmd.Flags().Lookup("password"), "--password value flag must not exist")
		})
	}
}

// TestBackupCommands_NoKeyValueFlag pins go-xkms#1209: no backup command
// accepts the hex key as a flag value, which every other process on the host
// could read through 'ps'.
func TestBackupCommands_NoKeyValueFlag(t *testing.T) {
	for _, cmd := range []*cobra.Command{backupRestoreCmd, backupContentsCmd, backupFromDeviceCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			flag := cmd.Flags().Lookup("key")
			if flag != nil {
				assert.Equal(t, "bool", flag.Value.Type(), "--key must not be a value flag")
			}
			assert.NotNil(t, cmd.Flags().Lookup("key-stdin"), "--key-stdin flag must exist")
		})
	}
}

// TestResolveBackupCredential_KeyFromStdin pins the stdin source for the raw
// backup key: piped input, trimmed of its trailing newline, decodes to the
// same key resolveBackupCredential accepts from the environment.
func TestResolveBackupCredential_KeyFromStdin(t *testing.T) {
	raw, err := backup.GenerateKey()
	require.NoError(t, err)
	eb := sealTestEnvelope(t, raw)

	cmd := newBackupCredentialCmd(t)
	stubStdin(t, []byte(hex.EncodeToString(raw.Bytes())+"\n"), nil)
	require.NoError(t, cmd.Flags().Set("key-stdin", "true"))

	credential, err := resolveBackupCredential(cmd)
	require.NoError(t, err)
	defer credential.wipe()

	key, err := credential.keyFor(eb)
	require.NoError(t, err)
	assert.Equal(t, raw.Bytes(), key.Bytes())
}

// TestResolveBackupCredential_KeyStdinEmpty pins that an empty piped key is
// refused rather than silently treated as "no key supplied".
func TestResolveBackupCredential_KeyStdinEmpty(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	stubStdin(t, []byte("\n"), nil)
	require.NoError(t, cmd.Flags().Set("key-stdin", "true"))

	credential, err := resolveBackupCredential(cmd)
	assert.Nil(t, credential)
	assert.ErrorIs(t, err, ErrBackupKeyStdinEmpty)
}

// TestResolveBackupCredential_NoSourceRefused pins that "backup restore" and
// "backup contents" fail with ErrBackupKeyRequired when neither a password
// nor a key was supplied through any source.
func TestResolveBackupCredential_NoSourceRefused(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	credential, err := resolveBackupCredential(cmd)
	assert.Nil(t, credential)
	assert.ErrorIs(t, err, ErrBackupKeyRequired)
}

// oneBackupPassword is a backup.PasswordReader holding one entry, so a test
// can seal an envelope without seeding on-disk stores.
type oneBackupPassword struct{}

// List returns the single entry.
func (oneBackupPassword) List() ([]*backup.PasswordInfo, error) {
	info := &backup.PasswordInfo{ID: "id-1", Name: "entry"}
	if err := info.SetPassword([]byte("value")); err != nil {
		return nil, err
	}
	return []*backup.PasswordInfo{info}, nil
}

// newBackupCredentialCmd returns a command declaring the backup credential
// flags, isolated from the package-level commands.
func newBackupCredentialCmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "credential-test"}
	backupPasswordSource.addFlags(cmd)
	backupKeySource.addFlags(cmd)
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Setenv(backupPasswordSource.envVar, "")
	t.Setenv(backupKeySource.envVar, "")
	return cmd
}

// sealTestEnvelope seals one trust-store certificate under key.
func sealTestEnvelope(t *testing.T, key *backup.Key) *backup.EncryptedBackup {
	t.Helper()
	svc, err := backup.NewService(&backup.Config{DeviceName: "test"},
		backup.WithPasswords(oneBackupPassword{}))
	require.NoError(t, err)
	eb, err := svc.CreateBackup(key)
	require.NoError(t, err)
	return eb
}

func TestResolveSealingKey_PasswordFromStdin(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	stubStdin(t, []byte("stdin-password\n"), nil)
	require.NoError(t, cmd.Flags().Set("password-stdin", "true"))

	key, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	require.NoError(t, err)
	defer key.Wipe()

	require.NotNil(t, key.KDF(), "a password key must carry its KDF record")
	derived, err := backup.DerivePasswordKey(key.KDF(), []byte("stdin-password"))
	require.NoError(t, err)
	assert.Equal(t, key.Bytes(), derived.Bytes(), "the trailing newline must not be part of the password")
}

func TestResolveSealingKey_PasswordFromEnv(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	setBackupPassword(t, "env-password")

	key, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	require.NoError(t, err)
	require.NotNil(t, key.KDF())
	assert.Contains(t, cmd.OutOrStdout().(*bytes.Buffer).String(), "password-derived")
}

func TestResolveSealingKey_RandomWhenNoPassword(t *testing.T) {
	cmd := newBackupCredentialCmd(t)

	key, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	require.NoError(t, err)
	assert.Nil(t, key.KDF())
	assert.Contains(t, cmd.OutOrStdout().(*bytes.Buffer).String(), hex.EncodeToString(key.Bytes()))
}

func TestResolveSealingKey_EmptyStdinRefused(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	stubStdin(t, []byte("\n"), nil)
	require.NoError(t, cmd.Flags().Set("password-stdin", "true"))

	key, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	assert.Nil(t, key)
	assert.ErrorIs(t, err, ErrBackupPasswordStdinEmpty)
}

func TestResolveSealingKey_StdinReadError(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	stubStdin(t, nil, errors.New("broken pipe"))
	require.NoError(t, cmd.Flags().Set("password-stdin", "true"))

	_, err := resolveSealingKey(cmd, ErrBackupCreateFailed)
	assert.ErrorIs(t, err, ErrBackupPasswordStdinRead)
}

func TestResolveBackupCredential_PasswordOpensEnvelope(t *testing.T) {
	sealing, err := backup.NewPasswordKey([]byte("open-me"))
	require.NoError(t, err)
	eb := sealTestEnvelope(t, sealing)

	cmd := newBackupCredentialCmd(t)
	setBackupPassword(t, "open-me")
	credential, err := resolveBackupCredential(cmd)
	require.NoError(t, err)
	defer credential.wipe()

	key, err := credential.keyFor(eb)
	require.NoError(t, err)
	assert.Equal(t, sealing.Bytes(), key.Bytes())
}

func TestResolveBackupCredential_HexKey(t *testing.T) {
	raw, err := backup.GenerateKey()
	require.NoError(t, err)
	eb := sealTestEnvelope(t, raw)

	cmd := newBackupCredentialCmd(t)
	t.Setenv(backupKeySource.envVar, hex.EncodeToString(raw.Bytes()))
	credential, err := resolveBackupCredential(cmd)
	require.NoError(t, err)

	key, err := credential.keyFor(eb)
	require.NoError(t, err)
	assert.Equal(t, raw.Bytes(), key.Bytes())
}

func TestResolveBackupCredential_PasswordTakesPrecedence(t *testing.T) {
	cmd := newBackupCredentialCmd(t)
	setBackupPassword(t, "wins")
	t.Setenv(backupKeySource.envVar, hex.EncodeToString(make([]byte, backup.KeySize)))

	credential, err := resolveBackupCredential(cmd)
	require.NoError(t, err)
	t.Cleanup(credential.wipe)
	require.NotNil(t, credential.password)
	require.NoError(t, credential.password.WithBytes(func(b []byte) error {
		assert.Equal(t, []byte("wins"), b)
		return nil
	}))
	assert.Nil(t, credential.key)
}

func TestResolveBackupCredential_InvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		keyHex string
		want   error
	}{
		{"neither", "", ErrBackupKeyRequired},
		{"invalid hex", "not-valid-hex", ErrBackupDecryptFailed},
		{"short key", hex.EncodeToString(make([]byte, 16)), backup.ErrInvalidKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newBackupCredentialCmd(t)
			t.Setenv(backupKeySource.envVar, tt.keyHex)
			credential, err := resolveBackupCredential(cmd)
			assert.Nil(t, credential)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestBackupCredentialKeyFor_Refusals(t *testing.T) {
	pw, err := secure.NewBufferFromBytes([]byte("pw"))
	require.NoError(t, err)
	password := &backupCredential{password: pw}
	t.Cleanup(password.wipe)

	t.Run("legacy unsalted file", func(t *testing.T) {
		_, err := password.keyFor(&backup.EncryptedBackup{Magic: backup.BackupMagic, Version: 1})
		assert.ErrorIs(t, err, ErrBackupDecryptFailed)
		assert.ErrorIs(t, err, backup.ErrLegacyBackupFormat)
		assert.Contains(t, err.Error(), "re-create the backup")
	})

	t.Run("raw-key envelope", func(t *testing.T) {
		raw, err := backup.GenerateKey()
		require.NoError(t, err)
		_, err = password.keyFor(sealTestEnvelope(t, raw))
		assert.ErrorIs(t, err, backup.ErrNotPasswordSealed)
		assert.Contains(t, err.Error(), "--key")
	})

	t.Run("tampered kdf parameters", func(t *testing.T) {
		sealing, err := backup.NewPasswordKey([]byte("pw"))
		require.NoError(t, err)
		eb := sealTestEnvelope(t, sealing)
		params := *eb.KDF
		params.MemoryKiB = 8 * 1024
		eb.KDF = &params

		_, err = password.keyFor(eb)
		assert.ErrorIs(t, err, ErrBackupDecryptFailed)
		assert.ErrorIs(t, err, backup.ErrKeyDerivationFailed)
	})
}

func TestGetHostname(t *testing.T) {
	name := getHostname()
	assert.NotEmpty(t, name, "hostname should not be empty")
}

// --- Command execution tests ---

// The three create tests below previously asserted the STUB behavior: they
// ran against an empty HOME and expected the output file to be a plaintext
// `backupManifest`. Backups are now real sealed envelopes over real store
// data, so each seeds the stores and asserts the file is ciphertext.

func TestBackupCreate_WithPassword(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)
	seedBackupStores(t, tempDir)

	outputFile := filepath.Join(tempDir, "test-backup.xkb")

	var buf bytes.Buffer
	backupCreateCmd.SetOut(&buf)

	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   outputFile,
		"password": "test-password",
	})

	err := runBackupCreate(backupCreateCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "password-derived")
	assert.Contains(t, output, "Backup created")
	assert.Contains(t, output, outputFile)

	data, err := os.ReadFile(outputFile)
	require.NoError(t, err)

	// The file must be a sealed envelope carrying ciphertext — not the
	// plaintext manifest the pre-fix implementation wrote. (The envelope is
	// itself JSON, so parsing it as a manifest "succeeds" with zero fields;
	// assert on the envelope shape and the absence of plaintext instead.)
	var envelope struct {
		Magic      string `json:"magic"`
		Ciphertext []byte `json:"ciphertext"`
	}
	require.NoError(t, json.Unmarshal(data, &envelope))
	assert.Equal(t, "XKBK", envelope.Magic, "backup file is not a sealed XKBK envelope")
	assert.NotEmpty(t, envelope.Ciphertext, "sealed envelope carries no ciphertext")
	assert.NotContains(t, string(data), "UnitTestEntry",
		"seeded secret leaked into the backup file in plaintext")
	assert.NotContains(t, string(data), "s3cret-value",
		"seeded password leaked into the backup file in plaintext")
}

func TestBackupCreate_WithRandomKey(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)
	seedBackupStores(t, tempDir)

	outputFile := filepath.Join(tempDir, "random-key-backup.xkb")

	var buf bytes.Buffer
	backupCreateCmd.SetOut(&buf)

	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   outputFile,
		"password": "",
	})

	err := runBackupCreate(backupCreateCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "Generated encryption key")
	assert.Contains(t, output, "Backup created")
}

func TestBackupCreate_DefaultOutput(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("HOME", tempDir)
	seedBackupStores(t, tempDir)

	var buf bytes.Buffer
	backupCreateCmd.SetOut(&buf)

	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   "",
		"password": "p",
	})

	err := runBackupCreate(backupCreateCmd, []string{})
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "Backup created")
	assert.Contains(t, output, filepath.Join(".xkey", "backups"))
}

func TestBackupRestore_FileNotFound(t *testing.T) {
	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)

	setBackupPassword(t, "test")
	setBackupKey(t, "")

	err := runBackupRestore(backupRestoreCmd, []string{"/nonexistent/backup.xkb"})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupFileNotFound)
}

func TestBackupRestore_NoKey(t *testing.T) {
	tempDir := t.TempDir()
	backupFile := filepath.Join(tempDir, "test.xkb")
	err := os.WriteFile(backupFile, []byte("{}"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)

	setBackupPassword(t, "")
	setBackupKey(t, "")

	err = runBackupRestore(backupRestoreCmd, []string{backupFile})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupKeyRequired)
}

// TestBackupRestore_WithPassword previously fabricated a PLAINTEXT manifest
// and asserted that restore accepted it — the false-confidence bug itself (a
// hand-written file restored under any password). It now drives a real
// create→restore round trip and asserts the seeded data actually lands.
func TestBackupRestore_WithPassword(t *testing.T) {
	sourceHome := t.TempDir()
	t.Setenv("HOME", sourceHome)
	seedBackupStores(t, sourceHome)

	backupFile := filepath.Join(t.TempDir(), "test.xkb")

	var createBuf bytes.Buffer
	backupCreateCmd.SetOut(&createBuf)
	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   backupFile,
		"password": "test-password",
	})
	require.NoError(t, runBackupCreate(backupCreateCmd, []string{}))

	// Restore into a SECOND clean home so we prove data movement, not
	// merely that the command exited zero.
	targetHome := t.TempDir()
	t.Setenv("HOME", targetHome)

	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)
	setBackupFlags(t, backupRestoreCmd, map[string]string{
		"password": "test-password",
		"key":      "",
	})

	require.NoError(t, runBackupRestore(backupRestoreCmd, []string{backupFile}))

	output := buf.String()
	assert.Contains(t, output, "Restoring from")
	assert.Contains(t, output, "Restore completed successfully")

	// The seeded entries must exist in the target home's stores.
	passwordStore, err := openPasswordStore(filepath.Join(backupTestDataDir(targetHome), passwordStoreFeature))
	require.NoError(t, err)
	defer func() { _ = passwordStore.Close() }()
	entries, err := passwordStore.List()
	require.NoError(t, err)
	require.NotEmpty(t, entries, "restore reported success but restored no passwords")
}

// TestBackupRestore_WrongPasswordRejected pins the security fix: a backup
// must not restore under the wrong password. The pre-fix code never
// decrypted, so it "succeeded" with any password at all.
func TestBackupRestore_WrongPasswordRejected(t *testing.T) {
	sourceHome := t.TempDir()
	t.Setenv("HOME", sourceHome)
	seedBackupStores(t, sourceHome)

	backupFile := filepath.Join(t.TempDir(), "sealed.xkb")

	var createBuf bytes.Buffer
	backupCreateCmd.SetOut(&createBuf)
	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   backupFile,
		"password": "correct-horse",
	})
	require.NoError(t, runBackupCreate(backupCreateCmd, []string{}))

	targetHome := t.TempDir()
	t.Setenv("HOME", targetHome)

	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)
	setBackupFlags(t, backupRestoreCmd, map[string]string{
		"password": "definitely-wrong",
		"key":      "",
	})

	err := runBackupRestore(backupRestoreCmd, []string{backupFile})
	require.Error(t, err, "restore must reject an incorrect password")
	assert.NotContains(t, buf.String(), "Restore completed successfully")
}

func TestBackupRestore_InvalidJSON(t *testing.T) {
	tempDir := t.TempDir()

	backupFile := filepath.Join(tempDir, "bad.xkb")
	err := os.WriteFile(backupFile, []byte("not json"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)

	setBackupPassword(t, "test")
	setBackupKey(t, "")

	err = runBackupRestore(backupRestoreCmd, []string{backupFile})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupDecryptFailed)
}

func TestBackupContents_FileNotFound(t *testing.T) {
	var buf bytes.Buffer
	backupContentsCmd.SetOut(&buf)

	setBackupPassword(t, "test")
	setBackupKey(t, "")

	err := runBackupContents(backupContentsCmd, []string{"/nonexistent/backup.xkb"})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupFileNotFound)
}

func TestBackupContents_NoKey(t *testing.T) {
	tempDir := t.TempDir()
	backupFile := filepath.Join(tempDir, "test.xkb")
	err := os.WriteFile(backupFile, []byte("{}"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupContentsCmd.SetOut(&buf)

	setBackupPassword(t, "")
	setBackupKey(t, "")

	err = runBackupContents(backupContentsCmd, []string{backupFile})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupKeyRequired)
}

// TestBackupContents_WithPassword previously hand-wrote a PLAINTEXT manifest
// with invented counts and asserted they were echoed back — the stub never
// decrypted anything. It now inspects a real sealed backup and asserts the
// counts reflect the actually-archived data.
func TestBackupContents_WithPassword(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	seedBackupStores(t, home)

	backupFile := filepath.Join(t.TempDir(), "contents-test.xkb")

	var createBuf bytes.Buffer
	backupCreateCmd.SetOut(&createBuf)
	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   backupFile,
		"password": "my-password",
	})
	require.NoError(t, runBackupCreate(backupCreateCmd, []string{}))

	var buf bytes.Buffer
	backupContentsCmd.SetOut(&buf)
	setBackupFlags(t, backupContentsCmd, map[string]string{
		"password": "my-password",
		"key":      "",
	})

	require.NoError(t, runBackupContents(backupContentsCmd, []string{backupFile}))

	output := buf.String()
	assert.Contains(t, output, "Backup Contents")
	assert.Contains(t, output, "contents-test.xkb")
	// seedBackupStores writes exactly one entry to each of the three stores.
	assert.Contains(t, output, "Trust certs:  1")
	assert.Contains(t, output, "OATH:         1")
	assert.Contains(t, output, "Passwords:    1")
}

// TestBackupContents_WrongPasswordRejected pins that inspection also requires
// the correct key — the stub echoed a plaintext manifest to anyone.
func TestBackupContents_WrongPasswordRejected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	seedBackupStores(t, home)

	backupFile := filepath.Join(t.TempDir(), "sealed-contents.xkb")

	var createBuf bytes.Buffer
	backupCreateCmd.SetOut(&createBuf)
	setBackupFlags(t, backupCreateCmd, map[string]string{
		"output":   backupFile,
		"password": "right-key",
	})
	require.NoError(t, runBackupCreate(backupCreateCmd, []string{}))

	var buf bytes.Buffer
	backupContentsCmd.SetOut(&buf)
	setBackupFlags(t, backupContentsCmd, map[string]string{
		"password": "wrong-key",
		"key":      "",
	})

	require.Error(t, runBackupContents(backupContentsCmd, []string{backupFile}),
		"contents must reject an incorrect password")
}

func TestBackupContents_InvalidJSON(t *testing.T) {
	tempDir := t.TempDir()

	backupFile := filepath.Join(tempDir, "bad.xkb")
	err := os.WriteFile(backupFile, []byte("not json"), 0600)
	require.NoError(t, err)

	var buf bytes.Buffer
	backupContentsCmd.SetOut(&buf)

	setBackupPassword(t, "test")
	setBackupKey(t, "")

	err = runBackupContents(backupContentsCmd, []string{backupFile})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupDecryptFailed)
}

// --- Command hierarchy tests ---

func TestBackupCmd_Subcommands(t *testing.T) {
	subcommands := backupCmd.Commands()

	// Collect subcommand names
	names := make(map[string]bool)
	for _, cmd := range subcommands {
		names[cmd.Name()] = true
	}

	assert.True(t, names["create"], "backup should have create subcommand")
	assert.True(t, names["restore"], "backup should have restore subcommand")
	assert.True(t, names["list"], "backup should have list subcommand")
	assert.True(t, names["contents"], "backup should have contents subcommand")
	assert.True(t, names["to-device"], "backup should have to-device subcommand")
	assert.True(t, names["from-device"], "backup should have from-device subcommand")
}

func TestBackupCmd_RegisteredOnRoot(t *testing.T) {
	found := false
	for _, cmd := range RootCmd.Commands() {
		if cmd.Name() == "backup" {
			found = true
			break
		}
	}
	assert.True(t, found, "backup command should be registered on root")
}

// TestBackupRestore_LegacyUnsaltedFileRefused pins go-xkms#1202: a version 1
// file, keyed with an unsalted SHA-256 of the password, is refused with a
// typed error and never migrated.
func TestBackupRestore_LegacyUnsaltedFileRefused(t *testing.T) {
	backupFile := filepath.Join(t.TempDir(), "legacy.xkb")
	legacy, err := json.Marshal(map[string]any{
		"magic":      backup.BackupMagic,
		"version":    1,
		"nonce":      make([]byte, 24),
		"ciphertext": []byte("sealed-under-sha256-of-password"),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(backupFile, legacy, 0o600))

	var buf bytes.Buffer
	backupRestoreCmd.SetOut(&buf)
	setBackupFlags(t, backupRestoreCmd, map[string]string{"password": "legacy", "key": ""})

	err = runBackupRestore(backupRestoreCmd, []string{backupFile})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBackupDecryptFailed)
	assert.ErrorIs(t, err, backup.ErrLegacyBackupFormat)
	assert.NotContains(t, buf.String(), "Restore completed")
}

// TestBackupCreate_PasswordStdinRoundTrip drives create and contents with
// the password on standard input and checks the file records the salted KDF.
func TestBackupCreate_PasswordStdinRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	seedBackupStores(t, home)
	setBackupPassword(t, "")

	backupFile := filepath.Join(t.TempDir(), "stdin.xkb")
	stubStdin(t, []byte("piped-password\n"), nil)

	var createBuf bytes.Buffer
	backupCreateCmd.SetOut(&createBuf)
	setBackupFlags(t, backupCreateCmd, map[string]string{"output": backupFile, "password-stdin": "true"})
	require.NoError(t, runBackupCreate(backupCreateCmd, nil))

	encrypted, err := readEncryptedBackup(backupFile)
	require.NoError(t, err)
	require.NotNil(t, encrypted.KDF, "a password backup must record its KDF")
	assert.Equal(t, backup.BackupVersion, encrypted.Version)
	assert.NotEmpty(t, encrypted.KDF.Salt)

	// The password read for create was wiped after use; pipe it again.
	stubStdin(t, []byte("piped-password\n"), nil)
	var contentsBuf bytes.Buffer
	backupContentsCmd.SetOut(&contentsBuf)
	setBackupFlags(t, backupContentsCmd, map[string]string{"password-stdin": "true", "key": ""})
	require.NoError(t, runBackupContents(backupContentsCmd, []string{backupFile}))
	assert.Contains(t, contentsBuf.String(), "Passwords:    1")
}

// --- Keys that a backup does not hold ---

const backupKeyListPassword = "key-list-password"

// useKeyLists replaces the lists of keys that a backup reads.
func useKeyLists(t *testing.T, lists ...backupKeyList) {
	t.Helper()
	previous := backupKeyLists
	backupKeyLists = lists
	t.Cleanup(func() { backupKeyLists = previous })
}

// givenKeyList is a list of one kind with the given answer.
func givenKeyList(kind string, err error, keys ...backup.KeyNotIncluded) backupKeyList {
	return backupKeyList{kind: kind, read: func(*cobra.Command, *backupSources) ([]listedKey, error) {
		listed := make([]listedKey, 0, len(keys))
		for _, key := range keys {
			listed = append(listed, listedKey{KeyNotIncluded: key})
		}
		return listed, err
	}}
}

// runBackupForOutput runs a backup command with the password of these tests.
func runBackupForOutput(t *testing.T, cmd *cobra.Command, run func(*cobra.Command, []string) error, flags map[string]string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Cleanup(func() { cmd.SetOut(nil) })
	values := map[string]string{"password": backupKeyListPassword}
	for name, value := range flags {
		values[name] = value
	}
	setBackupFlags(t, cmd, values)
	require.NoError(t, run(cmd, args), out.String())
	return out.String()
}

// createBackupForOutput backs up the seeded stores of home.
func createBackupForOutput(t *testing.T, home string) (file, output string) {
	t.Helper()
	seedBackupStores(t, home)
	file = filepath.Join(t.TempDir(), "keys.xkb")
	return file, runBackupForOutput(t, backupCreateCmd, runBackupCreate, map[string]string{"output": file})
}

// pivCertificatesOnlyLine is printed for each backup of a device with a PIV
// certificate.
var pivCertificatesOnlyLine = "  PIV: the list is incomplete: " + ErrBackupKeyListCertificatesOnly.Error()

// pivNoCertificatesLine is printed instead when no PIV store has a certificate.
var pivNoCertificatesLine = "  PIV: the list is incomplete: " + ErrBackupKeyListNoCertificates.Error()

// incompleteLines returns the lines of output that say that a list is incomplete.
func incompleteLines(output string) []string {
	return linesWith(output, "the list is incomplete: ")
}

// linesWith returns the lines of output that contain text.
func linesWith(output, text string) []string {
	var found []string
	for line := range strings.Lines(output) {
		if strings.Contains(line, text) {
			found = append(found, strings.TrimSuffix(line, "\n"))
		}
	}
	return found
}

// seedFIDO2Dir stores a credential for each of places in the store of files in dir.
func seedFIDO2Dir(t *testing.T, dir string, places ...string) {
	t.Helper()
	backend, err := xkms.NewFileStorageBackend(dir)
	require.NoError(t, err)
	seedFIDO2Credentials(t, backend, fido2FileKeyPrefix, places...)
}

// seedPIVSlot stores a certificate for the authentication slot in backend.
func seedPIVSlot(t *testing.T, backend xkms.StorageBackend) {
	t.Helper()
	daos, err := xkms.NewBackendDAOFactory(backend)
	require.NoError(t, err)
	storage, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "backup-key-list")))
}

// restoreAndContents returns what restore into a new home and contents print.
func restoreAndContents(t *testing.T, file string) map[string]string {
	t.Helper()
	isolatedBackupHome(t)
	return map[string]string{
		"restore":  runBackupForOutput(t, backupRestoreCmd, runBackupRestore, nil, file),
		"contents": runBackupForOutput(t, backupContentsCmd, runBackupContents, nil, file),
	}
}

// backupKeyListHome is a home with an empty data directory, where every
// command that a list of keys follows keeps its keys.
func backupKeyListHome(t *testing.T) string {
	t.Helper()
	withEmbeddedSSHStore(t)
	t.Setenv(barrierPasswordSource.envVar, "")
	t.Setenv("XKEY_DATA_DIR", "")
	home := isolatedBackupHome(t)
	resolvedHome = &xhome.Home{Root: filepath.Join(home, ".xkey")}
	return home
}

// seedSSHKeyRecord stores the SSH key user/alice/name. A place is written to
// its record as the backend that holds the key.
func seedSSHKeyRecord(t *testing.T, name, place string) {
	t.Helper()
	cmd, _ := sshTestCmd(t)
	client, stores, closeClient, err := openLocalSSHClient(cmd)
	require.NoError(t, err)
	defer closeClient()

	ctx := context.Background()
	_, err = client.Keys().Generate(ctx, sshsdk.GenerateRequest{Scope: "user", Owner: "alice", Name: name, Algorithm: "ed25519"})
	require.NoError(t, err)
	key, err := stores.Keys.Get(ctx, "user", "alice", name)
	require.NoError(t, err)
	defer key.Destroy()
	key.BackendID = place
	if place != "" {
		key.Material = nil
		key.BackendKeyID = "ssh-user-alice-" + name
	}
	require.NoError(t, stores.Keys.Put(ctx, key))
}

// useKeyListConfig configures the PIV storage of a test. The key backend is a
// TPM, which must not show up as the place of any key.
func useKeyListConfig(t *testing.T, storage PIVStorageType) *xkeyconfig.Config {
	t.Helper()
	previous := loadedConfig
	cfg := xkeyconfig.DefaultConfig()
	cfg.PIV.Backend = string(PIVBackendTPM2)
	cfg.PIV.Storage = string(storage)
	cfg.PIV.StoragePath = filepath.Join(t.TempDir(), "piv")
	cfg.TPM.Device = ""
	cfg.FIDO2.Storage = string(FIDO2StorageTypeFile)
	cfg.FIDO2.StoragePath = filepath.Join(t.TempDir(), "fido2")
	loadedConfig = cfg
	previousFile := cfgFile
	cfgFile = "key-lists.yaml"
	t.Cleanup(func() { loadedConfig, cfgFile = previous, previousFile })
	return cfg
}

// seedPIVCertificate stores a certificate in the authentication slot.
func seedPIVCertificate(t *testing.T) {
	t.Helper()
	storage, err := createPIVStorage(mustBuildPIVConfig(t, nil), slog.Default())
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, pivTestCert(t, "backup-key-list")))
	require.NoError(t, storage.Close())
}

// seedFIDO2Credentials stores one credential for each place in backend and
// closes it. The first credential names no user.
func seedFIDO2Credentials(t *testing.T, backend xkms.StorageBackend, prefix string, places ...string) {
	t.Helper()
	storage, closeStorage, err := openFIDO2StorageForBackup(backend, prefix, backend.Close)
	require.NoError(t, err)
	for i, place := range places {
		require.NoError(t, storage.Store(&authenticator.StoredCredential{
			CredentialID:  []byte{0xca, 0xfe, byte(i)},
			RPID:          "example.com",
			UserName:      []string{"", "alice", "bob"}[i],
			Algorithm:     keybackend.COSEAlgES256,
			HMACSecretKey: bytes.Repeat([]byte{7}, 32),
			BackendID:     xkms.BackendType(place),
		}))
	}
	require.NoError(t, closeStorage())
}

// explicitBackupStores makes the three stores of a backup in a home of their
// own and returns the flags that name them, so that no store needs a barrier.
func explicitBackupStores(t *testing.T) map[string]string {
	t.Helper()
	elsewhere := t.TempDir()
	seedBackupStores(t, elsewhere)
	dataDir := backupTestDataDir(elsewhere)
	return map[string]string{
		"output":         filepath.Join(t.TempDir(), "keys.xkb"),
		"trust-store":    filepath.Join(dataDir, trustDataSubdir),
		"oath-store":     filepath.Join(dataDir, oathStoreFilename),
		"password-store": filepath.Join(dataDir, passwordStoreFeature),
	}
}

// TestBackupCreate_NamesHardwareKeysAsNotIncluded: a key in hardware is named
// with the place that its own record names, and "unknown" stands for none.
func TestBackupCreate_NamesHardwareKeysAsNotIncluded(t *testing.T) {
	home := backupKeyListHome(t)
	seedSSHKeyRecord(t, "in-tpm", "tpm2")
	seedSSHKeyRecord(t, "no-place", "")
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	seedPIVCertificate(t)
	credentials, err := xkms.NewFileStorageBackend(cfg.FIDO2.StoragePath)
	require.NoError(t, err)
	seedFIDO2Credentials(t, credentials, fido2FileKeyPrefix, "", "tpm2", "pkcs11")

	file, created := createBackupForOutput(t, home)
	want := []string{
		"  SSH: user/alice/in-tpm  place: tpm2\n",
		"  SSH: user/alice/no-place  place: unknown\n",
		"  PIV: " + string(xkms.PIVSlotAuthentication) + " (" + xkms.PIVSlotName(xkms.PIVSlotAuthentication) + ")  place: unknown\n",
		"  FIDO2: example.com (credential cafe00)  place: unknown\n",
		"  FIDO2: example.com (alice)  place: tpm2\n",
		"  FIDO2: example.com (bob)  place: pkcs11\n",
	}
	for _, line := range want {
		assert.Contains(t, created, line)
	}
	assert.Equal(t, []string{pivCertificatesOnlyLine}, incompleteLines(created))

	for command, output := range restoreAndContents(t, file) {
		for _, line := range want {
			assert.Contains(t, output, line, command)
		}
	}
}

// TestBackupCreate_SealedBarrierLeavesTheListIncomplete: a backup of stores
// outside the barrier is made without the barrier password, and says which
// list it could not read.
func TestBackupCreate_SealedBarrierLeavesTheListIncomplete(t *testing.T) {
	home := backupKeyListHome(t)
	initTestOATHBarrier(t, home, testSSHBarrierPassword)
	flags := explicitBackupStores(t)

	created := runBackupForOutput(t, backupCreateCmd, runBackupCreate, flags)
	want := "  SSH: the list is incomplete: " + ErrBackupKeyListSealed.Error() + "\n" +
		"  PIV: the list is incomplete: " + ErrBackupKeyListSealed.Error() + "\n" +
		"  FIDO2: the list is incomplete: " + ErrBackupKeyListSealed.Error() + "\n"
	assert.Contains(t, created, "Backup created: "+flags["output"])
	assert.Contains(t, created, want)

	for command, output := range restoreAndContents(t, flags["output"]) {
		assert.Contains(t, output, want, command)
	}
}

// TestBackupCreate_DamagedStorageIsNotAnEmptyList: when it is not known
// whether there is a barrier, the list is incomplete and not empty.
// TestBackupCreate_TokenWithoutPINLeavesTheListIncomplete: a list in a token
// asks for no PIN and tries none.
func TestBackupCreate_TokenWithoutPINLeavesTheListIncomplete(t *testing.T) {
	home := backupKeyListHome(t)
	t.Setenv(pivPKCS11PINSource.envVar, "")
	cfg := useKeyListConfig(t, PIVStorageTypePKCS11)
	cfg.PIV.PKCS11Library = "/nonexistent/pkcs11.so"
	cfg.PIV.PKCS11Token = "backup"
	previous := newPKCS11PIVStorage
	newPKCS11PIVStorage = func(*PIVConfig, *slog.Logger) (xkms.PIVCertificateStorage, error) {
		t.Error("the token was opened without a PIN")
		return nil, ErrBackupKeyListNoPIN
	}
	t.Cleanup(func() { newPKCS11PIVStorage = previous })

	_, created := createBackupForOutput(t, home)
	assert.Contains(t, created, "  PIV: the list is incomplete: "+ErrBackupKeyListNoPIN.Error()+"\n")
}

// TestBackupCreate_CredentialThatDoesNotLoad: the other credentials are still
// named, and the list says that one is missing.
func TestBackupCreate_CredentialThatDoesNotLoad(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	credentials, err := xkms.NewFileStorageBackend(cfg.FIDO2.StoragePath)
	require.NoError(t, err)
	seedFIDO2Credentials(t, credentials, fido2FileKeyPrefix, "", "tpm2")

	credentials, err = xkms.NewFileStorageBackend(cfg.FIDO2.StoragePath)
	require.NoError(t, err)
	ctx := context.Background()
	records, err := credentials.List(ctx, fido2FileKeyPrefix)
	require.NoError(t, err)
	damaged := false
	for _, record := range records {
		if strings.Contains(record, "cafe00") {
			damaged = true
			require.NoError(t, credentials.Put(ctx, record, []byte("damaged")))
		}
	}
	require.True(t, damaged, records)
	require.NoError(t, credentials.Close())

	_, created := createBackupForOutput(t, home)
	assert.Contains(t, created, "  FIDO2: example.com (alice)  place: tpm2\n")
	assert.Contains(t, created, "  FIDO2: the list is incomplete: "+ErrBackupCredentialUnread.Error()+": 1 of 2\n")
}

func TestBackupCreate_DamagedStorageIsNotAnEmptyList(t *testing.T) {
	home := backupKeyListHome(t)
	seedBackupStores(t, home)
	require.NoError(t, os.WriteFile(filepath.Join(backupTestDataDir(home), storageEngineMarker), []byte("damaged"), 0o600))
	flags := map[string]string{"output": filepath.Join(t.TempDir(), "keys.xkb")}

	created := runBackupForOutput(t, backupCreateCmd, runBackupCreate, flags)
	assert.Contains(t, created, "  SSH: the list is incomplete: ")
}

// TestBackupCreate_ListsKeysInTheBarrier: the lists read a barrier that the
// given password opens. The password can come from stdin, which is read once,
// also when the OATH store is in the same barrier.
func TestBackupCreate_ListsKeysInTheBarrier(t *testing.T) {
	home := backupKeyListHome(t)
	initTestOATHBarrier(t, home, testSSHBarrierPassword)
	t.Setenv(barrierPasswordSource.envVar, testSSHBarrierPassword)
	seedSSHKeyRecord(t, "in-tpm", "tpm2")
	barrier, err := openFIDO2Barrier(&FIDO2Config{BarrierPassword: testSSHBarrierPassword})
	require.NoError(t, err)
	seedFIDO2Credentials(t, barrier, fido2BarrierKeyPrefix, "", "tpm2")
	t.Setenv(barrierPasswordSource.envVar, "")

	for name, oathInBarrier := range map[string]bool{"OATH store in the barrier": true, "OATH store elsewhere": false} {
		t.Run(name, func(t *testing.T) {
			flags := explicitBackupStores(t)
			if oathInBarrier {
				delete(flags, "oath-store")
			}
			flags["barrier-password-stdin"] = "true"
			reads := 0
			previous := stdinReader
			stdinReader = func() ([]byte, error) {
				reads++
				return []byte(testSSHBarrierPassword + "\n"), nil
			}
			t.Cleanup(func() { stdinReader = previous })

			created := runBackupForOutput(t, backupCreateCmd, runBackupCreate, flags)
			assert.Contains(t, created, "  SSH: user/alice/in-tpm  place: tpm2\n")
			assert.Contains(t, created, "  FIDO2: example.com (alice)  place: tpm2\n")
			assert.Equal(t, []string{pivNoCertificatesLine}, incompleteLines(created))
			assert.Equal(t, 1, reads)
		})
	}
}

// TestBackupCreate_MakesNoKeyStore: reading a list creates no store.
func TestBackupCreate_MakesNoKeyStore(t *testing.T) {
	home := backupKeyListHome(t)
	_, created := createBackupForOutput(t, home)
	assert.Contains(t, created, "Keys not in this backup: none found when it was made")
	for _, feature := range []string{sshStoreFeature, pivStorageFeature, "fido2"} {
		assert.NoDirExists(t, filepath.Join(backupTestDataDir(home), feature))
	}
}

func TestBackupCreate_ListsFIDO2CredentialsOfTheGUIOnly(t *testing.T) {
	t.Run("below the data directory", func(t *testing.T) {
		home := backupKeyListHome(t)
		cfg := useKeyListConfig(t, PIVStorageTypeFile)
		cfg.FIDO2.Storage = string(FIDO2StorageTypeMemory)
		seedFIDO2Dir(t, filepath.Join(backupTestDataDir(home), "fido2"), "tpm2")

		_, created := createBackupForOutput(t, home)
		assert.Equal(t, []string{"  FIDO2: example.com (credential cafe00)  place: tpm2"}, linesWith(created, "  FIDO2: "))
	})

	t.Run("in the barrier", func(t *testing.T) {
		home := backupKeyListHome(t)
		cfg := useKeyListConfig(t, PIVStorageTypeFile)
		initTestOATHBarrier(t, home, testSSHBarrierPassword)
		t.Setenv(barrierPasswordSource.envVar, testSSHBarrierPassword)
		barrier, err := openFIDO2Barrier(&FIDO2Config{BarrierPassword: testSSHBarrierPassword})
		require.NoError(t, err)
		seedFIDO2Credentials(t, barrier, fido2BarrierKeyPrefix, "tpm2")

		created := runBackupForOutput(t, backupCreateCmd, runBackupCreate, explicitBackupStores(t))
		assert.Equal(t, []string{"  FIDO2: example.com (credential cafe00)  place: tpm2"}, linesWith(created, "  FIDO2: "))
		assert.NoDirExists(t, cfg.FIDO2.StoragePath)
	})
}

func TestBackupCreate_ListsFIDO2CredentialsOfBothStores(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	seedFIDO2Dir(t, filepath.Join(backupTestDataDir(home), "fido2"), "tpm2", "tpm2")
	seedFIDO2Dir(t, cfg.FIDO2.StoragePath, "pkcs11", "tpm2")

	_, created := createBackupForOutput(t, home)
	assert.ElementsMatch(t, []string{
		"  FIDO2: example.com (credential cafe00)  place: tpm2",
		"  FIDO2: example.com (credential cafe00)  place: pkcs11",
		"  FIDO2: example.com (alice)  place: tpm2",
	}, linesWith(created, "  FIDO2: "))
}

func TestBackupCreate_ReadsAFIDO2StoreNamedTwiceOnce(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	dir := filepath.Join(backupTestDataDir(home), "fido2")
	seedFIDO2Dir(t, dir, "tpm2", "pkcs11")

	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(dir, link))
	for name, path := range map[string]string{"same path": dir, "default path": "", "symlink": link} {
		t.Run(name, func(t *testing.T) {
			cfg.FIDO2.StoragePath = path
			sources := &backupSources{}
			defer sources.Close()
			keys, err := readFIDO2KeysForBackup(backupCreateCmd, sources)
			require.NoError(t, err)
			assert.Len(t, keys, 2)
		})
	}
}

func TestBackupCreate_UnreadableFIDO2StoreHidesNoOtherKey(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	guiDir := filepath.Join(backupTestDataDir(home), "fido2")
	require.NoError(t, os.MkdirAll(guiDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(guiDir, "damaged"), []byte("damaged"), 0o600))
	seedFIDO2Dir(t, cfg.FIDO2.StoragePath, "pkcs11")

	_, created := createBackupForOutput(t, home)
	lines := linesWith(created, "  FIDO2: ")
	require.Len(t, lines, 2)
	assert.Equal(t, "  FIDO2: example.com (credential cafe00)  place: pkcs11", lines[0])
	assert.Equal(t, lines[1:], incompleteLines(created))
}

func TestBackupCreate_ListsAStoreOfTheConfiguredEngine(t *testing.T) {
	home := backupKeyListHome(t)
	useKeyListConfig(t, PIVStorageTypeFile)
	backend, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{
		Kind: pebbleStorageEngine, Path: filepath.Join(backupTestDataDir(home), "fido2"),
	})
	require.NoError(t, err)
	seedFIDO2Credentials(t, backend, fido2FileKeyPrefix, "tpm2")

	_, created := createBackupForOutput(t, home)
	assert.Equal(t, []string{"  FIDO2: example.com (credential cafe00)  place: tpm2"}, linesWith(created, "  FIDO2: "))
}

func TestBackupCreate_EmptyDirectoryBecomesNoKeyStore(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	dirs := []string{cfg.PIV.StoragePath, cfg.FIDO2.StoragePath}
	for _, feature := range []string{pivStorageFeature, "fido2"} {
		dirs = append(dirs, filepath.Join(backupTestDataDir(home), feature))
	}
	for _, dir := range dirs {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}

	_, created := createBackupForOutput(t, home)
	assert.Contains(t, created, "Keys not in this backup: none found when it was made")
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, dir)
	}
}

func TestBackupCreate_PIVKeyWithoutACertificateLeavesTheListIncomplete(t *testing.T) {
	home := backupKeyListHome(t)
	useKeyListConfig(t, PIVStorageTypeFile)
	// The GUI makes its store before the first key, and a key that waits for
	// its certificate leaves no record there.
	backend, err := xkms.NewFileStorageBackend(filepath.Join(backupTestDataDir(home), pivStorageFeature))
	require.NoError(t, err)
	require.NoError(t, backend.Close())

	file, created := createBackupForOutput(t, home)
	assert.Equal(t, []string{pivNoCertificatesLine}, linesWith(created, "  PIV: "))
	for command, output := range restoreAndContents(t, file) {
		assert.Equal(t, []string{pivNoCertificatesLine}, linesWith(output, "  PIV: "), command)
	}
}

func TestBackupCreate_ListsPIVKeysOfEachStore(t *testing.T) {
	slot := "  PIV: " + string(xkms.PIVSlotAuthentication) + " (" + xkms.PIVSlotName(xkms.PIVSlotAuthentication) + ")  place: "
	// seedGUI stores a certificate of the software backend and one of the TPM.
	seedGUI := func(t *testing.T, backend xkms.StorageBackend) {
		t.Helper()
		seedPIVSlot(t, backend)
		namespace, err := xkms.NewStoragePrefixBackend(backend, pivNamespacePrefix+"tpm2/")
		require.NoError(t, err)
		seedPIVSlot(t, namespace)
	}

	t.Run("below the data directory", func(t *testing.T) {
		home := backupKeyListHome(t)
		useKeyListConfig(t, PIVStorageTypeFile)
		seedPIVCertificate(t)
		backend, err := xkms.NewFileStorageBackend(filepath.Join(backupTestDataDir(home), pivStorageFeature))
		require.NoError(t, err)
		seedGUI(t, backend)
		require.NoError(t, backend.Close())

		_, created := createBackupForOutput(t, home)
		lines := linesWith(created, "  PIV: ")
		require.Len(t, lines, 4)
		// The certificate of "xkey piv" is for another key than that of the GUI.
		for _, line := range []string{lines[0], lines[2]} {
			assert.Regexp(t, `^  PIV: 9a \(PIV Authentication\) public key SHA256:[A-Za-z0-9+/]{43}  place: unknown$`, line)
		}
		assert.NotEqual(t, lines[0], lines[2])
		assert.Equal(t, []string{slot + "tpm2", pivCertificatesOnlyLine}, []string{lines[1], lines[3]})
	})

	t.Run("in the barrier, beside a token without a PIN", func(t *testing.T) {
		home := backupKeyListHome(t)
		t.Setenv(pivPKCS11PINSource.envVar, "")
		useKeyListConfig(t, PIVStorageTypePKCS11)
		initTestOATHBarrier(t, home, testSSHBarrierPassword)
		t.Setenv(barrierPasswordSource.envVar, testSSHBarrierPassword)
		openBarrierForTest := func() xkms.StorageBackend {
			barrier, err := openFIDO2Barrier(&FIDO2Config{BarrierPassword: testSSHBarrierPassword})
			require.NoError(t, err)
			return barrier
		}
		records := func(barrier xkms.StorageBackend) []string {
			names, err := barrier.List(context.Background(), "")
			require.NoError(t, err)
			return names
		}
		barrier := openBarrierForTest()
		seedGUI(t, barrier)
		before := records(barrier)
		require.NoError(t, barrier.Close())

		created := runBackupForOutput(t, backupCreateCmd, runBackupCreate, explicitBackupStores(t))
		assert.Equal(t, []string{
			slot + "unknown", slot + "tpm2",
			"  PIV: the list is incomplete: " + ErrBackupKeyListNoPIN.Error() + "; " + ErrBackupKeyListCertificatesOnly.Error(),
		}, linesWith(created, "  PIV: "))

		barrier = openBarrierForTest()
		assert.ElementsMatch(t, before, records(barrier), "reading the lists adds no record")
		require.NoError(t, barrier.Close())
	})
}

func TestBackupCreate_ListsSSHKeysOfThisDeviceAndOfTheServer(t *testing.T) {
	home := backupKeyListHome(t)
	seedSSHKeyRecord(t, "in-tpm", "tpm2")
	useKeyListConfig(t, PIVStorageTypeFile)
	target := newLoginTarget(t, `{"items":[{"scope":"user","owner":"alice","name":"served","backend":"pkcs11"}]}`)
	t.Setenv(envXKMSdTLSCA, target.caFile)
	xkmsdURL = target.srv.URL

	_, created := createBackupForOutput(t, home)
	assert.Equal(t, []string{
		"  SSH: user/alice/in-tpm  place: tpm2",
		"  SSH: user/alice/served  place: pkcs11",
	}, linesWith(created, "  SSH: "))
}

func TestBackupCreate_ServerThatDoesNotAnswerHidesNoKeyOfThisDevice(t *testing.T) {
	home := backupKeyListHome(t)
	seedSSHKeyRecord(t, "in-tpm", "tpm2")
	useKeyListConfig(t, PIVStorageTypeFile)
	target := newLoginTarget(t, `{"items":[]}`)
	t.Setenv(envXKMSdTLSCA, target.caFile)
	xkmsdURL = target.srv.URL
	target.srv.Close()

	_, created := createBackupForOutput(t, home)
	lines := linesWith(created, "  SSH: ")
	require.Len(t, lines, 2)
	assert.Equal(t, "  SSH: user/alice/in-tpm  place: tpm2", lines[0])
	assert.Equal(t, lines[1:], incompleteLines(created))
}

func TestKeysNotIncluded_SameKeyIsNamedOnce(t *testing.T) {
	inTPM := backup.KeyNotIncluded{Kind: backup.KeyKindPIV, Name: "9a", Place: "tpm2"}
	inToken := backup.KeyNotIncluded{Kind: backup.KeyKindPIV, Name: "9a", Place: "pkcs11"}
	lists := []backupKeyList{givenKeyList(backup.KeyKindPIV,
		errors.Join(ErrBackupKeyListSealed, ErrBackupKeyListNoPIN), inTPM, inToken, inTPM)}

	found := keysNotIncluded(backupCreateCmd, &backupSources{}, lists)
	assert.Equal(t, []backup.KeyNotIncluded{inTPM, inToken}, found.Keys)
	assert.Equal(t, []backup.IncompleteKeyList{{
		Kind: backup.KeyKindPIV, Reason: ErrBackupKeyListSealed.Error() + "; " + ErrBackupKeyListNoPIN.Error(),
	}}, found.Incomplete)
}

// storePIVCertificate puts certificate in the authentication slot of the store
// in dir.
func storePIVCertificate(t *testing.T, dir string, certificate *x509.Certificate) {
	t.Helper()
	backend, err := xkms.NewFileStorageBackend(dir)
	require.NoError(t, err)
	daos, err := xkms.NewBackendDAOFactory(backend)
	require.NoError(t, err)
	storage, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	require.NoError(t, storage.Store(xkms.PIVSlotAuthentication, certificate))
	require.NoError(t, backend.Close())
}

func TestBackupCreate_ListsTwoPIVKeysOfOneSlot(t *testing.T) {
	const slot = "  PIV: 9a (PIV Authentication)"
	publicKey := func(certificate *x509.Certificate) string {
		digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
		return " public key SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
	}
	first, second := pivTestCert(t, "one-name"), pivTestCert(t, "one-name")
	for name, test := range map[string]struct {
		inGUI, inCLI *x509.Certificate
		want         []string
	}{
		"two keys": {inGUI: first, inCLI: second, want: []string{
			slot + publicKey(first) + "  place: unknown", slot + publicKey(second) + "  place: unknown",
		}},
		"one key in both stores": {inGUI: first, inCLI: first, want: []string{slot + "  place: unknown"}},
	} {
		t.Run(name, func(t *testing.T) {
			home := backupKeyListHome(t)
			cfg := useKeyListConfig(t, PIVStorageTypeFile)
			storePIVCertificate(t, filepath.Join(backupTestDataDir(home), pivStorageFeature), test.inGUI)
			storePIVCertificate(t, cfg.PIV.StoragePath, test.inCLI)

			file, created := createBackupForOutput(t, home)
			want := append(test.want, pivCertificatesOnlyLine)
			assert.Equal(t, want, linesWith(created, "  PIV: "))
			for command, output := range restoreAndContents(t, file) {
				assert.Equal(t, want, linesWith(output, "  PIV: "), command)
			}
		})
	}
}

func TestBackupCreate_ListsTwoFIDO2CredentialsOfOneUser(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	backend, err := xkms.NewFileStorageBackend(cfg.FIDO2.StoragePath)
	require.NoError(t, err)
	storage, closeStorage, err := openFIDO2StorageForBackup(backend, fido2FileKeyPrefix, backend.Close)
	require.NoError(t, err)
	for _, id := range []string{"first-id", "secondid"} {
		require.NoError(t, storage.Store(&authenticator.StoredCredential{
			CredentialID:  []byte(id),
			RPID:          "example.com",
			UserName:      "alice",
			Algorithm:     keybackend.COSEAlgES256,
			HMACSecretKey: bytes.Repeat([]byte{7}, 32),
			BackendID:     "tpm2",
		}))
	}
	require.NoError(t, closeStorage())

	_, created := createBackupForOutput(t, home)
	assert.ElementsMatch(t, []string{
		"  FIDO2: example.com (alice) credential 66697273742d6964  place: tpm2",
		"  FIDO2: example.com (alice) credential 7365636f6e646964  place: tpm2",
	}, linesWith(created, "  FIDO2: "))
}

// TestBackupCreate_ListsSSHKeysOfBothDataDirs: the GUI keeps its keys below
// XKEY_DATA_DIR, and "xkey ssh" below the home directory.
func TestBackupCreate_ListsSSHKeysOfBothDataDirs(t *testing.T) {
	// seedGUI stores the SSH key user/alice/name as the GUI does.
	seedGUI := func(t *testing.T, guiHome, name string) {
		t.Helper()
		previous := resolvedHome
		resolvedHome = &xhome.Home{Root: filepath.Join(guiHome, ".xkey")}
		defer func() { resolvedHome = previous }()
		seedSSHKeyRecord(t, name, "tpm2")
	}
	sshLines := func(t *testing.T, dataDir string) []string {
		t.Helper()
		flags := explicitBackupStores(t)
		t.Setenv("XKEY_DATA_DIR", dataDir)
		return linesWith(runBackupForOutput(t, backupCreateCmd, runBackupCreate, flags), "  SSH: ")
	}
	twoKeys := func(t *testing.T, lines []string) {
		t.Helper()
		require.Len(t, lines, 2)
		for _, line := range lines {
			assert.Regexp(t, `^  SSH: user/alice/laptop SHA256:[A-Za-z0-9+/]{43}  place: tpm2$`, line)
		}
		assert.NotEqual(t, lines[0], lines[1])
	}

	t.Run("one name in two stores", func(t *testing.T) {
		backupKeyListHome(t)
		useKeyListConfig(t, PIVStorageTypeFile)
		seedSSHKeyRecord(t, "laptop", "tpm2")
		guiHome := t.TempDir()
		seedGUI(t, guiHome, "laptop")
		twoKeys(t, sshLines(t, backupTestDataDir(guiHome)))
	})

	t.Run("one name in a store and in a barrier", func(t *testing.T) {
		backupKeyListHome(t)
		useKeyListConfig(t, PIVStorageTypeFile)
		seedSSHKeyRecord(t, "laptop", "tpm2")
		guiHome := t.TempDir()
		initTestOATHBarrier(t, guiHome, testSSHBarrierPassword)
		t.Setenv(barrierPasswordSource.envVar, testSSHBarrierPassword)
		seedGUI(t, guiHome, "laptop")
		twoKeys(t, sshLines(t, backupTestDataDir(guiHome)))
	})

	t.Run("one store with two paths", func(t *testing.T) {
		home := backupKeyListHome(t)
		useKeyListConfig(t, PIVStorageTypeFile)
		seedSSHKeyRecord(t, "laptop", "tpm2")
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(backupTestDataDir(home), link))
		assert.Equal(t, []string{"  SSH: user/alice/laptop  place: tpm2"}, sshLines(t, link))
	})
}

// TestBackupCreate_StoreInUseHidesNoOtherKey: a store that the desktop app holds
// open is named with the reason, and the other stores are listed.
func TestBackupCreate_StoreInUseHidesNoOtherKey(t *testing.T) {
	home := backupKeyListHome(t)
	cfg := useKeyListConfig(t, PIVStorageTypeFile)
	seedPIVCertificate(t)
	seedFIDO2Dir(t, cfg.FIDO2.StoragePath, "pkcs11")
	inUse := make(map[string]string)
	for kind, feature := range map[string]string{"PIV": pivStorageFeature, "FIDO2": "fido2", "SSH": sshStoreFeature} {
		dir := filepath.Join(backupTestDataDir(home), feature)
		held, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: pebbleStorageEngine, Path: dir})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, held.Close()) })
		inUse[kind] = "  " + kind + ": the list is incomplete: " + ErrBackupKeyStoreInUse.Error() + ": " + dir
	}

	_, created := createBackupForOutput(t, home)
	assert.Equal(t, []string{
		"  PIV: 9a (PIV Authentication)  place: unknown",
		inUse["PIV"] + "; " + ErrBackupKeyListCertificatesOnly.Error(),
	}, linesWith(created, "  PIV: "))
	assert.Equal(t, []string{
		"  FIDO2: example.com (credential cafe00)  place: pkcs11", inUse["FIDO2"],
	}, linesWith(created, "  FIDO2: "))
	assert.Equal(t, []string{inUse["SSH"]}, linesWith(created, "  SSH: "))
}

func TestStoreInUse(t *testing.T) {
	// The lock of another process gives the error of the system.
	assert.True(t, storeInUse(fmt.Errorf("storage open: %w", syscall.EAGAIN)))
	assert.False(t, storeInUse(syscall.EACCES))
	assert.False(t, storeInUse(nil))
}

func TestNamedKeys_KeysWithoutAnIdentity(t *testing.T) {
	label := backup.KeyNotIncluded{Kind: backup.KeyKindPIV, Name: "9a"}
	unread := func(store string) listedKey { return inStore([]listedKey{{KeyNotIncluded: label}}, store)[0] }

	assert.Equal(t, []backup.KeyNotIncluded{label}, namedKeys([]listedKey{unread("/a"), unread("/a")}))
	assert.Equal(t, []backup.KeyNotIncluded{
		{Kind: backup.KeyKindPIV, Name: "9a in /a"}, {Kind: backup.KeyKindPIV, Name: "9a in /b"},
	}, namedKeys([]listedKey{unread("/a"), unread("/b")}))
	assert.Equal(t, []backup.KeyNotIncluded{}, namedKeys(nil))
}

func TestBackupRestore_RepeatsTheList(t *testing.T) {
	const want = "Keys not in this backup:\n" +
		"  SSH: user/alice/chip  place: tpm2\n" +
		"  PIV: 9a (PIV Authentication)  place: unknown\n" +
		"  FIDO2: example.com, alice  place: pkcs11\n"
	useKeyLists(t,
		givenKeyList(backup.KeyKindSSH, nil, backup.KeyNotIncluded{Kind: backup.KeyKindSSH, Name: "user/alice/chip", Place: "tpm2"}),
		givenKeyList(backup.KeyKindPIV, nil, backup.KeyNotIncluded{Kind: backup.KeyKindPIV, Name: "9a (PIV Authentication)"}),
		givenKeyList(backup.KeyKindFIDO2, nil, backup.KeyNotIncluded{Kind: backup.KeyKindFIDO2, Name: "example.com, alice", Place: "pkcs11"}),
	)
	file, created := createBackupForOutput(t, isolatedBackupHome(t))
	assert.Contains(t, created, want)

	// The machine of the restore has other keys, or none.
	useKeyLists(t)
	for command, output := range restoreAndContents(t, file) {
		assert.Contains(t, output, want, command)
	}
}

func TestBackupCreate_KeyListThatCannotBeRead(t *testing.T) {
	const want = "Keys not in this backup:\n" +
		"  SSH: user/alice/first  place: software\n" +
		"  SSH: the list is incomplete: the barrier is sealed\n"
	useKeyLists(t,
		givenKeyList(backup.KeyKindSSH, errors.New("the barrier is sealed"),
			backup.KeyNotIncluded{Kind: backup.KeyKindSSH, Name: "user/alice/first", Place: "software"}),
		givenKeyList(backup.KeyKindPIV, nil),
	)
	file, created := createBackupForOutput(t, isolatedBackupHome(t))
	assert.Contains(t, created, "Backup created: "+file)
	assert.Contains(t, created, want)
	assert.NotContains(t, created, "PIV: the list is incomplete")

	for command, output := range restoreAndContents(t, file) {
		assert.Contains(t, output, want, command)
	}
}

func TestBackupRestore_ListNotRecordedIsNotAnEmptyList(t *testing.T) {
	const notRecorded = "Keys not in this backup: not recorded"
	const none = "Keys not in this backup: none found"

	t.Run("a backup without the field", func(t *testing.T) {
		home := isolatedBackupHome(t)
		seedBackupStores(t, home)
		setBackupPassword(t, backupKeyListPassword)
		key, err := resolveSealingKey(backupCreateCmd, ErrBackupCreateFailed)
		require.NoError(t, err)
		defer key.Wipe()
		sources, err := resolveBackupSources(backupCreateCmd, backupStorePaths{}, true)
		require.NoError(t, err)
		defer sources.Close()
		svc, err := backup.NewService(&backup.Config{DeviceName: "older"}, sources.readerOptions()...)
		require.NoError(t, err)
		sealed, err := svc.CreateBackup(key)
		require.NoError(t, err)
		file := filepath.Join(t.TempDir(), "older.xkb")
		require.NoError(t, writeEncryptedBackup(file, sealed))

		for command, output := range restoreAndContents(t, file) {
			assert.Contains(t, output, notRecorded, command)
			assert.NotContains(t, output, none, command)
		}
	})

	t.Run("a backup with an empty list", func(t *testing.T) {
		useKeyLists(t, givenKeyList(backup.KeyKindSSH, nil))
		file, created := createBackupForOutput(t, isolatedBackupHome(t))
		assert.Contains(t, created, none)
		for command, output := range restoreAndContents(t, file) {
			assert.Contains(t, output, none, command)
			assert.NotContains(t, output, notRecorded, command)
		}
	})
}

func TestWriteKeysNotIncluded_NamesStayOnOneLine(t *testing.T) {
	var out bytes.Buffer
	writeKeysNotIncluded(&out, &backup.KeysNotIncluded{Keys: []backup.KeyNotIncluded{
		{Kind: backup.KeyKindFIDO2, Name: "example.com, a\x1b[2J\nb", Place: "tpm2"},
	}})
	assert.Equal(t, "Keys not in this backup:\n  FIDO2: example.com, a [2J b  place: tpm2\n", out.String())
}
