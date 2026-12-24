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
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

// testSOPIN is the Security Officer PIN the policy fixtures seal under.
const testSOPIN = "so-pin-12345678"

// sealServePolicy seals cfg's policy under soPIN into a fresh config
// directory and returns the directory. An empty soPIN leaves the directory
// unsealed.
func sealServePolicy(t *testing.T, cfg *config.Config, soPIN string) string {
	t.Helper()

	configDir := t.TempDir()
	if soPIN != "" {
		require.NoError(t, config.WritePolicyHMAC(&cfg.Policy, soPIN, config.PolicyHMACPath(configDir)))
	}
	return configDir
}

// relaxedExtensionConfig is a policy an SO might legitimately seal: CTAP2
// authentication for autofill switched off, which only a verified section
// may grant.
func relaxedExtensionConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Policy.ExtensionRequireAuthentication = false
	cfg.Policy.ExtensionForceAudit = false
	return cfg
}

func TestServeEnterprisePolicy_UnsealedHasNoEnterprisePlane(t *testing.T) {
	cfg := relaxedExtensionConfig()
	configDir := sealServePolicy(t, cfg, "")

	pol, err := serveEnterprisePolicy(newTestServeCmd(), cfg, configDir, discardLogger())
	require.NoError(t, err)
	require.Nil(t, pol, "personal mode applies no enterprise overrides")
}

// TestServeEnterprisePolicy_SealedWithoutPINAppliesTheDefaults is the
// fail-closed leg for a daemon with no SO at the keyboard: the sealed file is
// not read, and the secure defaults apply in its place.
func TestServeEnterprisePolicy_SealedWithoutPINAppliesTheDefaults(t *testing.T) {
	cfg := relaxedExtensionConfig()
	configDir := sealServePolicy(t, cfg, testSOPIN)

	pol, err := serveEnterprisePolicy(newTestServeCmd(), cfg, configDir, discardLogger())
	require.NoError(t, err)
	require.NotNil(t, pol)
	require.Equal(t, config.DefaultPolicy(), pol)
	require.True(t, pol.ExtensionRequireAuthentication, "the relaxed file value must not be consumed")
	require.True(t, pol.ExtensionForceAudit)
}

// TestServeEnterprisePolicy_SealedAndVerifiedIsHonouredPermissively is the
// working path in the direction the old code could not be trusted with.
func TestServeEnterprisePolicy_SealedAndVerifiedIsHonouredPermissively(t *testing.T) {
	cfg := relaxedExtensionConfig()
	configDir := sealServePolicy(t, cfg, testSOPIN)
	cmd := newTestServeCmd()
	require.NoError(t, setFlagForTest(t, cmd.Flags(), soPINFlagStdin, "true"))
	stubStdin(t, []byte(testSOPIN+"\n"), nil)

	pol, err := serveEnterprisePolicy(cmd, cfg, configDir, discardLogger())
	require.NoError(t, err)
	require.NotNil(t, pol)
	require.False(t, pol.ExtensionRequireAuthentication, "a verified relaxed value is honoured")
	require.False(t, pol.ExtensionForceAudit)
}

// TestServeEnterprisePolicy_SealedTamperedPermissivelyRefusesToStart is the
// refusal path: the SO sealed the defaults, a local user relaxed the file,
// and the server must not start under it.
func TestServeEnterprisePolicy_SealedTamperedPermissivelyRefusesToStart(t *testing.T) {
	sealed := config.DefaultConfig()
	configDir := sealServePolicy(t, sealed, testSOPIN)
	cmd := newTestServeCmd()
	t.Setenv(soPINEnvVar, testSOPIN)

	tampered := relaxedExtensionConfig()
	pol, err := serveEnterprisePolicy(cmd, tampered, configDir, discardLogger())

	require.Error(t, err)
	require.Nil(t, pol)
	require.ErrorIs(t, err, ErrServePolicyRefused)
	require.ErrorIs(t, err, config.ErrPolicyUnverifiable)
	require.ErrorIs(t, err, config.ErrPolicyHMACMismatch)
}

func TestServeEnterprisePolicy_SealedWithWrongPINRefusesToStart(t *testing.T) {
	cfg := relaxedExtensionConfig()
	configDir := sealServePolicy(t, cfg, testSOPIN)
	cmd := newTestServeCmd()
	t.Setenv(soPINEnvVar, "not-the-so-pin")

	pol, err := serveEnterprisePolicy(cmd, cfg, configDir, discardLogger())
	require.Error(t, err)
	require.Nil(t, pol)
	require.ErrorIs(t, err, ErrServePolicyRefused)
}

// TestServeEnterprisePolicy_SealRemovedBeforeVerificationRefusesToStart
// removes the seal while the SO PIN is read, which is between the two looks
// for it: the raw section must not be taken for a personal-mode one.
func TestServeEnterprisePolicy_SealRemovedBeforeVerificationRefusesToStart(t *testing.T) {
	cfg := relaxedExtensionConfig()
	cfg.Policy.UserCanConfigureExtension = true
	configDir := sealServePolicy(t, cfg, testSOPIN)
	cmd := newTestServeCmd()
	require.NoError(t, setFlagForTest(t, cmd.Flags(), soPINFlagStdin, "true"))
	stubStdin(t, nil, nil) // restores the reader replaced below
	stdinReader = func() ([]byte, error) {
		if err := os.Remove(config.PolicyHMACPath(configDir)); err != nil {
			return nil, err
		}
		return []byte(testSOPIN + "\n"), nil
	}

	pol, err := serveEnterprisePolicy(cmd, cfg, configDir, discardLogger())
	require.False(t, config.IsEnterpriseMode(configDir), "the seal must be gone by the second look")
	require.ErrorIs(t, err, ErrServePolicyRefused)
	require.ErrorIs(t, err, config.ErrPolicyUnverifiable)
	require.Nil(t, pol)
}

// TestServeEnterprisePolicy_SealLookupErrorRefusesToStart makes the seal path
// a symbolic link to itself, so that looking it up fails for every user, root
// included. Only a seal that is confirmed missing means personal mode.
func TestServeEnterprisePolicy_SealLookupErrorRefusesToStart(t *testing.T) {
	for name, soPIN := range map[string]string{"without PIN": "", "with PIN": testSOPIN} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(soPINEnvVar, soPIN)
			configDir := t.TempDir()
			sealPath := config.PolicyHMACPath(configDir)
			require.NoError(t, os.Symlink(sealPath, sealPath))

			pol, err := serveEnterprisePolicy(newTestServeCmd(), relaxedExtensionConfig(), configDir, discardLogger())
			require.ErrorIs(t, err, ErrServePolicyRefused)
			require.ErrorIs(t, err, syscall.ELOOP)
			require.Nil(t, pol)
		})
	}
}

// TestServeEnterprisePolicy_DanglingSealLinkRefusesToStart makes the seal path
// a symbolic link to a missing file: the entry is there, so the seal is not
// confirmed missing.
func TestServeEnterprisePolicy_DanglingSealLinkRefusesToStart(t *testing.T) {
	for name, soPIN := range map[string]string{"without PIN": "", "with PIN": testSOPIN} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(soPINEnvVar, soPIN)
			configDir := t.TempDir()
			require.NoError(t, os.Symlink("absent", config.PolicyHMACPath(configDir)))

			pol, err := serveEnterprisePolicy(newTestServeCmd(), relaxedExtensionConfig(), configDir, discardLogger())
			require.ErrorIs(t, err, ErrServePolicyRefused)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Nil(t, pol)
		})
	}
}

// TestServeEnterprisePolicy_ConfigDirBelowDanglingLinkRefusesToStart puts the
// config directory below a link whose target is missing.
func TestServeEnterprisePolicy_ConfigDirBelowDanglingLinkRefusesToStart(t *testing.T) {
	t.Setenv(soPINEnvVar, "")
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink("absent", link))

	pol, err := serveEnterprisePolicy(newTestServeCmd(), relaxedExtensionConfig(), filepath.Join(link, "xkey"), discardLogger())
	require.ErrorIs(t, err, ErrServePolicyRefused)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Nil(t, pol)
}

func TestServeEnterprisePolicy_EmptyStdinIsReported(t *testing.T) {
	cfg := relaxedExtensionConfig()
	configDir := sealServePolicy(t, cfg, testSOPIN)
	cmd := newTestServeCmd()
	require.NoError(t, setFlagForTest(t, cmd.Flags(), soPINFlagStdin, "true"))
	stubStdin(t, []byte(""), nil)

	pol, err := serveEnterprisePolicy(cmd, cfg, configDir, discardLogger())
	require.Error(t, err)
	require.Nil(t, pol)
	require.ErrorIs(t, err, ErrSOPINInputStdinEmpty)
}
