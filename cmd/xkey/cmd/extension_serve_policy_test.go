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
	"github.com/automate-the-things/go-xkey/pkg/gui"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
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

// linkConfigDir isolates the settings and makes the config directory, or the
// directory above it, a link without a target. It returns the config directory.
func linkConfigDir(t *testing.T, above bool) string {
	t.Helper()
	isolateGUISettings(t)
	configDir := config.ConfigDir()
	link := configDir
	if above {
		link = filepath.Dir(configDir)
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o700))
	require.NoError(t, os.Symlink("absent", link))
	return configDir
}

// TestExtensionServe_UnreachableConfigDirReportsThePolicy runs the command
// with a config directory that is, or lies below, a link without a target.
// The settings are unknown then, which is not local app access being off.
func TestExtensionServe_UnreachableConfigDirReportsThePolicy(t *testing.T) {
	for name, above := range map[string]bool{"is a dangling link": false, "below a dangling link": true} {
		t.Run(name, func(t *testing.T) {
			linkConfigDir(t, above)

			err := executeServe(t)
			require.ErrorIs(t, err, ErrServePolicyRefused)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.ErrorIs(t, err, gui.ErrConfigLoad)
			require.NotErrorIs(t, err, ErrServeLocalAppAccessDisabled)
		})
	}
}

// TestExtensionServe_ReadableSettingThatIsOffIsReported runs the command with
// a setting that can be read and is off, next to a seal that is missing and
// one that cannot be looked up.
func TestExtensionServe_ReadableSettingThatIsOffIsReported(t *testing.T) {
	for name, brokenSeal := range map[string]bool{"no seal": false, "dangling seal link": true} {
		t.Run(name, func(t *testing.T) {
			writeGUISettings(t, []byte(`{"local_app_access_enabled": false}`))
			if brokenSeal {
				require.NoError(t, os.Symlink("absent", config.PolicyHMACPath(config.ConfigDir())))
			}

			err := executeServe(t)
			require.ErrorIs(t, err, ErrServeLocalAppAccessDisabled)
			require.NotErrorIs(t, err, ErrServePolicyRefused)
		})
	}
}

// TestRequireLocalAppAccess_UnreachableAtTheRead makes the config directory
// reachable right after the settings were read. They stay unknown: the setting
// was not read as off.
func TestRequireLocalAppAccess_UnreachableAtTheRead(t *testing.T) {
	configDir := linkConfigDir(t, false)

	err := requireLocalAppAccess(func() (*gui.GUIConfig, error) {
		settings, err := gui.LoadReachableGUIConfig()
		require.NoError(t, os.Mkdir(filepath.Join(filepath.Dir(configDir), "absent"), 0o700))
		return settings, err
	})
	require.ErrorIs(t, err, ErrAppAccessLoadFailed)
	require.ErrorIs(t, err, gui.ErrConfigLoad)
	require.NotErrorIs(t, err, ErrServeLocalAppAccessDisabled)
	require.NotErrorIs(t, err, ErrServePolicyRefused)
}

// TestExtensionServe_DanglingSettingsLinkIsNotOff covers settings that are a
// link without a target: they could not be read, so they are not "off", which
// is what settings that were never written are.
func TestExtensionServe_DanglingSettingsLinkIsNotOff(t *testing.T) {
	isolateGUISettings(t)
	require.ErrorIs(t, requireLocalAppAccess(gui.LoadReachableGUIConfig), ErrServeLocalAppAccessDisabled)

	require.NoError(t, os.Symlink("absent", filepath.Join(config.ConfigDir(), "gui.json")))
	err := requireLocalAppAccess(gui.LoadReachableGUIConfig)
	require.ErrorIs(t, err, ErrAppAccessLoadFailed)
	require.NotErrorIs(t, err, ErrServeLocalAppAccessDisabled)
}

// TestRequireLocalAppAccess_OffBeforeTheDirectoryWentAway puts a link without
// a target in the place of the config directory right after the setting was
// read as off.
func TestRequireLocalAppAccess_OffBeforeTheDirectoryWentAway(t *testing.T) {
	writeGUISettings(t, []byte(`{"local_app_access_enabled": false}`))
	configDir := config.ConfigDir()

	err := requireLocalAppAccess(func() (*gui.GUIConfig, error) {
		settings, err := gui.LoadReachableGUIConfig()
		require.NoError(t, os.Rename(configDir, configDir+".away"))
		require.NoError(t, os.Symlink("absent", configDir))
		return settings, err
	})
	require.ErrorIs(t, err, ErrServeLocalAppAccessDisabled)
	require.NotErrorIs(t, err, ErrServePolicyRefused)
}

// executeServe runs the serve command, without a barrier and with an xKey
// home of its own, and returns its error.
func executeServe(t *testing.T) error {
	t.Helper()
	xhome.SetRoot(t.TempDir())
	t.Cleanup(xhome.ResetRoot)
	cmd := newTestServeCmd()
	cmd.RunE = runExtensionServe
	cmd.SetArgs([]string{"--no-barrier", "--socket", filepath.Join(privateTempDir(t), "test.sock")})
	return cmd.Execute()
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
