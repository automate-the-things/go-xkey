package gui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A relative XDG_CONFIG_HOME is rejected by os.UserConfigDir, so the GUI
// config falls back to ~/.config/xkey and still round-trips.
func TestGUIConfig_RelativeXDGConfigHomeFallsBackToHomeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "relative/config")
	t.Setenv("HOME", home)

	dir, err := configDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".config", "xkey"), dir)

	cfg := DefaultGUIConfig()
	cfg.Theme = ThemeDark
	require.NoError(t, SaveGUIConfig(cfg))
	assert.FileExists(t, filepath.Join(home, ".config", "xkey", "gui.json"))

	loaded, err := LoadGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, ThemeDark, loaded.Theme)
}

// When the config directory cannot be created, LoadGUIConfig serves the
// defaults while SaveGUIConfig refuses with ErrConfigSave.
func TestGUIConfig_UncreatableConfigDirLoadsDefaultsAndRefusesSave(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("XDG_CONFIG_HOME", blocker)

	loaded, err := LoadGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, DefaultGUIConfig(), loaded)

	assert.ErrorIs(t, SaveGUIConfig(DefaultGUIConfig()), ErrConfigSave)
}

// LoadReachableGUIConfig reports the directory for which LoadGUIConfig serves
// the defaults, and reads the settings of one that is there.
func TestLoadReachableGUIConfig(t *testing.T) {
	home := t.TempDir()
	base := filepath.Join(home, "config")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", base)

	cfg, err := LoadReachableGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, DefaultGUIConfig(), cfg, "a missing file means the defaults")

	saved := DefaultGUIConfig()
	saved.Theme = ThemeDark
	require.NoError(t, SaveGUIConfig(saved))
	cfg, err = LoadReachableGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, ThemeDark, cfg.Theme)

	dir, err := configDir()
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.Symlink("absent", dir))
	cfg, err = LoadReachableGUIConfig()
	require.ErrorIs(t, err, ErrConfigLoad)
	assert.Nil(t, cfg)
}

// TestLoadReachableGUIConfig_DanglingFileLink compares a settings file that is
// a link without a target with one that was never written.
func TestLoadReachableGUIConfig_DanglingFileLink(t *testing.T) {
	home := t.TempDir()
	base := filepath.Join(home, "config")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", base)

	cfg, err := LoadReachableGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, DefaultGUIConfig(), cfg, "a missing file means the defaults")

	path, err := guiConfigPath()
	require.NoError(t, err)
	require.NoError(t, os.Symlink("absent", path))
	cfg, err = LoadReachableGUIConfig()
	require.ErrorIs(t, err, ErrConfigLoad)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Nil(t, cfg)

	cfg, err = LoadGUIConfig()
	require.NoError(t, err)
	assert.Equal(t, DefaultGUIConfig(), cfg, "LoadGUIConfig serves the defaults")
}
