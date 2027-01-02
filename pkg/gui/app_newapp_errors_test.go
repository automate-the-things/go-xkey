package gui

import (
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// captureDefaultLog routes slog.Default, which NewApp derives its logger
// from, into a buffer for the rest of the test.
//
// slog.SetDefault also points package log at the new handler and clears its
// flags, and setting the earlier logger again does not undo that. Without the
// repair below, the message of a log.Fatal in any later test would go to the
// buffer of this one, and the test program would end without a word.
func captureDefaultLog(t *testing.T) *logBuffer {
	t.Helper()
	logs := &logBuffer{}
	previous := slog.Default()
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		// The logger first: slog.SetDefault may change package log again.
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	return logs
}

// TestCaptureDefaultLog_RestoresPackageLog verifies that package log and the
// default slog logger write to their earlier writer again, with the earlier
// flags and prefix, once the test that captured the log has ended.
func TestCaptureDefaultLog_RestoresPackageLog(t *testing.T) {
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	earlier := &logBuffer{}
	log.SetOutput(earlier)
	log.SetFlags(log.Lmsgprefix)
	log.SetPrefix("earlier: ")

	var captured *logBuffer
	t.Run("capture", func(t *testing.T) {
		captured = captureDefaultLog(t)
		log.Print("during the capture")
	})
	log.Print("after the capture")
	slog.Info("slog after the capture")

	assert.True(t, captured.Contains("during the capture"))
	assert.False(t, earlier.Contains("during the capture"))
	assert.False(t, captured.Contains("after the capture"), "the buffer of an ended test must get nothing more")
	assert.True(t, earlier.Contains("earlier: after the capture"), "package log must write to its earlier writer")
	assert.True(t, earlier.Contains("slog after the capture"), "slog must write to its earlier writer")
	assert.Equal(t, log.Lmsgprefix, log.Flags())
	assert.Equal(t, "earlier: ", log.Prefix())
}

// TestNewApp_UnremovableBrowserConfigPanics verifies that a browser config
// which can neither be parsed nor removed (a non-empty directory) stops
// construction instead of starting with a browser service that silently
// ignores the user's settings.
func TestNewApp_UnremovableBrowserConfigPanics(t *testing.T) {
	isolateAppEnv(t)
	cfgDir, err := configDir()
	require.NoError(t, err)
	browserConfigPath := filepath.Join(cfgDir, "browser.json")
	require.NoError(t, os.MkdirAll(filepath.Join(browserConfigPath, "entry"), 0o700))

	defer func() {
		recovered := recover()
		require.NotNil(t, recovered, "NewApp must panic when the corrupt browser config cannot be removed")
		assert.Contains(t, recovered, "could not remove corrupt config")
	}()
	NewApp(nil)
}

// TestNewApp_BlockedSealDirectoryDegrades verifies that a seal storage
// directory which cannot be created is logged and construction continues:
// initializeDataDir relocates sealed storage to the data directory later.
func TestNewApp_BlockedSealDirectoryDegrades(t *testing.T) {
	isolateAppEnv(t)
	cfgDir, err := configDir()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "sealed"), nil, 0o600))
	logs := captureDefaultLog(t)

	app := offWails(t, NewApp(nil))

	require.NotNil(t, app.sealService, "the seal service must still be constructed")
	assert.True(t, logs.Contains("failed to create seal storage directory"))
}

// TestNewApp_ConfiguredAutofillPolicyApplied verifies that a persisted
// autofill policy replaces the service default at construction.
func TestNewApp_ConfiguredAutofillPolicyApplied(t *testing.T) {
	isolateAppEnv(t)
	cfg := DefaultGUIConfig()
	cfg.AutoFillPolicy = xkmssdk.DefaultAutoFillPolicy()
	cfg.AutoFillPolicy.MaxFillsPerMinute = 7

	app := offWails(t, NewApp(cfg))

	assert.Equal(t, 7, app.autofillService.GetPolicy().MaxFillsPerMinute)
}

// TestNewApp_InvalidAutofillPolicyKeepsDefault verifies that a persisted
// autofill policy which fails validation is logged and the service keeps
// its default policy rather than an invalid one.
func TestNewApp_InvalidAutofillPolicyKeepsDefault(t *testing.T) {
	isolateAppEnv(t)
	logs := captureDefaultLog(t)
	cfg := DefaultGUIConfig()
	cfg.AutoFillPolicy = xkmssdk.DefaultAutoFillPolicy()
	cfg.AutoFillPolicy.MaxFillsPerMinute = -1

	app := offWails(t, NewApp(cfg))

	assert.Equal(t, xkmssdk.DefaultAutoFillPolicy().MaxFillsPerMinute,
		app.autofillService.GetPolicy().MaxFillsPerMinute)
	assert.True(t, logs.Contains("failed to apply configured autofill policy"))
}

// TestNewApp_UnopenableLoginStoreLeavesNoLogin verifies that when the
// login token store cannot be opened, construction continues, and the store
// gives an error instead of saying that there is no login.
func TestNewApp_UnopenableLoginStoreLeavesNoLogin(t *testing.T) {
	isolateAppEnv(t)
	blocked := filepath.Join(t.TempDir(), "xkey-home")
	require.NoError(t, os.WriteFile(blocked, nil, 0o600))
	t.Setenv("XKEY_HOME", blocked)

	app := offWails(t, NewApp(nil))

	entry, err := app.loginTokens.Load(t.Context(), "https://xkms.example.test")
	assert.ErrorIs(t, err, errLoginStoreUnavailable)
	assert.NotErrorIs(t, err, tokenstore.ErrTokenNotFound)
	assert.Nil(t, entry)
	entries, err := app.loginTokens.List(t.Context())
	assert.ErrorIs(t, err, errLoginStoreUnavailable)
	assert.Empty(t, entries)
}
