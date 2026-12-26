package cmd

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

// c704cLauncher stands in for the secure browser service.
type c704cLauncher struct {
	detected  []services.BrowserInfo
	result    *services.LaunchResult
	err       error
	path, url string
	opts      services.LaunchOptions
	launches  int
}

func (l *c704cLauncher) DetectBrowsers() []services.BrowserInfo { return l.detected }

func (l *c704cLauncher) LaunchBrowserWithOptions(path, url string, opts services.LaunchOptions) (*services.LaunchResult, error) {
	l.launches++
	l.path, l.url, l.opts = path, url, opts
	return l.result, l.err
}

// c704cBrowserLauncher routes browser launch through a fake service.
func c704cBrowserLauncher(t *testing.T) *c704cLauncher {
	t.Helper()
	c704cBrowserHome(t)
	launcher := &c704cLauncher{result: &services.LaunchResult{Family: "chrome", Mode: services.ProfileModeIsolated, CertCount: 2}}
	saved := newSecureBrowser
	newSecureBrowser = func(string, *services.BrowserService, *services.TrustService, *slog.Logger) secureBrowser {
		return launcher
	}
	t.Cleanup(func() { newSecureBrowser = saved })
	return launcher
}

func TestC704cBrowserLaunch_AutoDetectsAndLaunches(t *testing.T) {
	launcher := c704cBrowserLauncher(t)
	launcher.detected = []services.BrowserInfo{{Name: "Chromium", Path: "/usr/bin/chromium"}}

	cmd, out := c704cBrowserCmd(t, "")
	require.NoError(t, runBrowserLaunch(cmd, nil))
	assert.Equal(t, "/usr/bin/chromium", launcher.path)
	assert.Equal(t, "about:blank", launcher.url, "no URL argument opens a blank page")
	assert.Contains(t, out.String(), "Auto-detected: Chromium (/usr/bin/chromium)")
	assert.Contains(t, out.String(), "Launched chrome (isolated mode, 2 certificates)\n")
}

func TestC704cBrowserLaunch_ReportsImportedExtensions(t *testing.T) {
	launcher := c704cBrowserLauncher(t)
	launcher.result.ExtensionsImported = 3
	saved := browserInclExts
	browserInclExts = true
	t.Cleanup(func() { browserInclExts = saved })

	cmd, out := c704cBrowserCmd(t, "/opt/chrome/chrome")
	require.NoError(t, runBrowserLaunch(cmd, []string{"https://example.test/"}))
	assert.Equal(t, "https://example.test/", launcher.url)
	assert.True(t, launcher.opts.IncludeExtensions)
	assert.Contains(t, out.String(), "Launched chrome (isolated mode, 2 certificates, 3 extensions)")
}

func TestC704cBrowserLaunch_Failures(t *testing.T) {
	t.Run("no browser installed", func(t *testing.T) {
		launcher := c704cBrowserLauncher(t)

		cmd, _ := c704cBrowserCmd(t, "")
		require.ErrorIs(t, runBrowserLaunch(cmd, nil), ErrBrowserNoBrowsers)
		assert.Zero(t, launcher.launches)
	})
	t.Run("launch refused", func(t *testing.T) {
		launcher := c704cBrowserLauncher(t)
		launcher.err = services.ErrSecureBrowserLaunchFailed

		cmd, out := c704cBrowserCmd(t, "/opt/chrome/chrome")
		err := runBrowserLaunch(cmd, nil)
		require.ErrorIs(t, err, ErrBrowserLaunchFailed)
		require.ErrorIs(t, err, services.ErrSecureBrowserLaunchFailed)
		assert.NotContains(t, out.String(), "Launched")
	})
}

func TestBrowserLaunch_ReportsNoInjectedCertificates(t *testing.T) {
	launcher := c704cBrowserLauncher(t)
	launcher.result = &services.LaunchResult{Family: "firefox", Mode: services.ProfileModeShared}

	cmd, out := c704cBrowserCmd(t, "/usr/bin/firefox")
	require.NoError(t, runBrowserLaunch(cmd, nil))
	assert.Equal(t, "Launched firefox (shared mode, no certificates injected)\n", out.String())
}

func TestBrowserLaunch_HelpNamesCertificateDatabase(t *testing.T) {
	assert.Contains(t, browserLaunchCmd.Long, "cert9.db")
	assert.NotContains(t, browserLaunchCmd.Long, "policies.json")
}

// launchedFirefoxMode runs browser launch and returns the Firefox profile
// mode of the browser service that the command built.
func launchedFirefoxMode(t *testing.T) string {
	t.Helper()
	launcher := &c704cLauncher{result: &services.LaunchResult{Family: "firefox"}}
	var mode string
	saved := newSecureBrowser
	newSecureBrowser = func(_ string, browserSvc *services.BrowserService, _ *services.TrustService, _ *slog.Logger) secureBrowser {
		mode = browserSvc.GetConfig().FirefoxProfileMode
		return launcher
	}
	defer func() { newSecureBrowser = saved }()

	cmd, _ := c704cBrowserCmd(t, "/usr/bin/firefox")
	require.NoError(t, runBrowserLaunch(cmd, nil))
	return mode
}

func TestBrowserLaunch_SharesConfigWithApp(t *testing.T) {
	const sharedMode = `{"default_browser":"system","firefox_profile_mode":"shared"}`
	const isolatedMode = `{"default_browser":"system","firefox_profile_mode":"isolated"}`
	// files isolates the command and returns the shared browser.json and the
	// one that the app used before.
	files := func(t *testing.T) (shared, earlier string) {
		root := c704cBrowserHome(t)
		cfgBase := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", cfgBase)
		shared = filepath.Join(root, "config", "browser.json")
		earlier = filepath.Join(cfgBase, "xkey", "browser.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(shared), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Dir(earlier), 0o700))
		return shared, earlier
	}

	t.Run("a mode set through the app's service is read", func(t *testing.T) {
		files(t)
		appSvc, err := services.NewSharedBrowserService(slog.Default())
		require.NoError(t, err)
		cfg := appSvc.GetConfig()
		cfg.FirefoxProfileMode = services.ProfileModeShared
		require.NoError(t, appSvc.SetConfig(cfg))
		assert.Equal(t, services.ProfileModeShared, launchedFirefoxMode(t))
	})
	t.Run("a file at the CLI's path is read by the app's service", func(t *testing.T) {
		shared, _ := files(t)
		require.NoError(t, os.WriteFile(shared, []byte(sharedMode), 0o600))
		assert.Equal(t, services.ProfileModeShared, launchedFirefoxMode(t))
		appSvc, err := services.NewSharedBrowserService(slog.Default())
		require.NoError(t, err)
		assert.Equal(t, services.ProfileModeShared, appSvc.GetConfig().FirefoxProfileMode)
	})
	t.Run("a file only in the earlier place is found", func(t *testing.T) {
		_, earlier := files(t)
		require.NoError(t, os.WriteFile(earlier, []byte(sharedMode), 0o600))
		assert.Equal(t, services.ProfileModeShared, launchedFirefoxMode(t))
		assert.FileExists(t, earlier)
	})
	t.Run("the shared file wins", func(t *testing.T) {
		shared, earlier := files(t)
		require.NoError(t, os.WriteFile(shared, []byte(isolatedMode), 0o600))
		require.NoError(t, os.WriteFile(earlier, []byte(sharedMode), 0o600))
		assert.Equal(t, services.ProfileModeIsolated, launchedFirefoxMode(t))
	})
}
