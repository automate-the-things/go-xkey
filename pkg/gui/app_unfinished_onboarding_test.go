package gui

// app_unfinished_onboarding_test.go starts the desktop app again after an
// enterprise setup that did not finish (#53).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

const (
	onboardingSOPIN   = "so-pin-12345678"
	onboardingUserPIN = "user-pin-1234"
)

var errOnboardingSave = errors.New("disk full")

// startApp starts an App on what the previous one left on disk, and stops it
// when the test ends or stop is called.
func startApp(t *testing.T) (app *App, stop func()) {
	t.Helper()
	cfg, err := LoadGUIConfig()
	require.NoError(t, err)
	cfg.AutoTray = false
	cfg.AppLockOnScreenLock = false
	cfg.FIDO2AuthenticatorEnabled = false
	cfg.LocalAppAccessEnabled = false
	app = NewApp(cfg)
	withoutTPM(t, app)
	app.ui = &recordingWindow{}
	ctx, cancel := context.WithCancel(context.Background())
	app.ctx = ctx
	app.startup(ctx)
	stop = func() {
		app.shutdown(ctx)
		cancel()
	}
	t.Cleanup(stop)
	return app, stop
}

// provisionedApp returns a started App on which SO provisioning is done and
// user onboarding is not.
func provisionedApp(t *testing.T) (app *App, stop func()) {
	t.Helper()
	newInstallation(t)
	app, stop = startApp(t)
	res, err := provision(app)
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	return app, stop
}

func provision(app *App) (*services.SetupResult, error) {
	return app.setupWizardService.ApplySOProvisioning(&services.SetupChoices{
		Mode:            "standalone",
		SOPin:           onboardingSOPIN,
		StorageType:     "barrier",
		BarrierPassword: onboardingUserPIN,
		SealerBackend:   "passphrase",
	})
}

// Provisioning failed on a new installation: the next start asks for it
// again, and one run there finishes it.
func TestApp_Startup_FailedProvisioning(t *testing.T) {
	newInstallation(t)
	app, stop := startApp(t)
	app.setupWizardService.SetInitDataDirFunc(func() error { return errOnboardingSave })
	res, err := provision(app)
	require.NoError(t, err)
	require.False(t, res.Success)
	stop()

	app, stop = startApp(t)
	state, err := app.setupWizardService.GetStartupState()
	require.NoError(t, err)
	assert.Equal(t, "so_provisioning", state.EnterpriseWizardMode)
	res, err = provision(app)
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	stop()

	app, _ = startApp(t)
	state, err = app.setupWizardService.GetStartupState()
	require.NoError(t, err)
	assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
	assert.True(t, state.SOPINSet)
}

// newInstallation gives the test an environment in which xKey never ran.
func newInstallation(t *testing.T) {
	t.Helper()
	isolateAppEnv(t)
	// The storage engine takes only a directory that is empty or its own.
	engine, err := xkmssdk.StorageOpenEngine(xkmssdk.StorageEngineConfig{
		Kind: xkmssdk.StorageEngineFile, Path: filepath.Join(os.Getenv("XKEY_HOME"), "data"),
	})
	require.NoError(t, err)
	require.NoError(t, engine.Close())
}

func onboard(app *App) (*services.SetupResult, error) {
	return app.setupWizardService.ApplyUserOnboarding(&services.UserOnboardingChoices{
		SOPIN: onboardingSOPIN, UserPIN: onboardingUserPIN,
	})
}

// An onboarding run that set the User PIN and did not finish: the next start
// goes back to onboarding, the SO PIN can be verified there, and the same
// choices finish the setup.
func TestApp_Startup_UnfinishedOnboarding(t *testing.T) {
	for _, tc := range []struct {
		name string
		// save takes the place of the last write, the one of gui.json.
		save func(*services.GUIConfigData) error
		// unifiedComplete is what the unified config holds afterwards.
		unifiedComplete bool
	}{
		{"the GUI config cannot be saved", func(*services.GUIConfigData) error { return errOnboardingSave }, false},
		{"the run stops between the two writes", func(*services.GUIConfigData) error { panic("stopped") }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, stop := provisionedApp(t)
			app.setupWizardService.SetConfigSaveFunc(tc.save)
			res, err := onboard(app)
			require.True(t, err != nil || !res.SetupComplete)
			unified, err := config.Load()
			require.NoError(t, err)
			require.Equal(t, tc.unifiedComplete, unified.State.SetupComplete)
			stop()
			assert.False(t, persistedConfig(t).SetupComplete)

			app, stop = startApp(t)
			state, err := app.setupWizardService.GetStartupState()
			require.NoError(t, err)
			assert.False(t, state.SetupComplete)
			assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
			assert.True(t, state.SOPINSet, "the PIN service must be open")
			assert.True(t, state.UserPINSet)
			res, err = onboard(app)
			require.NoError(t, err)
			assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
			stop()

			app, _ = startApp(t)
			state, err = app.setupWizardService.GetStartupState()
			require.NoError(t, err)
			assert.True(t, state.SetupComplete)
			assert.Empty(t, state.EnterpriseWizardMode)
		})
	}
}

// Onboarding after a restart opens the data directory itself: the stores work
// in that same process, without one more start.
func TestApp_Startup_OnboardingOpensStores(t *testing.T) {
	_, stop := provisionedApp(t)
	stop()

	app, stop := startApp(t)
	require.Nil(t, app.staticpwStore, "nothing opens the stores before the barrier")
	require.False(t, app.dataReady.Load())
	res, err := onboard(app)
	require.NoError(t, err)
	require.True(t, res.SetupComplete, "errors: %v", res.Errors)

	assert.True(t, app.dataReady.Load())
	assert.NotNil(t, app.fido2Storage)
	assert.True(t, app.auditStore.SealedAtRest(), "the durable audit sink must be connected")
	require.NotNil(t, app.staticpwStore)
	added, err := app.staticPWService.AddPassword(services.AddPasswordParams{
		Name: "first", Username: "user", Password: "onboarding-store-entry",
	})
	require.NoError(t, err)
	stop()

	app, _ = startApp(t)
	require.NoError(t, app.barrierService.Unseal(onboardingUserPIN, "passphrase"))
	entries, err := app.staticPWService.ListPasswords()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, added.ID, entries[0].ID)
}

// The stores did not open during onboarding: nothing records completion, and
// the next start runs onboarding again.
func TestApp_Startup_OnboardingStoresFail(t *testing.T) {
	_, stop := provisionedApp(t)
	stop()

	app, stop := startApp(t)
	app.setupWizardService.SetInitDataDirFunc(func() error { return errOnboardingSave })
	res, err := onboard(app)
	require.NoError(t, err)
	require.False(t, res.SetupComplete)
	stop()
	assert.False(t, persistedConfig(t).SetupComplete)

	app, _ = startApp(t)
	state, err := app.setupWizardService.GetStartupState()
	require.NoError(t, err)
	assert.Equal(t, "user_onboarding", state.EnterpriseWizardMode)
	res, err = onboard(app)
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.NotNil(t, app.staticpwStore)
}

// failingAudit is an audit log that cannot be written.
type failingAudit struct{ audit.Logger }

func (failingAudit) Log(audit.Entry) error { return errOnboardingSave }

// The GUI config was stored and its audit record was not: onboarding is
// complete, now and after a restart.
func TestApp_Startup_OnboardingSavedWithoutAuditRecord(t *testing.T) {
	app, stop := provisionedApp(t)
	app.appService.SetAuditLogger(failingAudit{})
	res, err := onboard(app)
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
	assert.NotEmpty(t, res.Warnings)
	stop()

	app, _ = startApp(t)
	state, err := app.setupWizardService.GetStartupState()
	require.NoError(t, err)
	assert.True(t, state.SetupComplete)
}

// Only the wizard's onboarding writes completion to the unified config. An
// installation that has it in gui.json alone was completed by an earlier
// release or by personal setup, and stays complete.
func TestApp_Startup_CompleteInGUIConfigAlone(t *testing.T) {
	isolateAppEnv(t)
	require.NoError(t, config.Save(config.DefaultConfig()))
	cfg := DefaultGUIConfig()
	cfg.SetupComplete = true
	require.NoError(t, SaveGUIConfig(cfg))
	unified, err := config.Load()
	require.NoError(t, err)
	require.False(t, unified.State.SetupComplete)

	app, _ := startApp(t)
	state, err := app.setupWizardService.GetStartupState()
	require.NoError(t, err)
	assert.True(t, state.SetupComplete)
	assert.Empty(t, state.EnterpriseWizardMode)
	assert.True(t, persistedConfig(t).SetupComplete)
}

// A provisioned installation whose encrypted volume is locked: nothing may be
// written beneath the mount point.
func TestApp_Startup_UnfinishedOnboardingLockedVolume(t *testing.T) {
	isolateAppEnv(t)
	app := NewApp(DefaultGUIConfig())
	withoutTPM(t, app)
	logs := captureLog(app)
	require.NoError(t, config.WritePolicyHMAC(
		config.DefaultPolicy(), onboardingSOPIN, config.PolicyHMACPath(app.configDirPath)))
	status, err := app.storageService.GetStatus()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(status.VolumePath), 0o700))
	require.NoError(t, os.WriteFile(status.VolumePath, []byte("volume"), 0o600))

	app.startupUnfinishedOnboarding()

	assert.True(t, logs.Contains("PIN service not opened for user onboarding"))
	assert.Empty(t, app.dataDir)
}
