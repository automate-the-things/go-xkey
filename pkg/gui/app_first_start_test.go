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

package gui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
)

const firstStartServer = "https://xkms.example.test"

// loginDir is where `xkey auth login` stores the logins of the test's home.
func loginDir() string {
	return filepath.Join(os.Getenv("XKEY_HOME"), "data", "auth")
}

// storeLogin does what `xkey auth login` does.
func storeLogin(t *testing.T) {
	t.Helper()
	store, err := tokenstore.Open(loginDir())
	require.NoError(t, err)
	now := time.Now()
	require.NoError(t, store.Save(context.Background(), &tokenstore.TokenEntry{
		ServerURL: firstStartServer, Token: "first-start-login", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	require.NoError(t, store.Close())
}

// assertDataUntouched checks that nothing is below the data directory.
func assertDataUntouched(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(os.Getenv("XKEY_HOME"), "data"))
	if !os.IsNotExist(err) {
		require.NoError(t, err)
	}
	assert.Empty(t, entries, "nothing may write below data/ before setup")
}

func setUpPersonal(t *testing.T, app *App) {
	t.Helper()
	res, err := applyPersonal(app)
	require.NoError(t, err)
	require.True(t, res.SetupComplete, "errors: %v", res.Errors)
}

func applyPersonal(app *App) (*services.SetupResult, error) {
	return app.setupWizardService.ApplySetup(&services.SetupChoices{
		Mode:              "standalone",
		DeploymentMode:    "personal",
		StorageType:       "barrier",
		BarrierPassword:   onboardingUserPIN,
		SealerBackend:     "passphrase",
		SOPin:             onboardingSOPIN,
		UserPin:           onboardingUserPIN,
		PasswordStoreMode: "none",
	})
}

// Enterprise setup on a machine on which xKey never ran.
func TestApp_FirstStart_EnterpriseSetup(t *testing.T) {
	isolateAppEnv(t)
	app, stop := startApp(t)
	assertDataUntouched(t)
	res, err := provision(app)
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	stop()

	app, _ = startApp(t)
	res, err = onboard(app)
	require.NoError(t, err)
	assert.True(t, res.SetupComplete, "errors: %v", res.Errors)
}

// Personal setup with encrypted storage on a machine on which xKey never ran.
func TestApp_FirstStart_PersonalSetup(t *testing.T) {
	isolateAppEnv(t)
	app, stop := startApp(t)
	assertDataUntouched(t)
	setUpPersonal(t, app)
	assert.NotNil(t, app.staticpwStore)
	stop()

	app, _ = startApp(t)
	require.NoError(t, app.barrierService.Unseal(onboardingUserPIN, "passphrase"))
	assert.NotNil(t, app.staticpwStore)
}

// The first personal setup of a machine failed: the next start runs it again.
func TestApp_FirstStart_PersonalSetupRunAgain(t *testing.T) {
	isolateAppEnv(t)
	app, stop := startApp(t)
	app.setupWizardService.SetInitDataDirFunc(func() error { return errOnboardingSave })
	res, err := applyPersonal(app)
	require.True(t, err != nil || !res.SetupComplete)
	stop()
	assert.False(t, persistedConfig(t).SetupComplete)

	app, _ = startApp(t)
	setUpPersonal(t, app)
	assert.NotNil(t, app.staticpwStore)
}

// An installation with stored logins opens as before and presents them.
func TestApp_Startup_StoredLogins(t *testing.T) {
	isolateAppEnv(t)
	app, stop := startApp(t)
	setUpPersonal(t, app)
	stop()
	storeLogin(t)

	app, _ = startApp(t)
	require.NoError(t, app.barrierService.Unseal(onboardingUserPIN, "passphrase"))
	assert.NotNil(t, app.staticpwStore)
	entry, err := app.loginTokens.Load(context.Background(), firstStartServer)
	require.NoError(t, err)
	assert.Equal(t, "first-start-login", entry.Token)
}

// The GUI reads the login store and never creates it. A login made while the
// GUI runs is found.
func TestLoginTokenStore(t *testing.T) {
	isolateAppEnv(t)
	ctx := context.Background()
	store, err := openLoginTokenStore()
	require.NoError(t, err)

	entries, err := store.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, entries)
	_, err = store.Load(ctx, firstStartServer)
	assert.ErrorIs(t, err, tokenstore.ErrTokenNotFound)
	assert.ErrorIs(t, store.Delete(ctx, firstStartServer), tokenstore.ErrTokenNotFound)
	assert.ErrorIs(t, store.Save(ctx, &tokenstore.TokenEntry{ServerURL: firstStartServer}), errNoLoginStore)
	assertDataUntouched(t)

	storeLogin(t)
	entries, err = store.List(ctx)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.NoError(t, store.Save(ctx, entries[0]))
	require.NoError(t, store.Delete(ctx, firstStartServer))
	_, err = store.Load(ctx, firstStartServer)
	assert.ErrorIs(t, err, tokenstore.ErrTokenNotFound)

	require.NoError(t, store.Close())
	_, err = store.List(ctx)
	assert.ErrorIs(t, err, tokenstore.ErrStoreClosed)
	_, err = store.Load(ctx, firstStartServer)
	assert.ErrorIs(t, err, tokenstore.ErrStoreClosed)
	assert.ErrorIs(t, store.Delete(ctx, firstStartServer), tokenstore.ErrStoreClosed)
	assert.ErrorIs(t, store.Save(ctx, entries[0]), tokenstore.ErrStoreClosed)
}

// A store that was never opened closes without creating anything.
func TestLoginTokenStore_CloseUnopened(t *testing.T) {
	isolateAppEnv(t)
	store, err := openLoginTokenStore()
	require.NoError(t, err)
	require.NoError(t, store.Close())
	assertDataUntouched(t)
}
