//go:build !nogui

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

package gui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

func requireKeptLogin(t *testing.T, app *App) {
	t.Helper()
	entry, err := app.loginTokens.Load(context.Background(), firstStartServer)
	require.NoError(t, err)
	assert.Equal(t, "first-start-login", entry.Token)
	assert.NoDirExists(t, filepath.Dir(loginDir())+".login-store")
}

// `xkey auth login` ran before the first setup: the login is kept.
func TestApp_FirstStart_SetupOverLoginStore(t *testing.T) {
	isolateAppEnv(t)
	storeLogin(t)
	app, stop := startApp(t)
	requireKeptLogin(t, app) // the store is open when setup starts
	setUpPersonal(t, app)
	requireKeptLogin(t, app)
	assert.NotNil(t, app.staticpwStore)
	stop()

	app, _ = startApp(t)
	require.NoError(t, app.barrierService.Unseal(onboardingUserPIN, "passphrase"))
	requireKeptLogin(t, app)
}

func TestApp_FirstStart_EnterpriseSetupOverLoginStore(t *testing.T) {
	isolateAppEnv(t)
	storeLogin(t)
	app, _ := startApp(t)
	res, err := provision(app)
	require.NoError(t, err)
	require.True(t, res.Success, "errors: %v", res.Errors)
	requireKeptLogin(t, app)
}

// Anything else beside the login store is refused, named, and left alone.
func TestApp_FirstStart_SetupRefusesOtherEntries(t *testing.T) {
	isolateAppEnv(t)
	storeLogin(t)
	dir := filepath.Dir(loginDir())
	notes := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(notes, []byte("mine"), 0600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "pictures"), 0700))
	app, _ := startApp(t)

	check := func(message string) {
		t.Helper()
		assert.Contains(t, message, "notes.txt, pictures")
		data, readErr := os.ReadFile(notes)
		require.NoError(t, readErr)
		assert.Equal(t, "mine", string(data))
		assert.DirExists(t, filepath.Join(dir, "pictures"))
		requireKeptLogin(t, app)
	}
	for _, apply := range []func(*App) (*services.SetupResult, error){applyPersonal, provision} {
		res, err := apply(app)
		require.NoError(t, err)
		assert.False(t, res.Success)
		require.Len(t, res.Errors, 2, "the refusal, and that setup is not complete")
		check(res.Errors[0])
	}
	err := app.barrierService.Initialize(onboardingUserPIN, "passphrase")
	var foreign *xhome.ForeignEntriesError
	require.ErrorAs(t, err, &foreign)
	assert.Equal(t, []string{"notes.txt", "pictures"}, foreign.Entries)
	check(err.Error())
	assert.False(t, persistedConfig(t).SetupComplete)
}

// The barrier's storage cannot be made while the login store is set aside:
// the login store is back afterwards, and the next run succeeds.
func TestApp_FirstStart_BarrierCreationFails(t *testing.T) {
	isolateAppEnv(t)
	storeLogin(t)
	app, _ := startApp(t)
	setAside := false
	app.barrierService.SetBaseBackendFactory(func(dir string) (xkmssdk.StorageBackend, error) {
		if _, err := os.Stat(loginDir()); os.IsNotExist(err) {
			setAside = true
			return nil, errOnboardingSave
		}
		return app.openStore(dir)
	})
	res, err := applyPersonal(app)
	require.NoError(t, err)
	assert.False(t, res.SetupComplete)
	assert.Contains(t, strings.Join(res.Errors, "\n"), errOnboardingSave.Error())
	assert.True(t, setAside)
	requireKeptLogin(t, app)

	setAside = false
	res, err = provision(app)
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.True(t, setAside)
	requireKeptLogin(t, app)

	app.barrierService.SetBaseBackendFactory(app.openStore)
	setUpPersonal(t, app)
	requireKeptLogin(t, app)
}

// Setup stopped between the two renames: the next start puts the login store
// back before it is opened.
func TestApp_Startup_LoginStoreSetAside(t *testing.T) {
	isolateAppEnv(t)
	storeLogin(t)
	require.NoError(t, os.Rename(loginDir(), filepath.Dir(loginDir())+".login-store"))
	app, _ := startApp(t)
	assert.DirExists(t, loginDir())
	requireKeptLogin(t, app)
	setUpPersonal(t, app)
	requireKeptLogin(t, app)
}
