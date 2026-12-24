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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
)

const loginStoreServer = "https://xkms.example.test"

// saveLoginIn stores a login under dataDir as `xkey auth login` does.
func saveLoginIn(t *testing.T, dataDir, token string) {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(dataDir, "auth"))
	require.NoError(t, err)
	require.NoError(t, store.Save(context.Background(), &tokenstore.TokenEntry{
		ServerURL: loginStoreServer,
		Token:     token,
		TokenType: tokenstore.TypeBearer,
		Source:    tokenstore.SourceFIDO2,
		ExpiresAt: time.Now().Add(time.Hour),
	}))
	require.NoError(t, store.Close())
}

func TestOpenLoginTokenStore_FollowsTheDataDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		variable, oldLogin, newLogin bool
		want                         string // empty: no login is found
	}{
		"variable set":                    {variable: true, newLogin: true, want: "new"},
		"variable set, old login in home": {variable: true, oldLogin: true},
		"variable set, both hold a login": {variable: true, oldLogin: true, newLogin: true, want: "new"},
		"variable unset":                  {oldLogin: true, want: "old"},
		"variable unset, login elsewhere": {newLogin: true},
	} {
		t.Run(name, func(t *testing.T) {
			home, moved := t.TempDir(), t.TempDir()
			old := filepath.Join(home, "data")
			t.Setenv("XKEY_HOME", home)
			t.Setenv("XKEY_DATA_DIR", "")
			if tc.variable {
				t.Setenv("XKEY_DATA_DIR", moved+"/sub/..//")
			}
			if tc.oldLogin {
				saveLoginIn(t, old, "old")
			}
			if tc.newLogin {
				saveLoginIn(t, moved, "new")
			}

			store, err := openLoginTokenStore()
			require.NoError(t, err)
			defer func() { assert.NoError(t, store.Close()) }()

			entries, err := store.List(context.Background())
			require.NoError(t, err)
			if tc.want == "" {
				assert.Empty(t, entries, "a login of the other directory is neither read nor copied")
				return
			}
			require.Len(t, entries, 1)
			assert.Equal(t, tc.want, entries[0].Token)
		})
	}
}

// NewApp opens the login store, which creates its directory and marker files,
// before start-up looks for data left in the home. An opened store without a
// login is not data.
func TestApp_Startup_WarnsOfLoginsLeftInTheHome(t *testing.T) {
	for name, tc := range map[string]struct {
		oldLogin, newLogin, newData bool
		warnedSubdir                string
		want                        int
	}{
		"old login, new directory is empty":         {oldLogin: true, want: 1},
		"old login, new directory holds other data": {oldLogin: true, newData: true, warnedSubdir: "auth", want: 1},
		"both hold a login":                         {oldLogin: true, newLogin: true},
		"old login store was never used":            {},
	} {
		t.Run(name, func(t *testing.T) {
			isolateAppEnv(t)
			old, moved := filepath.Join(os.Getenv("XKEY_HOME"), "data"), t.TempDir()
			t.Setenv("XKEY_DATA_DIR", moved)
			unused, err := tokenstore.Open(filepath.Join(old, "auth"))
			require.NoError(t, err)
			require.NoError(t, unused.Close())
			if tc.oldLogin {
				saveLoginIn(t, old, "old")
			}
			if tc.newLogin {
				saveLoginIn(t, moved, "new")
			}
			if tc.newData {
				require.NoError(t, os.WriteFile(filepath.Join(moved, "present"), []byte("x"), 0600))
			}
			logs := captureDefaultLog(t)
			cfg := DefaultGUIConfig()
			cfg.AutoTray = false
			cfg.ServerAutoConnect = false
			cfg.AppLockOnScreenLock = false
			cfg.SetupComplete = false

			app := NewApp(cfg)
			withoutTPM(t, app)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			t.Cleanup(func() { assert.NoError(t, app.loginTokens.Close()) })
			app.startup(ctx)

			logs.mu.Lock()
			text := logs.buf.String()
			logs.mu.Unlock()
			require.Equal(t, tc.want, strings.Count(text, `level=WARN msg="data directory is empty`))
			if tc.want > 0 {
				assert.Contains(t, text, " data_dir="+filepath.Join(moved, tc.warnedSubdir)+" ")
				assert.Contains(t, text, " home_data_dir="+filepath.Join(old, tc.warnedSubdir)+"\n")
			}
		})
	}
}

// Without a home there is no old directory to warn about.
func TestApp_WarnDataLeftInHome_NoHome(t *testing.T) {
	t.Setenv("XKEY_HOME", "")
	t.Setenv("HOME", "")
	app := &App{}
	logs := captureLog(app)

	app.warnDataLeftInHome(t.TempDir())

	assert.False(t, logs.Contains("data directory is empty"))
}
