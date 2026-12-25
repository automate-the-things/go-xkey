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
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/automate-the-things/go-xkey/pkg/serverregistry"
	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

const loginStoreServer = "https://xkms.example.test"

// saveLoginIn stores a login under dataDir as `xkey auth login` does.
func saveLoginIn(t *testing.T, dataDir, token string) {
	t.Helper()
	store, err := tokenstore.Open(filepath.Join(dataDir, "auth"))
	require.NoError(t, err)
	require.NoError(t, store.Save(context.Background(), &tokenstore.TokenEntry{
		ServerURL:  loginStoreServer,
		ServerID:   "test",
		ServerName: "named",
		Token:      token,
		TokenType:  tokenstore.TypeBearer,
		Source:     tokenstore.SourceFIDO2,
		ExpiresAt:  time.Now().Add(time.Hour),
	}))
	require.NoError(t, store.Close())
}

func TestLoginStore_FollowsTheDataDirectory(t *testing.T) {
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

			store := &loginStore{resolve: dataDir}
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

// requireLogin checks that a connection and the API explorer of app present
// the login stored as token, or none when token is empty.
func requireLogin(t *testing.T, app *App, token string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if header := r.Header.Get("Authorization"); header != "" {
			seen = append(seen, header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":"v"}`))
	}))
	defer srv.Close()
	app.connectionService.SetServerName("named")
	_, err := app.connectionService.Connect("rest", srv.Listener.Addr().String(), false, "", "")
	require.NoError(t, err)
	_, err = app.connectionService.GetClient().Health(context.Background())
	require.NoError(t, err)
	require.NoError(t, app.connectionService.Disconnect())
	offered := app.apiExplorerService.ListAvailableTokens()

	mu.Lock()
	defer mu.Unlock()
	if token == "" {
		require.Empty(t, seen)
		require.Empty(t, offered)
		return
	}
	require.Contains(t, seen, "Bearer "+token)
	require.Len(t, offered, 1)
	require.Contains(t, offered[0].Label, loginStoreServer)
}

// requireLoginUnavailable checks that app sends no request while it cannot
// find out whether a login is stored for the server.
func requireLoginUnavailable(t *testing.T, app *App) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	app.connectionService.SetServerName("named")
	_, err := app.connectionService.Connect("rest", srv.Listener.Addr().String(), false, "", "")
	require.ErrorIs(t, err, errLoginStoreUnavailable)
	require.False(t, app.connectionService.IsConnected())
	require.Nil(t, app.connectionService.GetClient())

	app.config.DeveloperTools = true
	resp, err := app.apiExplorerService.Execute(&services.ExplorerRequest{Method: http.MethodGet, URL: srv.URL + "/health"})
	require.NoError(t, err)
	require.Contains(t, resp.Error, errLoginStoreUnavailable.Error())
	require.Empty(t, app.apiExplorerService.ListAvailableTokens())
	require.Zero(t, requests.Load())
}

// A first run leaves an empty directory to the barrier, which takes no
// directory that holds other files. The first login finds its store.
func TestApp_FirstRun_BarrierTakesTheEmptyDataDirectory(t *testing.T) {
	moved := filepath.Join(t.TempDir(), "data")
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		t.Setenv("XKEY_DATA_DIR", moved)
		cfg.SetupComplete = false
		cfg.AppLockOnScreenLock = false
	})
	assert.NoDirExists(t, filepath.Join(moved, "auth"))

	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	requireLogin(t, app, "")
	assert.NoDirExists(t, filepath.Join(moved, "auth"), "reading makes no store")
	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))

	saveLoginIn(t, moved, "first")
	requireLogin(t, app, "first")
}

// unlockingElevator stands in for the elevated command: unlock runs in place of
// "xkey luks2 unseal".
type unlockingElevator struct {
	unlock func() error

	mu          sync.Mutex
	passphrases []string
}

func (*unlockingElevator) IsAvailable() bool { return true }

func (e *unlockingElevator) Run(args []string, stdin []byte) ([]byte, error) {
	if len(args) < 2 || args[0] != "luks2" || args[1] != "unseal" {
		return nil, nil
	}
	e.mu.Lock()
	e.passphrases = append(e.passphrases, string(stdin))
	e.mu.Unlock()
	return nil, e.unlock()
}

// Passphrases returns what the unlocks read from their standard input.
func (e *unlockingElevator) Passphrases() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.passphrases)
}

// While the volume is locked nothing is read or made below its mount point:
// the login on the volume is found after the unlock.
func TestApp_LockedVolume_LoginStoreOpensAfterTheUnlock(t *testing.T) {
	var home string
	app, window := windowedAppWith(t, func(cfg *GUIConfig) {
		home = os.Getenv("XKEY_HOME")
		require.NoError(t, os.MkdirAll(home, 0700))
		writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
		cfg.SetupComplete = true
		cfg.StorageType = "luks"
		cfg.AppLockOnScreenLock = false
	})
	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	require.Contains(t, window.Events(), string(events.EventStorageLUKSLocked))
	assert.NotContains(t, window.Events(), string(events.EventError), "a locked volume is no fault")
	requireLoginUnavailable(t, app)
	assert.False(t, app.barrierService.IsInitialized())
	assert.Error(t, app.barrierService.Initialize("test-password", "passphrase"))
	assert.NoDirExists(t, filepath.Join(home, "data"), "nothing is made below the mount point")

	// The mounted volume hides the container and shows the data on it.
	require.NoError(t, os.Remove(filepath.Join(home, "xkey.luks")))
	saveLoginIn(t, filepath.Join(home, "data"), "on-volume")
	fakeMountedHome(t, true, nil)
	require.NoError(t, app.PostUnlockInitialize())
	requireLogin(t, app, "on-volume")
}

// The connection of the startup waits for the logins on the locked volume, and
// is then made once, with the login.
func TestApp_AutoConnect_WaitsForTheLoginOnTheVolume(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":"v"}`))
	}))
	defer srv.Close()
	var home string
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		home = os.Getenv("XKEY_HOME")
		require.NoError(t, os.MkdirAll(home, 0700))
		writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
		cfg.SetupComplete = true
		cfg.StorageType = "luks"
		cfg.AppLockOnScreenLock = false
		cfg.ServerAutoConnect = true
		cfg.ServerProtocol = "rest"
		cfg.ServerAddress = srv.Listener.Addr().String()
		cfg.ServerTLSEnabled = false
	})
	app.connectionService.SetServerName("named")
	logs := captureLog(app)
	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	require.Eventually(t, func() bool { return logs.Contains("auto-connect waits for the login store") },
		10*time.Second, 10*time.Millisecond)
	assert.Equal(t, "disconnected", app.connectionService.GetConnectionInfo().State, "waiting is no fault of the connection")

	require.NoError(t, os.Remove(filepath.Join(home, "xkey.luks")))
	saveLoginIn(t, filepath.Join(home, "data"), "on-volume")
	fakeMountedHome(t, true, nil)
	require.NoError(t, app.PostUnlockInitialize())
	require.Eventually(t, app.connectionService.IsConnected, 10*time.Second, 10*time.Millisecond)
	app.autoConnect(*app.config) // has nothing left to do, and waits for the first one
	require.NoError(t, app.connectionService.Disconnect())
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, seen)
	for _, header := range seen {
		assert.Equal(t, "Bearer on-volume", header)
	}

	app.autoConnect(*app.config)
	assert.False(t, app.connectionService.IsConnected(), "the user's disconnect stays")
}

// A manual unlock of the volume runs the rest of the startup: the connection
// that waited is made with the login on the volume. A barrier on the volume
// still comes first.
func TestApp_UnlockVolume_ContinuesTheStartup(t *testing.T) {
	for name, barrier := range map[string]bool{"plain": false, "barrier": true} {
		t.Run(name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root unlocks without the elevated command")
			}
			var mu sync.Mutex
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, r.Header.Get("Authorization"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok","version":"v"}`))
			}))
			defer srv.Close()
			var home string
			app, window := windowedAppWith(t, func(cfg *GUIConfig) {
				home = os.Getenv("XKEY_HOME")
				require.NoError(t, os.MkdirAll(home, 0700))
				writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
				cfg.SetupComplete = true
				cfg.StorageType = "luks"
				if barrier {
					cfg.StorageType = "barrier"
					cfg.BarrierInitialized = true
					cfg.BarrierStrategy = "passphrase"
				}
				cfg.AppLockOnScreenLock = false
				cfg.ServerAutoConnect = true
				cfg.ServerProtocol = "rest"
				cfg.ServerAddress = srv.Listener.Addr().String()
				cfg.ServerTLSEnabled = false
			})
			app.connectionService.SetServerName("named")
			refused := errors.New("wrong passphrase")
			results := []func() error{
				func() error { return refused },
				func() error { return nil }, // reports success, but nothing is mounted
				func() error {
					require.NoError(t, os.Remove(filepath.Join(home, "xkey.luks")))
					if barrier {
						earlier := services.NewBarrierService(t.TempDir(), lifecycleTestLogger())
						earlier.SetDataDir(filepath.Join(home, "data"))
						require.NoError(t, earlier.Initialize("test-password", "passphrase"))
						require.NoError(t, earlier.Seal())
					}
					saveLoginIn(t, filepath.Join(home, "data"), "on-volume")
					fakeMountedHome(t, true, nil)
					return nil
				},
				func() error { return nil },
			}
			app.storageService.SetElevator(&unlockingElevator{unlock: func() error {
				next := results[0]
				results = results[1:]
				return next()
			}})
			logs := captureLog(app)
			app.startup(app.ctx)
			t.Cleanup(func() { app.shutdown(context.Background()) })
			require.Eventually(t, func() bool { return logs.Contains("auto-connect waits for the login store") },
				10*time.Second, 10*time.Millisecond)
			lockedEvents := func() (n int) {
				for _, event := range window.Events() {
					if event == string(events.EventBarrierLocked) {
						n++
					}
				}
				return n
			}

			require.ErrorIs(t, app.storageService.UnlockVolume("strongpassphrase"), refused)
			require.NoError(t, app.storageService.UnlockVolume("strongpassphrase"))
			assert.False(t, app.dataReady.Load(), "the volume is still locked")
			assert.Zero(t, lockedEvents())

			require.NoError(t, app.storageService.UnlockVolume("strongpassphrase"))
			if barrier {
				assert.NotZero(t, lockedEvents(), "the window asks for the password of the barrier")
				assert.False(t, app.dataReady.Load())
				assert.False(t, app.connectionService.IsConnected())
				require.NoError(t, app.barrierService.Unseal("test-password", "passphrase"))
			}
			assert.True(t, app.dataReady.Load())
			assert.Contains(t, window.Events(), string(events.EventDataDirInitialized), "the window reads the data")
			require.Eventually(t, app.connectionService.IsConnected, 10*time.Second, 10*time.Millisecond)
			app.autoConnect(*app.config) // has nothing left to do, and waits for the first one

			// The startup is over: another unlock does not run it again.
			before := lockedEvents()
			require.NoError(t, app.storageService.UnlockVolume("strongpassphrase"))
			assert.Equal(t, before, lockedEvents())
			assert.False(t, logs.Contains("failed to initialize data directory"))
			notices := 1 // the volume alone does not keep the passkeys
			if barrier {
				notices = 0
			}
			assert.Equal(t, notices, logs.Count(sessionOnlyPasskeyNotice))
			assert.Zero(t, logs.Count(memoryEnginePasskeyNotice))

			require.NoError(t, app.connectionService.Disconnect())
			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, seen)
			for _, header := range seen {
				assert.Equal(t, "Bearer on-volume", header)
			}
		})
	}
}

// The data directory can be open before the unlock is asked for: the volume was
// mounted from outside. The startup is then not run a second time.
func TestApp_UnlockVolume_AfterTheDataDirIsOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root unlocks without the elevated command")
	}
	var home string
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		home = os.Getenv("XKEY_HOME")
		require.NoError(t, os.MkdirAll(home, 0700))
		writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
		cfg.SetupComplete = true
		cfg.StorageType = "luks"
		cfg.AppLockOnScreenLock = false
	})
	app.storageService.SetElevator(&unlockingElevator{unlock: func() error { return nil }})
	logs := captureLog(app)
	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })

	require.NoError(t, os.Remove(filepath.Join(home, "xkey.luks")))
	fakeMountedHome(t, true, nil)
	require.NoError(t, app.PostUnlockInitialize())
	require.NoError(t, app.storageService.UnlockVolume("strongpassphrase"))
	assert.False(t, logs.Contains("failed to initialize data directory"))
}

// The login store can lie on another file system than the data directory it is
// in. It is then neither opened nor used any longer.
func TestLoginStore_OffTheVolume(t *testing.T) {
	for name, link := range map[string]bool{"mounted": false, "symlink": true} {
		t.Run(name, func(t *testing.T) {
			home, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			t.Setenv("XKEY_HOME", home)
			t.Setenv("XKEY_DATA_DIR", "")
			fakeMountedHome(t, true, nil)
			auth, kept := filepath.Join(home, "data", "auth"), filepath.Join(home, "kept")
			entry := &tokenstore.TokenEntry{ServerURL: loginStoreServer, Token: "saved", ExpiresAt: time.Now().Add(time.Hour)}
			used := &loginStore{resolve: dataDir}
			require.NoError(t, used.Save(t.Context(), entry))
			require.NoError(t, os.Rename(auth, kept))

			target := auth
			if link {
				target = t.TempDir()
				require.NoError(t, os.Symlink(target, auth))
			} else {
				require.NoError(t, os.Mkdir(auth, 0700))
				fakeDevice(t, auth)
			}
			for name, store := range map[string]*loginStore{"new": {resolve: dataDir}, "in use": used} {
				assert.ErrorIs(t, store.Save(t.Context(), entry), errDataDirOffVolume, name)
				_, err := store.List(t.Context())
				assert.ErrorIs(t, err, errDataDirOffVolume, name)
				_, err = store.Load(t.Context(), loginStoreServer)
				assert.ErrorIs(t, err, errDataDirOffVolume, name)
			}
			files, err := os.ReadDir(target)
			require.NoError(t, err)
			assert.Empty(t, files)
		})
	}
}

// Without a store there is no login; a store that cannot be opened is not a
// missing one.
func TestLoginStore_Reads(t *testing.T) {
	dir := t.TempDir()
	store := &loginStore{resolve: func() (string, error) { return dir, nil }}
	_, err := store.Load(t.Context(), loginStoreServer)
	assert.ErrorIs(t, err, tokenstore.ErrTokenNotFound)

	require.NoError(t, os.Symlink(filepath.Join(dir, "missing", "store"), filepath.Join(dir, "auth")))
	_, err = store.List(t.Context())
	assert.ErrorIs(t, err, errLoginStoreUnavailable)
	require.NoError(t, os.Remove(filepath.Join(dir, "auth")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "auth"), nil, 0600))
	_, err = store.Load(t.Context(), loginStoreServer)
	assert.ErrorIs(t, err, errLoginStoreUnavailable)
}

// A login saved in a directory that could not be used at the start is found
// once the directory is repaired, without a restart.
func TestApp_RepairedDataDirectory_FindsTheLogin(t *testing.T) {
	moved := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(moved, []byte("x"), 0600))
	app, _ := windowedAppWith(t, func(cfg *GUIConfig) {
		t.Setenv("XKEY_DATA_DIR", moved)
		cfg.SetupComplete = false
		cfg.AppLockOnScreenLock = false
	})
	app.startup(app.ctx)
	t.Cleanup(func() { app.shutdown(context.Background()) })
	requireLoginUnavailable(t, app)

	require.NoError(t, os.Remove(moved))
	saveLoginIn(t, moved, "repaired")
	requireLogin(t, app, "repaired")
}

// The store reports a directory that cannot be used to a writer, makes itself
// for the first login, and stays closed.
func TestLoginStore_Writes(t *testing.T) {
	dir, unusable := t.TempDir(), errors.New("unusable")
	resolveErr := unusable
	store := &loginStore{resolve: func() (string, error) { return dir, resolveErr }}
	entry := &tokenstore.TokenEntry{ServerURL: loginStoreServer, Token: "saved", ExpiresAt: time.Now().Add(time.Hour)}
	assert.ErrorIs(t, store.Save(t.Context(), entry), unusable)
	assert.ErrorIs(t, store.Delete(t.Context(), loginStoreServer), unusable)

	resolveErr = nil
	assert.ErrorIs(t, store.Delete(t.Context(), loginStoreServer), tokenstore.ErrTokenNotFound)
	assert.NoDirExists(t, filepath.Join(dir, "auth"))
	require.NoError(t, store.Save(t.Context(), entry))
	loaded, err := store.Load(t.Context(), loginStoreServer)
	require.NoError(t, err)
	assert.Equal(t, "saved", loaded.Token)
	require.NoError(t, store.Delete(t.Context(), loginStoreServer))

	require.NoError(t, store.Close())
	assert.ErrorIs(t, store.Save(t.Context(), entry), tokenstore.ErrStoreClosed)
}

// registerServerIn registers a server under dataDir as `xkey auth register`
// does, in the directory of the login store.
func registerServerIn(t *testing.T, dataDir string) {
	t.Helper()
	backend, err := xkmssdk.NewFileStorageBackend(filepath.Join(dataDir, "auth"))
	require.NoError(t, err)
	registry, err := serverregistry.NewBackendServerRegistry(backend, "servers/")
	require.NoError(t, err)
	require.NoError(t, registry.Register(context.Background(), &serverregistry.ServerEntry{
		URL: loginStoreServer, Name: "test",
	}))
	require.NoError(t, registry.Close())
	require.NoError(t, backend.Close())
}

// The login store in use can exist before start-up looks for data left in the
// home. An opened store without a login is not data.
func TestApp_Startup_WarnsOfLoginsLeftInTheHome(t *testing.T) {
	for name, tc := range map[string]struct {
		oldLogin, newLogin, newData bool
		oldServer, newServer        bool // a registration without a login
		warnedSubdir                string
		want                        int
	}{
		"old login, new directory is empty":         {oldLogin: true, want: 1},
		"old login, new directory holds other data": {oldLogin: true, newData: true, warnedSubdir: "auth", want: 1},
		"both hold a login":                         {oldLogin: true, newLogin: true},
		"old login store was never used":            {},
		"old login, new store holds a registration": {oldLogin: true, newServer: true, warnedSubdir: "auth", want: 1},
		"old store holds only a registration":       {oldServer: true, newData: true},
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
			if tc.oldServer {
				registerServerIn(t, old)
			}
			if tc.newServer {
				registerServerIn(t, moved)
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

// A directory that exists and cannot be read is not an empty one: the log
// names it, and no warning is given.
func TestApp_WarnDataLeftInHome_UnreadableDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		file    string // stands in for a directory
		present string // a file with data
	}{
		"directory in the home":                      {file: "home/data"},
		"directory in use":                           {file: "moved", present: "home/data/kept"},
		"login store in the home without its marker": {file: "moved/auth", present: "home/data/auth/kept"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("XKEY_HOME", filepath.Join(root, "home"))
			for _, path := range []string{tc.file, tc.present} {
				if path == "" {
					continue
				}
				path = filepath.Join(root, path)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
				require.NoError(t, os.WriteFile(path, []byte("x"), 0600))
			}
			app := &App{}
			logs := captureLog(app)

			app.warnDataLeftInHome(filepath.Join(root, "moved"))

			assert.False(t, logs.Contains("data directory is empty"))
			assert.True(t, logs.Contains("cannot tell whether the xKey home holds data"))
			named := filepath.Join(root, tc.file)
			if tc.file == "moved/auth" {
				named = filepath.Join(root, "home", "data", "auth")
			}
			assert.True(t, logs.Contains(" path="+named+" "))
			assert.False(t, app.homeDataChecked, "no answer yet")
		})
	}
}

// A login store that is not on the encrypted volume is not opened for the
// comparison either, and its content is no answer.
func TestApp_WarnDataLeftInHome_OffTheVolume(t *testing.T) {
	for _, off := range []string{"home/data/auth", "home/moved/auth", "home/data"} {
		for name, link := range map[string]bool{"mounted": false, "symlink": true} {
			t.Run(off+" "+name, func(t *testing.T) {
				root, err := filepath.EvalSymlinks(t.TempDir())
				require.NoError(t, err)
				t.Setenv("XKEY_HOME", filepath.Join(root, "home"))
				fakeMountedHome(t, true, nil)
				entry := &tokenstore.TokenEntry{ServerURL: loginStoreServer, Token: "saved", ExpiresAt: time.Now().Add(time.Hour)}
				for _, dir := range []string{"home/data", "home/moved"} {
					dir = filepath.Join(root, dir)
					require.NoError(t, os.MkdirAll(dir, 0700))
					store := &loginStore{resolve: func() (string, error) { return dir, nil }}
					require.NoError(t, store.Save(t.Context(), entry))
					require.NoError(t, store.Close())
				}
				dir := filepath.Join(root, off)
				if link {
					require.NoError(t, os.Rename(dir, filepath.Join(root, "elsewhere")))
					require.NoError(t, os.Symlink(filepath.Join(root, "elsewhere"), dir))
				} else {
					fakeDevice(t, dir)
				}
				app := &App{}
				logs := captureLog(app)

				app.warnDataLeftInHome(filepath.Join(root, "home", "moved"))

				assert.True(t, logs.Contains("cannot tell whether the xKey home holds data"))
				assert.True(t, logs.Contains(" path="+dir+" "))
				assert.True(t, logs.Contains(errDataDirOffVolume.Error()))
				assert.False(t, logs.Contains("data directory is empty"))
				assert.False(t, app.homeDataChecked, "no answer yet")
			})
		}
	}
}

// A comparison that failed is made again, and one that warned is not.
func TestApp_WarnDataLeftInHome_TriesAgainAfterAnError(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XKEY_HOME", filepath.Join(root, "home"))
	old, moved := filepath.Join(root, "home", "data"), filepath.Join(root, "moved")
	require.NoError(t, os.MkdirAll(filepath.Dir(old), 0700))
	require.NoError(t, os.WriteFile(old, []byte("x"), 0600)) // a file in place of the directory
	app := &App{}
	logs := captureLog(app)

	app.warnDataLeftInHome(moved)
	require.True(t, logs.Contains("cannot tell whether the xKey home holds data"))
	require.False(t, logs.Contains("data directory is empty"))

	require.NoError(t, os.Remove(old))
	require.NoError(t, os.Mkdir(old, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(old, "kept"), []byte("x"), 0600))
	app.warnDataLeftInHome(moved)
	app.warnDataLeftInHome(moved)
	assert.Equal(t, 1, strings.Count(logs.buf.String(), "data directory is empty"))
	assert.True(t, app.homeDataChecked)
}

// The directory in the home is not compared with itself.
func TestApp_WarnDataLeftInHome_DefaultDirectory(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	app := &App{}
	logs := captureLog(app)

	app.warnDataLeftInHome(filepath.Join(os.Getenv("XKEY_HOME"), "data"))

	assert.False(t, app.homeDataChecked)
	assert.False(t, logs.Contains("xKey home holds data"))
}

func TestHasFiles(t *testing.T) {
	root := t.TempDir()
	found, err := hasFiles(filepath.Join(root, "missing"))
	require.NoError(t, err)
	assert.False(t, found, "a missing directory is empty")

	file := filepath.Join(root, "sub", "file")
	require.NoError(t, os.Mkdir(filepath.Dir(file), 0700))
	found, err = hasFiles(root)
	require.NoError(t, err)
	assert.False(t, found, "directories are not data")

	require.NoError(t, os.WriteFile(file, nil, 0600))
	found, err = hasFiles(root)
	require.NoError(t, err)
	assert.True(t, found)

	_, err = hasFiles(file)
	var pathErr *os.PathError
	assert.ErrorAs(t, err, &pathErr, "a directory that cannot be read is not empty")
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
