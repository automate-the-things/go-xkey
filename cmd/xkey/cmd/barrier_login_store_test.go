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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/tokenstore"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

const keptLoginServer = "https://xkms.example.test"

// loggedInDataDir returns the data directory of the barrier commands after
// `xkey auth login` stored a login in it.
func loggedInDataDir(t *testing.T) string {
	t.Helper()
	dir := isolateBarrier(t)
	t.Setenv("XKEY_DATA_DIR", dir)
	storeKeptLogin(t)
	return dir
}

// storeKeptLogin stores the login that requireLoginKept looks for.
func storeKeptLogin(t *testing.T) {
	t.Helper()
	store, closeStore, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer closeStore()
	now := time.Now()
	require.NoError(t, store.Save(t.Context(), &tokenstore.TokenEntry{
		ServerURL: keptLoginServer, Token: "kept-login", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

// requireLoginKept opens the login store as the auth commands do.
func requireLoginKept(t *testing.T, dir string) {
	t.Helper()
	store, closeStore, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer closeStore()
	entry, err := store.Load(t.Context(), keptLoginServer)
	require.NoError(t, err)
	assert.Equal(t, "kept-login", entry.Token)
	assert.NoDirExists(t, dir+".login-store")
}

func TestRunBarrierInit_OverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	pipeBarrier(t, "correct-horse", "correct-horse")
	_, err := runBarrierCmd(t, runBarrierInit)
	require.NoError(t, err)
	assert.True(t, barrierRootKeyExists(dir))
	requireLoginKept(t, dir)

	pipeBarrier(t, "correct-horse")
	_, err = runBarrierCmd(t, runBarrierUnseal)
	require.NoError(t, err)
}

func TestRunBarrierInit_RefusesOtherEntries(t *testing.T) {
	dir := loggedInDataDir(t)
	notes := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(notes, []byte("mine"), 0600))

	out, err := runBarrierCmd(t, runBarrierInit)
	var barrierErr *BarrierError
	require.ErrorAs(t, err, &barrierErr)
	assert.Equal(t, "create_storage", barrierErr.Operation)
	var foreign *xhome.ForeignEntriesError
	require.ErrorAs(t, err, &foreign)
	assert.Equal(t, []string{"notes.txt"}, foreign.Entries)
	assert.ErrorContains(t, err, "notes.txt")
	assert.Empty(t, out, "refused before the password is asked")

	data, err := os.ReadFile(notes)
	require.NoError(t, err)
	assert.Equal(t, "mine", string(data))
	requireLoginKept(t, dir)
}

// requireOnlyLoginStore requires dir to hold the login store, still readable,
// and nothing else but the lock file that the storage engine leaves when it
// refuses a directory.
func requireOnlyLoginStore(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		assert.Contains(t, []string{xhome.AuthDirName, ".qrdb-file-lock"}, entry.Name(), "the check makes no storage")
	}
	requireLoginKept(t, dir)
}

func TestBarrierStatus_OverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	out, err := runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	assert.Contains(t, out, "Barrier Status: Not Initialized")
	assert.Contains(t, out, "Run 'xkey barrier init' to initialize the barrier.")
	requireOnlyLoginStore(t, dir)
}

// The storage engine may leave its lock file in a directory that it refuses.
// That file is no store: a second status answers as the first did, and the
// barrier can still be initialized.
func TestBarrierStatus_TwiceOverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	first, err := runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	assert.Contains(t, first, "Barrier Status: Not Initialized")

	second, err := runBarrierCmd(t, runBarrierStatus)
	require.NoError(t, err)
	assert.Equal(t, first, second)
	requireOnlyLoginStore(t, dir)

	pipeBarrier(t, "correct-horse", "correct-horse")
	_, err = runBarrierCmd(t, runBarrierInit)
	require.NoError(t, err)
	assert.True(t, barrierRootKeyExists(dir))
	requireLoginKept(t, dir)
}

func TestRunBarrierSeal_OverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	_, err := runBarrierCmd(t, runBarrierSeal)
	require.EqualError(t, err, "barrier: check_initialized: barrier not initialized, run 'xkey barrier init' first")
	requireOnlyLoginStore(t, dir)
}

func TestRunBarrierUnseal_OverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	_, err := runBarrierCmd(t, runBarrierUnseal)
	require.EqualError(t, err, "barrier: check_initialized: barrier not initialized, run 'xkey barrier init' first")
	requireOnlyLoginStore(t, dir)
}

// TestBarrierCommands_OtherEntryBesideLoginStore requires a directory with an
// entry of others to stay a failed check that keeps the refusal.
func TestBarrierCommands_OtherEntryBesideLoginStore(t *testing.T) {
	for name, run := range map[string]func(*cobra.Command, []string) error{
		"status": runBarrierStatus,
		"seal":   runBarrierSeal,
		"unseal": runBarrierUnseal,
	} {
		t.Run(name, func(t *testing.T) {
			dir := loggedInDataDir(t)
			notes := filepath.Join(dir, "notes.txt")
			require.NoError(t, os.WriteFile(notes, []byte("mine"), 0600))
			var refusal error
			engine := openBarrierStorage
			setBarrierFlagForTest(t, &openBarrierStorage, func(dataDir string) (backend xkms.StorageBackend, err error) {
				backend, refusal = engine(dataDir)
				return backend, refusal
			})

			out, err := runBarrierCmd(t, run)
			require.True(t, xhome.IsForeignDirError(refusal))
			requireFailedRootKeyCheck(t, out, err, refusal)
			assert.Empty(t, out)
			assert.FileExists(t, notes)
			requireLoginKept(t, dir)
		})
	}
}

// A barrier init that fails after its storage is made keeps the login, and can
// be run again.
func TestRunBarrierInit_FailsOverLoginStore(t *testing.T) {
	dir := loggedInDataDir(t)
	pipeBarrier(t, "correct-horse", "another-pass")
	_, err := runBarrierCmd(t, runBarrierInit)
	require.Error(t, err)
	assert.False(t, barrierRootKeyExists(dir))
	requireLoginKept(t, dir)

	pipeBarrier(t, "correct-horse", "correct-horse")
	_, err = runBarrierCmd(t, runBarrierInit)
	require.NoError(t, err)
	requireLoginKept(t, dir)
}

// barrier init stopped between the two renames: every way to find the data
// directory puts the login store back before a store in it is opened.
func TestResolveDataDir_RestoresLoginStore(t *testing.T) {
	for name, tt := range map[string]struct {
		resolve  func(flag string) (string, error)
		override bool
	}{
		"override":          {resolveDataDir, true},
		"override existing": {resolveDataDirExisting, true},
		"home":              {resolveDataDir, false},
		"home existing":     {resolveDataDirExisting, false},
	} {
		t.Run(name, func(t *testing.T) {
			isolateBarrier(t)
			home := t.TempDir()
			t.Setenv("XKEY_HOME", home)
			dir := filepath.Join(home, "data")
			require.NoError(t, os.Mkdir(dir, 0700))
			require.NoError(t, os.Mkdir(dir+".login-store", 0700))
			flag := ""
			if tt.override {
				flag = dir
			}
			got, err := tt.resolve(flag)
			require.NoError(t, err)
			assert.Equal(t, dir, got)
			assert.DirExists(t, filepath.Join(dir, xhome.AuthDirName))
			assert.NoDirExists(t, dir+".login-store")
		})
	}
}

// The commands that find the data directory in their own way put the login
// store back too, and never over one that is there.
func TestOwnDataDirResolution_RestoresLoginStore(t *testing.T) {
	for name, use := range map[string]func(t *testing.T, dir string){
		"fido2": func(t *testing.T, dir string) {
			got, err := fido2BarrierDataDir()
			require.NoError(t, err)
			assert.Equal(t, dir, got)
		},
		"device": func(t *testing.T, _ string) {
			_, closeBarrier, err := openDeviceBarrier(deviceBarrierCommand(t))
			require.NoError(t, err)
			closeBarrier()
		},
		"device with password": func(t *testing.T, _ string) {
			_, _, err := openDeviceBarrierWithPassword("correct-horse")
			require.ErrorIs(t, err, ErrDeviceBarrierNotInitialized)
		},
		"ssh": func(t *testing.T, dir string) {
			withCLIHome(t)
			home, err := xhome.Resolve()
			require.NoError(t, err)
			resolvedHome = home
			got, err := resolveXKeySSHDataDir()
			require.NoError(t, err)
			assert.Equal(t, dir, got)
		},
		"extension serve": func(t *testing.T, _ string) {
			enableLocalAppAccessForTest(t)
			socketPath := filepath.Join(privateTempDir(t), "serve.sock")
			_, stop := startServe(t, serveRunCmd(t, socketPath, true), socketPath)
			stop()
		},
	} {
		for _, present := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/login store present %t", name, present), func(t *testing.T) {
				dir := filepath.Join(isolateDeviceBarrierHome(t), "data")
				store, aside := filepath.Join(dir, xhome.AuthDirName), dir+".login-store"
				require.NoError(t, os.Mkdir(dir, 0700))
				require.NoError(t, os.Mkdir(aside, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(aside, "entry"), []byte("aside"), 0600))
				want := "aside"
				if present {
					want = "present"
					require.NoError(t, os.Mkdir(store, 0700))
					require.NoError(t, os.WriteFile(filepath.Join(store, "entry"), []byte(want), 0600))
				}

				use(t, dir)

				data, err := os.ReadFile(filepath.Join(store, "entry"))
				require.NoError(t, err)
				assert.Equal(t, want, string(data))
				if present {
					assert.FileExists(t, filepath.Join(aside, "entry"))
				} else {
					assert.NoDirExists(t, aside)
				}
			})
		}
	}
}
