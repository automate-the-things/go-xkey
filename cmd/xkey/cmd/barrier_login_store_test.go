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
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	store, closeStore, err := openTokenStore(slog.Default())
	require.NoError(t, err)
	defer closeStore()
	now := time.Now()
	require.NoError(t, store.Save(t.Context(), &tokenstore.TokenEntry{
		ServerURL: keptLoginServer, Token: "kept-login", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	return dir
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
