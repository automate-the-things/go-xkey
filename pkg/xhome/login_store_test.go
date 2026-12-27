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

package xhome

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

var errLoginStoreTest = errors.New("test failure")

// newLoginDataDir returns a data directory whose one entry is a login store.
func newLoginDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, AuthDirName), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, AuthDirName, "token"), []byte("login"), 0600))
	return dir
}

// openEngine returns an open function for MakeStorage and counts its calls.
func openEngine(dir string, calls *int) func() error {
	return func() error {
		*calls++
		backend, err := xkms.NewFileStorageBackend(dir)
		if err != nil {
			return err
		}
		return backend.Close()
	}
}

func assertLoginInPlace(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, AuthDirName, "token"))
	require.NoError(t, err)
	assert.Equal(t, "login", string(data))
	assert.NoDirExists(t, dir+loginStoreAsideSuffix)
}

// replaceLoginStoreCalls restores the replaceable calls after the test.
func replaceLoginStoreCalls(t *testing.T) {
	t.Helper()
	rename, sync := renameLoginStore, syncDirectory
	t.Cleanup(func() { renameLoginStore, syncDirectory = rename, sync })
}

func TestMakeStorage_OnlyLoginStore(t *testing.T) {
	replaceLoginStoreCalls(t)
	var synced []string
	syncDirectory = func(dir string) error {
		synced = append(synced, dir)
		return syncDir(dir)
	}
	dir := newLoginDataDir(t)
	require.NoError(t, os.Mkdir(filepath.Join(dir, lostAndFoundDir), 0700))
	parent := filepath.Dir(dir)

	calls := 0
	require.NoError(t, MakeStorage(dir, openEngine(dir, &calls)))
	assert.Equal(t, 2, calls)
	assertLoginInPlace(t, dir)
	assert.Equal(t, []string{parent, dir, dir, parent}, synced, "both directories, after each rename")

	require.NoError(t, MakeStorage(dir, openEngine(dir, &calls)))
	assert.Equal(t, 3, calls, "storage that is there opens at once")
	assertLoginInPlace(t, dir)
}

func TestMakeStorage_ThroughSymlink(t *testing.T) {
	dir := newLoginDataDir(t)
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(dir, link))
	calls := 0
	require.NoError(t, MakeStorage(link, openEngine(link, &calls)))
	assertLoginInPlace(t, dir)
}

func TestMakeStorage_OtherEntries(t *testing.T) {
	dir := newLoginDataDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "trust"), 0700))
	calls := 0
	err := MakeStorage(dir, openEngine(dir, &calls))
	var foreign *ForeignEntriesError
	require.ErrorAs(t, err, &foreign)
	assert.Equal(t, []string{"notes.txt", "trust"}, foreign.Entries)
	assert.ErrorContains(t, err, "notes.txt, trust")
	assert.True(t, IsForeignDirError(err))
	assert.Equal(t, 1, calls)

	data, err := os.ReadFile(filepath.Join(dir, "notes.txt"))
	require.NoError(t, err)
	assert.Equal(t, "mine", string(data))
	assert.DirExists(t, filepath.Join(dir, "trust"))
	assertLoginInPlace(t, dir)
}

func TestCheckStorage(t *testing.T) {
	dir := newLoginDataDir(t)
	calls := 0
	open := openEngine(dir, &calls)
	require.NoError(t, CheckStorage(filepath.Join(dir, "missing"), open))
	require.NoError(t, CheckStorage(dir, open))
	assert.Zero(t, calls, "nothing is made beside the login store")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0600))
	var foreign *ForeignEntriesError
	require.ErrorAs(t, CheckStorage(dir, open), &foreign)
	assert.Equal(t, []string{"notes.txt"}, foreign.Entries)
	assertLoginInPlace(t, dir)

	require.NoError(t, os.Rename(filepath.Join(dir, "notes.txt"), dir+".notes"))
	require.NoError(t, MakeStorage(dir, open))
	require.NoError(t, CheckStorage(dir, open), "the engine opens its own storage")
}

// A login store that is a file or a symlink is an entry like any other.
func TestMakeStorage_LoginStoreNotADirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(dir, AuthDirName)))
	calls := 0
	var foreign *ForeignEntriesError
	require.ErrorAs(t, MakeStorage(dir, openEngine(dir, &calls)), &foreign)
	assert.Equal(t, []string{AuthDirName}, foreign.Entries)
}

func TestMakeStorage_NothingToMove(t *testing.T) {
	calls := 0
	missing := filepath.Join(t.TempDir(), "data")
	require.NoError(t, MakeStorage(missing, openEngine(missing, &calls)))
	assert.Zero(t, calls)
	assert.NoDirExists(t, missing)

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	require.Error(t, MakeStorage(filepath.Join(file, "data"), openEngine(file, &calls)))
	assert.Zero(t, calls)

	dir := newLoginDataDir(t)
	assert.ErrorIs(t, MakeStorage(dir, func() error { return errLoginStoreTest }), errLoginStoreTest)
	assertLoginInPlace(t, dir)
}

// The login store can go while the engine looks at the directory.
func TestMakeStorage_ChangedAfterRefusal(t *testing.T) {
	for name, moved := range map[string]string{"login store gone": AuthDirName, "directory gone": ""} {
		t.Run(name, func(t *testing.T) {
			dir := newLoginDataDir(t)
			calls := 0
			open := openEngine(dir, &calls)
			err := MakeStorage(dir, func() error {
				refusal := open()
				require.NoError(t, os.Rename(filepath.Join(dir, moved), dir+".moved"))
				return refusal
			})
			assert.True(t, moved == "" || IsForeignDirError(err))
			assert.Error(t, err)
			assert.Equal(t, 1, calls)
		})
	}
}

func TestMakeStorage_OpenFails(t *testing.T) {
	dir := newLoginDataDir(t)
	calls := 0
	open := openEngine(dir, &calls)
	err := MakeStorage(dir, func() error {
		if calls == 0 {
			return open()
		}
		assert.NoDirExists(t, filepath.Join(dir, AuthDirName))
		return errLoginStoreTest
	})
	assert.ErrorIs(t, err, errLoginStoreTest)
	assertLoginInPlace(t, dir)
}

func TestMakeStorage_RenameOrSyncFails(t *testing.T) {
	replaceLoginStoreCalls(t)
	dir := newLoginDataDir(t)
	calls := 0

	renameLoginStore = func(string, string) error { return errLoginStoreTest }
	assert.ErrorIs(t, MakeStorage(dir, openEngine(dir, &calls)), errLoginStoreTest)
	assertLoginInPlace(t, dir)

	renameLoginStore = os.Rename
	syncDirectory = func(string) error { return errLoginStoreTest }
	assert.ErrorIs(t, MakeStorage(dir, openEngine(dir, &calls)), errLoginStoreTest)
	assertLoginInPlace(t, dir)
	assert.Equal(t, 2, calls, "the engine is not opened again")
}

// Something has the name beside the data directory already.
func TestMakeStorage_AsideTaken(t *testing.T) {
	dir := newLoginDataDir(t)
	aside := dir + loginStoreAsideSuffix
	require.NoError(t, os.Mkdir(aside, 0700))
	calls := 0
	err := MakeStorage(dir, openEngine(dir, &calls))
	assert.ErrorIs(t, err, ErrLoginStoreConflict)
	assert.ErrorContains(t, err, aside)
	assert.DirExists(t, aside)
	assert.FileExists(t, filepath.Join(dir, AuthDirName, "token"))
}

// A stop between the two renames is repaired at the next start.
func TestRestoreLoginStore_AfterStop(t *testing.T) {
	replaceLoginStoreCalls(t)
	dir := newLoginDataDir(t)
	renames := 0
	renameLoginStore = func(from, to string) error {
		if renames++; renames > 1 {
			return errLoginStoreTest
		}
		return os.Rename(from, to)
	}
	calls := 0
	assert.ErrorIs(t, MakeStorage(dir, openEngine(dir, &calls)), errLoginStoreTest)
	assert.NoDirExists(t, filepath.Join(dir, AuthDirName))
	assert.FileExists(t, filepath.Join(dir+loginStoreAsideSuffix, "token"))

	assert.ErrorIs(t, RestoreLoginStore(dir), errLoginStoreTest)
	renameLoginStore = os.Rename
	require.NoError(t, RestoreLoginStore(dir))
	assertLoginInPlace(t, dir)
	require.NoError(t, RestoreLoginStore(dir))
	assertLoginInPlace(t, dir)
}

// A login store in the data directory is never replaced.
func TestRestoreLoginStore_NothingOverwritten(t *testing.T) {
	dir := newLoginDataDir(t)
	aside := dir + loginStoreAsideSuffix
	require.NoError(t, os.Mkdir(aside, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(aside, "token"), []byte("older"), 0600))
	require.NoError(t, RestoreLoginStore(dir))
	for path, want := range map[string]string{filepath.Join(dir, AuthDirName): "login", aside: "older"} {
		data, err := os.ReadFile(filepath.Join(path, "token"))
		require.NoError(t, err)
		assert.Equal(t, want, string(data))
	}
}

func TestRestoreLoginStore_NotOurs(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "data")
	require.NoError(t, RestoreLoginStore(missing))
	assert.NoDirExists(t, missing)

	dir := t.TempDir()
	aside := dir + loginStoreAsideSuffix
	require.NoError(t, os.WriteFile(aside, nil, 0600))
	require.NoError(t, RestoreLoginStore(dir))
	assert.FileExists(t, aside)
	assert.NoDirExists(t, filepath.Join(dir, AuthDirName))
}

func TestSyncDir_Missing(t *testing.T) {
	assert.ErrorIs(t, syncDir(filepath.Join(t.TempDir(), "gone")), os.ErrNotExist)
}
