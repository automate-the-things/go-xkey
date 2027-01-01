// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkey.
//
// go-xkey is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build linux

package services

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
)

// storeContent is all that a password store shows of itself.
type storeContent struct {
	Entries []StaticPasswordEntry
	Folders []string
}

func contentOf(t *testing.T, svc *StaticPasswordService) storeContent {
	t.Helper()
	entries, err := svc.ListPasswords()
	require.NoError(t, err)
	slices.SortFunc(entries, func(a, b StaticPasswordEntry) int { return strings.Compare(a.ID, b.ID) })
	folders, err := svc.ListFolders()
	require.NoError(t, err)
	slices.Sort(folders)
	return storeContent{Entries: entries, Folders: folders}
}

// places returns folder/name of each entry, sorted.
func (c storeContent) places() []string {
	var places []string
	for _, e := range c.Entries {
		places = append(places, e.FolderPath+"/"+e.Name)
	}
	slices.Sort(places)
	return places
}

// fillStore adds the entries Work/one and Work/two and the empty folder
// Work/Empty to svc, and returns the entry Work/one.
func fillStore(t *testing.T, svc *StaticPasswordService) StaticPasswordEntry {
	t.Helper()
	one, err := svc.AddPassword(AddPasswordParams{Name: "one", FolderPath: "Work", Password: "first"})
	require.NoError(t, err)
	_, err = svc.AddPassword(AddPasswordParams{Name: "two", FolderPath: "Work", Password: "second"})
	require.NoError(t, err)
	require.NoError(t, svc.CreateFolder("Work/Empty"))
	return *one
}

// writeRestoreFile writes a plain backup with the entries Old/three and Old/four.
func writeRestoreFile(t *testing.T) string {
	t.Helper()
	data, err := json.Marshal([]StaticPasswordEntry{
		{Name: "three", FolderPath: "Old", Password: "third"},
		{Name: "four", FolderPath: "Old", Password: "fourth"},
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "backup.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// storeChange is one kind of change of a store that fillStore has filled.
type storeChange struct {
	name string
	run  func(svc *StaticPasswordService, one StaticPasswordEntry, backup string) error
}

var storeChanges = []storeChange{
	{"add", func(svc *StaticPasswordService, _ StaticPasswordEntry, _ string) error {
		_, err := svc.AddPassword(AddPasswordParams{Name: "new", Password: "x"})
		return err
	}},
	{"add for another service", func(svc *StaticPasswordService, _ StaticPasswordEntry, _ string) error {
		return svc.addEntry(&staticpw.StaticPassword{Name: "new", Password: "x"})
	}},
	{"update", func(svc *StaticPasswordService, one StaticPasswordEntry, _ string) error {
		return svc.UpdatePassword(UpdatePasswordParams{
			ID: one.ID, Name: one.Name, FolderPath: one.FolderPath, Password: "changed",
		}, one.UpdatedAt)
	}},
	{"delete", func(svc *StaticPasswordService, one StaticPasswordEntry, _ string) error {
		return svc.DeletePassword(one.ID, one.UpdatedAt)
	}},
	{"forced delete", func(svc *StaticPasswordService, one StaticPasswordEntry, _ string) error {
		return svc.DeletePasswordForce(one.ID, one.UpdatedAt)
	}},
	{"move", func(svc *StaticPasswordService, one StaticPasswordEntry, _ string) error {
		return svc.MovePassword(one.ID, "Home", one.UpdatedAt)
	}},
	{"create folder", func(svc *StaticPasswordService, _ StaticPasswordEntry, _ string) error {
		return svc.CreateFolder("Home")
	}},
	{"rename folder", func(svc *StaticPasswordService, _ StaticPasswordEntry, _ string) error {
		return svc.RenameFolder("Work", "Job")
	}},
	{"delete folder", func(svc *StaticPasswordService, _ StaticPasswordEntry, _ string) error {
		return svc.DeleteFolder("Work")
	}},
	{"restore", func(svc *StaticPasswordService, _ StaticPasswordEntry, backup string) error {
		_, err := svc.RestorePasswords(backup, false, "", "")
		return err
	}},
}

// lockDataDir holds the exclusive lock of dir until the returned function runs.
func lockDataDir(t *testing.T, dir string) (unlock func()) {
	t.Helper()
	lock, err := datadir.Exclusive(dir)
	require.NoError(t, err)
	return func() { require.NoError(t, lock.Close()) }
}

// requireRefused checks that each kind of change is refused with want and leaves
// the store as it is.
func requireRefused(t *testing.T, svc *StaticPasswordService, one StaticPasswordEntry, want error) {
	t.Helper()
	backup := writeRestoreFile(t)
	for _, change := range storeChanges {
		before := contentOf(t, svc)
		assert.ErrorIs(t, change.run(svc, one, backup), want, change.name)
		assert.Equal(t, before, contentOf(t, svc), "%s changed the store", change.name)
	}
}

// TestStaticPasswordService_ChangeRefusedWhileDataDirIsLocked holds the lock of
// a command that moves the data directory. The same change succeeds after it.
func TestStaticPasswordService_ChangeRefusedWhileDataDirIsLocked(t *testing.T) {
	for _, change := range storeChanges {
		t.Run(change.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			one := fillStore(t, v.svc)
			backup := writeRestoreFile(t)
			before := contentOf(t, v.svc)

			unlock := lockDataDir(t, v.dir)
			require.ErrorIs(t, change.run(v.svc, one, backup), ErrStaticPWDataDirLocked)
			require.Equal(t, before, contentOf(t, v.svc))

			unlock()
			require.NoError(t, change.run(v.svc, one, backup))
			require.NotEqual(t, before, contentOf(t, v.svc))
		})
	}
}

// TestStaticPasswordService_ChangeRefusedWithoutItsDataDir covers the other
// states in which the directory at the path is not the one of the store.
func TestStaticPasswordService_ChangeRefusedWithoutItsDataDir(t *testing.T) {
	for _, tt := range []struct {
		name string
		do   func(t *testing.T, v *importVolume)
	}{
		{"another directory", func(t *testing.T, v *importVolume) {
			require.NoError(t, os.Rename(v.dir, v.dir+".old"))
			require.NoError(t, os.Mkdir(v.dir, 0o700))
		}},
		{"removed", func(t *testing.T, v *importVolume) { require.NoError(t, os.RemoveAll(v.dir)) }},
		{"volume made but not mounted", func(t *testing.T, v *importVolume) { v.addContainer(t) }},
		{"lock in progress", func(t *testing.T, v *importVolume) { require.NoError(t, v.svc.imports.beginLock(0)) }},
		{"stores ended", func(_ *testing.T, v *importVolume) { EndImportDir(v.storage) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			one := fillStore(t, v.svc)
			tt.do(t, v)
			requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
		})
	}
}

// TestStaticPasswordService_ChangeAfterUnlock locks the volume by hand and
// unlocks it again.
func TestStaticPasswordService_ChangeAfterUnlock(t *testing.T) {
	v := newImportVolume(t)
	one := fillStore(t, v.svc)

	require.NoError(t, v.storage.LockVolume())
	requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)

	require.NoError(t, v.storage.UnlockVolume("correct horse battery"))
	require.NoError(t, v.svc.DeletePassword(one.ID, one.UpdatedAt))
	assert.False(t, v.busy(), "the change left the directory open")
}

// TestStaticPasswordService_ChangeWithUnknownVolume binds a directory of which
// the system cannot tell whether it is on a volume, as on a system that has no
// encrypted volumes. Imports stay off; the changes by the user do not.
func TestStaticPasswordService_ChangeWithUnknownVolume(t *testing.T) {
	v := newPlainImportDir(t)
	v.storage.mounted = func() (bool, error) { return false, errors.ErrUnsupported }
	require.ErrorIs(t, BindImportDir(v.storage, v.dir), errors.ErrUnsupported)

	one := fillStore(t, v.svc)
	v.requireImport(t, ErrStaticPWImportsLocked)
	assert.False(t, v.busy(), "the directory is still open")

	unlock := lockDataDir(t, v.dir)
	requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
	unlock()
	require.NoError(t, v.svc.CreateFolder("Home"))

	require.NoError(t, os.Rename(v.dir, v.dir+".old"))
	require.NoError(t, os.Mkdir(v.dir, 0o700))
	requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
}

// TestStaticPasswordService_ChangeAsksForTheVolumeAgain binds a directory whose
// volume cannot be looked at. A later look that succeeds decides about the
// changes; one that fails again does not refuse them.
func TestStaticPasswordService_ChangeAsksForTheVolumeAgain(t *testing.T) {
	errLook := errors.New("mount table not readable")
	for _, tt := range []struct {
		name      string
		container bool
		mounted   bool
		lookErr   error
		refused   bool
	}{
		{name: "the look fails again", container: true, lookErr: errLook},
		{name: "locked", container: true, refused: true},
		{name: "no volume"},
		{name: "mounted, with the same directory", container: true, mounted: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			lookErr := errLook
			v.storage.mounted = func() (bool, error) { return tt.mounted, lookErr }
			require.ErrorIs(t, BindImportDir(v.storage, v.dir), errLook)
			one := fillStore(t, v.svc)
			if tt.container {
				v.addContainer(t)
			}

			lookErr = tt.lookErr
			// On a volume it must be proven that the directory is the same one.
			id := identityOf(t, v.dir)
			if tt.refused || tt.mounted && !id.certainlySame(id) {
				requireRefused(t, v.svc, one, ErrStaticPWDataDirLocked)
			} else {
				require.NoError(t, v.svc.DeletePassword(one.ID, one.UpdatedAt))
				assert.Equal(t, []string{"Work/two"}, contentOf(t, v.svc).places())
			}
			assert.False(t, v.busy(), "the directory is still open")
		})
	}
}

// heldWriteStore stops at its write number holdAt until release is closed. Its
// write number failAt fails.
type heldWriteStore struct {
	staticpw.Store
	holdAt, failAt int
	writes         int // the service makes one write at a time
	held, release  chan struct{}
}

var errHeldWriteFailed = errors.New("write failed")

// holdWrites makes svc use a heldWriteStore over its present store.
func holdWrites(svc *StaticPasswordService, holdAt, failAt int) *heldWriteStore {
	store := &heldWriteStore{
		Store: svc.store, holdAt: holdAt, failAt: failAt,
		held: make(chan struct{}), release: make(chan struct{}),
	}
	svc.SetStore(store)
	return store
}

func (s *heldWriteStore) next() error {
	s.writes++
	if s.writes == s.holdAt {
		close(s.held)
		<-s.release
	}
	if s.writes == s.failAt {
		return errHeldWriteFailed
	}
	return nil
}

func (s *heldWriteStore) Add(pw *staticpw.StaticPassword) error {
	if err := s.next(); err != nil {
		return err
	}
	return s.Store.Add(pw)
}

func (s *heldWriteStore) MoveToFolder(id, folder string) error {
	if err := s.next(); err != nil {
		return err
	}
	return s.Store.MoveToFolder(id, folder)
}

func (s *heldWriteStore) RemoveFolder(path string) error {
	if err := s.next(); err != nil {
		return err
	}
	return s.Store.RemoveFolder(path)
}

// waitsForFlock reports whether this process waits for an exclusive flock(2).
func waitsForFlock(t *testing.T) bool {
	t.Helper()
	locks, err := os.ReadFile("/proc/locks")
	require.NoError(t, err)
	want := []string{"->", "FLOCK", "ADVISORY", "WRITE", strconv.Itoa(os.Getpid())}
	return slices.ContainsFunc(strings.Split(string(locks), "\n"), func(line string) bool {
		fields := strings.Fields(line)
		return len(fields) > len(want) && slices.Equal(fields[1:1+len(want)], want)
	})
}

// TestStaticPasswordService_ExclusiveLockWaitsForTheWholeChange asks for the
// exclusive lock in the middle of a change. It must be granted only after the
// change, with all of its writes done or taken back.
func TestStaticPasswordService_ExclusiveLockWaitsForTheWholeChange(t *testing.T) {
	for _, tt := range []struct {
		name           string
		holdAt, failAt int
		run            func(svc *StaticPasswordService, backup string) error
		wantErr        error
		want           []string
		wantFolders    []string
	}{
		{"add", 1, 0, func(svc *StaticPasswordService, _ string) error {
			_, err := svc.AddPassword(AddPasswordParams{Name: "new", FolderPath: "Work", Password: "x"})
			return err
		}, nil, []string{"Work/new", "Work/one", "Work/two"}, []string{"Work", "Work/Empty"}},
		{"rename folder", 2, 0, func(svc *StaticPasswordService, _ string) error {
			return svc.RenameFolder("Work", "Job")
		}, nil, []string{"Job/one", "Job/two"}, []string{"Job", "Job/Empty"}},
		{"rename folder that is taken back", 2, 2, func(svc *StaticPasswordService, _ string) error {
			return svc.RenameFolder("Work", "Job")
		}, errHeldWriteFailed, []string{"Work/one", "Work/two"}, []string{"Work", "Work/Empty"}},
		{"restore", 2, 0, func(svc *StaticPasswordService, backup string) error {
			_, err := svc.RestorePasswords(backup, false, "", "")
			return err
		}, nil, []string{"Old/four", "Old/three", "Work/one", "Work/two"}, []string{"Old", "Work", "Work/Empty"}},
		// Its entries are deleted when it stops at the record of the folder.
		{"delete folder", 1, 0, func(svc *StaticPasswordService, _ string) error {
			return svc.DeleteFolder("Work")
		}, nil, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newPlainImportDir(t)
			fillStore(t, v.svc)
			backup := writeRestoreFile(t)
			store := holdWrites(v.svc, tt.holdAt, tt.failAt)

			changed := make(chan error, 1)
			go func() { changed <- tt.run(v.svc, backup) }()
			<-store.held

			type grant struct {
				lock *os.File
				err  error
			}
			granted := make(chan grant, 1)
			go func() {
				lock, err := datadir.Exclusive(v.dir)
				granted <- grant{lock, err}
			}()
			// Without the lock of the change it is granted at once.
			assert.Eventually(t, func() bool { return len(granted) > 0 || waitsForFlock(t) },
				10*time.Second, time.Millisecond)
			assert.Empty(t, granted, "granted in the middle of the change")

			close(store.release)
			got := <-granted
			require.NoError(t, got.err)
			// What a command that has the lock now would copy.
			content := contentOf(t, v.svc)
			assert.Equal(t, tt.want, content.places())
			assert.ElementsMatch(t, tt.wantFolders, content.Folders)
			require.NoError(t, got.lock.Close())
			require.ErrorIs(t, <-changed, tt.wantErr)
		})
	}
}

// TestStaticPasswordService_ChangeDoesNotProlongALock holds a change while the
// volume is locked and while the app shuts down. Both keep their time limit.
func TestStaticPasswordService_ChangeDoesNotProlongALock(t *testing.T) {
	v := newImportVolume(t)
	one := fillStore(t, v.svc)
	v.storage.importWait = time.Millisecond
	store := holdWrites(v.svc, 1, 0)
	changed := make(chan error, 1)
	go func() { changed <- v.svc.MovePassword(one.ID, "Home", one.UpdatedAt) }()
	<-store.held

	require.ErrorIs(t, v.storage.LockVolume(), ErrStorageImportWriting)
	assert.Zero(t, v.commands(), "the volume was locked during the change")

	StopPasswordImports(v.svc)
	require.ErrorIs(t, ShutdownPasswordImports(v.svc, time.Millisecond), context.DeadlineExceeded)
	close(store.release)
	require.NoError(t, <-changed)

	requireRefused(t, v.svc, one, ErrStaticPWClosing)
	require.NoError(t, v.storage.LockVolume())
}

// TestStaticPasswordService_ChangeWhileImportsStop saves an entry between the
// begin of the shutdown, which stops the imports, and its wait for the writes.
func TestStaticPasswordService_ChangeWhileImportsStop(t *testing.T) {
	v := newImportVolume(t)
	StopPasswordImports(v.svc)
	v.requireImport(t, ErrStaticPWImportsShutDown)
	fillStore(t, v.svc)
	assert.Equal(t, []string{"Work/one", "Work/two"}, contentOf(t, v.svc).places())
}
