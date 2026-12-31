// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package secretservice

import (
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// folderErrStore is hookedAliasStore with a RemoveFolder and a CreateFolder
// that can fail, and a hook before each RemoveFolder.
type folderErrStore struct {
	hookedAliasStore
	onRemoveFolder  func()
	removeFolderErr error
	createFolderErr error
}

func (s *folderErrStore) CreateFolder(path string) error {
	if s.createFolderErr != nil {
		return s.createFolderErr
	}
	return s.StaticPasswordDAOStore.CreateFolder(path)
}

func (s *folderErrStore) RemoveFolder(path string) error {
	if s.onRemoveFolder != nil {
		s.onRemoveFolder()
	}
	if s.removeFolderErr != nil {
		return s.removeFolderErr
	}
	return s.StaticPasswordDAOStore.RemoveFolder(path)
}

// requireNoSuchObject checks that SetAlias refuses target.
func (c *busClient) requireNoSuchObject(t *testing.T, name string, target dbus.ObjectPath) {
	t.Helper()
	var dbusErr dbus.Error
	err := c.call(ServicePath, ServiceInterface+".SetAlias", []any{name, target})
	require.ErrorAs(t, err, &dbusErr, "%s was accepted", target)
	assert.Equal(t, dbusErrNoSuchObject, dbusErr.Name)
}

// deletes returns the recorded entries of collection deletes.
func (l *recordingAudit) deletes() []audit.Entry {
	var entries []audit.Entry
	for _, entry := range l.recorded() {
		if entry.Operation == audit.OpSecretServiceCollectionDeleted {
			entries = append(entries, entry)
		}
	}
	return entries
}

// requireDetails checks the details of a record of a Delete that began, and
// returns its delete_id.
func requireDetails(t *testing.T, entry audit.Entry, phase, folder string, items int) string {
	t.Helper()
	id, ok := entry.Details["delete_id"].(string)
	require.True(t, ok, "the record has no delete_id")
	require.NotEmpty(t, id)
	require.Equal(t, map[string]any{"phase": phase, "delete_id": id, "folder": folder, "item_count": items}, entry.Details)
	return id
}

// requireStarted checks the record written before the first change of a
// Delete, which must not read as a success, and returns its delete_id.
func requireStarted(t *testing.T, entry audit.Entry, folder string, items int) string {
	t.Helper()
	require.Equal(t, audit.OpSecretServiceCollectionDeleted, entry.Operation)
	require.False(t, entry.Success)
	require.Empty(t, entry.Error)
	return requireDetails(t, entry, "started", folder, items)
}

// requireDeleted checks the record of a Delete that removed the collection, and
// returns its delete_id.
func requireDeleted(t *testing.T, entry audit.Entry, folder string, items int) string {
	t.Helper()
	require.Equal(t, audit.OpSecretServiceCollectionDeleted, entry.Operation)
	require.True(t, entry.Success)
	require.Empty(t, entry.Error)
	return requireDetails(t, entry, "finished", folder, items)
}

// TestDelete_RetryThroughTheDefaultAlias repeats a failed Delete through
// aliases/default, which points at a second folder: whatever step failed, the
// alias stays there, and the passwords of the default folder are kept.
func TestDelete_RetryThroughTheDefaultAlias(t *testing.T) {
	for _, failure := range []string{"folder", "alias", "audit"} {
		t.Run(failure, func(t *testing.T) {
			store := &folderErrStore{hookedAliasStore: hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}}
			c := newBusClient(t, store)
			kept := map[dbus.ObjectPath]string{}
			for _, label := range []string{"One", "Two"} {
				kept[c.mustCreateItem(t, defaultPath, label, nil, "secret of "+label, false)] = "secret of " + label
			}
			work := c.newCollection(t, "Work", "")
			item := c.mustCreateItem(t, work, "Token", nil, "s3cret", false)
			c.setAlias(t, DefaultCollection, work)

			switch failure {
			case "folder":
				store.removeFolderErr = errStoreUnavailable
			case "alias":
				store.onSet = failWrites
			case "audit":
				c.SetAuditLogger(failingAuditLogger{})
			}
			for range 2 {
				require.Error(t, c.deleteCollection(defaultAlias))
				assert.Equal(t, "Work", c.label(t, defaultAlias))
				read, dbusErr := c.ReadAlias(DefaultCollection)
				require.Nil(t, dbusErr)
				assert.Equal(t, work, read)
			}
			c.SetAuditLogger(&recordingAudit{})
			if failure == "folder" {
				assert.Equal(t, "s3cret", c.secret(t, item))
			}

			store.removeFolderErr, store.onSet = nil, nil
			require.NoError(t, c.deleteCollection(defaultAlias))
			c.requireNoObject(t, work)
			assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
			for path, secret := range kept {
				assert.Equal(t, secret, c.secret(t, path))
			}
		})
	}
}

// TestDelete_FailureKeepsTheCollection lets one step of a Delete fail while no
// folder can be created. The call fails, and a new daemon on the same store
// finds the collection with its item and its aliases. A repeated call works.
func TestDelete_FailureKeepsTheCollection(t *testing.T) {
	for _, failure := range []string{"audit", "alias", "folder"} {
		t.Run(failure, func(t *testing.T) {
			store := &folderErrStore{hookedAliasStore: hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}}
			barrier := newTestBarrier(t)
			c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			work := c.newCollection(t, "Work", "")
			item := c.mustCreateItem(t, work, "Token", nil, "s3cret", false)
			c.setAlias(t, "mine", work)
			c.setAlias(t, DefaultCollection, work)

			store.createFolderErr = errStoreUnavailable
			recorded := &recordingAudit{}
			c.SetAuditLogger(recorded)
			switch failure {
			case "audit":
				c.SetAuditLogger(failingAuditLogger{})
			case "alias":
				store.onSet = failWrites
			case "folder":
				store.removeFolderErr = errStoreUnavailable
			}
			require.Error(t, c.deleteCollection(work))
			store.removeFolderErr, store.onSet = nil, nil
			c.SetAuditLogger(recorded)

			records := recorded.deletes()
			if failure == "audit" {
				assert.Empty(t, records)
			} else {
				require.Len(t, records, 2)
				id := requireStarted(t, records[0], "Work", 1)
				assert.False(t, records[1].Success)
				assert.Contains(t, records[1].Error, errStoreUnavailable.Error())
				assert.Equal(t, id, requireDetails(t, records[1], "finished", "Work", 1))
			}

			again := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			for _, client := range []*busClient{c, again} {
				for _, path := range []dbus.ObjectPath{work, mineAlias, defaultAlias} {
					assert.Equal(t, "Work", client.label(t, path))
				}
				assert.Equal(t, "s3cret", client.secret(t, item))
			}
			require.NoError(t, again.deleteCollection(work))
			again.requireNoObject(t, work)
			again.requireUnset(t, "mine")
			again.requireUnset(t, DefaultCollection)
		})
	}
}

// keptItemsStore refuses to delete the items in kept.
type keptItemsStore struct {
	xkms.StaticPasswordStore
	kept map[string]error
}

func (s *keptItemsStore) Delete(id string) error {
	if err := s.kept[id]; err != nil {
		return err
	}
	return s.StaticPasswordStore.Delete(id)
}

// TestDelete_RecordsTheItemsItKeeps deletes a collection with an item the
// store fails to delete and a read-only one. The call succeeds. Its record
// does not count the read-only item, and the other one has a failure record.
func TestDelete_RecordsTheItemsItKeeps(t *testing.T) {
	store := &keptItemsStore{StaticPasswordStore: newMemoryStore(), kept: map[string]error{
		"stuck": errStoreUnavailable,
		"ro":    xkms.ErrStaticPasswordReadOnly,
	}}
	for _, id := range []string{"gone", "stuck", "ro"} {
		require.NoError(t, store.Add(&xkms.StaticPassword{ID: id, Name: id, FolderPath: "Work", Password: "s3cret", ReadOnly: id == "ro"}))
	}
	d := newBusDaemon(t, store).Daemon
	path, err := d.exportCollection("Work")
	require.NoError(t, err)
	recorded := &recordingAudit{}
	d.SetAuditLogger(recorded)

	_, dbusErr := (&collectionObject{daemon: d, path: path, folder: "Work"}).Delete()
	require.Nil(t, dbusErr)

	entries := recorded.recorded()
	require.Len(t, entries, 3)
	id := requireStarted(t, entries[0], "Work", 2)
	assert.Equal(t, id, requireDeleted(t, entries[1], "Work", 2))
	assert.Equal(t, audit.OpSecretServiceItemDeleted, entries[2].Operation)
	assert.False(t, entries[2].Success)
	assert.Equal(t, "Work", entries[2].Details["folder"])
	left, err := store.ListByFolderDirect("Work")
	require.NoError(t, err)
	assert.Len(t, left, 2)
}

// TestRemoveDefaultAlias_ReturnsTheFallbackError removes "default" and a
// second alias while the default collection cannot be exported in its place:
// the client gets the error, every alias keeps its target on the bus and in
// the store, and the same call completes once the export works. The aliases
// are in the table, or in the records an earlier version wrote.
func TestRemoveDefaultAlias_ReturnsTheFallbackError(t *testing.T) {
	names := []string{DefaultCollection, LoginCollection}
	removals := map[string]func(c *busClient) error{
		"SetAlias": func(c *busClient) error {
			return c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")})
		},
		"Delete": func(c *busClient) error { return c.deleteCollection(defaultAlias) },
	}
	for removal, remove := range removals {
		for _, stored := range []string{"table", "old records"} {
			t.Run(removal+" "+stored, func(t *testing.T) {
				store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
				require.NoError(t, store.CreateFolder("Work"))
				if stored == "old records" {
					for _, name := range names {
						require.NoError(t, store.SetAlias(name, "Work"))
					}
					// The start cannot move them into the table.
					store.onSet = failWrites
				}
				c := newBusClient(t, store)
				store.onSet = nil
				work := c.mapper.CollectionPathFromFolder("Work")
				if stored == "table" {
					for _, name := range names {
						c.setAlias(t, name, work)
					}
				}

				failing := true
				hookAliasExport(t, func(d *Daemon, folder string, _ dbus.ObjectPath) error {
					if failing && folder == d.config.DefaultCollectionFolder {
						return errStoreUnavailable
					}
					return nil
				})
				for range 2 {
					require.ErrorContains(t, remove(c), errStoreUnavailable.Error())
					assert.Equal(t, "Work", c.label(t, work))
					for _, name := range names {
						assert.Equal(t, "Work", c.label(t, dbus.ObjectPath(AliasPathPrefix+name)))
						read, dbusErr := c.ReadAlias(name)
						require.Nil(t, dbusErr)
						assert.Equal(t, work, read)
						c.requireStored(t, name, "Work")
						if stored == "old records" {
							folder, found, err := store.GetAlias(name)
							require.NoError(t, err)
							assert.True(t, found, "the old record of %s is lost", name)
							assert.Equal(t, "Work", folder)
						}
					}
				}

				failing = false
				require.NoError(t, remove(c))
				c.requireAlias(t, store, DefaultCollection, "")
				if removal == "Delete" {
					c.requireNoObject(t, work)
					c.requireNoObject(t, AliasPathPrefix+LoginCollection)
				} else {
					c.requireAlias(t, store, LoginCollection, "Work")
				}
			})
		}
	}
}

// requireStored checks that the store names folder as the target of alias.
func (c *busClient) requireStored(t *testing.T, alias, folder string) {
	t.Helper()
	c.aliasMu.Lock()
	defer c.aliasMu.Unlock()
	got, found, err := c.lookupAliasLocked(alias)
	require.NoError(t, err)
	assert.True(t, found, "%s is not stored", alias)
	assert.Equal(t, folder, got)
}

// TestRemoveDefaultAlias_RetryAfterTheRestoreFailed loses the store as well
// while the default collection cannot be exported: the alias is still served
// with its target, and the same call completes the removal.
func TestRemoveDefaultAlias_RetryAfterTheRestoreFailed(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	c.setAlias(t, DefaultCollection, work)

	failing := true
	hookAliasExport(t, func(_ *Daemon, folder string, _ dbus.ObjectPath) error {
		if failing && folder != "Work" {
			store.onSet = failWrites
			return errStoreUnavailable
		}
		return nil
	})
	remove := []any{DefaultCollection, dbus.ObjectPath("/")}
	require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", remove))
	assert.Equal(t, "Work", c.label(t, defaultAlias))
	read, dbusErr := c.ReadAlias(DefaultCollection)
	require.Nil(t, dbusErr)
	assert.Equal(t, work, read)

	failing, store.onSet = false, nil
	require.NoError(t, c.call(ServicePath, ServiceInterface+".SetAlias", remove))
	c.requireAlias(t, store, DefaultCollection, "")
}

// TestRemoveDefaultAlias_KeepsTheStoredTargets removes "default" while the
// export of the default collection, one store write, or both fail. A daemon
// started anew on the store then gives the answers from before the call, also
// when old records name other targets, and a repeated call does its work on the
// collection it was made for.
func TestRemoveDefaultAlias_KeepsTheStoredTargets(t *testing.T) {
	names := []string{DefaultCollection, LoginCollection, "mine"}
	removals := map[string]func(c *busClient) error{
		"SetAlias": func(c *busClient) error {
			return c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")})
		},
		"Delete": func(c *busClient) error { return c.deleteCollection(defaultAlias) },
	}
	barrier := newTestBarrier(t)
	start := func(t *testing.T, store xkms.StaticPasswordStore) *busClient {
		return newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
	}
	// requireTarget checks the answer and the object of every alias in want,
	// here and in a daemon started anew on store.
	requireTarget := func(t *testing.T, c *busClient, store xkms.StaticPasswordStore, want map[string]string) {
		t.Helper()
		for _, client := range []*busClient{c, start(t, store)} {
			for name, folder := range want {
				read, dbusErr := client.ReadAlias(name)
				require.Nil(t, dbusErr)
				assert.Equal(t, client.mapper.CollectionPathFromFolder(folder), read, "target of %s", name)
				assert.Equal(t, (&collectionObject{folder: folder}).label(), client.label(t, dbus.ObjectPath(AliasPathPrefix+name)))
			}
		}
	}
	// run fails the write with that number, and reports whether there was one.
	run := func(t *testing.T, removal, stored string, exportFails bool, failedWrite int) bool {
		store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
		require.NoError(t, store.CreateFolder("Work"))
		require.NoError(t, store.CreateFolder("Other"))
		oldTarget := map[string]string{"old records": "Work", "both": "Other"}[stored]
		if oldTarget != "" {
			for _, name := range names {
				require.NoError(t, store.SetAlias(name, oldTarget))
			}
			// The start cannot move them into the table.
			store.onSet = failWrites
		}
		c := start(t, store)
		store.onSet = nil
		work := c.mapper.CollectionPathFromFolder("Work")
		if stored != "old records" {
			for _, name := range names {
				c.setAlias(t, name, work)
			}
		}
		kept := map[dbus.ObjectPath]string{}
		for path, label := range map[dbus.ObjectPath]string{
			defaultPath: "One",
			c.mapper.CollectionPathFromFolder("Other"): "Two",
		} {
			kept[c.mustCreateItem(t, path, label, nil, "secret of "+label, false)] = "secret of " + label
		}

		failing, writes := exportFails, 0
		hookAliasExport(t, func(d *Daemon, folder string, _ dbus.ObjectPath) error {
			if failing && folder == d.config.DefaultCollectionFolder {
				return errStoreUnavailable
			}
			return nil
		})
		store.onSet = func(string) error {
			if writes++; writes == failedWrite {
				return errStoreUnavailable
			}
			return nil
		}
		err := removals[removal](c)
		failing, store.onSet = false, nil
		if exportFails || writes >= failedWrite {
			require.ErrorContains(t, err, errStoreUnavailable.Error())
			requireTarget(t, c, store, map[string]string{DefaultCollection: "Work", LoginCollection: "Work", "mine": "Work"})
			err = removals[removal](c)
		}
		require.NoError(t, err)

		want := map[string]string{DefaultCollection: ""}
		if removal == "SetAlias" {
			want[LoginCollection], want["mine"] = "Work", "Work"
		}
		requireTarget(t, c, store, want)
		if removal == "Delete" {
			c.requireNoObject(t, work)
			for _, client := range []*busClient{c, start(t, store)} {
				client.requireNoObject(t, mineAlias)
				read, dbusErr := client.ReadAlias("mine")
				require.Nil(t, dbusErr)
				assert.Equal(t, dbus.ObjectPath("/"), read)
			}
		}
		for path, secret := range kept {
			assert.Equal(t, secret, c.secret(t, path))
		}
		return writes >= failedWrite
	}

	for removal := range removals {
		for _, stored := range []string{"table", "old records", "both"} {
			for _, exportFails := range []bool{false, true} {
				export := map[bool]string{false: "export works", true: "export fails"}[exportFails]
				t.Run(strings.Join([]string{removal, stored, export}, " "), func(t *testing.T) {
					failedWrite := 1
					for run(t, removal, stored, exportFails, failedWrite) {
						failedWrite++
					}
					// Without a failing export there are writes to fail.
					assert.True(t, exportFails || failedWrite > 1, "the removal wrote nothing")
				})
			}
		}
	}
}

// TestRemoveDefaultAlias_UndoFails cannot serve the former target again after
// the store refused the removal: aliases/default then has no object, so no
// call made there reaches the default collection, and the alias stays stored.
func TestRemoveDefaultAlias_UndoFails(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	item := c.mustCreateItem(t, defaultPath, "One", nil, "s3cret", false)
	c.setAlias(t, DefaultCollection, c.newCollection(t, "Work", ""))

	failing := true
	hookAliasExport(t, func(_ *Daemon, folder string, _ dbus.ObjectPath) error {
		if failing && folder == "Work" {
			return errStoreUnavailable
		}
		return nil
	})
	store.onSet = failWrites
	require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")}))
	require.Error(t, c.deleteCollection(defaultAlias))
	assert.Equal(t, "s3cret", c.secret(t, item))

	failing, store.onSet = false, nil
	read, dbusErr := c.ReadAlias(DefaultCollection)
	require.Nil(t, dbusErr)
	assert.Equal(t, c.mapper.CollectionPathFromFolder("Work"), read)
	c.requireAlias(t, store, DefaultCollection, "Work")
}

// TestRemoveDefaultAlias_ServesTheFallbackOnlyAfterTheSave calls the object on
// aliases/default while the removal of that alias is in the store. The write
// then fails or succeeds; until it has succeeded, no item reaches the default
// collection.
func TestRemoveDefaultAlias_ServesTheFallbackOnlyAfterTheSave(t *testing.T) {
	for name, writeErr := range map[string]error{"write fails": errStoreUnavailable, "write works": nil} {
		t.Run(name, func(t *testing.T) {
			store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
			c := newBusClient(t, store)
			work := c.newCollection(t, "Work", "")
			c.setAlias(t, DefaultCollection, work)

			saving, release := make(chan struct{}), make(chan struct{})
			store.onSet = func(string) error {
				close(saving)
				<-release
				return writeErr
			}
			done := make(chan error, 1)
			go func() {
				done <- c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")})
			}()
			<-saving
			during, err := c.createItem(t, defaultAlias, "During", nil, "1", false)
			label := c.label(t, defaultAlias)
			close(release)
			require.NoError(t, err)
			assert.Equal(t, "Work", label)
			assert.True(t, strings.HasPrefix(string(during), string(work)+"/"), during)

			removed := <-done
			store.onSet = nil
			after := c.mustCreateItem(t, defaultAlias, "After", nil, "2", false)
			if writeErr == nil {
				require.NoError(t, removed)
				assert.True(t, strings.HasPrefix(string(after), string(defaultPath)+"/"), after)
				return
			}
			require.ErrorContains(t, removed, writeErr.Error())
			assert.True(t, strings.HasPrefix(string(after), string(work)+"/"), after)
			assert.Empty(t, c.search(t, defaultPath, nil))
			c.requireAlias(t, store, DefaultCollection, "Work")
		})
	}
}

// TestRemoveDefaultAlias_WithoutAnObject removes "default" while its path has
// no object: until the write is done, a call there is refused.
func TestRemoveDefaultAlias_WithoutAnObject(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	c.setAlias(t, DefaultCollection, c.newCollection(t, "Work", ""))
	c.aliasMu.Lock()
	c.withdrawAliasLocked(DefaultCollection)
	c.aliasMu.Unlock()

	var during error
	store.onSet = func(string) error {
		_, during = c.createItem(t, defaultAlias, "During", nil, "1", false)
		return errStoreUnavailable
	}
	require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")}))
	require.Error(t, during)
	assert.Empty(t, c.search(t, defaultPath, nil))
	c.requireNoObject(t, defaultAlias)
}

// TestCreateDefaultCollection_KeepsTheStoredAlias fails the removal of
// "default", or the Delete of its collection, so that the path has no object
// while the store still names Work. Creating the default collection again does
// not serve it there, and a repeated Delete does not empty it.
func TestCreateDefaultCollection_KeepsTheStoredAlias(t *testing.T) {
	for _, removal := range []string{"SetAlias", "Delete"} {
		t.Run(removal, func(t *testing.T) {
			store := &folderErrStore{hookedAliasStore: hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}}
			barrier := newTestBarrier(t)
			c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			item := c.mustCreateItem(t, defaultPath, "One", nil, "s3cret", false)
			c.setAlias(t, DefaultCollection, c.newCollection(t, "Work", ""))

			failing := true
			hookAliasExport(t, func(_ *Daemon, folder string, _ dbus.ObjectPath) error {
				if failing && folder == "Work" {
					return errStoreUnavailable
				}
				return nil
			})
			store.onSet, store.createFolderErr = failWrites, errStoreUnavailable
			if removal == "Delete" {
				require.Error(t, c.deleteCollection(defaultAlias))
			} else {
				require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{DefaultCollection, dbus.ObjectPath("/")}))
			}
			c.requireNoObject(t, defaultAlias)
			store.createFolderErr = nil

			for range 2 {
				require.Equal(t, defaultPath, c.newCollection(t, "", ""))
				c.requireNoObject(t, defaultAlias)
				require.Error(t, c.deleteCollection(defaultAlias))
				assert.Equal(t, "s3cret", c.secret(t, item))
			}

			failing, store.onSet = false, nil
			require.Equal(t, defaultPath, c.newCollection(t, "", ""))
			again := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			assert.Equal(t, "Work", c.label(t, defaultAlias))
			assert.Equal(t, "Work", again.label(t, defaultAlias))
		})
	}
}

// TestSetAlias_ExportAndRestoreFail points an alias at a collection that
// cannot be served there, while every store write after the first one fails.
// The daemon and a new one on the same store then give the same answer.
func TestSetAlias_ExportAndRestoreFail(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	barrier := newTestBarrier(t)
	c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
	work := c.newCollection(t, "Work", "")
	home := c.newCollection(t, "Home", "")
	c.setAlias(t, "mine", work)

	failing, writes := true, 0
	hookAliasExport(t, func(_ *Daemon, folder string, _ dbus.ObjectPath) error {
		if failing && folder == "Home" {
			return errStoreUnavailable
		}
		return nil
	})
	store.onSet = func(string) error {
		if writes++; writes > 1 {
			return errStoreUnavailable
		}
		return nil
	}
	require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{"mine", home}))
	failing, store.onSet = false, nil

	assert.Equal(t, "Work", c.label(t, mineAlias))
	for _, client := range []*busClient{newBusClientOnBarrier(t, store, DefaultConfig(), barrier), c} {
		assert.Equal(t, "Work", client.label(t, mineAlias))
		read, dbusErr := client.ReadAlias("mine")
		require.Nil(t, dbusErr)
		assert.Equal(t, work, read)
	}
}

// TestDelete_RefusesAnAliasThatMoved calls Delete on objects that were served
// on an alias path before the alias got its present target, as a call does
// that waited for the change: neither collection loses anything.
func TestDelete_RefusesAnAliasThatMoved(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	work := c.newCollection(t, "Work", "")
	kept := []dbus.ObjectPath{
		c.mustCreateItem(t, defaultPath, "One", nil, "s3cret", false),
		c.mustCreateItem(t, work, "Two", nil, "s3cret", false),
	}
	c.setAlias(t, DefaultCollection, work)

	for _, stale := range []*collectionObject{
		{daemon: c.Daemon, path: defaultPath, folder: "", alias: DefaultCollection},
		{daemon: c.Daemon, path: work, folder: "Work", alias: "removed"},
	} {
		_, dbusErr := stale.Delete()
		require.NotNil(t, dbusErr)
		assert.Equal(t, dbusErrNoSuchObject, dbusErr.Name)
	}
	for _, item := range kept {
		assert.Equal(t, "s3cret", c.secret(t, item))
	}
	assert.Equal(t, "Work", c.label(t, defaultAlias))
}

// TestSetAlias_ServesTheTargetOnlyAfterTheSave creates items through an alias
// while the save of its new target is held back, and after that save failed:
// they are in the folder of the old target.
func TestSetAlias_ServesTheTargetOnlyAfterTheSave(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	home := c.newCollection(t, "Home", "")
	c.setAlias(t, "mine", work)

	saving, release := make(chan struct{}), make(chan struct{})
	store.onSet = func(string) error {
		close(saving)
		<-release
		return errStoreUnavailable
	}
	done := make(chan error, 1)
	go func() { done <- c.call(ServicePath, ServiceInterface+".SetAlias", []any{"mine", home}) }()
	<-saving
	during, err := c.createItem(t, mineAlias, "During", nil, "1", false)
	close(release)
	require.NoError(t, err)
	require.ErrorContains(t, <-done, errStoreUnavailable.Error())
	after := c.mustCreateItem(t, mineAlias, "After", nil, "2", false)

	for _, item := range []dbus.ObjectPath{during, after} {
		assert.True(t, strings.HasPrefix(string(item), string(work)+"/"), item)
	}
	assert.Len(t, c.search(t, work, nil), 2)
	assert.Empty(t, c.search(t, home, nil))
	store.onSet = nil
	c.requireAlias(t, store, "mine", "Work")
}

// TestSetAlias_RefusesPathsWithoutAnObject passes paths a folder name could
// be read from, but on which nothing is served.
func TestSetAlias_RefusesPathsWithoutAnObject(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")

	for _, target := range []dbus.ObjectPath{
		AliasPathPrefix + "Work",
		AliasPathPrefix + LoginCollection,
		CollectionPathPrefix + LoginCollection,
	} {
		c.requireNoObject(t, target)
		c.requireNoSuchObject(t, "mine", target)
	}
	c.requireNoAlias(t, store, "mine")

	c.setAlias(t, "mine", defaultAlias)
	c.requireAlias(t, store, "mine", "")
	c.setAlias(t, "Work", work)
	c.setAlias(t, "mine", AliasPathPrefix+"Work")
	c.requireAlias(t, store, "mine", "Work")
}

// TestSetAlias_RefusesAFolderWithoutAnObject passes a folder that another
// process created after the start, by its own path and by an alias that names
// it, until an unlock exports it.
func TestSetAlias_RefusesAFolderWithoutAnObject(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	require.NoError(t, store.CreateFolder("Late"))
	require.NoError(t, store.SetAlias("old", "Late"))
	late := c.mapper.CollectionPathFromFolder("Late")

	c.requireNoObject(t, late)
	for _, target := range []dbus.ObjectPath{late, AliasPathPrefix + "old"} {
		c.requireNoSuchObject(t, "mine", target)
	}
	_, found, err := store.GetAlias(aliasTableName)
	require.NoError(t, err)
	assert.False(t, found, "an alias was stored")
	c.requireNoObject(t, mineAlias)

	require.NoError(t, c.exportExistingCollections())
	c.setAlias(t, "mine", late)
	c.requireAlias(t, store, "mine", "Late")
}

// TestSetAlias_AfterTheCollectionWasDeleted refuses the path of a deleted
// collection, also when only its folder is back, and accepts it again once
// the collection was created again.
func TestSetAlias_AfterTheCollectionWasDeleted(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	c.setAlias(t, "mine", work)
	require.NoError(t, c.deleteCollection(work))
	c.requireNoSuchObject(t, "mine", work)

	require.NoError(t, store.CreateFolder("Work"))
	c.requireNoObject(t, work)
	c.requireNoSuchObject(t, "mine", work)

	require.Equal(t, work, c.newCollection(t, "Work", ""))
	c.setAlias(t, "mine", work)
	c.requireAlias(t, store, "mine", "Work")
}

// TestSetAlias_AfterARestart stops the daemon and connects it to a second
// bus: a collection served on the first one is refused until it is exported
// again.
func TestSetAlias_AfterARestart(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	c.running.Store(true)
	require.NoError(t, c.Stop())

	// The steps of Start that this test does one by one.
	c.conn, c.client = newPeerBus(t)
	c.changes.refuse(false)
	require.NoError(t, c.exportObjects())
	c.requireNoObject(t, work)
	c.requireNoSuchObject(t, "mine", work)

	require.NoError(t, c.exportExistingCollections())
	c.setAlias(t, "mine", work)
	c.requireAlias(t, store, "mine", "Work")
}

// failCollectionExport makes the export of the collection of folder fail
// until the returned function is called.
func failCollectionExport(t *testing.T, folder string) (repair func()) {
	t.Helper()
	orig := exportStoredCollection
	repair = func() { exportStoredCollection = orig }
	t.Cleanup(repair)
	exportStoredCollection = func(d *Daemon, name string) (dbus.ObjectPath, error) {
		if name == folder {
			return "", errStoreUnavailable
		}
		return orig(d, name)
	}
	return repair
}

// requireUnset checks that alias answers as if it was never set: with the
// default collection for "default" and "login", else with nothing. Only
// aliases/default has an object then.
func (c *busClient) requireUnset(t *testing.T, alias string) {
	t.Helper()
	fallback := c.config.DefaultCollectionFolder
	want := dbus.ObjectPath("/")
	if alias == DefaultCollection || alias == LoginCollection {
		want = c.mapper.CollectionPathFromFolder(fallback)
	}
	read, dbusErr := c.ReadAlias(alias)
	require.Nil(t, dbusErr)
	assert.Equal(t, want, read)

	path := dbus.ObjectPath(AliasPathPrefix + alias)
	if alias == DefaultCollection {
		assert.Equal(t, (&collectionObject{folder: fallback}).label(), c.label(t, path))
		return
	}
	c.requireNoObject(t, path)
}

// TestRestoreAliases_NeedsAServedCollection starts a daemon that cannot
// export the collection of a stored alias. The alias answers as if it was
// never set, its record stays, and the next unlock that exports the
// collection brings it back.
func TestRestoreAliases_NeedsAServedCollection(t *testing.T) {
	for _, record := range []string{"table", "old record"} {
		for _, name := range []string{DefaultCollection, LoginCollection, "mine"} {
			t.Run(record+"/"+name, func(t *testing.T) {
				store := newAliasStore(t)
				first := newBusClient(t, store)
				work := first.newCollection(t, "Work", "")
				if record == "table" {
					first.setAlias(t, name, work)
				} else {
					require.NoError(t, store.SetAlias(name, "Work"))
				}

				repair := failCollectionExport(t, "Work")
				c := newBusClient(t, store)
				c.requireNoObject(t, work)
				c.requireUnset(t, name)
				c.requireStored(t, name, "Work")

				repair()
				require.NoError(t, c.exportExistingCollections())
				c.requireAlias(t, store, name, "Work")
			})
		}
	}
}

// TestReadAlias_BuiltInNeedsAServedCollection does not answer a configured
// alias with a collection that has no object.
func TestReadAlias_BuiltInNeedsAServedCollection(t *testing.T) {
	store := newAliasStore(t)
	require.NoError(t, store.CreateFolder("ssh"))
	repair := failCollectionExport(t, "ssh")
	c := newBusClient(t, store)
	c.requireUnset(t, "ssh")

	repair()
	require.NoError(t, c.exportExistingCollections())
	read, dbusErr := c.ReadAlias("ssh")
	require.Nil(t, dbusErr)
	assert.Equal(t, c.mapper.CollectionPathFromFolder("ssh"), read)
}

// TestCreateCollection_RestoresTheAliases creates a collection again whose
// export failed at the start. Its stored alias is served at once, so the
// deletion of the collection finds and removes it.
func TestCreateCollection_RestoresTheAliases(t *testing.T) {
	for _, name := range []string{DefaultCollection, "mine"} {
		t.Run(name, func(t *testing.T) {
			store := newAliasStore(t)
			first := newBusClient(t, store)
			first.setAlias(t, name, first.newCollection(t, "Work", ""))

			repair := failCollectionExport(t, "Work")
			c := newBusClient(t, store)
			c.requireUnset(t, name)
			repair()

			work := c.newCollection(t, "Work", "")
			assert.Equal(t, "Work", c.label(t, dbus.ObjectPath(AliasPathPrefix+name)))
			require.NoError(t, c.deleteCollection(work))
			c.requireUnset(t, name)
			_, found, err := c.lookupAliasLocked(name)
			require.NoError(t, err)
			assert.False(t, found, "the alias of the deleted collection is still stored")
		})
	}
}

// TestCreateCollection_RestoresAnAliasAgain starts with a collection that is
// served and an alias of it that is not. As long as the alias cannot be
// exported the collection is created without it; the first CreateCollection
// after that serves it, and leaves the alias that was served all the time.
func TestCreateCollection_RestoresAnAliasAgain(t *testing.T) {
	const second = dbus.ObjectPath(AliasPathPrefix + "second")
	for _, name := range []string{DefaultCollection, "mine"} {
		t.Run(name, func(t *testing.T) {
			alias := dbus.ObjectPath(AliasPathPrefix + name)
			store := newAliasStore(t)
			barrier := newTestBarrier(t)
			first := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			work := first.newCollection(t, "Work", "")
			first.setAlias(t, name, work)
			first.setAlias(t, "second", work)

			failing, tries, secondExports := true, 0, 0
			hookAliasExport(t, func(_ *Daemon, folder string, path dbus.ObjectPath) error {
				if path == second {
					secondExports++
				}
				if folder == "Work" && path == alias {
					tries++
					if failing {
						return errStoreUnavailable
					}
				}
				return nil
			})
			c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			// ReadAlias would try to serve the alias, so only look at the bus.
			requireNotServed := func() {
				t.Helper()
				if name == DefaultCollection {
					assert.Equal(t, DefaultCollection, c.label(t, alias))
					return
				}
				c.requireNoObject(t, alias)
			}
			requireNotServed()
			require.Equal(t, 1, tries)
			require.Equal(t, 1, secondExports)

			require.Equal(t, work, c.newCollection(t, "Work", ""))
			requireNotServed()
			assert.Equal(t, 2, tries, "the alias was not tried again")

			failing = false
			for range 2 {
				require.Equal(t, work, c.newCollection(t, "Work", ""))
				assert.Equal(t, "Work", c.label(t, alias))
				assert.Equal(t, 3, tries)
			}
			assert.Equal(t, "Work", c.label(t, second))
			assert.Equal(t, 1, secondExports, "a served alias was exported again")
		})
	}
}

// TestDelete_PermanentCollectionStaysServed deletes the root collection, and
// a default collection in a folder of its own: the items go, and every path
// in Collections still answers.
func TestDelete_PermanentCollectionStaysServed(t *testing.T) {
	for _, defaultFolder := range []string{"", "Vault"} {
		t.Run("default folder "+defaultFolder, func(t *testing.T) {
			config := DefaultConfig()
			config.DefaultCollectionFolder = defaultFolder
			c := newBusClientWithConfig(t, newAliasStore(t), config)
			c.newCollection(t, "Work", "")
			for _, folder := range []string{"", defaultFolder} {
				path := c.mapper.CollectionPathFromFolder(folder)
				c.setAlias(t, "mine", path)
				c.mustCreateItem(t, path, "Token", nil, "s3cret", false)
				require.NoError(t, c.deleteCollection(path))
				assert.Empty(t, c.search(t, path, nil))
				assert.Equal(t, c.label(t, path), c.label(t, mineAlias))
			}

			collections, dbusErr := c.Collections()
			require.Nil(t, dbusErr)
			assert.Contains(t, collections, c.mapper.CollectionPathFromFolder(""))
			for _, path := range append(collections, defaultAlias) {
				c.label(t, path)
				c.mustCreateItem(t, path, "Token", map[string]string{"path": string(path)}, "new", false)
			}
		})
	}
}

// TestReadAlias_ReturnsTheRestoreError finds an alias only an earlier version
// stored, and cannot store or export it: the client gets the error and not a
// target that is not served.
func TestReadAlias_ReturnsTheRestoreError(t *testing.T) {
	for _, failure := range []string{"store", "export"} {
		t.Run(failure, func(t *testing.T) {
			store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
			require.NoError(t, store.CreateFolder("Work"))
			require.NoError(t, store.SetAlias("mine", "Work"))
			c := newBusClient(t, store)

			failing := true
			if failure == "store" {
				store.onSet = failWrites
			} else {
				hookAliasExport(t, func(*Daemon, string, dbus.ObjectPath) error {
					if failing {
						return errStoreUnavailable
					}
					return nil
				})
			}
			for range 2 {
				read, dbusErr := c.ReadAlias("mine")
				require.NotNil(t, dbusErr)
				assert.Contains(t, dbusErr.Error(), errStoreUnavailable.Error())
				assert.Equal(t, dbus.ObjectPath("/"), read)
				c.requireNoObject(t, mineAlias)
			}

			failing, store.onSet = false, nil
			c.requireAlias(t, store, "mine", "Work")
		})
	}
}

// TestReadAlias_WithoutACollection answers "/" for names no collection has as
// its alias, also for the name of a folder. A sealed daemon cannot tell, and
// answers with a path.
func TestReadAlias_WithoutACollection(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	c.newCollection(t, "Work", "")
	names := []string{"unknown", "Work", "ssh"}
	for _, name := range names {
		read, dbusErr := c.ReadAlias(name)
		require.Nil(t, dbusErr)
		assert.Equal(t, dbus.ObjectPath("/"), read, name)
	}

	require.NoError(t, c.barrier.Seal())
	for _, name := range names {
		read, dbusErr := c.ReadAlias(name)
		require.Nil(t, dbusErr)
		assert.Equal(t, dbus.ObjectPath(CollectionPathPrefix+name), read)
	}
}

// TestItemLabel_StoreReturnsItsOwnEntry renames an item in a store whose Get
// returns the stored entry itself: the item is still found by its service.
func TestItemLabel_StoreReturnsItsOwnEntry(t *testing.T) {
	store := newMemoryStore()
	pw := &xkms.StaticPassword{Name: "Mail (2)", Title: "Mail", Password: "s3cret"}
	require.NoError(t, store.Add(pw))
	own, err := store.Get(pw.ID)
	require.NoError(t, err)
	require.Same(t, pw, own)

	c := newBusClient(t, store)
	item := c.mapper.ItemPathFromPassword(defaultPath, pw.ID)
	require.NoError(t, c.call(item, DBusPropertiesInterface+".Set",
		[]any{ItemInterface, "Label", dbus.MakeVariant("Post")}))
	assert.Equal(t, "Post", c.itemLabel(t, item))
	assert.Equal(t, []dbus.ObjectPath{item}, c.search(t, defaultPath, map[string]string{"service": "Mail"}))
}
