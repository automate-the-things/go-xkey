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
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// hookedAliasStore is the production store with a hook before each read and
// each write of an alias record; a write fails with the error of its hook.
type hookedAliasStore struct {
	*xkms.StaticPasswordDAOStore
	onGet func(name string)
	onSet func(name string) error
}

func (s *hookedAliasStore) GetAlias(name string) (string, bool, error) {
	if s.onGet != nil {
		s.onGet(name)
	}
	return s.StaticPasswordDAOStore.GetAlias(name)
}

func (s *hookedAliasStore) SetAlias(name, folder string) error {
	if s.onSet != nil {
		if err := s.onSet(name); err != nil {
			return err
		}
	}
	return s.StaticPasswordDAOStore.SetAlias(name, folder)
}

// failWrites is an onSet hook that lets every write fail.
func failWrites(string) error { return errStoreUnavailable }

// hookAliasExport runs hook before each export of an alias object; the export
// fails with the error of the hook.
func hookAliasExport(t *testing.T, hook func(d *Daemon, folder string, path dbus.ObjectPath) error) {
	t.Helper()
	orig := exportAliasObject
	t.Cleanup(func() { exportAliasObject = orig })
	exportAliasObject = func(d *Daemon, folder string, path dbus.ObjectPath) error {
		if err := hook(d, folder, path); err != nil {
			return err
		}
		return orig(d, folder, path)
	}
}

// requireAlias checks that ReadAlias, the bus object and a daemon started
// anew on store all name the collection of folder as the target of alias.
func (c *busClient) requireAlias(t *testing.T, store xkms.StaticPasswordStore, alias, folder string) {
	t.Helper()
	want := &collectionObject{folder: folder}
	for _, client := range []*busClient{c, newBusClient(t, store)} {
		read, dbusErr := client.ReadAlias(alias)
		require.Nil(t, dbusErr)
		assert.Equal(t, client.mapper.CollectionPathFromFolder(folder), read)
		assert.Equal(t, want.label(), client.label(t, dbus.ObjectPath(AliasPathPrefix+alias)))
	}
}

// requireNoAlias checks that alias has no target and no object, here and in a
// daemon started anew on store.
func (c *busClient) requireNoAlias(t *testing.T, store xkms.StaticPasswordStore, alias string) {
	t.Helper()
	for _, client := range []*busClient{c, newBusClient(t, store)} {
		read, dbusErr := client.ReadAlias(alias)
		require.Nil(t, dbusErr)
		assert.Equal(t, dbus.ObjectPath("/"), read)
		client.requireNoObject(t, dbus.ObjectPath(AliasPathPrefix+alias))
	}
}

// deleteCollection calls Delete on the collection served at path.
func (c *busClient) deleteCollection(path dbus.ObjectPath) error {
	var prompt dbus.ObjectPath
	return c.call(path, CollectionInterface+".Delete", nil, &prompt)
}

// TestAliasStore_RestoresAnyName restarts the daemon with an alias that no
// folder name hints at, and deletes its collection through the alias.
func TestAliasStore_RestoresAnyName(t *testing.T) {
	store := newAliasStore(t)
	first := newBusClient(t, store)
	first.setAlias(t, "mine", first.newCollection(t, "Work", ""))
	first.requireAlias(t, store, "mine", "Work")

	second := newBusClient(t, store)
	require.NoError(t, second.deleteCollection(mineAlias))
	second.requireNoAlias(t, store, "mine")
	_, found, err := store.GetAlias(aliasTableName)
	require.NoError(t, err)
	assert.False(t, found, "an empty table is still stored")

	// A new collection of that name does not bring the alias back.
	second.newCollection(t, "Work", "")
	second.requireNoAlias(t, store, "mine")
}

// TestAliasStore_RootFolder moves an alias to the root folder, which is a
// target like any other and not a removal.
func TestAliasStore_RootFolder(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	c.setAlias(t, "mine", c.newCollection(t, "Work", ""))
	c.setAlias(t, "mine", defaultPath)
	c.requireAlias(t, store, "mine", "")

	c.setAlias(t, "mine", "/")
	c.requireNoAlias(t, store, "mine")
}

// TestAliasStore_FolderNameOfAnyBytes keeps the target of an alias whose
// folder name is not valid UTF-8.
func TestAliasStore_FolderNameOfAnyBytes(t *testing.T) {
	store := newAliasStore(t)
	require.NoError(t, store.CreateFolder("W\xffrk"))
	c := newBusClient(t, store)
	path := c.mapper.CollectionPathFromFolder("W\xffrk")
	c.setAlias(t, "mine", path)

	read, dbusErr := newBusClient(t, store).ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, path, read)
}

// TestSetAlias_RefusesAMissingCollection finds nothing stored and nothing
// exported after a target that does not exist, and an alias unchanged.
func TestSetAlias_RefusesAMissingCollection(t *testing.T) {
	writes := 0
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	c.setAlias(t, "second", c.newCollection(t, "Work", ""))
	store.onSet = func(string) error { writes++; return nil }
	hookAliasExport(t, func(*Daemon, string, dbus.ObjectPath) error { writes++; return nil })

	missing := c.mapper.CollectionPathFromFolder("Missing")
	for _, name := range []string{"mine", "second"} {
		var dbusErr dbus.Error
		err := c.call(ServicePath, ServiceInterface+".SetAlias", []any{name, missing})
		require.ErrorAs(t, err, &dbusErr)
		assert.Equal(t, dbusErrNoSuchObject, dbusErr.Name)
	}
	assert.Zero(t, writes, "a refused alias was stored or exported")
	c.requireNoAlias(t, store, "mine")
	c.requireAlias(t, store, "second", "Work")

	require.Error(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{"", defaultPath}))
}

// TestRestoreAliases_HoldsTheLock checks that the stored target is read and
// exported under the lock of SetAlias, and starts a SetAlias in between: the
// client's target is the one that stays.
func TestRestoreAliases_HoldsTheLock(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	first := newBusClient(t, store)
	home := first.newCollection(t, "Home", "")
	first.setAlias(t, "mine", first.newCollection(t, "Work", ""))

	d := newBusDaemon(t, store).Daemon
	requireLocked := func() {
		if d.aliasMu.TryLock() {
			d.aliasMu.Unlock()
			t.Error("the alias lock is not held")
		}
	}
	reads := 0
	store.onGet = func(string) { reads++; requireLocked() }
	done := make(chan *dbus.Error, 1)
	started := false
	hookAliasExport(t, func(_ *Daemon, folder string, path dbus.ObjectPath) error {
		requireLocked()
		if path == mineAlias && !started {
			started = true
			assert.Equal(t, "Work", folder)
			go func() { done <- d.SetAlias("mine", home) }()
		}
		return nil
	})
	require.NoError(t, d.exportExistingCollections())
	require.True(t, started, "the alias was not restored")
	require.Nil(t, <-done)
	assert.Positive(t, reads)
	assert.Equal(t, "Home", d.aliases["mine"])
	read, dbusErr := d.ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, home, read)
}

// TestCreateCollection_ReturnsTheAliasError lets the store and the export of
// the alias fail: the client gets the error, a former target stays, and the
// same call again succeeds.
func TestCreateCollection_ReturnsTheAliasError(t *testing.T) {
	for _, failure := range []string{"store", "export"} {
		t.Run(failure, func(t *testing.T) {
			store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
			c := newBusClient(t, store)
			c.setAlias(t, "mine", c.newCollection(t, "Work", ""))

			failing := false
			store.onSet = func(string) error {
				if failing && failure == "store" {
					return errStoreUnavailable
				}
				return nil
			}
			hookAliasExport(t, func(_ *Daemon, folder string, _ dbus.ObjectPath) error {
				if failing && failure == "export" && folder != "Work" {
					return errStoreUnavailable
				}
				return nil
			})

			create := func(alias string) error {
				var path, prompt dbus.ObjectPath
				return c.call(ServicePath, ServiceInterface+".CreateCollection",
					[]any{map[string]dbus.Variant{}, alias}, &path, &prompt)
			}
			for _, alias := range []string{"mine", "fresh"} {
				failing = true
				require.ErrorContains(t, create(alias), errStoreUnavailable.Error())
				failing = false
				if alias == "mine" {
					c.requireAlias(t, store, "mine", "Work")
				} else {
					c.requireNoObject(t, dbus.ObjectPath(AliasPathPrefix+alias))
				}
				require.NoError(t, create(alias))
				c.requireAlias(t, store, alias, alias)
			}
		})
	}
}

// TestDelete_ReturnsTheAliasError lets the removal of an alias fail: every
// path of the collection still serves it, and a second call, through one of
// its aliases, removes everything.
func TestDelete_ReturnsTheAliasError(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	item, err := c.createItem(t, work, "Token", nil, "s3cret", false)
	require.NoError(t, err)
	c.setAlias(t, "mine", work)
	c.setAlias(t, "second", work)

	store.onSet = failWrites
	require.ErrorContains(t, c.call(ServicePath, ServiceInterface+".SetAlias",
		[]any{"mine", dbus.ObjectPath("/")}), errStoreUnavailable.Error())
	c.requireAlias(t, store, "mine", "Work")
	c.requireAlias(t, store, "second", "Work")
	assert.Equal(t, "s3cret", c.secret(t, item))

	require.ErrorContains(t, c.deleteCollection(work), errStoreUnavailable.Error())
	for _, path := range []dbus.ObjectPath{work, mineAlias, AliasPathPrefix + "second"} {
		assert.Equal(t, "Work", c.label(t, path))
	}
	read, dbusErr := c.ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, work, read)

	store.onSet = nil
	require.NoError(t, c.deleteCollection(mineAlias))
	c.requireNoObject(t, work)
	c.requireNoAlias(t, store, "mine")
	c.requireNoAlias(t, store, "second")
}

// TestAliasStore_ReadsOldRecords starts on a store that an earlier version
// wrote, with one record per alias.
func TestAliasStore_ReadsOldRecords(t *testing.T) {
	newOldStore := func(t *testing.T) *hookedAliasStore {
		t.Helper()
		store := newAliasStore(t)
		require.NoError(t, store.CreateFolder("Work"))
		require.NoError(t, store.CreateFolder("Home"))
		for _, name := range []string{DefaultCollection, "mine", "Home"} {
			require.NoError(t, store.SetAlias(name, "Work"))
		}
		return &hookedAliasStore{StaticPasswordDAOStore: store}
	}
	work := dbus.ObjectPath(CollectionPathPrefix + "Work")

	t.Run("served", func(t *testing.T) {
		store := newOldStore(t)
		c := newBusClient(t, store)
		c.requireAlias(t, store, DefaultCollection, "Work")
		c.requireAlias(t, store, "Home", "Work")
		// Nothing hints at this name; the first ReadAlias finds it, and
		// from then on it is served like the others.
		read, dbusErr := c.ReadAlias("mine")
		require.Nil(t, dbusErr)
		assert.Equal(t, work, read)
		assert.Equal(t, "Work", newBusClient(t, store).label(t, mineAlias))
	})

	t.Run("replaced", func(t *testing.T) {
		store := newOldStore(t)
		c := newBusClient(t, store)
		c.setAlias(t, "mine", c.mapper.CollectionPathFromFolder("Home"))
		c.requireAlias(t, store, "mine", "Home")
	})

	t.Run("removed", func(t *testing.T) {
		store := newOldStore(t)
		c := newBusClient(t, store)
		c.setAlias(t, "mine", "/")
		c.requireNoAlias(t, store, "mine")
	})

	t.Run("deleted with the collection", func(t *testing.T) {
		store := newOldStore(t)
		// The aliases cannot be moved into the table, so only the old
		// records hold them, and the second one cannot be removed.
		store.onSet = failWrites
		c := newBusClient(t, store)
		assert.Equal(t, "Work", c.label(t, defaultAlias))
		writes := 0
		store.onSet = func(string) error {
			if writes++; writes > 1 {
				return errStoreUnavailable
			}
			return nil
		}
		require.ErrorContains(t, c.deleteCollection(work), errStoreUnavailable.Error())
		// Whichever record is gone by now, no alias has moved.
		assert.Equal(t, 2, writes)
		for _, name := range []string{DefaultCollection, "Home"} {
			assert.Equal(t, "Work", c.label(t, dbus.ObjectPath(AliasPathPrefix+name)))
			read, dbusErr := c.ReadAlias(name)
			require.Nil(t, dbusErr)
			assert.Equal(t, work, read)
		}

		store.onSet = nil
		require.NoError(t, c.deleteCollection(work))
		assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
		for _, name := range []string{DefaultCollection, "Home"} {
			_, found, err := store.GetAlias(name)
			require.NoError(t, err)
			assert.False(t, found, name)
		}
	})
}

// TestAliasStore_WithoutAliasSupport keeps aliases for the run of the daemon
// on a store that cannot hold them.
func TestAliasStore_WithoutAliasSupport(t *testing.T) {
	c := newBusClient(t, newMemoryStore())
	work := c.newCollection(t, "Work", "")
	c.setAlias(t, "mine", work)
	assert.Equal(t, "Work", c.label(t, mineAlias))
	require.NoError(t, c.deleteCollection(mineAlias))
	c.requireNoObject(t, mineAlias)
	read, dbusErr := c.ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, dbus.ObjectPath("/"), read)
}
