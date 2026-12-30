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
	"bufio"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// serveBusAuth answers the ANONYMOUS handshake godbus performs before it
// starts to read messages, and returns the reader holding what follows it.
func serveBusAuth(peer net.Conn) (io.Reader, error) {
	in := bufio.NewReader(peer)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return nil, err
		}
		reply := ""
		switch strings.Trim(line, "\x00\r\n") {
		case "AUTH":
			reply = "REJECTED ANONYMOUS\r\n"
		case "AUTH ANONYMOUS":
			reply = "OK 0123456789abcdef0123456789abcdef\r\n"
		case "BEGIN":
			return in, nil
		}
		if _, err := io.WriteString(peer, reply); err != nil {
			return nil, err
		}
	}
}

// newPeerBus returns two connections joined back to back in this process: a
// method call made on client is dispatched to the objects exported on
// server, and client reads the reply. It needs no session bus. Unlike
// newLoopbackBus, it shows what the daemon answers.
func newPeerBus(t *testing.T) (server, client *dbus.Conn) {
	t.Helper()

	type end struct {
		conn *dbus.Conn
		peer net.Conn
		in   io.Reader
	}
	connect := func() end {
		local, peer := net.Pipe()
		conn, err := dbus.NewConn(local)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() { done <- conn.Auth([]dbus.Auth{dbus.AuthAnonymous()}) }()
		in, err := serveBusAuth(peer)
		require.NoError(t, err)
		require.NoError(t, <-done)
		return end{conn: conn, peer: peer, in: in}
	}
	a, b := connect(), connect()

	var wg sync.WaitGroup
	wg.Add(2)
	splice := func(to, from end) {
		defer wg.Done()
		_, _ = io.Copy(to.peer, from.in)
	}
	go splice(a, b)
	go splice(b, a)
	t.Cleanup(func() {
		_ = a.peer.Close()
		_ = b.peer.Close()
		wg.Wait()
		_ = a.conn.Close()
		_ = b.conn.Close()
	})
	return a.conn, b.conn
}

// busClient calls a daemon over newPeerBus the way a Secret Service client
// does.
type busClient struct {
	*Daemon
	client *dbus.Conn
}

// newBusClient attaches a new daemon on store to a peer bus, with the
// objects Start exports.
func newBusClient(t *testing.T, store xkms.StaticPasswordStore) *busClient {
	t.Helper()
	return newBusClientWithConfig(t, store, DefaultConfig())
}

// newBusClientWithConfig is newBusClient for a configuration of its own.
func newBusClientWithConfig(t *testing.T, store xkms.StaticPasswordStore, config *ServiceConfig) *busClient {
	t.Helper()
	return newBusClientOnBarrier(t, store, config, newTestBarrier(t))
}

// newBusClientOnBarrier is newBusClientWithConfig on a barrier that is there
// already. To initialize one is slow, so a test with many daemons shares it.
func newBusClientOnBarrier(t *testing.T, store xkms.StaticPasswordStore, config *ServiceConfig, barrier *xkms.Barrier) *busClient {
	t.Helper()
	d, err := NewDaemon(store, barrier, config, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	server, client := newPeerBus(t)
	d.conn = server
	require.NoError(t, d.exportObjects())
	_, err = d.exportCollection(config.DefaultCollectionFolder)
	require.NoError(t, err)
	require.NoError(t, d.exportExistingCollections())
	return &busClient{Daemon: d, client: client}
}

// call invokes a method and returns the error reply, if any.
func (c *busClient) call(path dbus.ObjectPath, method string, args []any, results ...any) error {
	return c.client.Object(BusName, path).Call(method, 0, args...).Store(results...)
}

// property reads one property over the bus.
func (c *busClient) property(t *testing.T, path dbus.ObjectPath, iface, name string) any {
	t.Helper()
	var v dbus.Variant
	require.NoError(t, c.call(path, DBusPropertiesInterface+".Get", []any{iface, name}, &v))
	return v.Value()
}

// label reads the Label of the collection served at path.
func (c *busClient) label(t *testing.T, path dbus.ObjectPath) any {
	t.Helper()
	return c.property(t, path, CollectionInterface, "Label")
}

// newCollection creates a collection and returns its path.
func (c *busClient) newCollection(t *testing.T, label, alias string) dbus.ObjectPath {
	t.Helper()
	props := map[string]dbus.Variant{}
	if label != "" {
		props["org.freedesktop.Secret.Collection.Label"] = dbus.MakeVariant(label)
	}
	var path, prompt dbus.ObjectPath
	require.NoError(t, c.call(ServicePath, ServiceInterface+".CreateCollection", []any{props, alias}, &path, &prompt))
	return path
}

// setAlias points name at collection over the bus.
func (c *busClient) setAlias(t *testing.T, name string, collection dbus.ObjectPath) {
	t.Helper()
	require.NoError(t, c.call(ServicePath, ServiceInterface+".SetAlias", []any{name, collection}))
}

// createItem calls CreateItem on the collection served at path.
func (c *busClient) createItem(t *testing.T, path dbus.ObjectPath, label string, attrs map[string]string, value string, replace bool) (dbus.ObjectPath, error) {
	t.Helper()
	props := map[string]dbus.Variant{"org.freedesktop.Secret.Item.Label": dbus.MakeVariant(label)}
	if attrs != nil {
		props["org.freedesktop.Secret.Item.Attributes"] = dbus.MakeVariant(attrs)
	}
	var item, prompt dbus.ObjectPath
	err := c.call(path, CollectionInterface+".CreateItem", []any{props, testSecret(t, c.Daemon, value), replace}, &item, &prompt)
	return item, err
}

// search calls SearchItems on the collection served at path.
func (c *busClient) search(t *testing.T, path dbus.ObjectPath, attrs map[string]string) []dbus.ObjectPath {
	t.Helper()
	var items []dbus.ObjectPath
	require.NoError(t, c.call(path, CollectionInterface+".SearchItems", []any{attrs}, &items))
	return items
}

// secret reads the secret of the item object at path.
func (c *busClient) secret(t *testing.T, path dbus.ObjectPath) string {
	t.Helper()
	var got SecretStruct
	require.NoError(t, c.call(path, ItemInterface+".GetSecret", []any{testSecret(t, c.Daemon, "").Session}, &got))
	return string(got.Value)
}

// requireNoObject checks that no collection is served at path.
func (c *busClient) requireNoObject(t *testing.T, path dbus.ObjectPath) {
	t.Helper()
	for _, method := range []string{DBusPropertiesInterface + ".Get", CollectionInterface + ".SearchItems"} {
		args := []any{map[string]string{}}
		if strings.HasPrefix(method, DBusPropertiesInterface) {
			args = []any{CollectionInterface, "Label"}
		}
		var dbusErr dbus.Error
		require.ErrorAs(t, c.call(path, method, args), &dbusErr, "%s is still served", path)
		assert.Equal(t, "org.freedesktop.DBus.Error.UnknownInterface", dbusErr.Name)
	}
}

const (
	defaultPath  = dbus.ObjectPath(CollectionPathPrefix + DefaultCollection)
	defaultAlias = dbus.ObjectPath(AliasPathPrefix + DefaultCollection)
	mineAlias    = dbus.ObjectPath(AliasPathPrefix + "mine")
)

// newAliasStore returns the store the daemon runs on in production, which
// persists aliases.
func newAliasStore(t *testing.T) *xkms.StaticPasswordDAOStore {
	t.Helper()
	return newTestPasswordStore(t, xkms.NewStorageMemory())
}

// TestAliasObject_AnswersAsTheCollection calls the Collection interface and
// reads its properties on aliases/default and on an alias set with SetAlias.
func TestAliasObject_AnswersAsTheCollection(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	work := c.newCollection(t, "Work Passwords", "")
	c.setAlias(t, "mine", work)

	for alias, real := range map[dbus.ObjectPath]dbus.ObjectPath{defaultAlias: defaultPath, mineAlias: work} {
		t.Run(string(alias), func(t *testing.T) {
			item, err := c.createItem(t, alias, "Token", map[string]string{"host": "example.com"}, "s3cret", false)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(item), string(real)+"/"), "%s is not an item of %s", item, real)
			assert.Equal(t, "s3cret", c.secret(t, item))

			assert.Equal(t, []dbus.ObjectPath{item}, c.search(t, alias, map[string]string{"host": "example.com"}))
			assert.Equal(t, []dbus.ObjectPath{item}, c.property(t, alias, CollectionInterface, "Items"))

			var viaAlias, viaPath map[string]dbus.Variant
			require.NoError(t, c.call(alias, DBusPropertiesInterface+".GetAll", []any{CollectionInterface}, &viaAlias))
			require.NoError(t, c.call(real, DBusPropertiesInterface+".GetAll", []any{CollectionInterface}, &viaPath))
			assert.Equal(t, viaPath, viaAlias)
		})
	}
}

// TestAliasObject_FollowsChanges moves, removes and re-targets aliases.
func TestAliasObject_FollowsChanges(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	work := c.newCollection(t, "Work", "")
	home := c.newCollection(t, "Home", "")

	c.setAlias(t, "mine", work)
	assert.Equal(t, "Work", c.label(t, mineAlias))
	c.setAlias(t, "mine", home)
	assert.Equal(t, "Home", c.label(t, mineAlias))

	// An alias may be set to another alias, and to the default collection.
	c.setAlias(t, "second", mineAlias)
	assert.Equal(t, "Home", c.label(t, AliasPathPrefix+"second"))
	c.setAlias(t, "mine", defaultPath)
	assert.Equal(t, DefaultCollection, c.label(t, mineAlias))
	read, dbusErr := c.ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, defaultPath, read)

	c.setAlias(t, "mine", "/")
	c.requireNoObject(t, mineAlias)

	c.setAlias(t, DefaultCollection, work)
	assert.Equal(t, "Work", c.label(t, defaultAlias))
	assert.Equal(t, DefaultCollection, c.label(t, defaultPath))
	c.setAlias(t, DefaultCollection, "/")
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))

	// A name that cannot be a path element is stored, but has no object.
	c.setAlias(t, "not-a-path", work)
	read, dbusErr = c.ReadAlias("not-a-path")
	require.Nil(t, dbusErr)
	assert.Equal(t, work, read)

	err := c.call(ServicePath, ServiceInterface+".SetAlias", []any{"mine", dbus.ObjectPath("/some/other/object")})
	var noSuch dbus.Error
	require.ErrorAs(t, err, &noSuch)
	assert.Equal(t, dbusErrNoSuchObject, noSuch.Name)
	c.requireNoObject(t, mineAlias)
}

// TestAliasObject_GoneWithItsCollection deletes collections and checks that
// neither the bus nor the store keeps an alias of them.
func TestAliasObject_GoneWithItsCollection(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	work := c.newCollection(t, "", "custom")
	custom := dbus.ObjectPath(AliasPathPrefix + "custom")
	assert.Equal(t, "custom", c.label(t, custom))
	c.setAlias(t, "mine", work)
	c.setAlias(t, DefaultCollection, work)

	var prompt dbus.ObjectPath
	require.NoError(t, c.call(mineAlias, CollectionInterface+".Delete", nil, &prompt))
	for _, path := range []dbus.ObjectPath{work, custom, mineAlias} {
		c.requireNoObject(t, path)
	}
	for _, name := range []string{"custom", "mine", DefaultCollection} {
		_, found, err := store.GetAlias(name)
		require.NoError(t, err)
		assert.False(t, found, "alias %s is still stored", name)
	}
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))

	// The default collection is permanent, and so is its alias.
	require.NoError(t, c.call(defaultPath, CollectionInterface+".Delete", nil, &prompt))
	assert.Equal(t, DefaultCollection, c.label(t, defaultPath))
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
}

// TestAliasObject_RestoredAfterRestart starts a second daemon on the store
// of the first: the aliases are served again.
func TestAliasObject_RestoredAfterRestart(t *testing.T) {
	store := newAliasStore(t)
	first := newBusClient(t, store)
	work := first.newCollection(t, "Work", "")
	first.newCollection(t, "", "custom")
	first.setAlias(t, DefaultCollection, work)

	second := newBusClient(t, store)
	assert.Equal(t, "Work", second.label(t, defaultAlias))
	assert.Equal(t, DefaultCollection, second.label(t, defaultPath))
	assert.Equal(t, "custom", second.label(t, AliasPathPrefix+"custom"))
}

// TestCollectionPaths_AnswerForTheirOwnFolder serves folders whose names look
// like the encoded or the configured name of another folder: each path, and
// each item below it, answers for its own folder.
func TestCollectionPaths_AnswerForTheirOwnFolder(t *testing.T) {
	config := DefaultConfig()
	config.CollectionFolderMap["_2d"] = "Work"
	store := newAliasStore(t)
	folders := []string{"-", "_2d", "Work", "A B", "A_20B", "_", "login"}
	for _, folder := range folders {
		require.NoError(t, store.Add(&xkms.StaticPassword{Name: "Token", FolderPath: folder, Password: "secret of " + folder}))
	}

	c := newBusClientWithConfig(t, store, config)
	for _, folder := range folders {
		collection := c.mapper.CollectionPathFromFolder(folder)
		assert.Equal(t, folder, c.label(t, collection))
		items := c.search(t, collection, nil)
		require.Len(t, items, 1, folder)
		assert.Equal(t, "secret of "+folder, c.secret(t, items[0]))
	}
}

// TestCollections_NameEachFolderOnce has a default folder that is stored as
// well: Collections names every folder once, the root folder among them, and
// each path it names is served.
func TestCollections_NameEachFolderOnce(t *testing.T) {
	config := DefaultConfig()
	config.DefaultCollectionFolder = "Vault"
	store := newAliasStore(t)
	for _, folder := range []string{"", "Vault", "Work"} {
		require.NoError(t, store.Add(&xkms.StaticPassword{Name: "Token", FolderPath: folder, Password: "secret of " + folder}))
	}

	c := newBusClientWithConfig(t, store, config)
	collections, dbusErr := c.Collections()
	require.Nil(t, dbusErr)
	var want []dbus.ObjectPath
	for _, folder := range []string{"Vault", "", "Work"} {
		path := c.mapper.CollectionPathFromFolder(folder)
		require.True(t, path.IsValid(), path)
		want = append(want, path)
		items := c.search(t, path, nil)
		require.Len(t, items, 1, folder)
		assert.Equal(t, "secret of "+folder, c.secret(t, items[0]))
	}
	assert.ElementsMatch(t, want, collections)

	// The root folder is a target for an alias, apart from the default one.
	c.setAlias(t, "mine", c.mapper.CollectionPathFromFolder(""))
	restarted := newBusClientWithConfig(t, store, config)
	read, dbusErr := restarted.ReadAlias("mine")
	require.Nil(t, dbusErr)
	assert.Equal(t, c.mapper.CollectionPathFromFolder(""), read)
}

// TestExportExistingCollections_SkipsWhatFails lets the export of one folder
// and of one item fail, and finds the items of the other folders on the bus.
func TestExportExistingCollections_SkipsWhatFails(t *testing.T) {
	origCollection, origItem := exportStoredCollection, exportStoredItem
	t.Cleanup(func() { exportStoredCollection, exportStoredItem = origCollection, origItem })

	store := newAliasStore(t)
	ids := map[string]string{}
	for _, folder := range []string{"A-1", "B 2", "C.3"} {
		pw := &xkms.StaticPassword{Name: "Token", FolderPath: folder, Password: "secret of " + folder}
		require.NoError(t, store.Add(pw))
		ids[folder] = pw.ID
	}
	exportStoredCollection = func(d *Daemon, folder string) (dbus.ObjectPath, error) {
		if folder == "A-1" {
			return "", errStoreUnavailable
		}
		return origCollection(d, folder)
	}
	exportStoredItem = func(d *Daemon, collection dbus.ObjectPath, id string) (dbus.ObjectPath, error) {
		if id == ids["A-1"] {
			return "", errStoreUnavailable
		}
		return origItem(d, collection, id)
	}

	c := newBusClient(t, store)
	skipped := c.mapper.CollectionPathFromFolder("A-1")
	c.requireNoObject(t, skipped)
	c.requireNoSuchObject(t, "mine", skipped)
	c.requireNoAlias(t, store, "mine")
	for _, folder := range []string{"B 2", "C.3"} {
		collection := c.mapper.CollectionPathFromFolder(folder)
		assert.Equal(t, folder, c.label(t, collection))
		assert.Equal(t, "secret of "+folder, c.secret(t, c.mapper.ItemPathFromPassword(collection, ids[folder])))
	}

	// The next unlock exports every collection again, now also this one.
	exportStoredCollection = origCollection
	require.NoError(t, c.exportExistingCollections())
	c.setAlias(t, "mine", skipped)
	c.requireAlias(t, store, "mine", "A-1")
}
