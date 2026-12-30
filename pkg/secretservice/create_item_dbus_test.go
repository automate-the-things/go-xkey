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
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// mustCreateItem creates an item and returns its path.
func (c *busClient) mustCreateItem(t *testing.T, path dbus.ObjectPath, label string, attrs map[string]string, value string, replace bool) dbus.ObjectPath {
	t.Helper()
	item, err := c.createItem(t, path, label, attrs, value, replace)
	require.NoError(t, err)
	return item
}

// itemLabel reads the Label of the item served at path.
func (c *busClient) itemLabel(t *testing.T, path dbus.ObjectPath) any {
	t.Helper()
	return c.property(t, path, ItemInterface, "Label")
}

// TestCreateItem_SameLabelDifferentAttributes stores items that differ only
// in their attributes: each is found with its own secret and the same label.
func TestCreateItem_SameLabelDifferentAttributes(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	collection := c.newCollection(t, "Work", "")

	users := []string{"alice", "bob", "carol"}
	for _, user := range users {
		// replace is what most clients send; it must not hit another item.
		c.mustCreateItem(t, collection, "Mail", map[string]string{"user": user}, "secret of "+user, user != "carol")
	}
	for _, user := range users {
		found := c.search(t, collection, map[string]string{"user": user})
		require.Len(t, found, 1, user)
		assert.Equal(t, "secret of "+user, c.secret(t, found[0]))
		assert.Equal(t, "Mail", c.itemLabel(t, found[0]))
	}
	assert.Len(t, c.search(t, collection, map[string]string{"service": "Mail"}), len(users))

	entries, err := store.ListByFolderDirect("Work")
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, pw := range entries {
		names = append(names, pw.Name)
	}
	assert.ElementsMatch(t, []string{"Mail", "Mail (2)", "Mail (3)"}, names)

	_, err = c.createItem(t, collection, "Mail", map[string]string{"user": "bob"}, "other", false)
	require.ErrorContains(t, err, ErrNameConflict.Error())
}

// TestCreateItem_ReplaceByAttributes updates the item with the same
// attributes, also when the label of the request is a new one.
func TestCreateItem_ReplaceByAttributes(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	attrs := map[string]string{"host": "example.com", "user": "alice"}

	first := c.mustCreateItem(t, defaultPath, "Mail", attrs, "old", false)
	assert.Equal(t, first, c.mustCreateItem(t, defaultPath, "Mail", attrs, "new", true))
	assert.Equal(t, "new", c.secret(t, first))

	assert.Equal(t, first, c.mustCreateItem(t, defaultPath, "Mail at work", attrs, "newer", true))
	assert.Equal(t, "newer", c.secret(t, first))
	assert.Equal(t, "Mail at work", c.itemLabel(t, first))
	assert.Equal(t, []dbus.ObjectPath{first}, c.property(t, defaultPath, CollectionInterface, "Items"))

	// Only the full set counts: a part of it names another item.
	other := c.mustCreateItem(t, defaultPath, "Mail at work", map[string]string{"host": "example.com"}, "part", true)
	assert.NotEqual(t, first, other)
	assert.Equal(t, "newer", c.secret(t, first))
}

// TestCreateItem_ReplacePrefersTheSameLabel has two items with equal
// attributes, so the label decides which one is replaced.
func TestCreateItem_ReplacePrefersTheSameLabel(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	attrs := map[string]string{"host": "example.com"}
	one := c.mustCreateItem(t, defaultPath, "One", attrs, "1", false)
	two := c.mustCreateItem(t, defaultPath, "Two", attrs, "2", false)

	assert.Equal(t, one, c.mustCreateItem(t, defaultPath, "One", attrs, "1b", true))
	assert.Equal(t, two, c.mustCreateItem(t, defaultPath, "Two", attrs, "2b", true))
	assert.Equal(t, "1b", c.secret(t, one))
	assert.Equal(t, "2b", c.secret(t, two))
}

// TestCreateItem_ReplaceWithoutAttributes shows that a request without
// attributes replaces only the item without attributes of the same label.
func TestCreateItem_ReplaceWithoutAttributes(t *testing.T) {
	for name, none := range map[string]map[string]string{"missing": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			c := newBusClient(t, newAliasStore(t))
			bare := c.mustCreateItem(t, defaultPath, "Bare", none, "bare", false)
			tagged := c.mustCreateItem(t, defaultPath, "Tagged", map[string]string{"k": "v"}, "tagged", false)

			other := c.mustCreateItem(t, defaultPath, "Other", none, "other", true)
			sameLabel := c.mustCreateItem(t, defaultPath, "Tagged", none, "untagged", true)
			assert.Equal(t, bare, c.mustCreateItem(t, defaultPath, "Bare", none, "bare 2", true))

			for item, want := range map[dbus.ObjectPath]string{
				bare: "bare 2", tagged: "tagged", other: "other", sameLabel: "untagged",
			} {
				assert.Equal(t, want, c.secret(t, item))
			}
			assert.Len(t, c.property(t, defaultPath, CollectionInterface, "Items"), 4)
		})
	}
}

// TestCreateItem_EntryOfAnEarlierVersion reads and replaces an entry whose
// name is its label and which has no title, as CreateItem always wrote it
// before items were looked up by their attributes.
func TestCreateItem_EntryOfAnEarlierVersion(t *testing.T) {
	store := newAliasStore(t)
	attrs := map[string]string{"host": "example.com", "username": "alice"}
	id := xkms.GenerateStaticPasswordID("Mail", "Work")
	require.NoError(t, store.Add(&xkms.StaticPassword{
		ID: id, Name: "Mail", FolderPath: "Work", Password: "old", Username: "alice", Attributes: attrs,
	}))

	c := newBusClient(t, store)
	collection := c.mapper.CollectionPathFromFolder("Work")
	found := c.search(t, collection, attrs)
	require.Len(t, found, 1)
	assert.Equal(t, "old", c.secret(t, found[0]))
	assert.Equal(t, "Mail", c.itemLabel(t, found[0]))

	assert.Equal(t, found[0], c.mustCreateItem(t, collection, "Mail", attrs, "new", true))
	assert.Equal(t, "new", c.secret(t, found[0]))
	entries, err := store.List()
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, id, entries[0].ID)
	assert.Equal(t, "Mail", entries[0].Name)
	assert.Empty(t, entries[0].Title)
}

// TestCreateItem_ConcurrentReplace sends the same item many times at once:
// one entry must come out of it.
func TestCreateItem_ConcurrentReplace(t *testing.T) {
	store := newAliasStore(t)
	d := newBusDaemon(t, store).Daemon
	c := &collectionObject{daemon: d, folder: "Work"}
	const writers = 8
	done := make(chan error, writers)
	for range writers {
		go func() {
			_, _, storeErr, exportErr := c.addItem("Mail", map[string]string{"k": "v"}, "secret", true)
			done <- errors.Join(storeErr, exportErr)
		}()
	}
	for range writers {
		require.NoError(t, <-done)
	}
	entries, err := store.List()
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

// createItemHeld starts a CreateItem on path and holds it after the call has
// found its collection, where it looks up the session of the secret. finish
// lets it go on and returns its answer.
func (c *busClient) createItemHeld(t *testing.T, path dbus.ObjectPath) (finish func() error) {
	t.Helper()
	secret := testSecret(t, c.Daemon, "s3cret")
	properties := map[string]dbus.Variant{"org.freedesktop.Secret.Item.Label": dbus.MakeVariant("Late")}
	c.sessionsMu.Lock()
	created := make(chan error, 1)
	go func() {
		created <- c.call(path, CollectionInterface+".CreateItem", []any{properties, secret, false})
	}()
	stacks := make([]byte, 1<<20)
	held := assert.Eventually(t, func() bool {
		for stack := range strings.SplitSeq(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			if strings.Contains(stack, ".CreateItem(") && strings.Contains(stack, "sync.(*RWMutex).RLock") {
				return true
			}
		}
		return false
	}, 30*time.Second, time.Millisecond)
	if !held {
		c.sessionsMu.Unlock()
		t.FailNow()
	}
	return func() error {
		c.sessionsMu.Unlock()
		return <-created
	}
}

// TestCreateItem_CollectionGoesAway deletes the collection, or moves the alias
// of the call, while a CreateItem has found its collection but not yet stored
// the item. The client gets an error and the item is stored nowhere.
func TestCreateItem_CollectionGoesAway(t *testing.T) {
	workPath := NewPathMapper(DefaultConfig()).CollectionPathFromFolder("Work")
	remove := func(t *testing.T, c *busClient) { require.NoError(t, c.deleteCollection(workPath)) }
	for name, tc := range map[string]struct {
		path   dbus.ObjectPath
		change func(t *testing.T, c *busClient)
	}{
		"delete, own path":      {workPath, remove},
		"delete, alias":         {mineAlias, remove},
		"delete, default alias": {defaultAlias, remove},
		"alias moves":           {mineAlias, func(t *testing.T, c *busClient) { c.setAlias(t, "mine", defaultPath) }},
		"default alias removed": {defaultAlias, func(t *testing.T, c *busClient) { c.setAlias(t, DefaultCollection, "/") }},
		"deleted and created again under the alias": {mineAlias, func(t *testing.T, c *busClient) {
			remove(t, c)
			c.newCollection(t, "Work", "")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newAliasStore(t)
			c := newBusClient(t, store)
			work := c.newCollection(t, "Work", "")
			require.Equal(t, workPath, work)
			c.setAlias(t, "mine", work)
			c.setAlias(t, DefaultCollection, work)

			finish := c.createItemHeld(t, tc.path)
			tc.change(t, c)
			var dbusErr dbus.Error
			require.ErrorAs(t, finish(), &dbusErr)
			assert.Equal(t, dbusErrNoSuchObject, dbusErr.Name)
			passwords, err := store.List()
			require.NoError(t, err)
			assert.Empty(t, passwords)
		})
	}
}

// TestCreateItem_DuringADelete creates an item while a Delete has begun and is
// about to remove the aliases of the collection. It is refused at once; when
// the Delete fails after that, the collection takes items again.
func TestCreateItem_DuringADelete(t *testing.T) {
	store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	work := c.newCollection(t, "Work", "")
	c.setAlias(t, "mine", work)
	entered, release := make(chan struct{}), make(chan struct{})
	store.onSet = func(string) error {
		close(entered)
		<-release
		return errStoreUnavailable
	}
	deleted := make(chan error, 1)
	go func() { deleted <- c.deleteCollection(work) }()
	<-entered
	for _, path := range []dbus.ObjectPath{work, mineAlias} {
		_, err := c.createItem(t, path, "Token", nil, "s3cret", false)
		var dbusErr dbus.Error
		if assert.ErrorAs(t, err, &dbusErr) {
			assert.Equal(t, dbusErrNoSuchObject, dbusErr.Name)
		}
	}
	other := c.mustCreateItem(t, defaultPath, "Other", nil, "kept", false)
	close(release)
	require.Error(t, <-deleted)
	store.onSet = nil

	c.mustCreateItem(t, mineAlias, "Token", nil, "s3cret", false)
	assert.Len(t, c.search(t, work, nil), 1)
	assert.Equal(t, "kept", c.secret(t, other))
}

// TestCreateItem_LookupFails reports a folder that cannot be listed, instead
// of storing a possible duplicate.
func TestCreateItem_LookupFails(t *testing.T) {
	store := &errStore{memoryStore: newMemoryStore(), listByFolderDirectErr: errStoreUnavailable}
	d := newBusDaemon(t, store).Daemon
	c := &collectionObject{daemon: d, folder: "Work"}
	_, _, dbusErr := c.CreateItem(map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label": dbus.MakeVariant("Mail"),
	}, testSecret(t, d, "secret"), true)
	require.NotNil(t, dbusErr)
	assert.Contains(t, dbusErr.Error(), errStoreUnavailable.Error())
	assert.Empty(t, store.passwords)
}

// TestItemServiceName removes only a number CreateItem added.
func TestItemServiceName(t *testing.T) {
	for _, tc := range []struct{ name, title, want string }{
		{"Mail", "", "Mail"},
		{"Mail (2)", "", "Mail (2)"},
		{"Mail (2)", "Mail", "Mail"},
		{"Mail (12)", "Mail", "Mail"},
		{"Mail (1)", "Mail", "Mail (1)"},
		{"Mail (02)", "Mail", "Mail (02)"},
		{"Mail (2", "Mail", "Mail (2"},
		{"Mail (old)", "Mail", "Mail (old)"},
		{"example.com", "Mail", "example.com"},
	} {
		got := itemServiceName(&xkms.StaticPassword{Name: tc.name, Title: tc.title})
		assert.Equal(t, tc.want, got, strings.Join([]string{tc.name, tc.title}, "/"))
	}
}

// TestCreateItem_ReplaceByReportedAttributes passes the attributes an item
// reports back to CreateItem: it is still one item, and the attributes it was
// created with find it as well, before and after a change of its label.
func TestCreateItem_ReplaceByReportedAttributes(t *testing.T) {
	for name, attrs := range map[string]map[string]string{
		"explicit":        {"host": "example.com", "username": "alice", "url": "https://example.com"},
		"without any":     nil,
		"derived by name": {"service": "imap", "xdg:schema": "org.example.Mail"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newBusClient(t, newAliasStore(t))
			item := c.mustCreateItem(t, defaultPath, "Mail", attrs, "1", false)
			reported := func() map[string]string {
				got, ok := c.property(t, item, ItemInterface, "Attributes").(map[string]string)
				require.True(t, ok)
				return got
			}
			before := reported()

			assert.Equal(t, item, c.mustCreateItem(t, defaultPath, "Mail", before, "2", true))
			assert.Equal(t, before, reported())
			assert.Equal(t, item, c.mustCreateItem(t, defaultPath, "Mail", attrs, "3", true))
			assert.Equal(t, item, c.mustCreateItem(t, defaultPath, "Post", before, "4", true))
			assert.Equal(t, before, reported())
			assert.Equal(t, item, c.mustCreateItem(t, defaultPath, "Post", attrs, "5", true))

			assert.Equal(t, "5", c.secret(t, item))
			assert.Equal(t, []dbus.ObjectPath{item}, c.property(t, defaultPath, CollectionInterface, "Items"))
		})
	}
}

// TestCreateItem_ReplacePrefersTheStoredAttributes has one item whose stored
// attributes are what another item reports: the first is the one meant.
func TestCreateItem_ReplacePrefersTheStoredAttributes(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	derived := c.mustCreateItem(t, defaultPath, "Mail", nil, "derived", false)
	reported, ok := c.property(t, derived, ItemInterface, "Attributes").(map[string]string)
	require.True(t, ok)
	stored := c.mustCreateItem(t, defaultPath, "Other", reported, "stored", false)

	assert.Equal(t, stored, c.mustCreateItem(t, defaultPath, "Mail", reported, "new", true))
	assert.Equal(t, "derived", c.secret(t, derived))
	assert.Equal(t, "new", c.secret(t, stored))
}

// TestItemLabel_KeepsTheService changes labels, and the attributes, of items
// whose service name depends on their title, and of older entries where a
// title would start to change it. The service stays, also after a restart.
func TestItemLabel_KeepsTheService(t *testing.T) {
	store := newAliasStore(t)
	require.NoError(t, store.CreateFolder("Work"))
	for _, pw := range []*xkms.StaticPassword{
		{Name: "Mail", FolderPath: "Work", Password: "s"},
		{Name: "Mail (2)", Title: "Mail", FolderPath: "Work", Password: "s", Attributes: map[string]string{"k": "v"}},
		{Name: "Bank (2)", FolderPath: "Work", Password: "s"},
	} {
		require.NoError(t, store.Add(pw))
	}
	c := newBusClient(t, store)
	collection := c.mapper.CollectionPathFromFolder("Work")
	set := func(item dbus.ObjectPath, property string, value any) {
		t.Helper()
		require.NoError(t, c.call(item, DBusPropertiesInterface+".Set",
			[]any{ItemInterface, property, dbus.MakeVariant(value)}))
	}

	for name, service := range map[string]string{"Mail": "Mail", "Mail (2)": "Mail", "Bank (2)": "Bank (2)"} {
		t.Run(name, func(t *testing.T) {
			item := c.mapper.ItemPathFromPassword(collection, xkms.GenerateStaticPasswordID(name, "Work"))
			attributes := func(c *busClient) any { return c.property(t, item, ItemInterface, "Attributes") }
			before := attributes(c)
			assert.Contains(t, c.search(t, collection, map[string]string{"service": service}), item)

			for _, label := range []string{"Bank", "Post", "Mail", "Post", ""} {
				set(item, "Label", label)
				assert.Equal(t, before, attributes(c), "after the label %q", label)
			}
			set(item, "Label", "Post")
			assert.Equal(t, "Post", c.itemLabel(t, item))
			assert.Contains(t, c.search(t, collection, map[string]string{"service": service}), item)
			assert.Equal(t, before, attributes(newBusClient(t, store)))

			set(item, "Attributes", map[string]string{"new": "value"})
			assert.Equal(t, map[string]string{
				"new": "value", "service": service, "xdg:schema": "org.freedesktop.Secret.Generic",
			}, attributes(c))
		})
	}
}
