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
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// exportStoredCollection and exportStoredItem are the export steps
// exportExistingCollections runs per folder and per entry, and
// exportAliasObject is the one that serves an alias. They are seams,
// the same pattern as dialBus (service.go): every path PathMapper builds is
// valid, so a test has no other way to make a single export fail.
var (
	exportStoredCollection = (*Daemon).exportCollectionLocked
	exportStoredItem       = (*Daemon).exportItem
	exportAliasObject      = (*Daemon).exportCollectionAt
)

// collectionObject implements org.freedesktop.Secret.Collection and
// org.freedesktop.DBus.Properties for a single collection, which corresponds
// 1:1 to a go-xkms static-password folder (folder == "" is the default/login
// collection). It is stateless beyond the folder it addresses: every method
// reads and writes through daemon.store, so the object is always consistent
// with the current barrier state and never caches a secret.
type collectionObject struct {
	daemon *Daemon
	path   dbus.ObjectPath
	folder string

	// alias is the alias on whose path this object is served, empty for the
	// object on the collection's own path.
	alias string

	// change is the store write this object was exported for, nil when there
	// was none. See target.
	change *aliasChange
}

// aliasChange is a change of an alias whose object is on the bus before the
// store has it. Until the store does, that object stands in for former, the
// object served there before, or for none when former is nil. After a write
// that failed this stays so, for a call that was dispatched to the object
// before it was replaced.
type aliasChange struct {
	name   string
	former *collectionObject
	stored atomic.Bool
}

// target returns the object that answers a call made on c: c itself, or the
// former one as long as the change c was exported for is not stored.
func (c *collectionObject) target() (*collectionObject, *dbus.Error) {
	if c.change == nil || c.change.stored.Load() {
		return c, nil
	}
	if c.change.former == nil {
		return nil, dbusNoSuchObjectError(ErrCollectionNotFound)
	}
	return c.change.former, nil
}

// aliasMovedLocked reports whether c was called on an alias that no longer
// names its collection. As long as a change of that alias is not over, the
// former target counts. The caller holds aliasMu or itemMu.
func (c *collectionObject) aliasMovedLocked() bool {
	if c.alias == "" {
		return false
	}
	if change := c.daemon.openChange; change != nil && change.name == c.alias {
		return change.former == nil || change.former.folder != c.folder
	}
	folder, ok := c.daemon.aliases[c.alias]
	return !ok || folder != c.folder
}

// takesItemsLocked reports whether a new item may go into c, which target
// returned: the path of the call still names the collection, and no Delete
// removed it. The caller holds itemMu.
func (c *collectionObject) takesItemsLocked() bool {
	_, removed := c.daemon.removed[c.folder]
	return !removed && !c.aliasMovedLocked()
}

// exportCollection exports the collection object for folder on the bus and
// returns its object path. Safe to call more than once for the same folder
// (e.g. on every Start, and again from CreateCollection): godbus's Export
// replaces the handler at (path, interface) rather than erroring on the
// second registration. The default collection is also served on
// aliases/default, unless that alias points at another collection.
func (d *Daemon) exportCollection(folder string) (dbus.ObjectPath, error) {
	d.lockAliases()
	defer d.aliasMu.Unlock()
	return d.exportCollectionLocked(folder)
}

// exportCollectionLocked is exportCollection for callers that hold aliasMu.
func (d *Daemon) exportCollectionLocked(folder string) (dbus.ObjectPath, error) {
	path := d.mapper.CollectionPathFromFolder(folder)
	_, again := d.servedFolders[folder]
	if err := d.exportServedLocked(folder, path); err != nil {
		return "", err
	}
	if folder == d.config.DefaultCollectionFolder {
		if err := d.exportDefaultAliasLocked(!again); err != nil {
			return "", err
		}
	}
	return path, nil
}

// exportServedLocked exports the collection of folder on its own path and
// records that it is served and takes items. The caller holds aliasMu.
func (d *Daemon) exportServedLocked(folder string, path dbus.ObjectPath) error {
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	if err := d.exportCollectionAt(folder, path); err != nil {
		return err
	}
	d.servedFolders[folder] = struct{}{}
	delete(d.removed, folder)
	return nil
}

// exportCollectionAt exports the collection object for folder at busPath,
// which is the collection's own path or one of its alias paths. The object
// itself always carries the collection's own path, so the item paths and
// signals it hands out are the same whichever path it was called on.
func (d *Daemon) exportCollectionAt(folder string, busPath dbus.ObjectPath) error {
	obj := d.newCollectionObject(folder, busPath)
	if obj.alias != "" {
		obj.change = d.aliasChange
	}
	if err := d.export(obj, busPath, CollectionInterface); err != nil {
		return &WrappedError{Msg: "failed to export Collection", Err: err}
	}
	if err := d.export(obj, busPath, DBusPropertiesInterface); err != nil {
		return &WrappedError{Msg: "failed to export Collection properties", Err: err}
	}
	return nil
}

// newCollectionObject returns the object that serves the collection of folder
// at busPath.
func (d *Daemon) newCollectionObject(folder string, busPath dbus.ObjectPath) *collectionObject {
	obj := &collectionObject{daemon: d, path: d.mapper.CollectionPathFromFolder(folder), folder: folder}
	if alias, ok := strings.CutPrefix(string(busPath), AliasPathPrefix); ok {
		obj.alias = alias
	}
	return obj
}

// unexportCollection removes the collection object (and its item children)
// from the bus. Item paths are supplied by the caller, which already has
// them from the folder listing it used to build the delete set.
func (d *Daemon) unexportCollection(path dbus.ObjectPath, itemPaths []dbus.ObjectPath) {
	for _, itemPath := range itemPaths {
		d.unexportItem(itemPath)
	}
	if err := d.export(nil, path, CollectionInterface); err != nil {
		d.logger.Warn("failed to unexport Collection interface", "path", string(path), "error", err.Error())
	}
	if err := d.export(nil, path, DBusPropertiesInterface); err != nil {
		d.logger.Warn("failed to unexport Collection properties interface", "path", string(path), "error", err.Error())
	}
}

// exportExistingCollections exports one object per collection, the aliases,
// and one item object per stored password.
// Called from Start once the barrier is unsealed (either already unsealed
// when the daemon starts, or after a Prompt-driven Unlock): while sealed,
// staticpw.Store cannot enumerate anything (folders and passwords are
// indistinguishable encrypted blobs to it), so there is nothing to export
// yet beyond the always-present default collection Start already exports
// unconditionally. A folder or item that cannot be exported is logged and
// skipped, so it never hides the others.
func (d *Daemon) exportExistingCollections() error {
	_, err := d.exportStored(true)
	return err
}

// exportStored exports the collections, the aliases and, with items, one item
// object per stored password. It reports whether the aliases could be read.
func (d *Daemon) exportStored(items bool) (aliasesRead bool, err error) {
	aliasesRead, err = d.exportStoredCollections()
	if err != nil || !items {
		return aliasesRead, err
	}

	passwords, err := d.store.List()
	if err != nil {
		return aliasesRead, &WrappedError{Msg: "failed to list passwords", Err: err}
	}
	for idx, pw := range passwords {
		collectionPath := d.mapper.CollectionPathFromFolder(pw.FolderPath)
		if _, err := exportStoredItem(d, collectionPath, pw.ID); err != nil {
			// The error text carries the item path, which reveals the
			// entry's label, so only the position is logged.
			d.logger.Warn("failed to export item, skipping it",
				slog.String("folder", pw.FolderPath), slog.Int("item", idx))
		}
	}
	return aliasesRead, nil
}

// exportStoredCollections exports every collection and restores the aliases.
// It holds aliasMu from reading the folders to the last export, so what it
// serves is never older than a change made by a client at the same time. It
// reports whether the aliases could be read.
func (d *Daemon) exportStoredCollections() (aliasesRead bool, err error) {
	d.lockAliases()
	defer d.aliasMu.Unlock()
	folders, err := d.collectionFolders()
	if err != nil {
		// While sealed, aliases/default keeps the object it has then.
		if !d.barrier.IsSealed() {
			d.defaultAliasUnreadLocked(d.defaultAliasUnread)
		}
		return false, &WrappedError{Msg: "failed to list folders", Err: err}
	}
	for _, folder := range folders {
		if _, err := exportStoredCollection(d, folder); err != nil {
			d.logger.Warn("failed to export collection, skipping it",
				slog.String("folder", folder), slog.String("error", err.Error()))
		}
	}
	return d.restoreAliasesLocked(folders) && !d.defaultAliasUnread, nil
}

// The pause between two attempts of a background retry doubles from the first
// value to the second.
const (
	minRetryPause = time.Second
	maxRetryPause = 30 * time.Second
)

// exportRetry is one run of the background retry.
type exportRetry struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// exportOrRetry is exportExistingCollections for a start or an unlock. When
// the store cannot be read, it is tried again in the background until it
// works, ctx ends or the store is sealed: the clients are not asked to repeat
// anything, and an alias without an object would stay without one.
func (d *Daemon) exportOrRetry(ctx context.Context) error {
	aliasesRead, err := d.exportStored(true)
	if err != nil || !aliasesRead {
		d.startRetry(ctx, err != nil)
	}
	return err
}

// startRetry starts the background retry; with items, it also exports the
// items. It replaces one that is still running, which may be about to end
// because the store was sealed. The new one waits for that, so there is never
// more than one at work.
func (d *Daemon) startRetry(ctx context.Context, items bool) {
	d.retryMu.Lock()
	defer d.retryMu.Unlock()
	former := d.retry
	if former != nil {
		former.cancel()
	}
	ctx, cancel := context.WithCancel(ctx)
	run := &exportRetry{cancel: cancel, done: make(chan struct{})}
	d.retry = run
	go func() {
		defer close(run.done)
		defer cancel()
		if former != nil {
			<-former.done
		}
		d.retryExports(ctx, items)
	}()
}

// retryExports repeats exportStored, with a growing pause before each attempt,
// until everything could be read or the retry is over.
func (d *Daemon) retryExports(ctx context.Context, items bool) {
	for pause := d.retryPause; ; pause = nextRetryPause(pause) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		var over bool
		if items, over = d.retryExport(ctx, items); over {
			return
		}
	}
}

// nextRetryPause returns the pause that follows pause.
func nextRetryPause(pause time.Duration) time.Duration {
	return min(2*pause, maxRetryPause)
}

// retryExport makes one attempt. It returns whether the items are still to be
// exported and whether the retry is over. It counts as a change of the store,
// so Stop waits for it, and none begins after Stop. The unlock that follows a
// seal exports everything itself.
func (d *Daemon) retryExport(ctx context.Context, items bool) (itemsLeft, over bool) {
	done, err := d.beginChange()
	if err != nil {
		return items, true
	}
	defer done()
	if ctx.Err() != nil || d.barrier.IsSealed() {
		return items, true
	}
	aliasesRead, err := d.exportStored(items)
	if err != nil {
		d.logger.Warn("failed to export existing collections", slog.String("error", err.Error()))
		return items, false
	}
	return false, aliasesRead
}

// Delete removes the collection. It never returns a prompt: deleting an
// already-unlocked collection needs no further confirmation from this
// daemon's client.
//
// A client may repeat a call that failed, on the same path, also after a
// restart. So nothing that can fail the call comes after the stored folder is
// removed: the aliases go before it (see removeFolderLocked), the items after
// it. The root folder and the default folder are permanent (see
// permanentFolder): they lose their items and stay served, with their aliases.
//
// The audit log gets two records. The one with the phase "started" comes
// before the first change and never says success; when it cannot be written,
// the call fails and nothing is changed. The one with the phase "finished"
// says whether the folder was removed, not whether every item was. Both carry
// the same random "delete_id", which no other call has. A "started" without its
// "finished" is of a delete whose outcome is not known.
//
// A success that cannot be recorded does not fail the call: the failed write
// is logged and the delete is completed. After the removal the alias "default"
// can name another collection, so a client that repeated the call on that path
// would delete the items of that one. The log holds the start by then.
func (c *collectionObject) Delete() (dbus.ObjectPath, *dbus.Error) {
	done, err := c.daemon.beginChange()
	if err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	defer done()

	c, dbusErr := c.target()
	if dbusErr != nil {
		return "/", dbusErr
	}
	d := c.daemon
	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, false, ErrCollectionLocked, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", dbus.MakeFailedError(auditErr)
		}
		return "/", dbusIsLockedError(ErrCollectionLocked)
	}

	d.lockAliases()
	defer d.aliasMu.Unlock()

	// The alias this call came in on may have moved while the call waited for
	// the lock, or named this collection only during a removal that failed.
	if c.aliasMovedLocked() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, false, ErrCollectionNotFound, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", dbus.MakeFailedError(auditErr)
		}
		return "/", dbusNoSuchObjectError(ErrCollectionNotFound)
	}

	deleted := false
	if !d.permanentFolder(c.folder) {
		// From here on no new item goes into the folder, where nobody would
		// find it once the collection is gone.
		d.setRemovedLocked(c.folder, true)
		defer func() {
			if !deleted {
				d.setRemovedLocked(c.folder, false)
			}
		}()
	}
	passwords, err := d.store.ListByFolderDirect(c.folder)
	if err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, false, err, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", dbus.MakeFailedError(auditErr)
		}
		return "/", dbus.MakeFailedError(err)
	}
	deleteID, itemCount := rand.Text(), countDeletable(passwords)
	details := func(phase string) map[string]any {
		return map[string]any{"phase": phase, "delete_id": deleteID, "folder": c.folder, "item_count": itemCount}
	}
	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, false, nil, details("started")); auditErr != nil {
		return "/", dbus.MakeFailedError(auditErr)
	}
	if err := c.removeFolderLocked(); err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, false, err, details("finished")); auditErr != nil {
			return "/", dbus.MakeFailedError(auditErr)
		}
		return "/", dbus.MakeFailedError(err)
	}
	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionDeleted, true, nil, details("finished")); auditErr != nil {
		// Not returned: the client would repeat the call (see above).
		d.logger.Error("collection delete: failed to audit the finished delete",
			slog.String("folder", c.folder), slog.String("error", auditErr.Error()))
	}
	c.deleteItems(passwords)

	signal := ".CollectionChanged"
	if !d.permanentFolder(c.folder) {
		signal = ".CollectionDeleted"
		deleted = true
		d.unexportCollection(c.path, nil)
		delete(d.servedFolders, c.folder)
	}
	if emitErr := d.emit(ServicePath, ServiceInterface+signal, c.path); emitErr != nil {
		d.logger.Warn("failed to emit collection signal",
			slog.String("signal", signal), slog.String("error", emitErr.Error()))
	}
	return "/", nil
}

// setRemovedLocked records that a Delete removes folder, or that it did not.
// The caller holds aliasMu.
func (d *Daemon) setRemovedLocked(folder string, removed bool) {
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	if removed {
		d.removed[folder] = struct{}{}
	} else {
		delete(d.removed, folder)
	}
}

// removeFolderLocked removes the stored folder and, unless the collection is
// permanent, its aliases. After an error both are as they were, unless the
// store also refuses to take the aliases back. The root folder has no record
// to remove. The caller holds aliasMu.
func (c *collectionObject) removeFolderLocked() error {
	d := c.daemon
	remove := func() error { return d.store.RemoveFolder(c.folder) }
	switch {
	case c.folder == "":
		return nil
	case d.permanentFolder(c.folder):
		return remove()
	}
	return d.dropAliasesOfLocked(c.folder, remove)
}

// countDeletable returns how many of passwords the store lets a client delete.
func countDeletable(passwords []*xkms.StaticPassword) int {
	count := 0
	for _, pw := range passwords {
		if !pw.ReadOnly {
			count++
		}
	}
	return count
}

// deleteItems removes passwords, the items of the collection, with their
// objects. The collection is gone by now, so nothing here fails the call: an
// item that cannot be deleted is logged and kept. A read-only one is not
// counted in the audit record of the collection; any other gets a record of
// its own.
func (c *collectionObject) deleteItems(passwords []*xkms.StaticPassword) {
	d := c.daemon
	// An item CreateItem is about to replace must not go away in between.
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	for _, pw := range passwords {
		err := d.store.Delete(pw.ID)
		if err == nil || errors.Is(err, xkms.ErrStaticPasswordNotFound) {
			d.unexportItem(d.mapper.ItemPathFromPassword(c.path, pw.ID))
			continue
		}
		d.logger.Warn("collection delete: failed to delete item",
			slog.String("folder", c.folder), slog.String("id", pw.ID), slog.String("error", err.Error()))
		if pw.ReadOnly {
			continue
		}
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemDeleted, false, err, map[string]any{"folder": c.folder}); auditErr != nil {
			d.logger.Warn("collection delete: failed to audit the item that was kept",
				slog.String("folder", c.folder), slog.String("error", auditErr.Error()))
		}
	}
}

// SearchItems searches only within this collection's folder.
func (c *collectionObject) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c, dbusErr := c.target()
	if dbusErr != nil {
		return nil, dbusErr
	}
	d := c.daemon
	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, false, ErrCollectionLocked, map[string]any{"folder": c.folder}); auditErr != nil {
			return nil, dbus.MakeFailedError(auditErr)
		}
		return nil, dbusIsLockedError(ErrCollectionLocked)
	}

	passwords, err := d.store.ListByFolderDirect(c.folder)
	if err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, false, err, map[string]any{"folder": c.folder}); auditErr != nil {
			return nil, dbus.MakeFailedError(auditErr)
		}
		return nil, dbus.MakeFailedError(err)
	}

	search := ItemAttributes(attributes)
	var results []dbus.ObjectPath
	for _, pw := range passwords {
		if MatchAttributes(ItemAttributesFromPassword(pw), search) {
			results = append(results, d.mapper.ItemPathFromPassword(c.path, pw.ID))
		}
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, true, nil, map[string]any{"folder": c.folder, "result_count": len(results)}); auditErr != nil {
		return nil, dbus.MakeFailedError(auditErr)
	}
	return results, nil
}

// CreateItem creates a new item in this collection from a session-encrypted
// (or plain) secret and D-Bus item properties, matching the argument order
// the freedesktop Secret Service API specifies:
// CreateItem(properties, secret, replace) -> (item, prompt). With replace, an
// item with the same attributes is updated; see findItem and storeItem.
func (c *collectionObject) CreateItem(properties map[string]dbus.Variant, secret SecretStruct, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	done, err := c.daemon.beginChange()
	if err != nil {
		return "/", "/", dbus.MakeFailedError(err)
	}
	defer done()

	c, dbusErr := c.target()
	if dbusErr != nil {
		return "/", "/", dbusErr
	}
	d := c.daemon
	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, false, ErrCollectionLocked, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", dbusIsLockedError(ErrCollectionLocked)
	}

	label, attrs := parseItemProperties(properties)
	if label == "" {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, false, ErrLabelRequired, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", dbus.MakeFailedError(ErrLabelRequired)
	}

	value, decErr := d.decryptSecret(secret)
	if decErr != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, false, decErr, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", mapSecretError(decErr)
	}
	if len(value) == 0 {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, false, ErrSecretValueEmpty, map[string]any{"folder": c.folder}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", dbus.MakeFailedError(ErrSecretValueEmpty)
	}

	itemPath, replaced, storeErr, exportErr := c.addItem(label, attrs, string(value), replace)
	if storeErr != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, false, storeErr, map[string]any{"folder": c.folder, "label": label}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		if errors.Is(storeErr, ErrCollectionNotFound) {
			return "/", "/", dbusNoSuchObjectError(ErrCollectionNotFound)
		}
		return "/", "/", dbus.MakeFailedError(storeErr)
	}
	if exportErr != nil {
		return "/", "/", dbus.MakeFailedError(exportErr)
	}

	if emitErr := d.emit(ServicePath, ServiceInterface+".CollectionChanged", c.path); emitErr != nil {
		d.logger.Warn("failed to emit CollectionChanged signal", slog.String("error", emitErr.Error()))
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceItemCreated, true, nil, map[string]any{"folder": c.folder, "label": label, "replaced": replaced}); auditErr != nil {
		return "/", "/", dbus.MakeFailedError(auditErr)
	}
	return itemPath, "/", nil
}

// addItem stores the item CreateItem was asked for and exports its object. The
// collection may have been deleted, or the alias of the call moved, since
// target resolved it; nothing is stored then. Both wait for itemMu, so they
// come before the check or after the export.
func (c *collectionObject) addItem(label string, attrs map[string]string, value string, replace bool) (path dbus.ObjectPath, replaced bool, storeErr, exportErr error) {
	d := c.daemon
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	if !c.takesItemsLocked() {
		return "/", false, ErrCollectionNotFound, nil
	}
	id, replaced, err := c.storeItemLocked(label, attrs, value, replace)
	if err != nil {
		return "/", false, err, nil
	}
	path, err = d.exportItem(c.path, id)
	return path, replaced, nil, err
}

// storeItemLocked writes the item CreateItem was asked for and returns its entry ID
// and whether it replaced an existing item. A new item is stored under its
// label; when the store already has an entry of that name, the name gets a
// number (see storedItemName) and Title keeps the label.
//
// The caller holds itemMu, because the lookup and the write belong together:
// two clients storing the same item at once must not end up with two entries.
func (c *collectionObject) storeItemLocked(label string, attrs map[string]string, value string, replace bool) (id string, replaced bool, err error) {
	d := c.daemon
	existing, err := c.findItem(label, attrs, replace)
	if err != nil {
		return "", false, err
	}
	pw := &xkms.StaticPassword{FolderPath: c.folder}
	update := existing != nil && replace
	switch {
	case update:
		// A copy, so a failed write leaves the store's own entry alone.
		entry := *existing
		pw = &entry
	case existing != nil && existing.DisplayTitle() == label:
		return "", false, ErrNameConflict
	}

	pw.Password = value
	if !update || !maps.Equal(ItemAttributesFromPassword(pw), attrs) {
		// An item found by the attributes it reports keeps the ones it was
		// created with, so those still find it.
		pw.Attributes = attrs
	}
	if v, ok := attrs["username"]; ok {
		pw.Username = v
	}
	if v, ok := attrs["url"]; ok {
		pw.URL = v
	}
	if update {
		if pw.DisplayTitle() != label {
			pw.Title = label
		}
		return pw.ID, true, d.store.Update(pw)
	}

	for n := 1; ; n++ {
		pw.Name = storedItemName(label, n)
		if n > 1 {
			pw.Title = label
		}
		pw.ID = xkms.GenerateStaticPasswordID(pw.Name, c.folder)
		if err := d.store.Add(pw); !errors.Is(err, xkms.ErrStaticPasswordExists) {
			return pw.ID, false, err
		}
	}
}

// findItem returns the item of this collection whose stored attributes equal
// attrs, or nil. Without attributes the label has to match as well, since an
// empty set says nothing about which item is meant. With reported, an item
// also matches by all the attributes it reports to clients, the derived ones
// included. When several items match, one whose stored attributes match comes
// first, then one with the same label, then the lowest ID.
func (c *collectionObject) findItem(label string, attrs map[string]string, reported bool) (*xkms.StaticPassword, error) {
	passwords, err := c.daemon.store.ListByFolderDirect(c.folder)
	if err != nil {
		return nil, err
	}
	var found *xkms.StaticPassword
	var foundRank int
	for _, pw := range passwords {
		rank := 0
		sameLabel := pw.DisplayTitle() == label
		if !sameLabel {
			rank = 1
		}
		if !maps.Equal(explicitAttributes(pw), attrs) || (len(attrs) == 0 && !sameLabel) {
			if !reported || !maps.Equal(ItemAttributesFromPassword(pw), attrs) {
				continue
			}
			rank += 2
		}
		if found == nil || rank < foundRank || (rank == foundRank && pw.ID < found.ID) {
			found, foundRank = pw, rank
		}
	}
	return found, nil
}

// parseItemProperties extracts the item Label and Attributes from the
// property bag CreateItem receives, tolerating a missing or mistyped
// Attributes entry (an empty attribute set) rather than failing the call.
func parseItemProperties(properties map[string]dbus.Variant) (label string, attrs map[string]string) {
	if labelVar, ok := properties["org.freedesktop.Secret.Item.Label"]; ok {
		if l, ok := labelVar.Value().(string); ok {
			label = l
		}
	}
	if attrsVar, ok := properties["org.freedesktop.Secret.Item.Attributes"]; ok {
		if a, ok := attrsVar.Value().(map[string]string); ok {
			attrs = a
		}
	}
	return label, attrs
}

// --- org.freedesktop.DBus.Properties ---

// Get implements org.freedesktop.DBus.Properties.Get for a collection.
func (c *collectionObject) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	if iface != CollectionInterface {
		return dbus.Variant{}, dbus.MakeFailedError(ErrInterfaceNotFound)
	}
	all, dbusErr := c.GetAll(iface)
	if dbusErr != nil {
		return dbus.Variant{}, dbusErr
	}
	v, ok := all[property]
	if !ok {
		return dbus.Variant{}, dbus.MakeFailedError(ErrPropertyNotFound)
	}
	return v, nil
}

// GetAll implements org.freedesktop.DBus.Properties.GetAll for a collection.
func (c *collectionObject) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != CollectionInterface {
		return nil, dbus.MakeFailedError(ErrInterfaceNotFound)
	}
	c, dbusErr := c.target()
	if dbusErr != nil {
		return nil, dbusErr
	}
	d := c.daemon
	locked := d.barrier.IsSealed()

	props := map[string]dbus.Variant{
		"Label":  dbus.MakeVariant(c.label()),
		"Locked": dbus.MakeVariant(locked),
	}

	if locked {
		// The store cannot be read while sealed; Items/Created/Modified
		// would require decrypting entries this call must not touch.
		props["Items"] = dbus.MakeVariant([]dbus.ObjectPath{})
		props["Created"] = dbus.MakeVariant(uint64(0))
		props["Modified"] = dbus.MakeVariant(uint64(0))
		return props, nil
	}

	passwords, err := d.store.ListByFolderDirect(c.folder)
	if err != nil {
		return nil, dbus.MakeFailedError(err)
	}

	items := make([]dbus.ObjectPath, 0, len(passwords))
	var created, modified uint64
	for i, pw := range passwords {
		items = append(items, d.mapper.ItemPathFromPassword(c.path, pw.ID))
		pwCreated := uint64(pw.CreatedAt.Unix())
		pwModified := uint64(pw.UpdatedAt.Unix())
		if i == 0 || pwCreated < created {
			created = pwCreated
		}
		if pwModified > modified {
			modified = pwModified
		}
	}
	props["Items"] = dbus.MakeVariant(items)
	props["Created"] = dbus.MakeVariant(created)
	props["Modified"] = dbus.MakeVariant(modified)
	return props, nil
}

// Set implements org.freedesktop.DBus.Properties.Set for a collection.
// Label is intentionally read-only from this side: renaming a collection
// means renaming its underlying folder, which regenerates the ID (and
// therefore the D-Bus object path) of every item inside it -- neither
// secret-tool nor git-credential-libsecret, this daemon's two verification
// targets, ever calls Collection.Set, so the folder-rename cascade is left
// unimplemented rather than shipped half-built; see docs/secret-service/engineering.md.
func (c *collectionObject) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != CollectionInterface {
		return dbus.MakeFailedError(ErrInterfaceNotFound)
	}
	switch property {
	case "Label", "Locked", "Items", "Created", "Modified":
		return dbus.MakeFailedError(ErrPropertyReadOnly)
	default:
		return dbus.MakeFailedError(ErrPropertyNotFound)
	}
}

// label returns the display label for this collection: the default/login
// alias name for the root folder, otherwise the folder path itself.
func (c *collectionObject) label() string {
	if c.folder == "" {
		return DefaultCollection
	}
	return c.folder
}
