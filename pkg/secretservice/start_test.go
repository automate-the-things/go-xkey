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
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// errRequestBusNameUnavailable is injected to exercise requestBusName's
// non-ErrServiceAlreadyRunning failure branch of Start.
var errRequestBusNameUnavailable = errors.New("request bus name: unavailable")

// TestClassifyRequestNameReply covers the pure reply-classification logic
// Start relies on, directly and without any bus at all.
func TestClassifyRequestNameReply(t *testing.T) {
	t.Run("primary_owner_is_success", func(t *testing.T) {
		assert.NoError(t, classifyRequestNameReply(dbus.RequestNameReplyPrimaryOwner))
	})

	t.Run("every_other_reply_is_already_running", func(t *testing.T) {
		for _, reply := range []dbus.RequestNameReply{
			dbus.RequestNameReplyInQueue,
			dbus.RequestNameReplyExists,
			dbus.RequestNameReplyAlreadyOwner,
		} {
			assert.ErrorIs(t, classifyRequestNameReply(reply), ErrServiceAlreadyRunning)
		}
	})
}

// swapDialBus replaces the dialBus seam for the duration of the test.
func swapDialBus(t *testing.T, fn func(string) (*dbus.Conn, error)) {
	t.Helper()
	original := dialBus
	dialBus = fn
	t.Cleanup(func() { dialBus = original })
}

// swapRequestBusName replaces the requestBusName seam for the duration of
// the test.
func swapRequestBusName(t *testing.T, fn func(*dbus.Conn) error) {
	t.Helper()
	original := requestBusName
	requestBusName = fn
	t.Cleanup(func() { requestBusName = original })
}

// TestDaemon_Start_Success drives Start's entire success path -- claiming
// the bus name, exportObjects, exporting the default collection plus every
// existing folder/item, and flipping the running flag -- against a fake,
// already-connected loopback bus instead of a real D-Bus daemon. dialBus
// and requestBusName are the only two points Start touches the network;
// everything downstream of them (the object model, the store) is real.
func TestDaemon_Start_Success(t *testing.T) {
	store := newMemoryStore()
	require.NoError(t, store.CreateFolder("Work"))
	require.NoError(t, store.Add(&xkms.StaticPassword{Name: "gh", FolderPath: "Work", Password: "s3cret"}))

	d, err := NewDaemon(store, newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	conn, closePeer := newLoopbackBus(t)
	t.Cleanup(closePeer)

	dialed := false
	swapDialBus(t, func(busKind string) (*dbus.Conn, error) {
		dialed = true
		assert.Equal(t, "session", busKind)
		return conn, nil
	})
	requested := false
	swapRequestBusName(t, func(c *dbus.Conn) error {
		requested = true
		assert.Same(t, conn, c)
		return nil
	})

	require.NoError(t, d.Start())
	assert.True(t, dialed)
	assert.True(t, requested)
	assert.True(t, d.IsRunning())
	assert.Same(t, conn, d.conn)

	// Not exercising Stop() here: ReleaseName is a real blocking bus call
	// (like RequestName) that would hang against this loopback connection,
	// which nothing on the "server" side ever replies to -- see
	// TestDaemon_Stop_ReleasesConnection in service_dbus_test.go, which
	// closes the peer first specifically so that call fails fast instead.
	d.running.Store(false)
}

// TestDaemon_Start_Success_WhileSealed proves Start succeeds on a sealed
// barrier too, skipping exportExistingCollections (it cannot list a sealed
// store -- see Daemon's doc comment) without failing the whole call.
func TestDaemon_Start_Success_WhileSealed(t *testing.T) {
	barrier := newTestBarrier(t)
	require.NoError(t, barrier.Seal())

	d, err := NewDaemon(newMemoryStore(), barrier, nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	conn, closePeer := newLoopbackBus(t)
	t.Cleanup(closePeer)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })

	require.NoError(t, d.Start())
	assert.True(t, d.IsRunning())
}

// TestDaemon_Start_AlreadyRunning proves Start refuses a second call
// without ever touching dialBus.
func TestDaemon_Start_AlreadyRunning(t *testing.T) {
	d, err := NewDaemon(newMemoryStore(), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.running.Store(true)

	swapDialBus(t, func(string) (*dbus.Conn, error) {
		t.Fatal("dialBus must not be called when the daemon is already running")
		return nil, nil
	})

	assert.ErrorIs(t, d.Start(), ErrServiceAlreadyRunning)
}

// TestDaemon_Start_RequestBusNameFails proves a non-ErrServiceAlreadyRunning
// requestBusName failure surfaces as ErrDBusUnavailable and does not mark
// the daemon running.
func TestDaemon_Start_RequestBusNameFails(t *testing.T) {
	d, err := NewDaemon(newMemoryStore(), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	conn, closePeer := newLoopbackBus(t)
	t.Cleanup(closePeer)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return errRequestBusNameUnavailable })

	assert.ErrorIs(t, d.Start(), ErrDBusUnavailable)
	assert.False(t, d.IsRunning())
}

// TestDaemon_Start_RequestBusNameAlreadyRunning proves a
// classifyRequestNameReply-style failure (another process already owns the
// name) surfaces as ErrServiceAlreadyRunning rather than the generic
// ErrDBusUnavailable.
func TestDaemon_Start_RequestBusNameAlreadyRunning(t *testing.T) {
	d, err := NewDaemon(newMemoryStore(), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	conn, closePeer := newLoopbackBus(t)
	t.Cleanup(closePeer)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return ErrServiceAlreadyRunning })

	assert.ErrorIs(t, d.Start(), ErrServiceAlreadyRunning)
	assert.False(t, d.IsRunning())
}

// createFolderStore runs onCreate at the start of each CreateFolder.
type createFolderStore struct {
	*xkms.StaticPasswordDAOStore
	onCreate func()
}

func (s *createFolderStore) CreateFolder(path string) error {
	if s.onCreate != nil {
		s.onCreate()
	}
	return s.StaticPasswordDAOStore.CreateFolder(path)
}

// stopWithin stops the daemon and fails the test when that does not end. The
// limit only bounds a failing test. release lets the calls in progress go on
// in that case.
func stopWithin(t *testing.T, d *Daemon, limit time.Duration, release func()) {
	t.Helper()
	stopped := make(chan error, 1)
	go func() { stopped <- d.Stop() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-timer.C:
		release()
		t.Fatal("Stop waits for a call in progress")
	}
}

// requireNotServedAfterRestart starts d again on a new bus, where the
// collection of folder cannot be exported, and checks that the daemon does
// not count it as served.
func requireNotServedAfterRestart(t *testing.T, d *Daemon, folder string) {
	t.Helper()
	server, client := newPeerBus(t)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return server, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })
	repair := failCollectionExport(t, folder)
	require.NoError(t, d.Start())

	c := &busClient{Daemon: d, client: client}
	path := d.mapper.CollectionPathFromFolder(folder)
	c.requireNoObject(t, path)
	c.requireNoSuchObject(t, "second", path)

	repair()
	require.Equal(t, path, c.newCollection(t, folder, ""))
	c.setAlias(t, "second", path)
	assert.Equal(t, folder, c.label(t, AliasPathPrefix+"second"))
}

// stopDuring stops d while a change is held in the store. Once Stop has begun,
// a new change is refused at once, although the held one has the lock. It then
// releases the held one, and returns when Stop has.
func stopDuring(t *testing.T, d *Daemon, release func()) {
	t.Helper()
	stopping := d.ctx.Done()
	stopped := make(chan error, 1)
	go func() { stopped <- d.Stop() }()
	<-stopping
	refused := make(chan *dbus.Error, 1)
	go func() { refused <- d.SetAlias("refused", defaultPath) }()
	var dbusErr *dbus.Error
	early := false
	select {
	case dbusErr = <-refused:
	case <-stopped:
		early = true
	}
	release()
	require.False(t, early, "Stop returned with a change in progress")
	require.NoError(t, <-stopped)
	requireRefused(t, dbusErr)
}

// requireRefused checks that a change was refused because of Stop.
func requireRefused(t *testing.T, dbusErr *dbus.Error) {
	t.Helper()
	require.NotNil(t, dbusErr, "a change started after Stop")
	assert.Contains(t, dbusErr.Error(), ErrServiceNotRunning.Error())
}

// TestStop_DuringACreateCollection stops the daemon while a CreateCollection
// is in the store. Stop waits for it, and what the call exported does not
// count for the next connection.
func TestStop_DuringACreateCollection(t *testing.T) {
	store := &createFolderStore{StaticPasswordDAOStore: newAliasStore(t)}
	d := newBusClient(t, store).Daemon
	d.running.Store(true)

	entered, release := make(chan struct{}), make(chan struct{})
	store.onCreate = func() {
		close(entered)
		<-release
	}
	created := make(chan *dbus.Error, 1)
	go func() {
		_, _, dbusErr := d.CreateCollection(map[string]dbus.Variant{
			"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant("Late"),
		}, "")
		created <- dbusErr
	}()
	<-entered
	stopDuring(t, d, func() { close(release) })
	require.Nil(t, <-created)
	store.onCreate = nil

	requireNotServedAfterRestart(t, d, "Late")
}

// TestStop_DuringADelete stops the daemon while a Delete is between the folder
// and its aliases. When Stop has returned, a new daemon on the same store
// finds neither, or both when the write failed.
func TestStop_DuringADelete(t *testing.T) {
	for name, writeErr := range map[string]error{"write works": nil, "write fails": errStoreUnavailable} {
		t.Run(name, func(t *testing.T) {
			store := &hookedAliasStore{StaticPasswordDAOStore: newAliasStore(t)}
			barrier := newTestBarrier(t)
			c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			c.running.Store(true)
			work := c.newCollection(t, "Work", "")
			c.setAlias(t, "mine", work)

			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			store.onSet = func(string) error {
				once.Do(func() { close(entered) })
				<-release
				return writeErr
			}
			deleted := make(chan *dbus.Error, 1)
			go func() {
				_, dbusErr := (&collectionObject{daemon: c.Daemon, path: work, folder: "Work"}).Delete()
				deleted <- dbusErr
			}()
			<-entered
			stopDuring(t, c.Daemon, func() { close(release) })
			store.onSet = nil

			again := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
			if writeErr == nil {
				again.requireNoObject(t, work)
				again.requireUnset(t, "mine")
			} else {
				assert.Equal(t, "Work", again.label(t, work))
				assert.Equal(t, "Work", again.label(t, mineAlias))
			}
			assert.Equal(t, writeErr == nil, <-deleted == nil)
		})
	}
}

// TestDelete_AuditFails deletes a collection while the deletion cannot be
// audited. The call fails, so the collection and its aliases are still there,
// also for a new daemon on the same store, and a repeated Delete finishes.
func TestDelete_AuditFails(t *testing.T) {
	store := newAliasStore(t)
	barrier := newTestBarrier(t)
	c := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
	work := c.newCollection(t, "Work", "")
	c.setAlias(t, "mine", work)
	c.setAlias(t, DefaultCollection, work)

	c.SetAuditLogger(failingAuditLogger{})
	require.Error(t, c.deleteCollection(work))
	c.SetAuditLogger(&recordingAudit{})

	again := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
	for _, client := range []*busClient{c, again} {
		for _, path := range []dbus.ObjectPath{work, mineAlias, defaultAlias} {
			assert.Equal(t, "Work", client.label(t, path))
		}
		for _, name := range []string{"mine", DefaultCollection} {
			read, dbusErr := client.ReadAlias(name)
			require.Nil(t, dbusErr)
			assert.Equal(t, work, read)
		}
	}
	require.NoError(t, again.deleteCollection(work))
	again.requireNoObject(t, work)
	again.requireUnset(t, "mine")
}

// TestStop_RefusesLaterChanges makes every kind of change after Stop. Each is
// refused and leaves the store as it was; after the next Start they work.
func TestStop_RefusesLaterChanges(t *testing.T) {
	store := newAliasStore(t)
	c := newBusClient(t, store)
	d := c.Daemon
	d.running.Store(true)
	work := c.newCollection(t, "Work", "")
	itemPath := c.mustCreateItem(t, work, "Token", nil, "s3cret", false)
	_, id, err := d.mapper.PasswordIDFromItemPath(itemPath)
	require.NoError(t, err)
	collection := &collectionObject{daemon: d, path: work, folder: "Work"}
	item := &itemObject{daemon: d, path: itemPath, passwordID: id}
	label := map[string]dbus.Variant{
		"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant("Late"),
		"org.freedesktop.Secret.Item.Label":       dbus.MakeVariant("Late"),
	}
	require.NoError(t, d.Stop())
	secret := testSecret(t, d, "changed")

	changes := map[string]func() *dbus.Error{
		"CreateCollection": func() *dbus.Error { _, _, dbusErr := d.CreateCollection(label, ""); return dbusErr },
		"SetAlias":         func() *dbus.Error { return d.SetAlias("mine", work) },
		"CreateItem":       func() *dbus.Error { _, _, dbusErr := collection.CreateItem(label, secret, false); return dbusErr },
		"SetSecret":        func() *dbus.Error { return item.SetSecret(secret) },
		"Set":              func() *dbus.Error { return item.Set(ItemInterface, "Label", dbus.MakeVariant("Late")) },
		"Item.Delete":      func() *dbus.Error { _, dbusErr := item.Delete(); return dbusErr },
		"Delete":           func() *dbus.Error { _, dbusErr := collection.Delete(); return dbusErr },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) { requireRefused(t, change()) })
	}
	folders, err := store.ListFolders()
	require.NoError(t, err)
	assert.Contains(t, folders, "Work")
	assert.NotContains(t, folders, "Late")
	passwords, err := store.List()
	require.NoError(t, err)
	require.Len(t, passwords, 1)
	assert.Equal(t, "Token", passwords[0].DisplayTitle())
	assert.Equal(t, "s3cret", passwords[0].Password)
	_, found, err := store.GetAlias(aliasTableName)
	require.NoError(t, err)
	assert.False(t, found)

	server, _ := newPeerBus(t)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return server, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })
	require.NoError(t, d.Start())
	require.Nil(t, changes["SetAlias"]())
}

// TestStart_GivesEachStartItsOwnContext starts the daemon again after Stop: a
// new prompt gets a live context and unlocks. A prompt of the first start,
// answered only now, does not.
func TestStart_GivesEachStartItsOwnContext(t *testing.T) {
	d := newBusClient(t, newAliasStore(t)).Daemon
	d.running.Store(true)
	require.NoError(t, d.barrier.Seal())
	entered, release := make(chan struct{}), make(chan struct{})
	prompt := func(fn UnlockFunc) *dbus.Error {
		d.SetUnlockFunc(fn)
		path, err := d.createPrompt(PromptTypeUnlock, nil)
		require.NoError(t, err)
		return (&promptObject{daemon: d, path: path}).Prompt("")
	}
	answered := make(chan *dbus.Error, 1)
	go func() {
		answered <- prompt(func(context.Context) (xkms.SealCredentials, error) {
			close(entered)
			<-release
			return testCredentials(t), nil
		})
	}()
	<-entered
	require.NoError(t, d.Stop())

	server, _ := newPeerBus(t)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return server, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })
	require.NoError(t, d.Start())
	close(release)
	<-answered
	assert.True(t, d.barrier.IsSealed(), "a prompt of an earlier start unlocked the barrier")

	require.Nil(t, prompt(func(ctx context.Context) (xkms.SealCredentials, error) {
		return testCredentials(t), ctx.Err()
	}))
	assert.False(t, d.barrier.IsSealed(), "a prompt after the second start did not unlock")
}

// startOnNewBus starts d on a new peer bus and returns the client side of it.
func startOnNewBus(t *testing.T, d *Daemon) *busClient {
	t.Helper()
	server, client := newPeerBus(t)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return server, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })
	require.NoError(t, d.Start())
	return &busClient{Daemon: d, client: client}
}

// TestPrompt_HeldOverARestart holds a Prompt call between the read of its
// entry and the question for the password, and restarts the daemon meanwhile.
// The answer is correct, but the prompt belongs to the start that has ended.
func TestPrompt_HeldOverARestart(t *testing.T) {
	d := newBusClient(t, newAliasStore(t)).Daemon
	d.running.Store(true)
	require.NoError(t, d.barrier.Seal())
	auditLog := &recordingAudit{}
	d.SetAuditLogger(auditLog)
	var asked context.Context
	d.SetUnlockFunc(func(ctx context.Context) (xkms.SealCredentials, error) {
		asked = ctx
		return testCredentials(t), nil
	})
	path, err := d.createPrompt(PromptTypeUnlock, nil)
	require.NoError(t, err)

	// The first half of Prompt.
	d.promptsMu.Lock()
	info := d.prompts[path]
	d.promptsMu.Unlock()
	require.NotNil(t, info)

	require.NoError(t, d.Stop())
	startOnNewBus(t, d)
	require.Nil(t, d.resolveUnlockPrompt(info))

	assert.True(t, d.barrier.IsSealed(), "a prompt of an earlier start unlocked the barrier")
	require.NotNil(t, asked)
	require.ErrorIs(t, asked.Err(), context.Canceled)
	entries := auditLog.recorded()
	require.NotEmpty(t, entries)
	assert.False(t, entries[len(entries)-1].Success)
}

// outageStore is the production store with an outage: while it lasts, the
// aliases cannot be read, and with folders the list of folders neither.
type outageStore struct {
	*xkms.StaticPasswordDAOStore
	down    atomic.Bool
	folders bool
	reads   atomic.Int64
}

func (s *outageStore) GetAlias(name string) (string, bool, error) {
	s.reads.Add(1)
	if s.down.Load() {
		return "", false, errStoreUnavailable
	}
	return s.StaticPasswordDAOStore.GetAlias(name)
}

func (s *outageStore) ListFolders() ([]string, error) {
	s.reads.Add(1)
	if s.folders && s.down.Load() {
		return nil, errStoreUnavailable
	}
	return s.StaticPasswordDAOStore.ListFolders()
}

// newOutage returns a daemon that is not started yet, on a store in an outage.
// The store has the collection Work with one item, which "mine" and "default"
// point at.
func newOutage(t *testing.T, folders bool) (*Daemon, *outageStore, dbus.ObjectPath) {
	t.Helper()
	store := &outageStore{StaticPasswordDAOStore: newAliasStore(t), folders: folders}
	barrier := newTestBarrier(t)
	first := newBusClientOnBarrier(t, store, DefaultConfig(), barrier)
	work := first.newCollection(t, "Work", "")
	item := first.mustCreateItem(t, work, "Token", nil, "s3cret", false)
	first.setAlias(t, "mine", work)
	first.setAlias(t, DefaultCollection, work)

	d, err := NewDaemon(store, barrier, DefaultConfig(), slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.retryPause = time.Millisecond
	t.Cleanup(func() { assert.NoError(t, d.Stop()) })
	store.down.Store(true)
	return d, store, item
}

// waitForReads returns once the store was read n more times.
func (s *outageStore) waitForReads(t *testing.T, n int64) {
	t.Helper()
	before := s.reads.Load()
	require.Eventually(t, func() bool { return s.reads.Load() >= before+n }, 30*time.Second, time.Millisecond)
}

// waitForRetry returns once the background retry of d is over.
func waitForRetry(t *testing.T, d *Daemon) {
	t.Helper()
	d.retryMu.Lock()
	retry := d.retry
	d.retryMu.Unlock()
	require.NotNil(t, retry, "no retry was started")
	select {
	case <-retry.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the retry is not over")
	}
}

// TestStart_RetriesTheExports starts the daemon on an unsealed store in an
// outage. No collection stands in for the target of aliases/default. When the
// store works again, the aliases are served without a call of a client, and so
// are the collections and items if those could not be read either.
func TestStart_RetriesTheExports(t *testing.T) {
	for name, folders := range map[string]bool{"aliases": false, "aliases and folders": true} {
		t.Run(name, func(t *testing.T) {
			d, store, item := newOutage(t, folders)
			c := startOnNewBus(t, d)
			store.waitForReads(t, 10)
			c.requireNoObject(t, defaultAlias)
			c.requireNoObject(t, mineAlias)

			store.down.Store(false)
			waitForRetry(t, d)
			assert.Equal(t, "Work", c.label(t, defaultAlias))
			assert.Equal(t, "Work", c.label(t, mineAlias))
			assert.Equal(t, "s3cret", c.secret(t, item))
		})
	}
}

// TestUnlock_RetriesTheExports unlocks the store during an outage. While
// sealed, aliases/default was served with the default collection; from the
// unlock on it is not, until its target could be read.
func TestUnlock_RetriesTheExports(t *testing.T) {
	d, store, _ := newOutage(t, false)
	require.NoError(t, d.barrier.Seal())
	c := startOnNewBus(t, d)
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
	d.SetUnlockFunc(func(context.Context) (xkms.SealCredentials, error) { return testCredentials(t), nil })
	path, err := d.createPrompt(PromptTypeUnlock, nil)
	require.NoError(t, err)
	require.Nil(t, (&promptObject{daemon: d, path: path}).Prompt(""))
	require.False(t, d.barrier.IsSealed())

	_, err = c.createItem(t, defaultAlias, "Lost", nil, "s3cret", false)
	require.Error(t, err)
	c.requireNoObject(t, defaultAlias)

	store.down.Store(false)
	waitForRetry(t, d)
	assert.Equal(t, "Work", c.label(t, defaultAlias))
	assert.Equal(t, "Work", c.label(t, mineAlias))
}

// TestStart_RetryServesTheDefaultCollection starts in an outage with a target
// of aliases/default that is gone, or with none: once this is known, the alias
// means the default collection, as after any other start.
// TestUnlock_FolderListUnreadable unlocks the store while the list of folders
// cannot be read. The target of aliases/default is not known then, so the path
// has no object until the list can be read.
func TestUnlock_FolderListUnreadable(t *testing.T) {
	d, store, _ := newOutage(t, true)
	require.NoError(t, d.barrier.Seal())
	c := startOnNewBus(t, d)
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))

	// Still sealed, the export fails as well, but the object stays.
	require.Error(t, d.exportExistingCollections())
	assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))

	d.SetUnlockFunc(func(context.Context) (xkms.SealCredentials, error) { return testCredentials(t), nil })
	path, err := d.createPrompt(PromptTypeUnlock, nil)
	require.NoError(t, err)
	require.Nil(t, (&promptObject{daemon: d, path: path}).Prompt(""))
	require.False(t, d.barrier.IsSealed())
	c.requireNoObject(t, defaultAlias)

	store.down.Store(false)
	waitForRetry(t, d)
	assert.Equal(t, "Work", c.label(t, defaultAlias))
}

func TestStart_RetryServesTheDefaultCollection(t *testing.T) {
	for name, prepare := range map[string]func(s *outageStore) error{
		"target gone": func(s *outageStore) error {
			// A folder with an item in it is still listed.
			passwords, err := s.List()
			for _, pw := range passwords {
				err = errors.Join(err, s.Delete(pw.ID))
			}
			return errors.Join(err, s.RemoveFolder("Work"))
		},
		"no target": func(s *outageStore) error { return s.SetAlias(aliasTableName, "") },
	} {
		t.Run(name, func(t *testing.T) {
			d, store, _ := newOutage(t, false)
			require.NoError(t, prepare(store))
			c := startOnNewBus(t, d)
			c.requireNoObject(t, defaultAlias)
			store.down.Store(false)
			waitForRetry(t, d)
			assert.Equal(t, DefaultCollection, c.label(t, defaultAlias))
			c.requireNoObject(t, mineAlias)
		})
	}
}

// TestStart_RetryEnds ends the retry with Stop, and with a seal, although the
// outage goes on: the store is not read any more. A second retry takes the
// place of the first.
func TestStart_RetryEnds(t *testing.T) {
	for name, end := range map[string]func(d *Daemon) error{
		"Stop": func(d *Daemon) error { return d.Stop() },
		"seal": func(d *Daemon) error { return d.barrier.Seal() },
	} {
		t.Run(name, func(t *testing.T) {
			d, store, _ := newOutage(t, false)
			startOnNewBus(t, d)
			store.waitForReads(t, 5)
			first := d.retry
			d.startRetry(d.startContext(), false)
			store.waitForReads(t, 5)
			select {
			case <-first.done:
			default:
				t.Error("two retries are at work")
			}

			require.NoError(t, end(d))
			waitForRetry(t, d)
			reads := store.reads.Load()
			time.Sleep(50 * time.Millisecond)
			assert.Equal(t, reads, store.reads.Load())
		})
	}
}

// TestNextRetryPause checks that the pause grows from one second to thirty.
func TestNextRetryPause(t *testing.T) {
	var pauses []time.Duration
	for pause := minRetryPause; len(pauses) < 7; pause = nextRetryPause(pause) {
		pauses = append(pauses, pause/time.Second)
	}
	assert.Equal(t, []time.Duration{1, 2, 4, 8, 16, 30, 30}, pauses)
}

// TestStop_DuringAnUnlockPrompt stops the daemon while a prompt waits for the
// password. Stop does not wait for a person to answer, and the answer given
// after it does not unlock the barrier.
func TestStop_DuringAnUnlockPrompt(t *testing.T) {
	d := newBusClient(t, newAliasStore(t)).Daemon
	d.running.Store(true)
	require.NoError(t, d.barrier.Seal())
	entered, release := make(chan struct{}), make(chan struct{})
	d.SetUnlockFunc(func(context.Context) (xkms.SealCredentials, error) {
		close(entered)
		<-release
		return testCredentials(t), nil
	})
	path, err := d.createPrompt(PromptTypeUnlock, nil)
	require.NoError(t, err)
	answered := make(chan *dbus.Error, 1)
	go func() { answered <- (&promptObject{daemon: d, path: path}).Prompt("") }()
	<-entered
	stopWithin(t, d, 30*time.Second, func() { close(release) })
	close(release)
	<-answered
	assert.True(t, d.barrier.IsSealed(), "a prompt unlocked the barrier after Stop")
}

// TestStop_WithCallsInProgress runs every kind of call that uses the bus
// connection before, during and after Stop. The race detector sees each
// access to the connection and to the record of what is served.
func TestStop_WithCallsInProgress(t *testing.T) {
	d := newBusClient(t, newAliasStore(t)).Daemon
	d.running.Store(true)
	late := d.mapper.CollectionPathFromFolder("Late")
	calls := []func(){
		func() {
			_, _, _ = d.CreateCollection(map[string]dbus.Variant{
				"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant("Late"),
			}, "")
		},
		func() { _ = d.SetAlias("mine", late) },
		func() { _ = d.SetAlias(DefaultCollection, "/") },
		func() { _, _ = d.ReadAlias("mine") },
		func() {
			_, _ = (&collectionObject{daemon: d, path: late, folder: "Late"}).Delete()
		},
		func() {
			_, session, _ := d.OpenSession(testSender, AlgorithmPlain, dbus.MakeVariant(""))
			_ = d.CloseSession(session)
		},
		func() {
			if path, err := d.exportItem(late, "id"); err == nil {
				d.unexportItem(path)
			}
		},
		func() {
			if path, err := d.createPrompt(PromptTypeUnlock, nil); err == nil {
				_ = (&promptObject{daemon: d, path: path}).Dismiss()
			}
		},
	}

	stopped := make(chan struct{})
	var started, done sync.WaitGroup
	for _, call := range calls {
		started.Add(1)
		done.Go(func() {
			call()
			started.Done()
			for {
				select {
				case <-stopped:
					call()
					return
				default:
					call()
				}
			}
		})
	}
	started.Wait()
	release := sync.OnceFunc(func() { close(stopped) })
	stopWithin(t, d, 30*time.Second, release)
	release()
	done.Wait()

	requireNotServedAfterRestart(t, d, "Late")
}

// TestDaemon_Start_SystemBus proves the "system" config value reaches
// dialBus verbatim.
func TestDaemon_Start_SystemBus(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus = "system"
	d, err := NewDaemon(newMemoryStore(), newTestBarrier(t), cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	conn, closePeer := newLoopbackBus(t)
	t.Cleanup(closePeer)
	swapDialBus(t, func(busKind string) (*dbus.Conn, error) {
		assert.Equal(t, "system", busKind)
		return conn, nil
	})
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })

	require.NoError(t, d.Start())
}

// TestDialBus_DefaultsToTheRealGodbusConstructors is a narrow regression
// test proving the package-level default (before any test swaps it) is
// wired to the real dbus.Connect{Session,System}Bus functions rather than
// silently becoming a no-op if the seam is ever refactored incorrectly. It
// cannot succeed without a real bus, so it only checks the failure shape,
// mirroring TestDaemon_Start_DBusUnavailable's approach.
func TestDialBus_DefaultsToTheRealGodbusConstructors(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/xkey-test-bus")
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/xkey-test-bus")

	_, err := dialBus("session")
	assert.Error(t, err)

	_, err = dialBus("system")
	assert.Error(t, err)
}
