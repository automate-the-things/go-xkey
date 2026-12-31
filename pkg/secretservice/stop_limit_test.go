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
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testStopLimit is a stopLimit a test can wait for.
const testStopLimit = 50 * time.Millisecond

// busNames is the part of a bus daemon that ReleaseName calls. It records the
// names that were released.
type busNames struct {
	mu       sync.Mutex
	released []string
}

func (b *busNames) ReleaseName(name string) (uint32, *dbus.Error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.released = append(b.released, name)
	return uint32(dbus.ReleaseNameReplyReleased), nil
}

func (b *busNames) names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.released...)
}

// serveBusNames answers ReleaseName on the other end of the bus of c.
func serveBusNames(t *testing.T, c *busClient) *busNames {
	t.Helper()
	names := &busNames{}
	require.NoError(t, c.client.Export(names, "/org/freedesktop/DBus", "org.freedesktop.DBus"))
	return names
}

// heldCreate starts a CreateCollection of folder that stays in the store until
// release is called. The result of the call is then sent on created.
func heldCreate(t *testing.T, d *Daemon, store *createFolderStore, folder string) (release func(), created <-chan *dbus.Error) {
	t.Helper()
	entered, released := make(chan struct{}), make(chan struct{})
	store.onCreate = func() {
		close(entered)
		<-released
	}
	result := make(chan *dbus.Error, 1)
	go func() {
		_, _, dbusErr := d.CreateCollection(map[string]dbus.Variant{
			"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant(folder),
		}, "")
		result <- dbusErr
	}()
	<-entered
	release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	return release, result
}

// requireStartRefused checks that Start names the change in progress and does
// not connect to the bus.
func requireStartRefused(t *testing.T, d *Daemon) {
	t.Helper()
	dialed := false
	swapDialBus(t, func(string) (*dbus.Conn, error) {
		dialed = true
		return nil, ErrDBusUnavailable
	})
	require.ErrorIs(t, d.Start(), ErrChangeInProgress)
	assert.False(t, dialed, "Start connected to the bus")
	assert.False(t, d.IsRunning())
}

// TestStop_EndsAtTheLimit stops the daemon while a store call does not return.
// Stop ends all the same, says why, and gives up the bus name. Until the call
// is over, no new change and no Start is accepted; after it, both are.
func TestStop_EndsAtTheLimit(t *testing.T) {
	store := &createFolderStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	d := c.Daemon
	require.Equal(t, 10*time.Second, d.stopLimit)
	d.stopLimit = testStopLimit
	d.running.Store(true)
	var out lockedBuffer
	d.logger = captureLogger(&out)
	names := serveBusNames(t, c)
	session := testSecret(t, d, "").Session
	release, created := heldCreate(t, d, store, "Late")

	stopped := make(chan error, 1)
	go func() { stopped <- d.Stop() }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, ErrChangeInProgress)
	case <-time.After(30 * time.Second):
		release()
		t.Fatal("Stop waits for a store call that does not return")
	}
	assert.Contains(t, out.String(), "level=ERROR")
	assert.Equal(t, []string{BusName}, names.names())
	assert.Nil(t, d.bus())
	assert.False(t, d.IsRunning())
	_, found := d.getSession(session)
	assert.False(t, found, "a session is left")

	requireRefused(t, d.SetAlias("mine", defaultPath))
	requireStartRefused(t, d)
	requireRefused(t, d.SetAlias("mine", defaultPath))

	release()
	require.Nil(t, <-created)
	store.onCreate = nil
	again := startOnNewBus(t, d)
	late := d.mapper.CollectionPathFromFolder("Late")
	assert.Equal(t, "Late", again.label(t, late))
	again.setAlias(t, "mine", late)
	again.requireAlias(t, store, "mine", "Late")
}

// TestStop_WaitsForAChangeWithinTheLimit stops the daemon while a change is in
// the store that ends in time: Stop returns after it, without an error.
func TestStop_WaitsForAChangeWithinTheLimit(t *testing.T) {
	store := &createFolderStore{StaticPasswordDAOStore: newAliasStore(t)}
	d := newBusClient(t, store).Daemon
	d.stopLimit = time.Minute
	d.running.Store(true)
	release, created := heldCreate(t, d, store, "Late")

	stopDuring(t, d, release)
	folders, err := store.ListFolders()
	require.NoError(t, err)
	assert.Contains(t, folders, "Late")
	require.Nil(t, <-created)
	store.onCreate = nil
	startOnNewBus(t, d)
}

// noObjects is a handler that nothing can be exported on.
type noObjects struct{}

func (noObjects) LookupObject(dbus.ObjectPath) (dbus.ServerObject, bool) { return nil, false }

// TestStart_FailureEndsAtTheLimit lets a Start fail at the export of the
// service while a store call does not return. Start returns both errors, and
// the next one is refused until the call is over.
func TestStart_FailureEndsAtTheLimit(t *testing.T) {
	store := &createFolderStore{StaticPasswordDAOStore: newAliasStore(t)}
	d, err := NewDaemon(store, newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.stopLimit = testStopLimit
	done, err := d.beginChange()
	require.NoError(t, err)

	local, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	conn, err := dbus.NewConn(local, dbus.WithHandler(noObjects{}))
	require.NoError(t, err)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })
	err = d.Start()
	require.ErrorIs(t, err, ErrChangeInProgress)
	require.ErrorContains(t, err, "failed to export Service")
	assert.Nil(t, d.bus())

	requireStartRefused(t, d)
	done()
	startOnNewBus(t, d)
}

// TestChangeGate_Wait counts two changes at the same time, and a third one
// after the gate was open again.
func TestChangeGate_Wait(t *testing.T) {
	var gate changeGate
	assert.True(t, gate.wait(0))
	require.True(t, gate.begin())
	require.True(t, gate.begin())
	assert.False(t, gate.leftover(), "the gate is still open")
	gate.refuse(true)
	assert.False(t, gate.begin())

	gate.end()
	assert.False(t, gate.wait(time.Millisecond))
	assert.True(t, gate.leftover())
	gate.end()
	assert.True(t, gate.wait(time.Minute))
	assert.False(t, gate.leftover())

	gate.refuse(false)
	require.True(t, gate.begin())
	gate.refuse(true)
	assert.False(t, gate.wait(time.Millisecond))
	gate.end()
	assert.True(t, gate.wait(time.Minute))
}
