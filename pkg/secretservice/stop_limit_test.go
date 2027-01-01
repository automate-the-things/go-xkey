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
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// testStopLimit is a stopLimit a test can wait for.
const testStopLimit = 50 * time.Millisecond

// busNames is the part of a bus daemon that ReleaseName calls. It records the
// names that were released.
type busNames struct {
	mu       sync.Mutex
	released []string

	// hold delays each reply until it is closed, unless it is nil.
	hold chan struct{}
}

func (b *busNames) ReleaseName(name string) (uint32, *dbus.Error) {
	if b.hold != nil {
		<-b.hold
	}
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

// requireReleased returns once the connection of the last Stop is closed.
func requireReleased(t *testing.T, d *Daemon) {
	t.Helper()
	d.mu.RLock()
	released := d.released
	d.mu.RUnlock()
	select {
	case <-released:
	case <-time.After(30 * time.Second):
		t.Fatal("the bus connection is not closed")
	}
}

// heldCloseAudit holds the record of a closed session until release is closed.
type heldCloseAudit struct {
	recordingAudit
	entered, release chan struct{}
}

func (l *heldCloseAudit) Log(e audit.Entry) error {
	if e.Operation == audit.OpSecretServiceSessionClosed {
		close(l.entered)
		<-l.release
	}
	return l.recordingAudit.Log(e)
}

// TestStop_EndsDuringACloseSession stops the daemon while the audit record of a
// closed session is being written, which does not end.
func TestStop_EndsDuringACloseSession(t *testing.T) {
	d := newBusClient(t, newAliasStore(t)).Daemon
	d.running.Store(true)
	log := &heldCloseAudit{entered: make(chan struct{}), release: make(chan struct{})}
	d.SetAuditLogger(log)
	session := testSecret(t, d, "").Session
	closed := make(chan *dbus.Error, 1)
	go func() { closed <- d.CloseSession(session) }()
	<-log.entered
	release := sync.OnceFunc(func() { close(log.release) })
	defer release()

	stopWithin(t, d, 30*time.Second, release)
	release()
	require.Nil(t, <-closed)
	entries := log.recorded()
	require.NotEmpty(t, entries)
	assert.Equal(t, audit.OpSecretServiceSessionClosed, entries[len(entries)-1].Operation)
}

// TestStop_EndsWithoutAReplyOfTheBus stops the daemon on a bus that never
// answers ReleaseName. Stop closes the connection, which frees the name too.
func TestStop_EndsWithoutAReplyOfTheBus(t *testing.T) {
	c := newBusClient(t, newAliasStore(t))
	d := c.Daemon
	d.stopLimit = testStopLimit
	d.running.Store(true)
	server, names := d.bus(), serveBusNames(t, c)
	names.hold = make(chan struct{})
	release := sync.OnceFunc(func() { close(names.hold) })
	defer release()

	stopWithin(t, d, 30*time.Second, release)
	requireReleased(t, d)
	assert.False(t, server.Connected())
	assert.Nil(t, d.bus())
	assert.Empty(t, names.names(), "the bus answered")
	startOnNewBus(t, d)
}

// TestStop_EndsAtTheLimit stops the daemon while a store call does not return.
// Stop ends all the same and says why. Until the call is over, the daemon keeps
// the bus name, so no other one serves the store, but answers nothing, and no
// new change and no Start is accepted. After it, the name is released, and both
// are accepted.
func TestStop_EndsAtTheLimit(t *testing.T) {
	store := &createFolderStore{StaticPasswordDAOStore: newAliasStore(t)}
	c := newBusClient(t, store)
	d := c.Daemon
	require.Equal(t, 10*time.Second, d.stopLimit)
	d.stopLimit = testStopLimit
	d.running.Store(true)
	var out lockedBuffer
	d.logger = captureLogger(&out)
	server, names := d.bus(), serveBusNames(t, c)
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
	assert.Nil(t, d.bus())
	assert.False(t, d.IsRunning())
	_, found := d.getSession(session)
	assert.False(t, found, "a session is left")

	// A release that does not wait for the change needs a moment to be seen.
	require.Never(t, func() bool { return len(names.names()) > 0 || !server.Connected() },
		4*testStopLimit, time.Millisecond, "the bus name was released before the change was over")
	requireRefused(t, d.SetAlias("mine", defaultPath))
	requireStartRefused(t, d)
	requireRefused(t, d.SetAlias("mine", defaultPath))
	c.requireNoObject(t, defaultPath)
	c.requireNoObject(t, defaultAlias)
	require.Error(t, c.call(ServicePath, ServiceInterface+".OpenSession",
		[]any{AlgorithmPlain, dbus.MakeVariant("")}))

	// From here on nothing has to run into the limit.
	d.stopLimit = time.Minute
	release()
	require.Nil(t, <-created)
	requireReleased(t, d)
	assert.Equal(t, []string{BusName}, names.names())
	assert.False(t, server.Connected())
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
	assert.True(t, conn.Connected(), "the connection ended before the change")

	// Nobody reads from this bus, which blocks even the close. The next Start
	// does not wait for that without end.
	done()
	startOnNewBus(t, d)
}

// TestStart_FailureClosesTheConnection lets a Start fail at the export of the
// service while no change is in progress. The connection is closed at once.
func TestStart_FailureClosesTheConnection(t *testing.T) {
	d, err := NewDaemon(newAliasStore(t), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.stopLimit = time.Second
	local, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	// This bus reads every message, but answers none.
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	conn, err := dbus.NewConn(local, dbus.WithHandler(noObjects{}))
	require.NoError(t, err)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })

	err = d.Start()
	require.ErrorContains(t, err, "failed to export Service")
	require.NotErrorIs(t, err, ErrChangeInProgress)
	assert.Nil(t, d.bus())
	assert.False(t, conn.Connected())
	startOnNewBus(t, d)
}

// heldCloseConn is a transport whose Close does not end until release is
// closed.
type heldCloseConn struct {
	net.Conn
	release chan struct{}
}

func (c heldCloseConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

// TestStart_FailureEndsWhileTheCloseBlocks lets a Start fail at the export of
// the service on a connection whose close does not end. Start returns all the
// same, with the cause.
func TestStart_FailureEndsWhileTheCloseBlocks(t *testing.T) {
	d, err := NewDaemon(newAliasStore(t), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.stopLimit = testStopLimit
	local, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	held := heldCloseConn{Conn: local, release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(held.release) })
	t.Cleanup(release)
	conn, err := dbus.NewConn(held, dbus.WithHandler(noObjects{}))
	require.NoError(t, err)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return conn, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })

	started := make(chan error, 1)
	go func() { started <- d.Start() }()
	select {
	case err := <-started:
		require.ErrorContains(t, err, "failed to export Service")
	case <-time.After(30 * time.Second):
		release()
		<-started
		t.Fatal("Start waits for a close that does not end")
	}
	assert.Nil(t, d.bus())
	assert.False(t, d.IsRunning())

	release()
	requireReleased(t, d)
	startOnNewBus(t, d)
}

var errExportRefused = errors.New("export refused")

// TestStart_FailureWithdrawsTheObjects lets a Start fail at its second export.
// The object of the first one is withdrawn before the bus name is released, and
// Start returns when the name is free.
func TestStart_FailureWithdrawsTheObjects(t *testing.T) {
	d, err := NewDaemon(newAliasStore(t), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.stopLimit = time.Minute
	server, client := newPeerBus(t)
	c := &busClient{Daemon: d, client: client}
	names := serveBusNames(t, c)
	names.hold = make(chan struct{})
	release := sync.OnceFunc(func() { close(names.hold) })
	t.Cleanup(release)
	swapDialBus(t, func(string) (*dbus.Conn, error) { return server, nil })
	swapRequestBusName(t, func(*dbus.Conn) error { return nil })

	exportNow := exportOnBus
	t.Cleanup(func() { exportOnBus = exportNow })
	refused := make(chan struct{})
	exports := 0
	exportOnBus = func(conn *dbus.Conn, obj any, path dbus.ObjectPath, iface string) error {
		if exports++; exports == 2 {
			close(refused)
			return errExportRefused
		}
		return exportNow(conn, obj, path, iface)
	}

	started := make(chan error, 1)
	go func() { started <- d.Start() }()
	<-refused
	// The bus has not answered yet, so the connection is still open.
	require.Eventually(t, func() bool {
		var dbusErr dbus.Error
		err := c.call(ServicePath, ServiceInterface+".OpenSession", []any{AlgorithmPlain, dbus.MakeVariant("")})
		return errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.DBus.Error.UnknownInterface"
	}, 30*time.Second, time.Millisecond, "the service is still served")
	assert.True(t, server.Connected())
	assert.Empty(t, names.names())

	release()
	err = <-started
	require.ErrorIs(t, err, errExportRefused)
	require.ErrorContains(t, err, "failed to export introspection")
	assert.Equal(t, []string{BusName}, names.names())
	assert.False(t, server.Connected())
	assert.False(t, d.IsRunning())

	again := startOnNewBus(t, d)
	var output dbus.Variant
	var session dbus.ObjectPath
	require.NoError(t, again.call(ServicePath, ServiceInterface+".OpenSession",
		[]any{AlgorithmPlain, dbus.MakeVariant("")}, &output, &session))
	assert.Equal(t, DefaultCollection, again.label(t, defaultPath))
}

// closeErrConn is a transport whose Close fails.
type closeErrConn struct{ net.Conn }

func (c closeErrConn) Close() error { return errors.Join(errCloseRefused, c.Conn.Close()) }

var errCloseRefused = errors.New("close refused")

// TestStop_BrokenConnection stops the daemon without a connection, and with one
// that takes no message and fails to close. Stop ends in both cases, and the
// log has the reasons.
func TestStop_BrokenConnection(t *testing.T) {
	d, err := NewDaemon(newAliasStore(t), newTestBarrier(t), nil, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	d.running.Store(true)
	require.NoError(t, d.Stop())
	assert.False(t, d.IsRunning())

	var out lockedBuffer
	d.logger = captureLogger(&out)
	local, peer := net.Pipe()
	require.NoError(t, peer.Close())
	conn, err := dbus.NewConn(closeErrConn{local})
	require.NoError(t, err)
	d.setBus(conn)
	d.running.Store(true)
	require.NoError(t, d.Stop())
	requireReleased(t, d)
	assert.Nil(t, d.bus())
	assert.Contains(t, out.String(), "failed to release D-Bus name")
	assert.Contains(t, out.String(), errCloseRefused.Error())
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
