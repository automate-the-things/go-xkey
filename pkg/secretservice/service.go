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

package secretservice

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// aliasStore is implemented by store backends that can persist a Secret
// Service alias name -> folder-path mapping (xkms.StaticPasswordDAOStore
// does; see pkg/staticpw/store.go SetAlias/GetAlias). It is not part of the
// narrower xkms.StaticPasswordStore interface, so NewDaemon probes for it
// with a type assertion: with a store that lacks it, a caller-defined alias
// lasts until the daemon stops.
//
// The store can neither list its aliases nor hold one of the root folder (an
// empty folder path removes the alias), so the daemon keeps all of them in
// one record; see aliasTableName.
type aliasStore interface {
	SetAlias(name string, folderPath string) error
	GetAlias(name string) (string, bool, error)
}

// aliasTableName is the alias name under which the daemon stores the table of
// all aliases: a JSON object from alias name to folder path. One record makes
// every change of the table atomic. D-Bus strings hold no NUL, so no client
// can name an alias like it. An earlier version stored one record per alias;
// those are still read, and the table wins over them.
const aliasTableName = "\x00aliases"

// errAliasNameEmpty is returned by SetAlias for an alias without a name.
var errAliasNameEmpty = errors.New("alias name must not be empty")

// Daemon is the D-Bus Secret Service daemon that exposes go-xkms password
// storage via the org.freedesktop.secrets interface. Every collection is a
// go-xkms static-password folder and every item is a password entry; lock
// state is not tracked per object because there is exactly one lock in this
// storage model, the barrier: Collection/Item Locked properties, and every
// method that would otherwise touch a secret, read it directly from
// barrier.IsSealed().
// serviceNameStore keeps the name an item is found by as its "service" (see
// itemServiceName) through every update: that name depends on Title for some
// entries, and a client that changes a label must not lose the item. Where
// an update would change the name, it is stored under serviceNameKey.
type serviceNameStore struct {
	xkms.StaticPasswordStore

	// mu makes reading the stored entry and updating it one step.
	mu sync.Mutex
}

// Update stores entry under the service name its stored version has.
func (s *serviceNameStore) Update(entry *xkms.StaticPassword) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.Get(entry.ID)
	if err != nil {
		return err
	}
	service := itemServiceName(stored)

	updated := *entry
	updated.Attributes = explicitAttributes(entry)
	if itemServiceName(&updated) != service {
		if updated.Attributes == nil {
			updated.Attributes = make(map[string]string, 1)
		}
		updated.Attributes[serviceNameKey] = service
	}
	return s.StaticPasswordStore.Update(&updated)
}

type Daemon struct {
	mu      sync.RWMutex
	config  *ServiceConfig
	store   xkms.StaticPasswordStore
	barrier *xkms.Barrier
	mapper  *PathMapper
	logger  *slog.Logger

	// conn is the bus connection, nil when there is none. connMu guards it,
	// and serializes the exports, which godbus does not do. It is held only
	// for these steps, never while a message is sent or a call is waited
	// for, so Stop may take it while calls are in progress. Code outside
	// Start and Stop goes through bus, export and emit.
	conn   *dbus.Conn
	connMu sync.Mutex

	// exported holds every object export serves on conn, so disconnect can
	// withdraw them. connMu guards it.
	exported map[busObject]struct{}

	// released is closed when the last connection that disconnect took is
	// closed, nil before the first one. mu guards it.
	released chan struct{}

	// unlockFn collects credentials for a Prompt-driven Unlock. See
	// UnlockFunc's doc comment.
	unlockFn atomic.Pointer[UnlockFunc]

	// sessions tracks active encryption sessions.
	sessions     map[dbus.ObjectPath]*SessionInfo
	sessionsMu   sync.RWMutex
	sessionCount atomic.Uint64

	// prompts tracks pending prompts.
	prompts     map[dbus.ObjectPath]*PromptInfo
	promptsMu   sync.Mutex
	promptCount atomic.Uint64

	// aliases maps every collection alias served under AliasPathPrefix to
	// the folder it points at. aliasMu also serializes the exports and the
	// store writes that go with a change, so the alias objects on the bus
	// and the stored aliases cannot drift apart.
	// Creating and deleting a collection hold it as well, so an alias is
	// never bound to a collection that is being deleted.
	aliases map[string]string
	aliasMu sync.Mutex

	// aliasChange is the change the alias objects exported now belong to, nil
	// outside switchAliasLocked. aliasMu guards it.
	aliasChange *aliasChange

	// servedFolders holds the folder of every collection that has an object
	// on its own path. A stored folder has none when its export failed or
	// when another process created it since the last export. aliasMu guards
	// it.
	servedFolders map[string]struct{}

	// servedOn is the connection aliases and servedFolders belong to. The
	// objects of a connection end with it, so lockAliases drops the record of
	// another one. aliasMu guards it.
	servedOn *dbus.Conn

	// aliasDB is the store's alias capability, nil when it has none.
	aliasDB aliasStore

	// openChange is the change of an alias that is not over yet: until the
	// store has it, or the former target is back, the former target counts.
	openChange *aliasChange

	// defaultAliasUnread is true while the target of aliases/default is not
	// known, because the store was sealed or could not be read since the
	// alias was first due on this connection. aliasMu guards it.
	defaultAliasUnread bool

	// retry is the last background retry of the exports (see startRetry), nil
	// before the first one. retryMu guards it. retryPause is the time before
	// the first attempt.
	retry      *exportRetry
	retryMu    sync.Mutex
	retryPause time.Duration

	// removed holds every folder a Delete removed, from the moment that
	// Delete begins, until it fails or the folder is served again. No new
	// item goes into such a folder.
	removed map[string]struct{}

	// itemMu makes three steps of CreateItem one: the check that its
	// collection is still there, the lookup and the write. So aliases,
	// openChange and removed change only with aliasMu and itemMu held, and
	// either is enough to read them.
	//
	// Lock order: aliasMu before itemMu before connMu. CreateItem takes only
	// itemMu, so it does not wait for a change of an alias that is being
	// stored; the change waits for it before it counts.
	itemMu sync.Mutex

	// changes counts the calls that change the store, so Stop can wait for
	// them. A call that changes the store passes it before it takes a lock.
	changes changeGate

	// stopLimit is how long Stop, and a Start that fails, wait for them, and
	// how long Stop and Start wait for the end of a connection.
	stopLimit time.Duration

	// running indicates whether the service is running.
	running atomic.Bool

	// ctx ends with the start it belongs to: Stop cancels it and the next
	// Start makes a new one. connMu guards it; calls read it through
	// startContext.
	ctx    context.Context
	cancel context.CancelFunc

	// auditLog provides audit logging for security-relevant operations.
	auditLog atomic.Pointer[audit.Logger]
}

// defaultStopLimit is the stopLimit of a new daemon.
const defaultStopLimit = 10 * time.Second

// changeGate lets changes in until it refuses them, and waits for the ones it
// let in. The zero value lets them in.
type changeGate struct {
	mu      sync.Mutex
	refused bool

	// active is the number of changes in progress. idle is closed when it
	// falls to zero, and made anew when it leaves zero.
	active int
	idle   chan struct{}
}

// begin reports whether a change may start. The caller of a change that may
// calls end when the change is over.
func (g *changeGate) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused {
		return false
	}
	if g.active == 0 {
		g.idle = make(chan struct{})
	}
	g.active++
	return true
}

// end records that a change begin let in is over.
func (g *changeGate) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	if g.active == 0 {
		close(g.idle)
	}
}

// wait waits until no change is in progress, for limit at most, and reports
// whether that is so. The caller has refused new changes before.
func (g *changeGate) wait(limit time.Duration) bool {
	g.mu.Lock()
	active, idle := g.active, g.idle
	g.mu.Unlock()
	if active == 0 {
		return true
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-idle:
		return true
	case <-timer.C:
		return false
	}
}

// over returns a channel that is closed when no change is in progress. The
// caller has refused new changes before.
func (g *changeGate) over() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active > 0 {
		return g.idle
	}
	none := make(chan struct{})
	close(none)
	return none
}

// leftover reports whether a change is still in progress although new ones are
// refused: it began before they were.
func (g *changeGate) leftover() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refused && g.active > 0
}

// refuse sets whether later calls of begin are refused.
func (g *changeGate) refuse(refused bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refused = refused
}

// newStartContext ends the context of the last start and makes one for a new
// start. The caller holds mu.
func (d *Daemon) newStartContext() {
	d.cancel()
	d.connMu.Lock()
	defer d.connMu.Unlock()
	d.ctx, d.cancel = context.WithCancel(context.Background())
}

// startContext returns the context of the current start. A call reads it once,
// so it never goes on under a later start.
func (d *Daemon) startContext() context.Context {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	return d.ctx
}

// beginChange lets a change of the store start, unless Stop has begun. The
// caller calls the returned function when the change is over.
func (d *Daemon) beginChange() (func(), error) {
	if !d.changes.begin() {
		return nil, ErrServiceNotRunning
	}
	return d.changes.end, nil
}

// endChanges refuses new changes and waits for the ones in progress, for
// stopLimit at most. It returns ErrChangeInProgress when one is still not over
// then. A change may need any lock but mu, so the caller holds no other one.
// Canceling the context keeps an unlock in progress short.
func (d *Daemon) endChanges() error {
	d.changes.refuse(true)
	d.cancel()
	if d.changes.wait(d.stopLimit) {
		return nil
	}
	d.logger.Error("a change of the store is still in progress, not waiting for it any longer",
		slog.Duration("limit", d.stopLimit))
	return ErrChangeInProgress
}

// NewDaemon creates a new Secret Service daemon. store and barrier must be
// non-nil: barrier is this process's lock (see Daemon's doc comment), so a
// daemon without one could not honor Lock/Unlock/the Locked property at all.
func NewDaemon(store xkms.StaticPasswordStore, barrier *xkms.Barrier, config *ServiceConfig, logger *slog.Logger) (*Daemon, error) {
	if store == nil {
		return nil, ErrNilPasswordStore
	}
	if barrier == nil {
		return nil, ErrNilBarrier
	}
	if config == nil {
		config = DefaultConfig()
	}
	if logger == nil {
		logger = slog.Default()
	}

	aliasDB, _ := store.(aliasStore)
	ctx, cancel := context.WithCancel(context.Background())

	return &Daemon{
		config:        config,
		store:         &serviceNameStore{StaticPasswordStore: store},
		barrier:       barrier,
		mapper:        NewPathMapper(config),
		logger:        logger,
		sessions:      make(map[dbus.ObjectPath]*SessionInfo),
		prompts:       make(map[dbus.ObjectPath]*PromptInfo),
		aliases:       make(map[string]string),
		servedFolders: make(map[string]struct{}),
		removed:       make(map[string]struct{}),
		aliasDB:       aliasDB,
		retryPause:    minRetryPause,
		stopLimit:     defaultStopLimit,
		ctx:           ctx,
		cancel:        cancel,
	}, nil
}

// SetUnlockFunc registers the callback Unlock's Prompt uses to collect
// credentials. See UnlockFunc's doc comment; passing nil disables
// interactive unlock (every Prompt then resolves dismissed).
func (d *Daemon) SetUnlockFunc(fn UnlockFunc) {
	d.unlockFn.Store(&fn)
}

// dialBus opens the underlying D-Bus connection for busKind ("session" or
// "system"). It is a seam -- swapped only in tests, the same pattern as
// fipsMode (fips.go) and barrierInputIsTerminal (xkey/cmd/xkey/cmd/barrier.go)
// -- so Start's post-connect steps (claiming the bus name, exportObjects,
// exporting the default and existing collections, flipping the running
// flag) are unit-testable against a fake, already-connected *dbus.Conn
// without a real D-Bus daemon to dial.
var dialBus = func(busKind string) (*dbus.Conn, error) {
	if busKind == "system" {
		return dbus.ConnectSystemBus()
	}
	return dbus.ConnectSessionBus()
}

// requestBusName claims BusName on conn and translates the outcome into the
// daemon's own startup error. It is a seam for the same reason as dialBus:
// a real RequestName call blocks awaiting a reply from an actual bus
// daemon, which a fake loopback connection (as used by the busDaemon test
// helper) never sends, so isolating it lets tests exercise everything
// downstream of "the bus name was claimed" without one.
var requestBusName = func(conn *dbus.Conn) error {
	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}
	return classifyRequestNameReply(reply)
}

// exportOnBus serves an object on conn. It is a seam for the same reason as
// dialBus: godbus refuses no export that Start makes on a working connection,
// so only a test can let one fail after others have worked.
var exportOnBus = (*dbus.Conn).Export

// classifyRequestNameReply turns a raw RequestName reply into the daemon's
// startup outcome: nil when this process became the primary owner of
// BusName, ErrServiceAlreadyRunning for every other reply (already owned,
// queued, or already owned by this same connection -- none of which leave
// this process able to receive method calls for the name).
func classifyRequestNameReply(reply dbus.RequestNameReply) error {
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return ErrServiceAlreadyRunning
	}
	return nil
}

// Start connects to D-Bus and registers the Secret Service. It returns
// ErrChangeInProgress, without connecting, while a change that an earlier Stop
// or failed Start did not wait for any longer is still not over.
func (d *Daemon) Start() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.running.Load() {
		return ErrServiceAlreadyRunning
	}
	// New changes stay refused until refuse(false) below, so none can begin
	// after this check and before that.
	if d.changes.leftover() {
		return ErrChangeInProgress
	}
	// The name may have been kept for a change that is only just over.
	d.waitReleased()

	conn, err := dialBus(d.config.Bus)
	if err != nil {
		d.logger.Error("failed to connect to D-Bus",
			slog.String("bus", d.config.Bus),
			slog.String("error", err.Error()))
		return ErrDBusUnavailable
	}

	if err := requestBusName(conn); err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			d.logger.Warn("failed to close D-Bus connection after failed name request",
				slog.String("error", closeErr.Error()))
		}
		if errors.Is(err, ErrServiceAlreadyRunning) {
			d.logger.Error("failed to become primary owner of D-Bus name",
				slog.String("name", BusName))
			return ErrServiceAlreadyRunning
		}
		d.logger.Error("failed to request D-Bus name",
			slog.String("name", BusName),
			slog.String("error", err.Error()))
		return ErrDBusUnavailable
	}

	d.newStartContext()

	// A call left from an earlier connection may still hold aliasMu. It must
	// not export on one connection and record that for another.
	d.aliasMu.Lock()
	d.setBus(conn)
	d.aliasMu.Unlock()
	d.changes.refuse(false)

	// Export the service object
	if err := d.exportObjects(); err != nil {
		// The connection goes back as in Stop: a bus that reads nothing blocks
		// the close, and must not block Start.
		changesErr := d.endChanges()
		d.disconnect()
		// After a failed endChanges a change is still in progress, and
		// disconnect keeps the connection until it is over: waiting here would
		// only add a second stopLimit. The next Start returns
		// ErrChangeInProgress until then, and after that calls waitReleased
		// itself before it dials.
		if changesErr == nil {
			d.waitReleased()
		}
		return errors.Join(err, changesErr)
	}

	// The default collection is always addressable, even while sealed (its
	// Locked property then reads true and every method on it fails closed
	// with IsLocked): a client needs a collection object to call Unlock on
	// before anything else in the store can be enumerated.
	if _, err := d.exportCollection(d.config.DefaultCollectionFolder); err != nil {
		d.logger.Warn("failed to export default collection", slog.String("error", err.Error()))
	}
	if !d.barrier.IsSealed() {
		if err := d.exportOrRetry(d.startContext()); err != nil {
			d.logger.Warn("failed to export existing collections", slog.String("error", err.Error()))
		}
	}

	d.running.Store(true)
	d.logger.Info("Secret Service daemon started",
		slog.String("bus", d.config.Bus),
		slog.String("name", BusName))

	return nil
}

// Stop shuts down the Secret Service daemon. It waits for the changes of the
// store in progress, but only for a limited time: a store call may hang, and the
// process must still end. Stop then withdraws every object from the bus and
// returns ErrChangeInProgress. New changes stay refused, Start does not work and
// the bus name is not released until the old change is over. The wait for the
// bus itself is limited too.
func (d *Daemon) Stop() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.running.Load() {
		return nil
	}

	// The bus name is released only after the changes, so the next owner finds
	// the store at rest, also when one of them outlasts the limit.
	d.running.Store(false)
	changesErr := d.endChanges()

	// Close all sessions
	d.sessionsMu.Lock()
	d.sessions = make(map[dbus.ObjectPath]*SessionInfo)
	d.sessionsMu.Unlock()

	// Drop all pending prompts; their done channels are never closed, but
	// nothing can still be waiting on them once the bus connection below
	// goes away with them.
	d.promptsMu.Lock()
	d.prompts = make(map[dbus.ObjectPath]*PromptInfo)
	d.promptsMu.Unlock()

	// The collection and alias objects go away here, and so does the record of
	// them (see servedOn); the next Start serves the stored ones again. Calls
	// that change nothing may still be in progress, and one of them may hold
	// aliasMu, so Stop does not take it.
	d.disconnect()
	if changesErr == nil {
		d.waitReleased()
	}

	d.logger.Info("Secret Service daemon stopped")
	return changesErr
}

// disconnect withdraws every object from the bus, and gives up the bus name
// and the connection in the background as soon as no change is in progress.
// Until then no other daemon can get the name and serve the store that the
// change still writes to. When the process ends before, the change and the
// name end with it. The caller holds mu and has refused new changes.
func (d *Daemon) disconnect() {
	conn := d.withdrawObjects()
	if conn == nil {
		return
	}
	over, released := d.changes.over(), make(chan struct{})
	d.released = released
	go func() {
		defer close(released)
		<-over
		d.releaseBus(conn)
	}()
}

// withdrawObjects ends the exports of the bus connection and returns it, nil
// when there is none. From then on the daemon has no connection, so a call
// still in progress exports nothing more.
func (d *Daemon) withdrawObjects() *dbus.Conn {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	conn := d.conn
	for obj := range d.exported {
		// This fails only for a path that could not be exported either.
		_ = conn.Export(nil, obj.path, obj.iface)
	}
	d.conn, d.exported = nil, nil
	return conn
}

// releaseBus gives up the bus name and closes conn. It waits for the reply of
// the bus, so the name is free when it returns, but only for half of stopLimit:
// the bus frees the name of a closed connection as well.
func (d *Daemon) releaseBus(conn *dbus.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), d.stopLimit/2)
	defer cancel()
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.ReleaseName", 0, BusName).Err; err != nil {
		d.logger.Warn("failed to release D-Bus name",
			slog.String("error", err.Error()))
	}
	if err := conn.Close(); err != nil {
		d.logger.Warn("failed to close D-Bus connection", slog.String("error", err.Error()))
	}
}

// waitReleased waits until the connection that disconnect took is closed, for
// stopLimit at most: a bus that reads nothing blocks even the close. The caller
// holds mu.
func (d *Daemon) waitReleased() {
	if d.released == nil {
		return
	}
	timer := time.NewTimer(d.stopLimit)
	defer timer.Stop()
	select {
	case <-d.released:
	case <-timer.C:
		d.logger.Warn("the D-Bus connection is still not closed, not waiting for it any longer",
			slog.Duration("limit", d.stopLimit))
	}
}

// IsRunning returns whether the daemon is running.
func (d *Daemon) IsRunning() bool {
	return d.running.Load()
}

// bus returns the bus connection, nil when there is none.
func (d *Daemon) bus() *dbus.Conn {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	return d.conn
}

// setBus makes conn the bus connection.
func (d *Daemon) setBus(conn *dbus.Conn) {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	d.conn, d.exported = conn, nil
}

// busObject names an interface of an object on the bus.
type busObject struct {
	path  dbus.ObjectPath
	iface string
}

// export serves obj at path for iface, or nothing when obj is nil. Without a
// bus connection it does nothing.
func (d *Daemon) export(obj any, path dbus.ObjectPath, iface string) error {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	if d.conn == nil {
		return nil
	}
	if err := exportOnBus(d.conn, obj, path, iface); err != nil {
		return err
	}
	if obj == nil {
		delete(d.exported, busObject{path, iface})
		return nil
	}
	if d.exported == nil {
		d.exported = make(map[busObject]struct{})
	}
	d.exported[busObject{path, iface}] = struct{}{}
	return nil
}

// emit sends a signal, if there is still a bus connection to send it on.
func (d *Daemon) emit(path dbus.ObjectPath, name string, values ...any) error {
	conn := d.bus()
	if conn == nil {
		return dbus.ErrClosed
	}
	return conn.Emit(path, name, values...)
}

// lockAliases locks aliasMu for a call that uses the record of what is
// served, and starts a new record when the connection is another one than the
// record was made for. Start changes the connection to a new one only with
// aliasMu held, so the record stays the right one until the caller unlocks.
func (d *Daemon) lockAliases() {
	d.aliasMu.Lock()
	if conn := d.bus(); conn != d.servedOn {
		d.itemMu.Lock()
		defer d.itemMu.Unlock()
		d.aliases = make(map[string]string)
		d.servedFolders = make(map[string]struct{})
		d.servedOn = conn
		d.defaultAliasUnread = false
	}
}

// exportObjects exports D-Bus objects and interfaces.
func (d *Daemon) exportObjects() error {
	// Export the main service object
	if err := d.export(d, ServicePath, ServiceInterface); err != nil {
		return &WrappedError{Msg: "failed to export Service", Err: err}
	}

	// Export introspection
	introNode := &introspect.Node{
		Name: string(ServicePath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name: ServiceInterface,
				Methods: []introspect.Method{
					{
						Name: "OpenSession",
						Args: []introspect.Arg{
							{Name: "algorithm", Type: "s", Direction: "in"},
							{Name: "input", Type: "v", Direction: "in"},
							{Name: "output", Type: "v", Direction: "out"},
							{Name: "result", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "CreateCollection",
						Args: []introspect.Arg{
							{Name: "properties", Type: "a{sv}", Direction: "in"},
							{Name: "alias", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "SearchItems",
						Args: []introspect.Arg{
							{Name: "attributes", Type: "a{ss}", Direction: "in"},
							{Name: "unlocked", Type: "ao", Direction: "out"},
							{Name: "locked", Type: "ao", Direction: "out"},
						},
					},
					{
						Name: "Unlock",
						Args: []introspect.Arg{
							{Name: "objects", Type: "ao", Direction: "in"},
							{Name: "unlocked", Type: "ao", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "Lock",
						Args: []introspect.Arg{
							{Name: "objects", Type: "ao", Direction: "in"},
							{Name: "locked", Type: "ao", Direction: "out"},
							{Name: "prompt", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "GetSecrets",
						Args: []introspect.Arg{
							{Name: "items", Type: "ao", Direction: "in"},
							{Name: "session", Type: "o", Direction: "in"},
							{Name: "secrets", Type: "a{o(oayays)}", Direction: "out"},
						},
					},
					{
						Name: "ReadAlias",
						Args: []introspect.Arg{
							{Name: "name", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "out"},
						},
					},
					{
						Name: "SetAlias",
						Args: []introspect.Arg{
							{Name: "name", Type: "s", Direction: "in"},
							{Name: "collection", Type: "o", Direction: "in"},
						},
					},
				},
				Properties: []introspect.Property{
					{Name: "Collections", Type: "ao", Access: "read"},
				},
				Signals: []introspect.Signal{
					{
						Name: "CollectionCreated",
						Args: []introspect.Arg{
							{Name: "collection", Type: "o"},
						},
					},
					{
						Name: "CollectionDeleted",
						Args: []introspect.Arg{
							{Name: "collection", Type: "o"},
						},
					},
					{
						Name: "CollectionChanged",
						Args: []introspect.Arg{
							{Name: "collection", Type: "o"},
						},
					},
				},
			},
		},
	}

	if err := d.export(introspect.NewIntrospectable(introNode), ServicePath,
		"org.freedesktop.DBus.Introspectable"); err != nil {
		return &WrappedError{Msg: "failed to export introspection", Err: err}
	}

	return nil
}

// ============================================================================
// org.freedesktop.Secret.Service Interface Implementation
// ============================================================================

// OpenSession opens a session for encrypted communication.
// Returns the server's public output and the session object path.
//
// sender is supplied by the D-Bus message dispatcher and carries the unique
// connection name of the calling client (for example ":1.42"). godbus strips
// parameters of type dbus.Sender from the wire signature, so the method is
// still exported as OpenSession(sv) -> (vo). It is recorded on the session
// and in the audit trail so a session can be attributed to its client.
func (d *Daemon) OpenSession(sender dbus.Sender, algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	client := string(sender)

	d.logger.Debug("OpenSession called",
		slog.String("algorithm", algorithm),
		slog.String("client", client))

	if algorithm == AlgorithmDH && fipsMode() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSessionOpened, false, ErrAlgorithmNotFIPSApproved,
			map[string]any{"algorithm": algorithm, "client": client}); auditErr != nil {
			return dbus.Variant{}, "/", dbus.MakeFailedError(auditErr)
		}
		return dbus.Variant{}, "/", dbus.MakeFailedError(ErrAlgorithmNotFIPSApproved)
	}

	sessionID := strconv.FormatUint(d.sessionCount.Add(1), 10)
	sessionPath := d.mapper.SessionPath(sessionID)

	session := &SessionInfo{
		Path:       sessionPath,
		Algorithm:  algorithm,
		CreatedAt:  time.Now(),
		ClientPath: client,
	}

	var output dbus.Variant

	switch algorithm {
	case AlgorithmPlain:
		// Plain text - no encryption, return empty output
		output = dbus.MakeVariant("")

	case AlgorithmDH:
		// Diffie-Hellman key exchange
		inputBytes, ok := input.Value().([]byte)
		if !ok {
			return dbus.Variant{}, "/", dbus.MakeFailedError(ErrInvalidAlgorithm)
		}

		// Parse client's public key
		clientPubKey := PublicKeyFromBytes(inputBytes)

		// Generate our key pair
		keyPair, err := GenerateDHKeyPair()
		if err != nil {
			return dbus.Variant{}, "/", dbus.MakeFailedError(err)
		}

		// Compute shared secret and derive AES key
		sharedSecret := ComputeSharedSecret(keyPair.Private, clientPubKey)
		session.AESKey = DeriveAESKey(sharedSecret)

		// Return our public key
		output = dbus.MakeVariant(PublicKeyToBytes(keyPair.Public))

	default:
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSessionOpened, false, ErrInvalidAlgorithm,
			map[string]any{"algorithm": algorithm, "client": client}); auditErr != nil {
			return dbus.Variant{}, "/", dbus.MakeFailedError(auditErr)
		}
		return dbus.Variant{}, "/", dbus.MakeFailedError(ErrInvalidAlgorithm)
	}

	// Store the session
	d.sessionsMu.Lock()
	d.sessions[sessionPath] = session
	d.sessionsMu.Unlock()

	if err := d.exportSession(sessionPath); err != nil {
		d.logger.Warn("failed to export session object", slog.String("error", err.Error()))
	}

	d.logger.Debug("session opened",
		slog.String("path", string(sessionPath)),
		slog.String("algorithm", algorithm),
		slog.String("client", client))

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSessionOpened, true, nil,
		map[string]any{"algorithm": algorithm, "client": client}); auditErr != nil {
		return dbus.Variant{}, "/", dbus.MakeFailedError(auditErr)
	}
	return output, sessionPath, nil
}

// CreateCollection creates a new collection, persisting it as a go-xkms
// static-password folder so it survives a restart (the previous revision of
// this daemon minted a D-Bus path but never called store.CreateFolder,
// silently discarding the collection).
func (d *Daemon) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("CreateCollection called",
		slog.String("alias", alias))

	done, err := d.beginChange()
	if err != nil {
		return "/", "/", dbus.MakeFailedError(err)
	}
	defer done()

	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionCreated, false, ErrCollectionLocked,
			map[string]any{"alias": alias}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", dbusIsLockedError(ErrCollectionLocked)
	}

	// Extract label from properties
	label := ""
	if labelVar, ok := properties["org.freedesktop.Secret.Collection.Label"]; ok {
		if l, ok := labelVar.Value().(string); ok {
			label = l
		}
	}

	// Determine folder path
	folderPath := d.config.DefaultCollectionFolder
	if alias != "" {
		folderPath = d.mapper.FolderFromAlias(alias)
	} else if label != "" {
		folderPath = label
	}

	collectionPath, err := d.createCollection(folderPath, alias)
	if err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionCreated, false, err,
			map[string]any{"folder": folderPath}); auditErr != nil {
			return "/", "/", dbus.MakeFailedError(auditErr)
		}
		return "/", "/", dbus.MakeFailedError(err)
	}

	// Emit CollectionCreated signal
	if err := d.emit(ServicePath, ServiceInterface+".CollectionCreated", collectionPath); err != nil {
		d.logger.Warn("failed to emit CollectionCreated signal",
			slog.String("error", err.Error()))
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceCollectionCreated, true, nil,
		map[string]any{"folder": folderPath}); auditErr != nil {
		return "/", "/", dbus.MakeFailedError(auditErr)
	}

	// No prompt needed
	return collectionPath, "/", nil
}

// createCollection stores the folder of a new collection, exports it and
// points alias at it, if there is one. When the alias cannot be stored or
// exported it keeps its former target; the collection itself stays, and the
// same call again completes the work.
func (d *Daemon) createCollection(folder, alias string) (dbus.ObjectPath, error) {
	d.lockAliases()
	defer d.aliasMu.Unlock()
	if folder != "" {
		if err := d.store.CreateFolder(folder); err != nil {
			return "", err
		}
	}
	path, err := d.exportCollectionLocked(folder)
	if err != nil {
		return "", err
	}
	// The folder may be an old one that was not served until now, or one of
	// its aliases could not be restored before.
	d.restoreAliasesLocked([]string{folder})
	if alias != "" {
		if err := d.bindAliasLocked(alias, folder); err != nil {
			return "", err
		}
	}
	return path, nil
}

// SearchItems searches for items matching the given attributes across every
// collection. It fails closed while the barrier is sealed: the underlying
// store cannot be listed at all in that state (see Daemon's doc comment),
// so there is no partial answer to give -- only IsLocked.
func (d *Daemon) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("SearchItems called",
		slog.Any("attributes", attributes))

	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, false, ErrCollectionLocked, nil); auditErr != nil {
			return nil, nil, dbus.MakeFailedError(auditErr)
		}
		return nil, nil, dbusIsLockedError(ErrCollectionLocked)
	}

	// Get all passwords
	passwords, err := d.store.List()
	if err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, false, err, nil); auditErr != nil {
			return nil, nil, dbus.MakeFailedError(auditErr)
		}
		return nil, nil, dbus.MakeFailedError(err)
	}

	search := ItemAttributes(attributes)
	var unlocked []dbus.ObjectPath

	for _, pw := range passwords {
		if MatchAttributes(ItemAttributesFromPassword(pw), search) {
			collectionPath := d.mapper.CollectionPathFromFolder(pw.FolderPath)
			unlocked = append(unlocked, d.mapper.ItemPathFromPassword(collectionPath, pw.ID))
		}
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSearch, true, nil, map[string]any{"result_count": len(unlocked)}); auditErr != nil {
		return nil, nil, dbus.MakeFailedError(auditErr)
	}
	return unlocked, nil, nil
}

// Unlock unlocks the barrier on behalf of the given objects. Objects are
// returned immediately only when the barrier is already unsealed; otherwise
// a Prompt is created (see resolveUnlockPrompt) and the caller must invoke
// Prompt on it and wait for Completed.
func (d *Daemon) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("Unlock called",
		slog.Int("count", len(objects)))

	if !d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceUnlock, true, nil,
			map[string]any{"already_unlocked": true, "object_count": len(objects)}); auditErr != nil {
			return nil, "/", dbus.MakeFailedError(auditErr)
		}
		return objects, "/", nil
	}

	promptPath, err := d.createPrompt(PromptTypeUnlock, objects)
	if err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceUnlock, false, err, nil); auditErr != nil {
			return nil, "/", dbus.MakeFailedError(auditErr)
		}
		return nil, "/", dbus.MakeFailedError(err)
	}

	return nil, promptPath, nil
}

// Lock seals the barrier. Because there is exactly one barrier behind every
// collection and item (see Daemon's doc comment), Lock always locks
// everything regardless of which objects were named, matching the fail-safe
// direction: a caller that asked to lock one thing and got everything locked
// has lost nothing it was relying on staying unlocked.
func (d *Daemon) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("Lock called",
		slog.Int("count", len(objects)))

	if err := d.barrier.Seal(); err != nil {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceLock, false, err, nil); auditErr != nil {
			return nil, "/", dbus.MakeFailedError(auditErr)
		}
		return nil, "/", dbus.MakeFailedError(err)
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceLock, true, nil,
		map[string]any{"object_count": len(objects)}); auditErr != nil {
		return nil, "/", dbus.MakeFailedError(auditErr)
	}
	return objects, "/", nil
}

// GetSecrets retrieves the secrets for the specified items. Fails closed
// with IsLocked while the barrier is sealed; never returns a secret in that
// state.
func (d *Daemon) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]SecretStruct, *dbus.Error) {
	d.logger.Debug("GetSecrets called",
		slog.Int("items", len(items)),
		slog.String("session", string(session)))

	if d.barrier.IsSealed() {
		if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSecretAccessed, false, ErrCollectionLocked, nil); auditErr != nil {
			return nil, dbus.MakeFailedError(auditErr)
		}
		return nil, dbusIsLockedError(ErrCollectionLocked)
	}

	// Get session
	d.sessionsMu.RLock()
	sess, exists := d.sessions[session]
	d.sessionsMu.RUnlock()

	if !exists {
		return nil, dbusNoSuchObjectError(ErrSessionNotFound)
	}

	result := make(map[dbus.ObjectPath]SecretStruct, len(items))

	// The warnings below name an item by its position in the request,
	// never by its id or path: both reveal the stored entry's label.
	for idx, itemPath := range items {
		// Parse item path to get password ID
		_, passwordID, err := d.mapper.PasswordIDFromItemPath(itemPath)
		if err != nil {
			d.logger.Warn("failed to parse item path",
				slog.Int("item", idx),
				slog.String("error", err.Error()))
			continue
		}

		// Get the password
		pw, err := d.store.Get(passwordID)
		if err != nil {
			d.logger.Warn("failed to get password",
				slog.Int("item", idx),
				slog.String("error", err.Error()))
			continue
		}

		// Build secret struct
		secret := SecretStruct{
			Session:     session,
			ContentType: "text/plain; charset=utf8",
		}

		// Encrypt if using DH session, otherwise plaintext
		if sess.Algorithm == AlgorithmDH && len(sess.AESKey) > 0 {
			crypto := NewSessionCryptoFromKey(sess.AESKey)
			iv, ciphertext, err := crypto.Encrypt([]byte(pw.Password))
			if err != nil {
				d.logger.Warn("failed to encrypt secret",
					slog.Int("item", idx),
					slog.String("error", err.Error()))
				continue
			}
			secret.Parameters = iv
			secret.Value = ciphertext
		} else {
			// Plain session
			secret.Parameters = []byte{}
			secret.Value = []byte(pw.Password)
		}

		result[itemPath] = secret
	}

	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSecretAccessed, true, nil, map[string]any{"item_count": len(items)}); auditErr != nil {
		return nil, dbus.MakeFailedError(auditErr)
	}
	return result, nil
}

// ReadAlias returns the collection the given alias points at, or "/" when
// there is none. An alias that was never set, or whose collection is gone or
// has no object on the bus, has a built-in answer if it is "default", "login"
// or a name in CollectionFolderMap: the default collection or the configured
// folder, as long as that is served. While sealed neither the aliases nor the
// folders can be read, so every name is answered with the path its folder
// would have: "/" would claim that the alias does not exist, and a client
// needs a path to unlock.
func (d *Daemon) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("ReadAlias called",
		slog.String("alias", name))

	builtIn := d.mapper.FolderFromAlias(name)
	if d.barrier.IsSealed() {
		return d.mapper.CollectionPathFromFolder(builtIn), nil
	}

	d.lockAliases()
	defer d.aliasMu.Unlock()
	folders, err := d.collectionFolders()
	if err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	folder, found, err := d.lookupAliasLocked(name)
	if err != nil {
		return "/", dbus.MakeFailedError(err)
	}
	served, isServed := d.aliases[name]
	if found && slices.Contains(folders, folder) && d.collectionServedLocked(folder) {
		// An alias an earlier version stored may be one restoreAliasesLocked
		// could not find; it is known now, so serve it from here on.
		if !isServed || served != folder {
			done, err := d.beginChange()
			if err != nil {
				return "/", dbus.MakeFailedError(err)
			}
			defer done()
			if err := d.bindAliasLocked(name, folder); err != nil {
				return "/", dbus.MakeFailedError(err)
			}
		}
		return d.mapper.CollectionPathFromFolder(folder), nil
	}
	if isServed {
		// The deletion of its collection did not finish. The alias object
		// still serves that collection, so this answer must not differ.
		return d.mapper.CollectionPathFromFolder(served), nil
	}

	_, configured := d.config.CollectionFolderMap[name]
	if (configured || name == DefaultCollection || name == LoginCollection) &&
		slices.Contains(folders, builtIn) && d.collectionServedLocked(builtIn) {
		return d.mapper.CollectionPathFromFolder(builtIn), nil
	}
	return "/", nil
}

// SetAlias points an alias at an existing collection, or removes it when
// collection is "/". The alias is stored when the store supports it (see
// aliasStore), and the collection is served on the alias path from then on.
// A removed "default" alias falls back to the default collection, the
// answer ReadAlias gives for it. When the call fails the alias keeps its
// former target.
func (d *Daemon) SetAlias(name string, collection dbus.ObjectPath) *dbus.Error {
	d.logger.Debug("SetAlias called",
		slog.String("alias", name),
		slog.String("collection", string(collection)))

	done, err := d.beginChange()
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	defer done()

	if d.barrier.IsSealed() {
		return dbusIsLockedError(ErrCollectionLocked)
	}
	if name == "" {
		return dbus.MakeFailedError(errAliasNameEmpty)
	}

	d.lockAliases()
	defer d.aliasMu.Unlock()
	if collection == "/" {
		if err := d.removeAliasesLocked([]string{name}, nil); err != nil {
			return dbus.MakeFailedError(err)
		}
		return nil
	}

	folder, ok, err := d.folderForTargetLocked(collection)
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	if !ok {
		return dbusNoSuchObjectError(ErrCollectionNotFound)
	}
	if err := d.bindAliasLocked(name, folder); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

// collectionServedLocked reports whether the collection of folder has an
// object on its own path. A daemon without a bus connection serves no
// objects, so there every folder counts. The caller holds aliasMu.
func (d *Daemon) collectionServedLocked(folder string) bool {
	_, served := d.servedFolders[folder]
	return served || d.servedOn == nil
}

// folderForTargetLocked returns the folder of the existing collection served
// at path, which is the collection's own path or the path of an alias that
// exists. No other path is accepted, even if a folder name could be read from
// it, and neither is a stored folder whose collection has no object of its
// own. The caller holds aliasMu.
func (d *Daemon) folderForTargetLocked(path dbus.ObjectPath) (string, bool, error) {
	var folder string
	var ok bool
	if alias, isAlias := strings.CutPrefix(string(path), AliasPathPrefix); isAlias {
		if folder, ok = d.aliases[alias]; !ok {
			var err error
			if folder, ok, err = d.lookupAliasLocked(alias); err != nil {
				return "", false, err
			}
		}
	} else {
		folder, ok = d.mapper.folderForCollectionPath(path)
		ok = ok && d.mapper.CollectionPathFromFolder(folder) == path
	}
	if !ok || !d.collectionServedLocked(folder) {
		return "", false, nil
	}
	folders, err := d.collectionFolders()
	if err != nil {
		return "", false, err
	}
	return folder, slices.Contains(folders, folder), nil
}

// permanentFolder reports whether folder has a collection at all times: the
// default folder and the root folder, which collectionFolders always lists.
func (d *Daemon) permanentFolder(folder string) bool {
	return folder == "" || folder == d.config.DefaultCollectionFolder
}

// collectionFolders returns the folder of every collection once: the default
// folder first, then the root folder, which always exists and which the store
// does not list, then the stored folders. The barrier must be unsealed.
func (d *Daemon) collectionFolders() ([]string, error) {
	stored, err := d.store.ListFolders()
	if err != nil {
		return nil, err
	}
	folders := make([]string, 0, len(stored)+2)
	seen := make(map[string]struct{}, len(stored)+2)
	for _, folder := range append([]string{d.config.DefaultCollectionFolder, ""}, stored...) {
		if _, ok := seen[folder]; ok {
			continue
		}
		seen[folder] = struct{}{}
		folders = append(folders, folder)
	}
	return folders, nil
}

// loadAliasesLocked reads the table of aliases (see aliasTableName). With a
// store that has no alias support, the aliases served in this run are all
// there is. The caller holds aliasMu, and may change the returned map.
func (d *Daemon) loadAliasesLocked() (map[string]string, error) {
	if d.aliasDB == nil {
		return maps.Clone(d.aliases), nil
	}
	table := make(map[string]string)
	data, found, err := d.aliasDB.GetAlias(aliasTableName)
	if err != nil || !found {
		return table, err
	}
	// The folders are byte slices because a folder made outside this daemon
	// may have a name that is not valid UTF-8, which a JSON string changes.
	var stored map[string][]byte
	if err := json.Unmarshal([]byte(data), &stored); err != nil {
		return nil, &WrappedError{Msg: "failed to read the stored aliases", Err: err}
	}
	for name, folder := range stored {
		table[name] = string(folder)
	}
	return table, nil
}

// saveAliasesLocked replaces the stored table of aliases. It does nothing on
// a store without alias support. The caller holds aliasMu.
func (d *Daemon) saveAliasesLocked(table map[string]string) error {
	if d.aliasDB == nil {
		return nil
	}
	if len(table) == 0 {
		return d.aliasDB.SetAlias(aliasTableName, "")
	}
	stored := make(map[string][]byte, len(table))
	for name, folder := range table {
		stored[name] = []byte(folder)
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return &WrappedError{Msg: "failed to encode the aliases", Err: err}
	}
	return d.aliasDB.SetAlias(aliasTableName, string(data))
}

// lookupAliasLocked returns the folder name was explicitly pointed at: from
// the table, else from the record of its own an earlier version stored. The
// barrier must be unsealed, and the caller holds aliasMu.
func (d *Daemon) lookupAliasLocked(name string) (string, bool, error) {
	table, err := d.loadAliasesLocked()
	if err != nil {
		return "", false, err
	}
	if folder, ok := table[name]; ok {
		return folder, true, nil
	}
	if d.aliasDB == nil || name == "" {
		return "", false, nil
	}
	return d.aliasDB.GetAlias(name)
}

// bindAliasLocked stores alias name for the collection of folder and then
// serves that collection on the path of the alias. The store write is the last
// step that can fail, and no call reaches the new target before it is done (see
// switchAliasLocked). When either fails, the alias keeps its former target on
// the bus and in the store, and no second write has to succeed for that.
// The caller holds aliasMu.
func (d *Daemon) bindAliasLocked(name, folder string) error {
	table, err := d.loadAliasesLocked()
	if err != nil {
		return err
	}
	stored, ok := table[name]
	if ok && stored == folder {
		return d.serveAliasLocked(name, folder)
	}
	table[name] = folder
	return d.switchAliasLocked(name, folder, func() error { return d.saveAliasesLocked(table) })
}

// serveAliasLocked serves the collection of folder on the path of alias name,
// replacing the collection served there before. An alias that is not a valid
// path element has no path; ReadAlias still answers for it. When the export
// fails, the former collection is served again, or else none. The caller
// holds aliasMu.
func (d *Daemon) serveAliasLocked(name, folder string) error {
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	if path, ok := d.mapper.aliasPath(name); ok {
		if err := exportAliasObject(d, folder, path); err != nil {
			former, served := d.aliases[name]
			if !served || exportAliasObject(d, former, path) != nil {
				delete(d.aliases, name)
				d.unexportCollection(path, nil)
			}
			return err
		}
	}
	d.aliases[name] = folder
	if name == DefaultCollection {
		d.defaultAliasUnread = false
	}
	return nil
}

// exportDefaultAliasLocked serves aliases/default after an export of the
// default collection: with the default collection, unless a client has pointed
// that alias at another one. The stored target decides, because the alias may
// not be served after a change that failed.
//
// A stored target without an object on the bus is not served. The alias then
// means the default collection, as ReadAlias answers, but only from the first
// export on a connection on. A path that lost its object later stays without
// one: a client may still repeat a Delete it made there for the stored target.
// While sealed the store cannot be read, and every call but a property read is
// refused. When the store cannot be read although it is unsealed, the alias is
// not served with the default collection on a guess: a client would store its
// passwords there. The caller holds aliasMu.
func (d *Daemon) exportDefaultAliasLocked(first bool) error {
	own := d.config.DefaultCollectionFolder
	served, isServed := d.aliases[DefaultCollection]
	if isServed && served != own {
		return nil
	}
	unread := first || d.defaultAliasUnread
	if d.barrier.IsSealed() {
		err := d.serveAliasLocked(DefaultCollection, own)
		d.defaultAliasUnread = unread
		return err
	}
	target, found, err := d.lookupAliasLocked(DefaultCollection)
	if err != nil {
		d.defaultAliasUnreadLocked(unread)
		return err
	}
	if !found || target == own {
		return d.serveAliasLocked(DefaultCollection, own)
	}
	folders, err := d.collectionFolders()
	if err != nil {
		d.defaultAliasUnreadLocked(unread)
		return err
	}
	d.defaultAliasUnread = false
	if !slices.Contains(folders, target) || !d.collectionServedLocked(target) {
		if unread || isServed {
			return d.serveAliasLocked(DefaultCollection, own)
		}
		return nil
	}
	d.withdrawAliasLocked(DefaultCollection)
	if err := d.serveAliasLocked(DefaultCollection, target); err != nil {
		d.logger.Warn("failed to restore collection alias",
			slog.String("alias", DefaultCollection), slog.String("error", err.Error()))
	}
	return nil
}

// defaultAliasUnreadLocked records that the store could not be read for
// aliases/default. When its target was not known before either, the path loses
// the object it got while the store was sealed. The caller holds aliasMu.
func (d *Daemon) defaultAliasUnreadLocked(unread bool) {
	d.defaultAliasUnread = unread
	if _, served := d.aliases[DefaultCollection]; served && unread {
		d.withdrawAliasLocked(DefaultCollection)
	}
}

// withdrawAliasLocked removes the alias object of name from the bus. The
// caller holds aliasMu.
func (d *Daemon) withdrawAliasLocked(name string) {
	d.itemMu.Lock()
	defer d.itemMu.Unlock()
	delete(d.aliases, name)
	if path, ok := d.mapper.aliasPath(name); ok {
		d.unexportCollection(path, nil)
	}
}

// removeAliasesLocked removes the aliases called names from the bus and from
// the store. A removed "default" alias falls back to the default collection.
// After an error every alias still has its former target in the store, and is
// served with it unless the bus refuses that too, and the same call again
// completes the removal. The caller holds aliasMu.
//
// The fallback is the only step on the bus that can fail, so it comes first:
// when it fails, nothing was written. No call reaches it before the last write
// is done (see switchAliasLocked). Each write leaves the answer for every
// alias as it was, except the last one, which is atomic.
//
// When then is not nil, it runs after that write, as the last step that can
// fail. When it does, the aliases are written back; only if the store refuses
// that as well are they gone after a restart.
func (d *Daemon) removeAliasesLocked(names []string, then func() error) error {
	table, records, err := d.findAliasesLocked(names)
	if err != nil {
		return err
	}
	former := maps.Clone(records)
	if former == nil {
		former = make(map[string]string)
	}
	maps.Copy(former, table)
	remove := func() error {
		// This changes table in place: below, table is what the store holds
		// now, and it is shorter than former when an alias was removed.
		if err := d.deleteStoredAliasesLocked(table, records, names); err != nil || then == nil {
			return err
		}
		err := then()
		if err == nil || len(table) == len(former) {
			return err
		}
		return errors.Join(err, d.saveAliasesLocked(former))
	}
	if slices.Contains(names, DefaultCollection) {
		err = d.switchAliasLocked(DefaultCollection, d.config.DefaultCollectionFolder, remove)
	} else {
		err = remove()
	}
	if err != nil {
		return err
	}
	for _, name := range names {
		if name != DefaultCollection {
			d.withdrawAliasLocked(name)
		}
	}
	return nil
}

// switchAliasLocked serves the collection of folder on the path of alias name
// and runs write, which stores that change. The export comes first, so when it
// fails nothing was written; until write has succeeded, the new object answers
// as the former one did. When write fails, the former collection is served
// again. The caller holds aliasMu.
func (d *Daemon) switchAliasLocked(name, folder string, write func() error) error {
	former, served := d.aliases[name]
	change := &aliasChange{name: name}
	if served {
		change.former = d.newCollectionObject(former, dbus.ObjectPath(AliasPathPrefix+name))
	}
	d.itemMu.Lock()
	d.openChange = change
	d.itemMu.Unlock()
	stored := false
	defer func() {
		d.itemMu.Lock()
		defer d.itemMu.Unlock()
		change.stored.Store(stored)
		d.openChange = nil
	}()
	d.aliasChange = change
	err := d.serveAliasLocked(name, folder)
	d.aliasChange = nil
	if err != nil {
		return err
	}
	if err := write(); err != nil {
		return errors.Join(err, d.undoSwitchLocked(name, former, served))
	}
	stored = true
	return nil
}

// undoSwitchLocked serves former on the path of alias name again after the
// change of that alias was not stored. When it was not served before, or
// cannot be served now, the path has no object: a call made there must not
// reach a collection the alias is not stored with. The caller holds aliasMu.
func (d *Daemon) undoSwitchLocked(name, former string, served bool) error {
	d.itemMu.Lock()
	delete(d.aliases, name)
	d.itemMu.Unlock()
	if !served {
		d.withdrawAliasLocked(name)
		return nil
	}
	return d.serveAliasLocked(name, former)
}

// findAliasesLocked reads the stored table and the records an earlier version
// stored for names. It changes nothing. The caller holds aliasMu.
func (d *Daemon) findAliasesLocked(names []string) (table, records map[string]string, err error) {
	table, err = d.loadAliasesLocked()
	if err != nil || d.aliasDB == nil {
		return table, nil, err
	}
	records = make(map[string]string)
	for _, name := range names {
		folder, found, err := d.aliasDB.GetAlias(name)
		if err != nil {
			return nil, nil, err
		}
		if found {
			records[name] = folder
		}
	}
	return table, records, nil
}

// deleteStoredAliasesLocked removes names from the store, given what
// findAliasesLocked returned for them. Once a name is out of the table, its
// old record would answer for it again, so the records go first; and an alias
// that only has such a record moves into the table before that. The table
// without names is the last write: until it succeeds, every alias keeps its
// target. The caller holds aliasMu.
//
// It changes table in place, and removeAliasesLocked relies on that: after a
// success, table is the table in the store, without names. A caller that needs
// the former targets copies them first.
func (d *Daemon) deleteStoredAliasesLocked(table, records map[string]string, names []string) error {
	moved := false
	for name, folder := range records {
		if _, ok := table[name]; !ok {
			table[name] = folder
			moved = true
		}
	}
	if moved {
		if err := d.saveAliasesLocked(table); err != nil {
			return err
		}
	}
	for name := range records {
		if err := d.aliasDB.SetAlias(name, ""); err != nil {
			return err
		}
	}
	stored := len(table)
	for _, name := range names {
		delete(table, name)
	}
	if len(table) == stored {
		return nil
	}
	return d.saveAliasesLocked(table)
}

// dropAliasesOfLocked removes every alias of a collection that is deleted,
// and then its stored folder with remove (see removeAliasesLocked). An alias
// that is served counts with the target it serves, whatever a failed change
// left in the store. The caller holds aliasMu.
func (d *Daemon) dropAliasesOfLocked(folder string, remove func() error) error {
	aliases, err := d.loadAliasesLocked()
	if err != nil {
		return err
	}
	maps.Copy(aliases, d.aliases)
	var names []string
	for name, target := range aliases {
		if target == folder {
			names = append(names, name)
		}
	}
	return d.removeAliasesLocked(names, remove)
}

// restoreAliasesLocked serves the stored aliases of the collections of folders
// again: of all collections after a start or an unlock, of one on each
// CreateCollection. An alias that is served with its stored target is left
// alone. An alias whose folder is gone, or whose collection has no object, is
// not served but stays stored. The records an earlier version
// stored cannot be listed, so those are looked up under the names the daemon
// can guess and moved into the table; ReadAlias finds the others. It reports
// whether the store could be read. The caller holds aliasMu.
func (d *Daemon) restoreAliasesLocked(folders []string) bool {
	if d.aliasDB == nil {
		return true
	}
	table, err := d.loadAliasesLocked()
	if err != nil {
		d.logger.Warn("failed to restore collection aliases", slog.String("error", err.Error()))
		return false
	}

	read := true
	adopted := false
	names := append([]string{DefaultCollection, LoginCollection}, folders...)
	names = slices.AppendSeq(names, maps.Keys(d.config.CollectionFolderMap))
	for _, name := range names {
		if _, ok := table[name]; ok || name == "" {
			continue
		}
		folder, found, err := d.aliasDB.GetAlias(name)
		if err != nil {
			d.logger.Warn("failed to restore collection alias",
				slog.String("alias", name), slog.String("error", err.Error()))
			read = false
			continue
		}
		if found && slices.Contains(folders, folder) {
			table[name] = folder
			adopted = true
		}
	}
	if adopted {
		if err := d.saveAliasesLocked(table); err != nil {
			d.logger.Warn("failed to store collection aliases", slog.String("error", err.Error()))
		}
	}

	for name, folder := range table {
		if !slices.Contains(folders, folder) || !d.collectionServedLocked(folder) {
			continue
		}
		if target, ok := d.aliases[name]; ok && target == folder {
			continue
		}
		if err := d.serveAliasLocked(name, folder); err != nil {
			d.logger.Warn("failed to restore collection alias",
				slog.String("alias", name), slog.String("error", err.Error()))
		}
	}
	return read
}

// Collections returns the list of available collections.
// This is a D-Bus property getter. While sealed, only the default
// collection is reported: the store cannot be listed at all in that state
// (see Daemon's doc comment).
func (d *Daemon) Collections() ([]dbus.ObjectPath, *dbus.Error) {
	d.logger.Debug("Collections property accessed")

	if d.barrier.IsSealed() {
		return []dbus.ObjectPath{d.mapper.CollectionPathFromFolder(d.config.DefaultCollectionFolder)}, nil
	}

	folders, err := d.collectionFolders()
	if err != nil {
		return nil, dbus.MakeFailedError(err)
	}
	collections := make([]dbus.ObjectPath, 0, len(folders))
	for _, folder := range folders {
		collections = append(collections, d.mapper.CollectionPathFromFolder(folder))
	}

	return collections, nil
}

// CloseSession closes an encryption session.
func (d *Daemon) CloseSession(sessionPath dbus.ObjectPath) *dbus.Error {
	// The audit write may hang, so it comes after the unlock: Stop needs the
	// lock as well.
	d.sessionsMu.Lock()
	_, exists := d.sessions[sessionPath]
	delete(d.sessions, sessionPath)
	d.sessionsMu.Unlock()
	if !exists {
		return dbusNoSuchObjectError(ErrSessionNotFound)
	}

	d.logger.Debug("session closed",
		slog.String("path", string(sessionPath)))
	if auditErr := d.logSecretServiceEvent(audit.OpSecretServiceSessionClosed, true, nil, nil); auditErr != nil {
		return dbus.MakeFailedError(auditErr)
	}

	return nil
}

// getSession retrieves a session by path.
func (d *Daemon) getSession(path dbus.ObjectPath) (*SessionInfo, bool) {
	d.sessionsMu.RLock()
	defer d.sessionsMu.RUnlock()
	sess, ok := d.sessions[path]
	return sess, ok
}

// decryptSecret extracts the plaintext value from secret, using the session
// it names to decrypt it when that session negotiated the DH algorithm.
func (d *Daemon) decryptSecret(secret SecretStruct) ([]byte, error) {
	sess, exists := d.getSession(secret.Session)
	if !exists {
		return nil, ErrSessionNotFound
	}
	if sess.Algorithm == AlgorithmDH && len(sess.AESKey) > 0 {
		crypto := NewSessionCryptoFromKey(sess.AESKey)
		return crypto.Decrypt(secret.Parameters, secret.Value)
	}
	return secret.Value, nil
}

// mapSecretError maps an error from decryptSecret onto the matching D-Bus
// Secret.Error name.
func mapSecretError(err error) *dbus.Error {
	if errors.Is(err, ErrSessionNotFound) {
		return dbusNoSuchObjectError(err)
	}
	return dbus.MakeFailedError(err)
}

// SetAuditLogger sets the audit logger for the Secret Service daemon.
func (d *Daemon) SetAuditLogger(l audit.Logger) {
	d.auditLog.Store(&l)
}

// logSecretServiceEvent logs an audit event for Secret Service operations.
// Callers must propagate a non-nil return (typically via
// dbus.MakeFailedError, since every D-Bus method here returns *dbus.Error):
// op.Severity() (audit package) decides whether that failure is required
// to fail the caller.
func (d *Daemon) logSecretServiceEvent(op audit.OperationType, success bool, err error, details map[string]any) error {
	p := d.auditLog.Load()
	if p == nil {
		return nil
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return (*p).Log(audit.Entry{
		Timestamp: time.Now(),
		Operation: op,
		Success:   success,
		Error:     errStr,
		Details:   details,
	})
}
