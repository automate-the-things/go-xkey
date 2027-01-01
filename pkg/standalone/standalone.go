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

// Package standalone opens the key store that xkey runs in its own process
// when no xkmsd is configured. The desktop and the command line open it here
// and nowhere else, so this is the one package that knows which constructors
// of the go-xkms SDK build it.
package standalone

import (
	"errors"
	"fmt"
	"sync"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

var (
	// ErrAlreadyOpen is returned by Open while a key store is open in this
	// process. The open store is not changed.
	ErrAlreadyOpen = errors.New("standalone: a key store is already open")

	// ErrOpenFailed is returned by Open when the key store cannot be opened.
	// It wraps the cause. Nothing stays open.
	ErrOpenFailed = errors.New("standalone: the key store cannot be opened")
)

// openMu makes the steps of Open and Close one step each: the key service of
// the SDK is one for the whole process.
var openMu sync.Mutex

// Params says which key store Open opens.
type Params struct {
	// Datastore holds the keys and the certificates of every backend. None
	// (nil) means that keys live in memory only and are gone after Close.
	// The caller that opened the datastore closes it, after Close.
	Datastore xkms.StorageBackend

	// DefaultBackend names the backend that serves a request that names
	// none. Empty lets the SDK choose. Open fails when the named backend does
	// not start.
	DefaultBackend string

	// BackendConfigs has the settings of each backend by its name, as
	// config.Config.KeyBackendConfigs gives them. Open fails when it names a
	// backend that this binary is built without. A backend that does not
	// start, and is not the default, is left out of the store.
	BackendConfigs map[string]map[string]interface{}

	// KeyUseAudit records each use of a key. With none (nil) the store opens,
	// and refuses every use of a key.
	KeyUseAudit xkms.QRDBNodeAuditLogger
}

// Store is an open key store. Its methods are safe for concurrent use.
type Store struct {
	service *xkms.XKMSService
	client  xkms.Client
}

// Open opens the key store of this process. One store is open at a time: while
// a key store is open, also one that was not opened here, Open returns
// ErrAlreadyOpen and the open store goes on working. Any other failure is
// ErrOpenFailed, and the next Open starts from nothing.
func Open(params Params) (*Store, error) {
	openMu.Lock()
	defer openMu.Unlock()

	if _, err := xkms.Get(); err == nil {
		return nil, ErrAlreadyOpen
	}
	store, err := open(params)
	if err != nil {
		// A start that failed late uses up the one start that the SDK allows
		// until a reset.
		xkms.Reset()
		return nil, fmt.Errorf("%w: %w", ErrOpenFailed, err)
	}
	return store, nil
}

// open starts the key service of the SDK and a client of it.
func open(params Params) (*Store, error) {
	datastore := params.Datastore
	if datastore == nil {
		// The tpm2 backend does not start without a datastore.
		datastore = xkms.NewStorageMemory()
	}
	configs := make(map[xkms.ServiceBackendType]map[string]interface{}, len(params.BackendConfigs))
	for name, config := range params.BackendConfigs {
		configs[xkms.ServiceBackendType(name)] = config
	}

	// No service is open, so this ends nothing. It gives back the one start
	// that an earlier failure outside this package can have used up.
	xkms.Reset()
	if err := xkms.AutoInitialize(&xkms.AutoConfig{
		Datastore:      datastore,
		DefaultBackend: params.DefaultBackend,
		BackendConfigs: configs,
		KeyUseAudit:    params.KeyUseAudit,
	}); err != nil {
		return nil, err
	}
	service, err := xkms.Get()
	if err != nil {
		return nil, err
	}
	client, err := xkms.NewEmbedded(service)
	if err != nil {
		return nil, err
	}
	return &Store{service: service, client: client}, nil
}

// Client returns the client that the services of xkey take. It serves this
// store until Close.
func (s *Store) Client() xkms.Client {
	return s.client
}

// Backend returns the backend with the given name. A backend that did not
// start, and every backend after Close, gives the SDK's
// ServiceErrBackendNotFound.
func (s *Store) Backend(name string) (xkms.ServiceBackend, error) {
	return s.service.LookupBackend(name)
}

// Authorizer returns the authorizer that the store decides with, or nil when
// permissions are off. A caller that gets nil must refuse.
func (s *Store) Authorizer() xkms.QRDBAuthorizer {
	return s.service.EnabledAuthorizer()
}

// Close ends the key store: it closes every backend, and its client and its
// backends serve no key after it. The datastore of Params stays open; the
// caller closes it. A second Close does nothing, and neither does a Close
// after the store was ended outside this package: a key store that was opened
// since then is not touched.
//
// Two things Close cannot do with the SDK as it is. The SDK writes an error of
// a backend that does not close to the log and does not return it. And the PIV
// manager of the SDK, which the caller starts with InitializePIV, is not part
// of the store: it stays, and a resolver that InitPIVBackendResolver gave it
// looks for its backends in the closed store until the caller sets it again.
func (s *Store) Close() {
	openMu.Lock()
	defer openMu.Unlock()

	if service, err := xkms.Get(); err == nil && service == s.service {
		xkms.Reset()
	}
}
