# PKCS#11 Module/Token Manager — Engineering Contract

> **Status: NORMATIVE** · Feature: `pkcs11-manager` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `pkg/gui/services`

```go
type PKCS11Service struct { /* unexported fields */ }

func NewPKCS11Service() *PKCS11Service

func (s *PKCS11Service) SetContext(ctx context.Context)
func (s *PKCS11Service) SetConnectHook(fn PKCS11ConnectHook)
func (s *PKCS11Service) SetDisconnectHook(fn PKCS11DisconnectHook)
func (s *PKCS11Service) SetManager(m xkms.PKCS11Manager)
func (s *PKCS11Service) GetManager() xkms.PKCS11Manager
func (s *PKCS11Service) SetRegistry(r backendregistry.Registry)
func (s *PKCS11Service) IsAvailable() bool
func (s *PKCS11Service) Close() error

func (s *PKCS11Service) ProbeModules() []ProbeResult
func (s *PKCS11Service) RegisterModule(libraryPath, displayName string) (string, error)
func (s *PKCS11Service) RegisterModuleFromConfig(moduleID, libraryPath, displayName string) (string, error)
func (s *PKCS11Service) UnregisterModule(moduleID string) error
func (s *PKCS11Service) RefreshSlots(moduleID string) ([]PKCS11SlotInfo, error)
func (s *PKCS11Service) GetModule(moduleID string) (*PKCS11ModuleInfo, error)
func (s *PKCS11Service) ListModules() []PKCS11ModuleInfo
func (s *PKCS11Service) ListTokens() []PKCS11TokenInfo
func (s *PKCS11Service) GetModuleSlots(moduleID string) ([]PKCS11SlotInfo, error)
func (s *PKCS11Service) InitializeToken(moduleID string, slotID uint, label, soPin, userPin string) error
func (s *PKCS11Service) TestConnection(libraryPath string, slotID uint, userPIN string) error
func (s *PKCS11Service) ProbeSlots(libraryPath string) ([]PKCS11SlotInfo, error)
func (s *PKCS11Service) Connect(moduleID string, slotID uint, userPin, soPin string) error
func (s *PKCS11Service) Disconnect(moduleID string, slotID uint) error
func (s *PKCS11Service) GetConnection(moduleID string, slotID uint) (*PKCS11ConnectionInfo, error)
func (s *PKCS11Service) ListConnections() []PKCS11ConnectionInfo
func (s *PKCS11Service) GetSlotOccupancy(moduleID string, slotID uint) ([]SlotOccupancyInfo, error)
func (s *PKCS11Service) HasSlotModel(moduleID string, slotID uint) bool
func (s *PKCS11Service) DetectYubiKey() YubiKeyDetectionResult
```

`PKCS11Service` is built entirely on `xkms.PKCS11Manager` (`go-xkms/sdk/go`, an alias
for `go-xkms/pkg/pkcs11/manager.Manager`). It never imports `go-xkms/pkg/*`.

## Slot backend synchronization (this feature's subject)

Four unexported helpers, all in `pkcs11_service.go`, keep
`pkg/backendregistry` in sync with the manager's slot table:

```go
func slotBackendID(moduleID string, slotID uint) string
func (s *PKCS11Service) syncSlotBackends(moduleID string)
func slotBackends(mod *xkms.PKCS11ModuleInfo, connected map[uint]struct{}) []*backendregistry.RegisteredBackend
func (s *PKCS11Service) unregisterSlotBackends(moduleID string)
```

`syncSlotBackends` is the entry point: it fetches the module's current slot
table with `s.manager.GetModule` and, in one `Registry.Replace` call, swaps
every existing slot-backend entry of that module for one entry per slot that
currently reports `TokenPresent`, so a reader never sees only some of the
module's tokens. Replacing all of them on every call rather than diffing old
and new slot lists keeps the invariant trivial to state and verify: **after `syncSlotBackends(moduleID)` returns, the registry
holds exactly one entry per currently-present token in that module, and
none for slots without one.**

It is called from every operation that can change slot state:

| Call site | Why |
|---|---|
| `RegisterModule` (fresh registration and the TestConnection-reuse path) | slots just enumerated for the first time |
| `RegisterModuleFromConfig` | same, on startup restore |
| `RefreshSlots` | explicit hot-plug re-enumeration |
| `InitializeToken` | label, serial, and initialized state just changed |
| `Connect` (through `refreshSlots`, before opening the session) | a module restored at startup may hold stale slot info |
| `Close` (via `unregisterSlotBackends` for every module, before closing the manager) | same, for every module at shutdown |

`UnregisterModule` does not sync: there is no module left to register slots
for. In one `Replace` call it removes every entry `moduleBackends` finds for
the module, the module-level one included, and then clears the registry defaults that name them
(`MemoryRegistry.ClearDefault`). A sync replaces the slot entries and must
keep a default that names one, so `Replace` itself clears nothing.

`syncSlotBackends` and `unregisterSlotBackends` are no-ops when
`s.registry == nil`: a `PKCS11Service` with no registry wired in manages its
modules and slots and registers no slot backend anywhere.

`TestConnection` and `ProbeSlots` first look for the module that is registered
for the library (`lockLibrary`, which compares the library files, so a link to
the library finds it too). They use that module and never unregister it.
`ProbeSlots` reads its slots from the manager without a sync. `TestConnection`
refuses a connected slot with `ErrPKCS11SlotConnected`: all sessions of a token
share one login, so a login test there accepts any PIN and logs the connection
out.

Only a library that is not registered is loaded for the call. Both then call
`s.manager.RegisterModule` directly and
unregister with `closeModule`, rather than through the `PKCS11Service` wrapper
methods, so they never trigger a sync and never
persist to the unified config. `ProbeSlots` unregisters the module as soon
as it has read the slots. `TestConnection` unregisters it only when the
login fails; on success it keeps the manager registration in
`testedModules` (keyed by library path), and the next `RegisterModule` for
that library reuses it -- persisting it and running the sync then -- instead
of loading the library a second time. The manager cannot rename a module, so
`moduleNames` holds the name given to that `RegisterModule`, and `moduleName`
puts it in place of the name of the test.

### Locking

`lockModule` serializes refresh, token initialization, connect, disconnect and
removal of one module, each with its registry update and its hook, and a
connection test or a slot probe of a registered module; without it
a refresh could publish a slot as `ready` after its Disconnect had finished.
Registration takes the same lock once the manager has assigned the ID. The
lock belongs to the manager's module ID, so `lockModule` first resolves the ID
of a configured backend to it. Different modules do not wait for each other.

`inUse` is held for reading while a PIV request uses a connected token, and for
writing while a connection opens or closes, with the hooks. A disconnect or a
removal therefore waits for the running requests, and the next one starts only
after the disconnect hook has taken down the xkms backend, the PIV stores and
the certificates bound to the keys of that token. `closeModule` gives the
temporary modules of `TestConnection` and `ProbeSlots` the same wait.

Take the locks in this order: module lock, `inUse`, then `backendConfigMu`
(load, change and save of the unified config) or `slotSync` (the slot entries
of the registry). `Close` takes the locks of all modules before `inUse`. A hook
runs with the module lock and `inUse` held and must not call these methods.

The metadata of a registered backend is read with `MetadataSnapshot` and
changed with `UpdateMetadata`; the `Metadata` field is for building an entry
before `Register`.

## Registry entry shape

Slot backend ID: `fmt.Sprintf("%s-slot-%d", moduleID, slotID)`. Cannot
collide with a module-level entry's ID (an admin-configured module ID never
contains `-slot-N`). If an unrelated backend has the ID all the same, the slot
gets no entry and the other backend is not changed.

```go
&backendregistry.RegisteredBackend{
	ID:          "<moduleID>-slot-<slotID>",
	Location:    backendregistry.LocationLocal,
	Category:    backendregistry.CategoryPKCS11,
	DisplayName: <token label, or "<module display name> slot <N>" if the token has none>,
	Capabilities: map[backendregistry.Capability]bool{
		backendregistry.CapSigning:    true,
		backendregistry.CapEncryption: true,
		backendregistry.CapPIV:        true,
		// CapFIDO2 intentionally absent: see below.
	},
	Metadata: map[string]string{
		"module_id":          moduleID,
		"slot_id":             fmt.Sprintf("%d", slotID),
		"library_path":       mod.LibraryPath,
		"token_label":        slot.Label,
		"token_serial":       slot.Serial,
		"token_manufacturer": slot.Manufacturer,
		"token_model":        slot.Model,
		"hardware_version":   slot.HardwareVersion,
		"firmware_version":   slot.FirmwareVersion,
	},
}
```

State follows the connection: `StateReady` while the manager has a connection
to the slot, `StateOffline` otherwise. A sync sets it from
`s.manager.ListConnections`; `Connect` and `Disconnect` change it with
`setSlotState`, which leaves an entry alone unless its category, `module_id`
and `slot_id` are those of the slot. The module-level entry is `StateReady`
while any slot of the module is connected. Its `connected_slot` and
`token_label` name the slot connected last; when that one is disconnected,
`connectionClosed` changes them to the lowest slot that is still connected.

`slot_id` in `Metadata` doubles as the marker that distinguishes a
per-slot entry from a module-level one (`isSlotBackend`), for example in
`unregisterSlotBackends`'s scan of the registry (`Category == CategoryPKCS11 && Metadata["module_id"]
== moduleID && Metadata["slot_id"] present`). A module-level entry is left
untouched because it has no `module_id` key: `populateBackendRegistry`
sets neither key, and `AdminService.ConfigureBackend` copies its request
params (other than `id` and `name`) into `Metadata`, so its entry can carry
`slot_id` but not `module_id`, unless the caller passes one.

**CapFIDO2 is never set.** A YubiKey's FIDO2 applet is a separate HID USB
interface that browsers talk to directly; the PIV applet (`libykcs11`)
cannot proxy FIDO2 credentials, and generic HSMs don't implement FIDO2
either.

## Error handling

`s.registry.Replace` errors inside `syncSlotBackends`, and inside
`unregisterSlotBackends` / `removeModuleBackends`, are logged
(`Warn` / `Debug` respectively) and otherwise ignored: one slot's registry
failure must not abort registration of the module's other slots, or fail
the `RegisterModule` call that triggered the sync.

`syncSlotBackends` logs and returns early if `s.manager.GetModule` fails
(module vanished between the triggering call and the sync, or was never
registered); it does not return an error, since every one of its call sites
already has its own success/failure result to report to its caller.

## Build tags

- Production code: no PKCS#11-specific build tag inside `pkcs11_service.go`
  itself -- it is compiled unconditionally and dispatches through
  `xkms.PKCS11Manager`, whose concrete implementation is chosen by the
  `pkcs11` build tag one layer down (`go-xkms/pkg/pkcs11/manager`: real
  implementation under `pkcs11`, a stub returning `ErrPKCS11Disabled`
  otherwise).
- Tests exercising the real manager against SoftHSM2 use `//go:build
  pkcs11`, matching the convention `go-xkms/pkg/pkcs11/manager`'s own SoftHSM tests
  use in the root module. Tests using the mock manager
  (`pkcs11MockManager`) carry no build tag and always run.

## Tests

| File | Build tag | What it covers |
|---|---|---|
| `pkg/gui/services/pkcs11_service_slotregistry_test.go` | none | Slot sync logic against a mock manager: registers only present slots, one slot's registry failure does not block the others or fail `RegisterModule`, `UnregisterModule` removes the module's entries, config and defaults and reports closed connections, slot and module state follow the connections, a refresh does not overtake a Disconnect, a disconnect or removal waits for running requests, the card is read safely during a connect, a `nil` registry is a no-op |
| `pkg/gui/services/pkcs11_service_test.go` | none | A connection test and a slot probe of a registered module leave the module, its connections and its entries as they are and do not overlap a removal, and a module taken over from a connection test has its new name |
| `pkg/gui/services/pkcs11_service_softhsm_test.go` | `pkcs11` | The same behaviors against a real SoftHSM2 token in an isolated `t.TempDir()`-backed token store: registration carries real token metadata, `InitializeToken` updates it in place, `UnregisterModule` removes it, an invalid library path leaves the registry untouched, no registry configured is a no-op |

Run both suites with `make test-gui`: its `TEST_TAGS` include `pkcs11`
unless `WITH_PKCS11=0`, and the tag pulls in `miekg/pkcs11`, which needs
cgo and the PKCS#11 headers. Every test in this package runs under the
package-wide `TestMain` home-directory isolation
(`pkg/gui/services/home_isolation_test.go`): config writes triggered by
`RegisterModule`'s `persistModule` call fail harmlessly against a read-only
process home rather than touching the developer's real
`~/.config/xkey/xkey.yaml`.

## Wiring

`NewApp` (`pkg/gui/app.go`) calls `a.pkcs11Service.SetRegistry(a.backendRegistry)`
immediately after constructing the service -- before `a.populateBackendRegistry()`
and `a.restorePKCS11Modules()` run -- so modules restored from the unified
config at startup get their slot backends registered on the same pass,
rather than only after a later wiring step.
