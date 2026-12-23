# PKCS#11 Module/Token Manager — API

> **Status: NORMATIVE** · Feature: `pkcs11-manager` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Transport: Wails frontend bindings

`PKCS11Service` (`pkg/gui/services/pkcs11_service.go`) is bound to the
Wails runtime; every exported method is callable from the Svelte frontend as
a JavaScript async function with the same name and argument order (generated
into `frontend/wailsjs/go/services/PKCS11Service.js`). There is
no REST, gRPC, or other network transport for this feature -- it is local
GUI-process state only, mirrored into `pkg/backendregistry` for the
rest of the application (admin area, setup wizard, key operations) to read.

## Methods relevant to slot registry synchronization

| Method | Effect on the registry |
|---|---|
| `RegisterModule(libraryPath, displayName string) (string, error)` | Loads the module (or reuses the registration a successful `TestConnection` left for the same library), then registers one backend per slot with a token present. Also persists the module to the unified config |
| `RegisterModuleFromConfig(moduleID, libraryPath, displayName string) (string, error)` | Same, used when restoring modules saved in the unified config at startup; does not write the config back. Returns the ID the manager assigns, which the slot backends use |
| `RefreshSlots(moduleID string) ([]PKCS11SlotInfo, error)` | Re-enumerates the module's slots, then re-synchronizes: a newly present token gains a backend, one that is no longer present loses it |
| `InitializeToken(moduleID string, slotID uint, label, soPin, userPin string) error` | Re-synchronizes so the slot's backend reflects the new label and serial without a separate `RefreshSlots` call |
| `Connect(moduleID string, slotID uint, userPin, soPin string) error` | Calls `RefreshSlots` first (so slot backends are re-synchronized), then sets the module-level entry (ID = `moduleID`, if one exists) to `ready` with `connected_slot`, `library_path` and `token_label` metadata |
| `Disconnect(moduleID string, slotID uint) error` | Sets the module-level entry (if one exists) to `offline`; slot backends are left as they are |
| `UnregisterModule(moduleID string) error` | Removes every backend registered for the module's slots |
| `Close() error` | Removes every slot backend for every registered module, then shuts down the manager |
| `TestConnection(libraryPath string, slotID uint, userPIN string) error`, `ProbeSlots(libraryPath string) ([]PKCS11SlotInfo, error)` | Do **not** touch the registry -- both register the module with the manager directly, without the synchronizing wrapper methods above. `ProbeSlots` always unregisters it again; `TestConnection` unregisters it only when the login fails, and on success keeps it for a following `RegisterModule` of the same library |

None of these calls return the registry entries themselves; read them back
through `pkg/backendregistry.Registry` (`Get`, `List`,
`ListByCategory(backendregistry.CategoryPKCS11)`), which the GUI's admin and
setup-wizard views already consume for every backend category.

## Other methods

These read manager state or probe the host and leave the registry alone.

| Method | Returns |
|---|---|
| `IsAvailable() bool` | Whether PKCS#11 support is compiled in |
| `ProbeModules() []ProbeResult` | Candidate library paths and display names found on the system |
| `DetectYubiKey() YubiKeyDetectionResult` | The first `libykcs11.so` found on a list of known paths |
| `GetModule(moduleID string) (*PKCS11ModuleInfo, error)` | One registered module with its slots |
| `ListModules() []PKCS11ModuleInfo` | Every registered module |
| `GetModuleSlots(moduleID string) ([]PKCS11SlotInfo, error)` | The module's cached slots, without re-enumerating |
| `ListTokens() []PKCS11TokenInfo` | Every token across all modules |
| `GetConnection(moduleID string, slotID uint) (*PKCS11ConnectionInfo, error)` | One open session |
| `ListConnections() []PKCS11ConnectionInfo` | Every open session |
| `GetSlotOccupancy(moduleID string, slotID uint) ([]SlotOccupancyInfo, error)` | PIV slot occupancy of a connected token; `nil` for a token without predefined slots |
| `HasSlotModel(moduleID string, slotID uint) bool` | Whether the connected token uses predefined PIV slots |

`SetContext`, `SetManager`, `GetManager`, `SetRegistry`, `SetConnectHook`
and `SetDisconnectHook` are Go-side wiring (`pkg/gui/app.go` sets the
registry and the hooks) and test seams, not meant for the frontend.

## Registry entry read shape

See [engineering.md](engineering.md#registry-entry-shape) for the exact
`RegisteredBackend` fields a per-slot entry carries (ID format, capabilities,
metadata keys).
