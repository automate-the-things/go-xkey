# LUKS2 Encrypted Storage — API

> **Status: NORMATIVE** · Feature: `luks` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST or gRPC surface: LUKS is a local, host-filesystem feature reachable
only through the CLI (`cli.md`) and the desktop GUI's Wails IPC bridge.
There is no remote **xkmsd** capability for it.

## GUI IPC — `services.StorageService`

Bound to the Wails runtime (`pkg/gui/app.go` wires `storageSvc` into the
app's service set); every exported method below is callable from the
frontend as `window.go.services.StorageService.<Method>(...)`, and Wails
regenerates the TypeScript bindings (`frontend/wailsjs/go/services/
StorageService.*`) from these signatures on build.

| Method | Signature | Notes |
|---|---|---|
| `GetStatus` | `() (*StorageStatus, error)` | safe to call anytime, no root required |
| `CreateVolume` | `(CreateVolumeParams) error` | root: direct; non-root: elevated `luks2 seal --unseal` |
| `UnlockVolume` | `(passphrase string) error` | root: direct; non-root: elevated `luks2 unseal`. After an unlock at startup it also runs the rest of the startup (`SetPostUnlockHook`), which reports its own errors |
| `LockVolume` | `() error` | root: direct; non-root: elevated `luks2 lock` |
| `MigrateToEncrypted` | `(sizeGB int, passphrase string, backupOriginal bool) error` | creates+imports+re-mounts; see architecture.md |
| `WipeVolume` | `(standard string) error` | `"nist" \| "dod3" \| "dod7"` |
| `SetContext` | `(ctx context.Context)` | Go-side wiring (Wails startup context), not a frontend action |
| `SetElevator` | `(e Elevator)` | Go-side wiring (privilege elevation used by the non-root branches), not a frontend action |
| `RequireUnlocked` | `() error` | the gate `App.initializeDataDir` calls; exported for testability, not a frontend action — the frontend never needs to call this itself, since `App.InitializeDataDir` / `PostUnlockInitialize` already surface the same `xkms.ErrLUKSVolumeLocked` from their own call to it |

### `StorageStatus`

```go
type StorageStatus struct {
    VolumeExists       bool   `json:"volume_exists"`
    IsLUKS             bool   `json:"is_luks"`
    IsMounted          bool   `json:"is_mounted"`
    IsOpen             bool   `json:"is_open"`
    VolumePath         string `json:"volume_path"`
    MountPoint         string `json:"mount_point"`
    VolumeSizeBytes    int64  `json:"volume_size_bytes,omitempty"`
    ElevationAvailable bool   `json:"elevation_available"`
}
```

### `CreateVolumeParams`

```go
type CreateVolumeParams struct {
    SizeGB     int    `json:"size_gb"`
    Passphrase string `json:"passphrase"`
}
```

`CreateVolume` and `MigrateToEncrypted` reject a size outside 1–100 GB
(whole gigabytes) with `ErrStorageInvalidSize`, and they and `UnlockVolume`
reject a passphrase shorter than 8 characters with
`ErrStorageWeakPassphrase`, before touching the volume. `CreateVolume` and
`MigrateToEncrypted` also return an error, and change nothing, when the data
directory in use lies outside the xKey home. `WipeVolume`
returns `ErrStorageInvalidStandard` for any other standard name, before it stops
password imports or asks for elevation. `LockVolume`, `CreateVolume`,
`MigrateToEncrypted` and `WipeVolume` stop running password imports first and
wait up to 3 seconds for a write in progress. When it does not end in time, they
return `ErrStorageImportWriting` and change nothing. After a creation, a
migration or a wipe, password imports are refused until the app opens new
stores. A non-root
call with no available elevator returns `ErrStorageRequiresRoot`.
`GetStatus` returns an error when the volume cannot be looked up, or when the
mount state of an existing volume cannot be determined.

## Data-directory initialization

`App.InitializeDataDir()` and `App.PostUnlockInitialize()` are Wails-bound
entry points. The unlock dialog needs neither: a successful `UnlockVolume`
continues the startup. Both reach the unexported
`App.initializeDataDir()`, which — after refusing a second initialization
(`ErrDataDirAlreadyInit`) and whenever a `storageService` is wired — calls
`a.storageService.RequireUnlocked()` through `App.resolveDataDir()` before
opening anything. A locked, configured volume makes
either call return `xkms.ErrLUKSVolumeLocked`; the frontend surfaces it as
an error from that IPC call exactly like any other Wails method error —
there is no separate error-shaped event for it.

## Events

| Event | Payload | When |
|---|---|---|
| `events.EventStorageLUKSLocked` | none | `App.startupOnVolume` finds a configured, unmounted volume at startup (`GetStatus()` reports `IsLUKS && !IsMounted`) — before `initializeDataDir` would even be attempted. The frontend's response is to show the unlock dialog and call `UnlockVolume`, which continues the startup when it succeeds. |
| `events.EventDataDirInitialized` | `events.DataDirInitializedPayload{DataDir}` (JSON `{"data_dir": string}`) | emitted by `InitializeDataDir`/`PostUnlockInitialize`/`PostBarrierUnseal` after `initializeDataDir` succeeds, and after a manual volume unlock at startup when the data directory opened |
| `storage:auto_unseal_success` / `storage:auto_unseal_failed` | `AutoUnsealResult` | TPM-driven auto-unseal attempt at startup, before the manual-unlock check runs |
