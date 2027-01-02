# LUKS2 Encrypted Storage — Engineering

> **Status: NORMATIVE** · Feature: `luks` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

> `pkg/luks.Volume`'s `Create`/`Unlock`/`Lock` delegate to a
> package-level `volumeExecutor sdkluks.Executor`
> (`sdkluks.NewLibExecutor()` by default); `Unlock` and `Lock` call the
> executor's mount and unmount steps themselves (`Volume` has no
> `Mount`/`Unmount` method). `Volume.IsMounted` (returns `(bool, error)`) and
> `IsOpen` read through `sdkluks.IsMounted`/`IsUnlocked` (package vars
> `checkMounted`/`checkUnlocked` in `detect.go`, kept for test substitution).
> `Volume`'s method set is `GetMountPoint`, `Exists`, `Lookup`, `IsLUKS`,
> `IsMounted`, `IsOpen`, `Create`, `Unlock`, `Lock` and `CopyDataToVolume`. See
> [`go-xkms/docs/luks/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/luks/engineering.md)
> for the shared `Executor`/`Manager`/`TPMSealer` contract this package
> builds on.

## Exported surface

### go-xkms (`go-xkms/pkg/storage/luks`, re-exported via `go-xkms/sdk/go`)

| Symbol | Kind | Notes |
|---|---|---|
| `xkms.LUKSStorageBackend` | type alias → `luksstorage.Backend` | `storage.Backend` gated by a LUKS volume's lock state |
| `xkms.LUKSVolumeOperator` | type alias → `luksstorage.VolumeOperator` | `Exists/IsLUKS/IsMounted/IsOpen/GetMountPoint/Create/Unlock/Lock` |
| `xkms.NewLUKSStorageBackend(vol)` | func | starts locked |
| `(*LUKSStorageBackend).Initialize(sizeBytes, passphrase)` | method | create + unlock |
| `(*LUKSStorageBackend).Unlock(passphrase)` | method | performs a real LUKS open + mount |
| `(*LUKSStorageBackend).Attach()` | method | attaches to an already-mounted volume; no passphrase |
| `(*LUKSStorageBackend).Lock()` | method | closes delegate, locks volume |
| `(*LUKSStorageBackend).IsUnlocked()` | method | in-process state only — see architecture.md "Two processes, one volume" |
| `(*LUKSStorageBackend).Get/Put/PutIfAbsent/PutIfAllAbsent/Delete/CompareAndDelete/List/Scan/Exists/Close` | methods | `storage.Backend`; each returns `ErrLUKSVolumeLocked` while locked |

### xkey

| Symbol | Kind | Notes |
|---|---|---|
| `pkg/luks.Volume` | type | satisfies `xkms.LUKSVolumeOperator` structurally; `NewVolume()`, `NewVolumeFromHome(h)`, `NewVolumeWithPaths(luksPath, mountPoint)` |
| `pkg/luks.IsLUKSVolume`, `IsMounted`, `IsLUKSOpen`, `ExpandPath`, `ChownToCallingUser`, `EnsureKeyringAvailable`; `MapperName` | funcs; const | detection, path, ownership and keyring helpers; the device-mapper name |
| `pkg/luks.Wipe`, `WipeOptions`, `WipePattern`, `WipeStandard` (`StandardCustom`, `StandardNIST`, `StandardDoD3Pass`, `StandardDoD7Pass`; methods `GetPatternSequence`, `String`; patterns `PatternZeros`, `PatternOnes`, `PatternRandom`) | func, types, consts, methods | the secure wipe |
| `pkg/luks.ErrVolumeNotFound`, `ErrVolumeLookupFailed`, `ErrVolumeAlreadyExists`, `ErrVolumeNotMounted`, `ErrVolumeAlreadyMounted`, `ErrPassphraseMismatch`, `ErrPermissionDenied`, `ErrKeyringUnavailable`; `KeyringError`, `MessageError`, `WrappedError` | sentinels; error types | errors of `pkg/luks` |
| `pkg/gui/services.StorageService` | type | GUI-facing; Wails-bound (see `api.md`) |
| `(*StorageService).RequireUnlocked() error` | method | the gate; see below |
| `cmd/xkey/cmd.checkLUKSVolume() error` | func (unexported) | the CLI's `PersistentPreRunE` gate |

## `RequireUnlocked` — invariants

```go
func (s *StorageService) RequireUnlocked() error
```

1. If `luks.NewVolume()` fails, returns `CheckHomeMissing(err)`: `nil` when
   there is no xKey home, so no volume, else an error.
2. Returns the error of `vol.Lookup()` when the volume cannot be looked up, and
   `nil` when its container file does not exist — **no LUKS configured,
   no-op**. This is the invariant that keeps a plain (no-LUKS) install
   byte-for-byte unchanged.
3. Asks `vol.IsMounted()` on every call, because another process can have
   locked the volume. If that returns an error, returns a `*WrappedError`
   (`"storage_service: could not determine volume mount state"`) wrapping
   it, rather than guessing either way.
4. If the volume is not mounted, drops this process's backend
   (`dropStaleBackend`) and returns `xkms.ErrLUKSVolumeLocked`.
5. Returns the error when the service's `LUKSStorageBackend` cannot be built.
6. Returns `nil` if the backend's `IsUnlocked()` is already `true`. Otherwise
   calls `Backend.Attach()` and returns its result (normally `nil`).

The same `*xkms.LUKSStorageBackend` instance is reused while the volume stays
mounted (`luksStorageBackend()`, guarded by `luksMu sync.Mutex`), so state set
by `CreateVolume`/`UnlockVolume`/`LockVolume`'s root-euid branches is what
step 6 sees. After step 4 the next use builds a new instance.

## Crash-safety invariants — `seal` migration and `import-data`

Both `xkey luks2 seal` (existing-data migration) and `xkey luks2
import-data` move a plaintext directory into an encrypted volume. Neither
may lose the only copy of that data if a step fails partway through.

### `createAndMigrate` and `migrateLockedData` (`cmd/xkey/cmd/seal.go`)

Without `--skip-migrate`, `runSeal` reads the passphrase and then calls
`createAndMigrate`. It does this before the volume exists:

- It takes the exclusive lock on the data directory (`vol.GetMountPoint()`) with
  `datadir.ExclusiveContextOnce` (`internal/datadir`). A password import in the
  running app takes the shared lock for each write, so `seal` waits for a write
  in progress, for at most 30 seconds (`sealWaitLimit`). The end of the limit,
  SIGINT and SIGTERM end the wait with an error of the operation `lock_source`.
- It creates a data directory that does not exist (mode 0700, owner root), so
  that it can lock it. When it cannot, it returns an error of the operation
  `create_source`. When it returns an error before the volume is created, it
  removes the directories it created, as long as they are empty.
- Under the lock, it looks for a container and for data. Only then does it
  create the volume.

After each of these errors there is no new volume and no data was moved. The
lock is held until the command ends, so also during the mount of `--unseal`.
Later writes of a password import are refused. The lock is advisory, so it holds
off only writers that take it too. Before the mount of `--unseal`, `runSeal`
checks with `datadir.CheckPath` that the locked directory is still the one at the
path. If it is not, the volume exists, but it is not mounted.

When the directory holds data, `createAndMigrate` calls `migrateLockedData`.
Order of operations, each gated on the previous one succeeding:

1. Stage the directory into a temp dir (`os.MkdirTemp("", "xkey-migrate-")`) via
   `copyDirContents`, without the container of the volume. The volume exists by
   now, but it is locked and holds no data, and the source is unchanged. A
   failure here discards the (unused) temp dir; the new volume stays.
2. `vol.Unlock(passphrase)` — mounts the encrypted filesystem over the same
   path the plaintext data lives at. This hides the plaintext files, it
   does not delete them: they reappear once the volume is locked again.
3. `vol.CopyDataToVolume(tmpDir)` — copies the staged data into the
   now-mounted volume.
4. `verifyDirCopy(tmpDir, dataDir)` — a shallow integrity check (every file
   and directory in the staged copy exists in the volume with a matching
   size) run while the volume is still mounted, so `dataDir` resolves to
   the volume's content.
5. `vol.Lock()` — unmounts, which uncovers the original plaintext
   directory again, untouched since step 2.
6. Only now: `luks.EmptyDirExcept` deletes the plaintext source. The directory
   itself stays, because the lock is on it, and so does a container in it.
   `datadir.CheckPath` then checks that the locked directory is still the one at
   the path. Last, `os.RemoveAll(tmpDir)` drops the now-redundant staging copy.

If any of steps 2–5 fails, the function returns before deleting the source
or the staging copy. If the removal of the source in step 6 fails, part of the
source can be gone, and the staging copy is kept. If only the `CheckPath` after
that removal fails, the files of the source are already gone, and the staging copy
is kept as well. The volume is locked then. Do not count on its copy yet: when
the container lies inside the source directory and that directory was removed or
replaced, the container can be gone or at another path. `seal` keeps the staging
directory for this case. Keep it until you have found the container, unlocked it
and verified the encrypted copy. Both
failures of step 6 are errors of the operation `remove_original`. In all these cases the staging directory is left on disk and its path is
written to `out` (`"Migration failed: staged copy preserved at %s"`, followed
by a warning that the directory holds an unencrypted copy of the secrets and
should be securely deleted once what is needed has been copied out). A failed
removal of the staging copy in step 6 is only a warning. On a copy or verify
failure a best-effort `vol.Lock()` is attempted and any failure of that is
also reported. The source directory is never removed before step 6, so a
failure at any earlier step leaves both the original plaintext *and* the
staging copy in place — the change deliberately favors two intact copies
over deleting either one early.

`migrateLockedData` takes a `migrateVolume` interface
(`GetMountPoint/Unlock/Lock/CopyDataToVolume`), not a concrete
`*luks.Volume`, purely so unit tests can fault-inject each step without a
real LUKS container or loop device (`cmd/xkey/cmd/seal_test.go`,
`fakeMigrateVolume`). `*luks.Volume` satisfies it structurally; production
code is unaffected.

`verifyDirCopy` failures are a typed `*DataVerificationError` (`Path`,
`Message`, wrapped `Err`), consistent with the "typed errors, not
`fmt.Errorf`" convention the rest of this package follows.

### `import-data` (`cmd/xkey/cmd/import_data.go`)

`runImportData` checks that the source directory holds data and that the
container exists, and reads the passphrase. It then takes the exclusive lock on
the source directory with `datadir.ExclusiveContext` and holds it until the command ends, so also during the
clean-up. When the lock cannot be taken, it returns an `ImportDataError` with
the operation `lock_source`. The directory that `--cleanup` leaves is a new one,
or the old one with only the container in it. Password imports of the running app
refuse both.

Between the lock and the unlock of the volume, `refuseLinkedDirs` checks the
source. When it finds a link to a directory below the source, the command ends
with an `ImportDataError` of the operation `copy_data` that names the link.
Nothing has been copied or removed then. The source itself can be a link.

It then unlocks the volume at a temporary mount point
(`makeTempMount("xkey-import-")`), copies the source directory into it
without the container of the volume,
and locks it again — all via `importDataToVolume`, which takes an
`importDataVolume` interface (`Unlock/Lock/CopyDataToVolume/IsMounted`) for
the same fault-injection reason as `migrateVolume` above.

The temporary mount point is removed by a deferred call to
`removeTempMount`, never by an unconditional `os.RemoveAll`:

```go
defer removeTempMount(cmd.OutOrStdout(), ops, tmpMount)
```

`removeTempMount` calls `vol.IsMounted()` first. If the volume is still
mounted there — because `Unlock` succeeded but `Lock` never ran or itself
failed — the directory is left in place and a warning is written to `out`
instead of being deleted; a still-mounted directory holds the copied data,
and removing it would delete that data. If `IsMounted()` itself returns an
error, the directory is likewise left in place with a warning. Only when
`IsMounted()` returns `false` without error does it call
`os.Remove(tmpMount)`, which removes only an empty directory. When that fails, it
writes a warning to `out`.

On a copy failure, `importDataToVolume` also attempts a best-effort
`vol.Lock()`; if that itself fails, it reports that `tmpMount` is still
mounted before returning, so the operator knows to inspect it rather than
assume the deferred cleanup handled it.

## Errors

The sentinels of the lock gate are values from `go-xkms/pkg/storage/luks`,
re-exported by `go-xkms/sdk/go` — never re-declared locally in xkey:

| Sentinel | Meaning |
|---|---|
| `xkms.ErrLUKSVolumeLocked` | operation refused; volume not mounted |
| `xkms.ErrLUKSVolumeAlreadyUnlocked` | `Unlock`/`Attach` called on an already-unlocked backend |
| `xkms.ErrLUKSVolumeNotInitialized` | container file does not exist |
| `xkms.ErrLUKSVolumeNotMounted` | `Attach` called with nothing mounted to attach to |
| `xkms.ErrLUKSInitializeRequiresPassphrase` | `Initialize` called with an empty passphrase |
| `xkms.ErrLUKSDelegateCreateFailed` | the mount point could not be opened as a file-storage root |
| `xkms.ErrLUKSVolumeLockFailed` | volume-level lock/unmount failed |

The CLI's `checkLUKSVolume` wraps `xkms.ErrLUKSVolumeLocked` together with
`pkg/luks.ErrPermissionDenied` via `&SentinelCauseError{Sentinel:
xkms.ErrLUKSVolumeLocked, Cause: luks.ErrPermissionDenied}` so both
`errors.Is(err, xkms.ErrLUKSVolumeLocked)` and `errors.Is(err,
luks.ErrPermissionDenied)` match.

## Configuration

No dedicated config schema. LUKS is selected as `StorageType == "luks"` in
the GUI's `GUIConfig` (set by the setup wizard) and detected on the CLI
purely from container-file presence (`vol.Exists()`) — there is no
"LUKS enabled" flag to fall out of sync with the container's actual
existence. Container and mount point paths come from `xhome.Home`
(`LUKSPath()`, `MountPoint()`), overridable via `$XKEY_HOME`.

## Tests

| Layer | File | What it proves |
|---|---|---|
| go-xkms `go-xkms/pkg/storage/luks` | `backend_test.go` | `Attach` succeeds against an already-mounted mock volume without calling `volume.Unlock`; fails with `ErrVolumeNotMounted`/`ErrVolumeNotInitialized`/`ErrVolumeAlreadyUnlocked` appropriately; full existing `Unlock`/`Lock`/`Initialize` suite unchanged |
| xkey `pkg/gui/services` | `storage_service_test.go` (`TestStorageService_RequireUnlocked_*`) | no-LUKS no-op; locked volume returns `ErrLUKSVolumeLocked`; idempotent across repeated calls |
| xkey `pkg/gui` | `init_data_dir_test.go` (`TestInitializeDataDir_LUKSLocked_*`, `TestInitializeDataDir_StorageServiceWired_NoLUKS_Unchanged`) | `initializeDataDir` fails closed with the sentinel and **asserts on the filesystem** that no `data/` subdirectory is created beneath an unmounted mount point; wiring `storageService` does not change the no-LUKS path |
| xkey `cmd/xkey/cmd` | `luks_cmds_test.go`, `luks_root_paths_test.go` (`TestCheckLUKSVolume_*`) | the CLI gate returns the same sentinel for a locked volume; no-op for no volume |
| xkey `cmd/xkey/cmd` | `seal_test.go`, `seal_cov_test.go` (`TestMigrateExistingData_*`, `TestVerifyDirCopy_*`) | unlock, copy, verify and lock failures during migration all preserve both the plaintext source and the staged copy (fault-injected via `fakeMigrateVolume`, no real LUKS device); a full success removes both |
| xkey `cmd/xkey/cmd` | `import_data_test.go` (`TestImportDataToVolume_*`, `TestRemoveTempMount_*`) | unlock, copy and lock failures during import are reported and, when the volume is still mounted, `removeTempMount` leaves the temp mount point (and its copied data) in place instead of deleting it |
| xkey `cmd/xkey/cmd` | `migrate_cov704g_test.go` (`TestMigrate_KeepsTheFilesOfAMountedVolume`, `TestC704gMigrate_FinalLockFailureOfTheNewVolumeIsAnError`) | `migrate` leaves the files of a volume that is still mounted in place, and fails when the new container does not lock |

A real cryptsetup/loop-device exercise (actually mounting, unlocking from a
second process, confirming ciphertext on the backing file) needs root and
belongs in the devcontainer integration target — see `test/integration/luks`
and `make integration-test-luks`, not this unit suite.

## Non-goals

- No change to the Barrier, which remains the only layer that encrypts
  individual values; LUKS is full-volume, not per-value.
- No per-store prefix-backend rewrite — see architecture.md's "Rejected
  alternative".
- No REST/gRPC surface — see `api.md`.
