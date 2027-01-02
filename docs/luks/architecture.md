# LUKS2 Encrypted Storage — Architecture

> **Status: NORMATIVE** · Feature: `luks` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

> `luks.Volume`'s `Create`, `Unlock` and `Lock` delegate to the `Executor` of
> `go-xkms/sdk/go/luks` (`sdkluks.NewLibExecutor()`), documented in
> [`go-xkms/docs/luks/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/luks/).
> Mounting happens inside `Unlock` and `Lock`. Local to `pkg/luks` are the
> privilege-drop chown (`resolveCallingUser`, `chownTreeToCallingUser`) and
> the secure wipe (`Wipe`); see [`engineering.md`](engineering.md).

## Scope

LUKS2 is xKey's optional **base storage layer**: a dm-crypt encrypted
container file that the whole xKey home directory (`~/.xkey/` by default,
or `$XKEY_HOME`) is mounted onto when selected. It sits *underneath* the
Barrier (`docs/seal/`), which is independent of LUKS and active only once
`xkey barrier init` has run; before that the stores are plain `0600` files
(see [virtual-authenticator/user.md](../virtual-authenticator/user.md#at-rest-encryption-of-the-passkey-store)).
With an initialized Barrier:

```
Without LUKS:  App --> Barrier (AES-256-GCM) --> filestorage --> ~/.xkey/data/
With LUKS:     App --> Barrier (AES-256-GCM) --> filestorage --> ~/.xkey/ (LUKS mount) --> data/
```

This document covers the LUKS2 container lifecycle (`pkg/luks`, driven
by `xkey luks2 *` and `pkg/gui/services.StorageService`) and the **lock gate** that makes it safe for either front end to
call into a home directory that might not actually be mounted yet:
`go-xkms/pkg/storage/luks.Backend`, re-exported through `go-xkms/sdk/go` as
`xkms.LUKSStorageBackend`, and `StorageService.RequireUnlocked`.

Out of scope: the Barrier itself and PCR-policy auto-unseal
(`docs/seal/`); the setup wizard's own step ordering, which decides
*whether* LUKS is offered and when its container is created
(`docs/setup-wizard/`).

## Why a lock gate

The LUKS mount point is the xKey home directory itself — not a dedicated
subdirectory. `xhome.Home.DataDir()` (`<home>/data`) and every other
well-known path xKey opens (`config.yaml`, `trust/`, `ca/`, `devices/`) sit
*beneath* that same mount point. Once the volume is mounted, every one of
those paths is transparently protected by dm-crypt at the kernel level —
whatever wrote to them (`os.WriteFile`, `go-xkms/pkg/storage/file`, a go-qrdb
storage engine) needs no LUKS-specific code, because it is simply writing
into a live encrypted block device through a normal mount.

The risk is entirely in the gap *before* that mount exists: if any code
path opens `<home>/data/...` while the container is configured but still
locked, the OS silently creates and writes to a plain directory on the
underlying (unencrypted) filesystem, and every store built on top of it —
credentials, passwords, trust anchors, OIDC tokens — persists in plaintext.
Without the gate nothing would enforce "the volume must be mounted before any
store opens" for both front ends: the CLI's `PersistentPreRunE` gate
(`checkLUKSVolume`, `cmd/xkey/cmd/root.go`) covers every ordinary command
invocation, but nothing symmetrical would exist for the GUI's
`App.initializeDataDir`. The one piece of code built to answer "is it safe to
write yet" as a reusable, typed decision is `go-xkms/pkg/storage/luks.Backend`
in the root go-xkms module; the GUI's `StorageService` holds one.

## The gate: `go-xkms/pkg/storage/luks.Backend`

`Backend` (re-exported as `xkms.LUKSStorageBackend`) is a `storage.Backend`
that wraps a `VolumeOperator` (`Exists`/`IsLUKS`/`IsMounted`/`IsOpen`/
`GetMountPoint`/`Create`/`Unlock`/`Lock`;
xKey's own `luks.Volume` satisfies it structurally — no import from
go-xkms back into xkey). It holds an atomic locked/unlocked state:

- **Locked** (the zero value): every `Get`/`Put`/`PutIfAbsent`/
  `PutIfAllAbsent`/`Delete`/`CompareAndDelete`/`List`/`Scan`/`Exists` call
  returns `ErrVolumeLocked` (`xkms.ErrLUKSVolumeLocked`).
- **`Initialize(sizeBytes, passphrase)`**: creates the container, then
  unlocks it.
- **`Unlock(passphrase)`**: opens and mounts the container, then builds a
  `go-xkms/pkg/storage/file` delegate rooted at the mount point. All storage calls
  delegate to it from this point on.
- **`Attach()`**: a second, additive entry point (no passphrase) that builds
  the same delegate against a volume that is *already* mounted, without
  performing a LUKS open of its own. See "Two processes, one volume" below.
- **`Lock()`**: closes the delegate and locks the volume.

Using it is exactly "use the mechanism
that already encodes fail-closed semantics" rather than re-deriving an
`IsMounted()` check at each of the dozen places a store gets opened.

## Two processes, one volume

xKey's CLI and GUI are independent OS processes that can legitimately share
one on-disk container: an elevated `xkey luks2 unseal` child process the GUI
itself spawned when not running as root, or a separate CLI session run
alongside a long-lived GUI session. A `Backend.Unlock` call on a closed volume
performs a real `cryptsetup`-level open. When the mount point is already
mounted, `luks.Volume.Unlock` returns an error before any open — so a second
process cannot simply retry `Unlock` to "catch up" to state another process
already established.

`Backend.Attach` exists for exactly that: it recognizes an existing mount
(`VolumeOperator.IsMounted() == true`) and builds the delegate without
touching the volume itself. It intentionally never accepts a passphrase —
attaching is authorization-free by design, because the authorization
already happened in whichever process actually unlocked the container.
`StorageService.RequireUnlocked` (`pkg/gui/services/storage_service.go`)
uses this to reconcile GUI-process state against reality on every call: if
its own `LUKSStorageBackend` hasn't been unlocked in-process but the volume
*is* mounted, it calls `Attach` rather than reporting a false locked state.
If the mount state cannot be determined at all, it returns an error instead
of guessing.

## Where the gate is wired

- **GUI** (`pkg/gui/app.go`, `App.initializeDataDir`): right after the
  already-initialized guard (`ErrDataDirAlreadyInit`), and whenever a
  `storageService` is wired, it calls `a.storageService.RequireUnlocked()`
  through `App.resolveDataDir`. A
  non-nil error — `xkms.ErrLUKSVolumeLocked` for a locked volume, another error
  when the home or the state of the volume cannot be found out — aborts before
  any store is opened. `dataDirInit` stays `false`, so nothing downstream (the
  Barrier, FIDO2/OATH/PIV/SSH stores, the embedded key store, the extension
  pairing verifier) constructs anything. This is a defense-in-depth
  backstop: `App.startupOnVolume` already keeps `initializeDataDir`
  from being called at all while locked, by checking
  `StorageService.GetStatus()` (`IsLUKS && !IsMounted`) and emitting
  `events.EventStorageLUKSLocked` for the frontend's unlock dialog instead.
  A successful unlock there runs the rest of the startup.
  The gate inside `initializeDataDir` itself covers every caller of that
  function, present and future — the setup wizard's completion callback,
  `PostUnlockInitialize`, `PostBarrierUnseal` — without each one needing its
  own copy of the check.
- **CLI** (`cmd/xkey/cmd/root.go`, `checkLUKSVolume` in `RootCmd`'s
  `PersistentPreRunE`): gates every non-exempt command before `RunE`
  runs. The "not root, can't prompt" branch reports
  `xkms.ErrLUKSVolumeLocked` as the matchable sentinel, with
  `luks.ErrPermissionDenied` as the wrapped cause (`SentinelCauseError`).
  A caller anywhere in the stack can recognize a locked volume identically regardless of which front end hit
  it: `errors.Is(err, xkms.ErrLUKSVolumeLocked)`.
- **`StorageService.CreateVolume` / `UnlockVolume` / `LockVolume`** (the
  root-euid branches only — the elevated/pkexec branches shell out to
  `xkey luks2 *` as a separate process) call `Backend.Initialize` /
  `Unlock` / `Lock` on the service's own `LUKSStorageBackend`, not
  `luks.Volume` methods directly, so the same instance
  `RequireUnlocked` consults is the one that actually performed the
  operation.

## Rejected alternative: per-store prefix backend

Making `Backend` the storage backend for every xKey store — replacing each store's dedicated subdirectory-rooted
engine (`a.openStore(filepath.Join(dir, "fido2"))`, etc.) with a namespaced
view (`xkms.NewStoragePrefixBackend(luksBackend, "fido2/xkey/")`) over one
shared `Backend`, the way the Barrier is shared across stores, is rejected.

Rejected because the LUKS mount point is the xKey home directory itself: once
mounted, every subdirectory-rooted engine already sits on the encrypted
block device with zero extra plumbing. Routing everything through one KV
namespace would require rewriting ~10 already-correct call sites in
`App.initializeDataDir` and the SSH/PIV/FIDO2 stores' existing
prefix-vs-subdirectory conventions, for no additional protection —
the gap is not "the physical bytes travel through the wrong object", it is
"nothing stops the write from happening before the mount exists." A single
gate at the top of `initializeDataDir` (and the CLI's `PersistentPreRunE`)
closes that gap with one check per front end instead of a per-store rewrite, and is easier to prove complete:
every call site reachable from `initializeDataDir` is covered by
construction, not by an audit of each one.

## Migration and wipe are LUKS-exempt

`StorageService.MigrateToEncrypted` / `WipeVolume`, and the CLI's `luks2
migrate` / `luks2 wipe` / `luks2 seal` / `luks2 unseal` / `luks2 lock` /
`luks2 import-data` commands, manage the container's existence and mount state themselves —
they are exactly the code that must be able to run *before* a mount exists.
They are excluded from `checkLUKSVolume`'s gate via `luksExemptGroups`
(`cmd/xkey/cmd/root.go`, which also exempts the `barrier`, `pin`, `usb` and
`provision` groups; `isLUKSExempt` additionally exempts `extension host`); see
`cli.md` for their full reference.
