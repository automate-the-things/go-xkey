# Secret Service — Engineering Contract

> **Status: NORMATIVE** · Feature: `secret-service` · Module: `go-xkey` · Last verified: 2026-12-30
> Conflicts with this document are defects. Fix them here first.

## Exported surface

Package `github.com/automate-the-things/go-xkey/pkg/secretservice`.

```go
func NewDaemon(store xkms.StaticPasswordStore, barrier *xkms.Barrier,
    config *ServiceConfig, logger *slog.Logger) (*Daemon, error)

func (d *Daemon) SetUnlockFunc(fn UnlockFunc)
func (d *Daemon) SetAuditLogger(l audit.Logger)
func (d *Daemon) Start() error
func (d *Daemon) Stop() error
func (d *Daemon) IsRunning() bool

type UnlockFunc func(ctx context.Context) (xkms.SealCredentials, error)
```

`store` and `barrier` must be non-nil (`ErrNilPasswordStore` /
`ErrNilBarrier`); `barrier` is this process's lock (see architecture.md), so
a daemon without one could not honor `Lock`/`Unlock`/the `Locked` property
at all. `config` defaults to `DefaultConfig()`, which sets `Bus: "session"`.
There is no `AutoUnlock` option — see architecture.md's "Rejected
alternative: auto-unlock".

`Stop` refuses new changes of the store and waits for the ones in progress, for
10 seconds at most. If one is still not over then, `Stop` logs an error,
withdraws every object from the bus and returns `ErrChangeInProgress`. The
daemon then answers no new call, but it keeps the bus name and the connection until
that change is over, so no other daemon can serve the store while the change
still writes to it. If the process ends before, the change ends with it and the
bus frees the name. `Start` returns the same error, before it connects to the
bus, until that change is over, and works afterwards. A `Start` that fails after
it connected waits, and keeps the name, in the same way.

`Stop` does not depend on an answer of the bus. It waits 5 seconds at most for
the reply to `ReleaseName` and then closes the connection, which frees the name
as well. If even that blocks, `Stop` returns 10 seconds after the last change.
The next `Start` first waits for a close that is not finished, for 10 seconds at
most, before it connects to the bus. When that wait runs out, `Start` does not
fail for it: it logs a warning and connects. If the old connection still holds
the bus name then, `Start` returns `ErrServiceAlreadyRunning`.

`UnlockFunc` is supplied by the caller wiring the daemon (the CLI verb, or a
future GUI toggle) so this package stays free of terminal/GUI dependencies.
A nil `UnlockFunc` means every `Prompt` created while sealed resolves
dismissed — the daemon still runs and still reports every collection
`Locked`, it just cannot unlock interactively.

## Object model and D-Bus paths

| Interface | Object path shape | Backed by |
|---|---|---|
| `org.freedesktop.Secret.Service` | `/org/freedesktop/secrets` | `Daemon` itself |
| `org.freedesktop.Secret.Collection` | `/org/freedesktop/secrets/collection/<name>` or `/org/freedesktop/secrets/collection/_/_<encoded>` | one per `pkg/staticpw` folder, see "Collection paths" below |
| `org.freedesktop.Secret.Collection` (alias) | `/org/freedesktop/secrets/aliases/<alias>` | the collection the alias points at, with the item paths of its own path; only for an alias of ASCII letters, digits and `_`, but `ReadAlias` answers any other alias too |
| `org.freedesktop.Secret.Item` | `<collection path>/<hex password ID>` | one `StaticPassword` |
| `org.freedesktop.Secret.Session` | `/org/freedesktop/secrets/session/<n>` | `SessionInfo` |
| `org.freedesktop.Secret.Prompt` | `/org/freedesktop/secrets/prompt/<n>` | `PromptInfo` |

Collection and item objects are exported lazily: `Start` always exports the
default collection, and everything else (existing folders/items on an
already-unsealed barrier, or newly created ones) via `exportCollection` /
`exportItem`, which are idempotent (safe to call more than once for the same
path — godbus replaces the handler rather than erroring). An existing folder
or item that cannot be exported is logged and skipped; the others are still
exported.

### Collection paths

`PathMapper.CollectionPathFromFolder` (`mapping.go`) gives each folder one
path. The first rule that fits applies:

| Folder | Path below `/org/freedesktop/secrets/collection/` |
|---|---|
| the default folder (`DefaultCollectionFolder`; the root folder unless configured) | `default` |
| a folder that a `CollectionFolderMap` name stands for (`ssh` and `wifi` unless configured) | that name |
| a name of only ASCII letters, digits and `_` that is not `default`, `login` or a `CollectionFolderMap` name | the folder name |
| every other folder | `_/_<encoded>` |

`<encoded>` keeps ASCII letters and digits and writes every other byte, `_`
included, as `_` and two lower-case hex digits. So `Work Passwords` is
`_/_Work_20Passwords`, `Work/Mail` is `_/_Work_2fMail`, and the root folder,
when another folder is the default, is `_/_`. Two folders never share a path,
and the extra `_` element keeps an encoded path apart from a plain name.

An earlier version used other paths, and a change of the configuration
changes them too. A path from before the upgrade can therefore name another
folder now. A client must not keep a path across an upgrade; it reads
`Collections` or `ReadAlias` again.

### Aliases and deletion

An alias object must never reach a collection other than the one its client
was told, because a `Delete` through it would remove the wrong passwords.
`aliasMu` covers every step below.

- **A new target is stored first and served second.** While the store writes,
  and after a failed write, the alias reaches its old target.
- **`SetAlias` accepts only a path that is served**: the path of a folder in
  `Collections`, or the path of an existing alias. It does not read an alias
  path as a folder name.
- **`Collection.Delete` removes the items last.** The order of its steps is:
  1. the audit record of the start (`"phase": "started"`, never a success);
  2. the aliases;
  3. the stored folder;
  4. the audit record of the outcome (`"phase": "finished"`);
  5. the items and their objects;
  6. the collection object, and the signal.

  If step 1 fails, nothing is changed. If step 2 or 3 fails, the aliases are
  written back, the outcome is recorded with the error, and the call fails:
  every path still serves the same folder with its items. Only if the bus also
  refuses to export the `default` alias again does that alias path have no
  object. A second `Delete` on the collection's own path completes the work. A
  client that called through an alias path and does not know the collection's
  own path must first check with `ReadAlias` which collection the alias names
  (api.md, `Delete`). Only when the store also refuses to take the aliases back
  are they gone after a restart, with one exception: without a stored `default`
  alias, `aliases/default` then serves the default collection. Nothing after
  step 3 fails the call. An item that cannot be deleted is logged and kept.
- **The two audit records of one `Delete` carry the same `delete_id`**, a random
  value made for that call, and the same `folder` and `item_count`. A reader
  matches them by `delete_id`: the folder name can come back in a later delete.
  A call that is refused before step 1 has one record, without `phase` and
  `delete_id`. The records mean:

  | Record | Meaning |
  |---|---|
  | `started`: `Success` false, `Error` empty | the delete began; this is not a failed delete |
  | `finished`: `Success` true | the folder is removed, except the root folder and the default folder, which stay and only lose their items; items can still be left, because step 5 comes later |
  | `finished`: `Success` false, `Error` set | the folder was not removed |
  | `started` without a `finished` of the same `delete_id` | the outcome is unknown |

  An outcome is unknown while the call is still in progress, and when the
  `finished` record could not be written. If that record was one of success, the
  daemon log has an error with the folder and the reason. If it was one of a
  removal that failed, only the client gets the error of the write.
- **The records last as long as the audit log the daemon was given.**
  `xkey secret-service` keeps its audit log in memory, so both records are gone
  when that process ends, and none is left to tell of a delete it was in. That
  log is a ring of 10000 records of all operations: when it is full, each new
  record drops the oldest one. So a `started` record can be gone while its
  `finished` record is still there, and later both are.
- **The root folder and the default folder are permanent.** `Delete` removes
  their items; the objects and the aliases stay.

**While sealed, nothing beyond the default collection can be exported**:
`pkg/staticpw`'s `List`/`ListFolders` themselves fail against a sealed
barrier (the whole KV store is opaque encrypted blobs to it), so there is no
folder name to build a path from. `Collections()` (the Service property) and
every `Collection`/`Item` property getter special-case the sealed state
instead of calling the store at all — see "Fail-closed reads" below.

## Locking — the security-critical contract

`Lock` and `Unlock` must act on the barrier: if they did nothing, any
session-bus client could read every secret. They work as follows:

- **`Lock(objects)`** calls `barrier.Seal()` (idempotent; an error from it
  fails the call) and reports every named object as now locked. It always locks the whole
  barrier regardless of which objects were named — see architecture.md.
- **`Unlock(objects)`**: if the barrier is already unsealed, returns the
  objects immediately (no prompt). If sealed, creates a `Prompt` and returns
  its path; the objects are returned only via that prompt's `Completed`
  signal, never synchronously — a caller polling the direct return value
  alone can never observe "unlocked" for a sealed barrier.
- **Every method that would touch a secret checks `barrier.IsSealed()`
  first** and fails with `org.freedesktop.Secret.Error.IsLocked`
  (`dbusIsLockedError`) before touching the store: `GetSecrets`,
  `SearchItems` (both Service- and Collection-scoped), `CreateCollection`,
  `SetAlias`, `Collection.Delete`/`CreateItem`, `Item.Delete`/`SetSecret`,
  and the `Item` property `Set`.
  None of them return a secret, or even attempt to read one, while sealed.

### Prompt resolution and the audit-failure invariant

`Prompt.Prompt(windowID)` calls the daemon's `UnlockFunc`, then
`barrier.Unseal`, then **audits the outcome before declaring success**. A
successful `Unseal` whose audit write then fails is unwound: the barrier is
**re-sealed** and the prompt completes `dismissed`. This is the one place in
the package that goes beyond the "leave prior side effects in place on audit
failure" convention used elsewhere (e.g. `Lock`, where sealing is already
the fail-safe direction) — an unlock that could not be proven to have
happened must not be reported as one. See
`resolveUnlockPrompt`'s doc comment in `prompt.go`.

Every audit write failure for a `SeveritySecurity` operation (create,
delete, unlock, lock, secret read — see `pkg/audit/severity.go`) fails
the D-Bus call: `logSecretServiceEvent`'s return value
is propagated as the call's own error. A real `audit.Logger`
implementation applies the informational/security distinction internally
(`audit.handleWriteFailure`); this package trusts whatever it returns.

**The exception is the record that a `Collection.Delete` succeeded.** When it
cannot be written, the failed write goes to the daemon's log, the delete is
completed and the call succeeds. A client may repeat a call that failed, on the
same path. After the removal the alias `default` can name another collection,
and the repeated call would delete the items of that one. The audit log holds
the start record by then. The start record, and the record of a removal that
failed, follow the rule.

## FIPS 140

`OpenSession` refuses the `dh-ietf1024-sha256-aes128-cbc-pkcs7` algorithm
whenever `crypto/fips140.Enabled()` is true (`GODEBUG=fips140=only`/`=on`, or
a `GOFIPS140` build), and offers only `plain` in that mode
(`ErrAlgorithmNotFIPSApproved`). This is go-xkms's usual rule — FIPS
enforcement is the Go stdlib's job, never a locally maintained
approved-algorithm list (`pkg/secretservice/fips.go` mirrors the
pattern already used in `pkg/oath/fips.go`).

**Why dh-ietf1024 specifically**: the underlying primitives (AES-128-CBC,
SHA-256) are themselves FIPS-approved, but the session key derivation in
`crypto.go` — a raw SHA-256 hash of the DH shared secret, truncated to 16
bytes — is not an approved key-derivation construction (SP 800-56A /
SP 800-135 define the approved ones). Refusing the whole algorithm is
simpler and more conservative than trying to swap in an approved KDF for a
session-transport encryption layer that exists only to protect a secret in
transit across the **local, kernel-mediated D-Bus session bus** — `plain`
carries no meaningfully different exposure on that channel, which is why it
stays available in FIPS mode rather than being refused as well.

## Attributes and search

`ItemAttributesFromPassword` (`mapping.go`) builds the attribute dictionary
a client sees: legacy derived attributes (`service`, `username`, `url`,
`xdg:schema`) from the entry's existing fields, then `StaticPassword.Attributes`
overlaid on top (explicit attributes win on key collision). `SearchItems`
(both the Service-wide and the per-`Collection` form) does an **exact**
dictionary match — no synonym normalization — against that merged set: a
client that wrote `protocol`/`host`/`username` via `CreateItem` (as
`git-credential-libsecret` does) reads those same keys back unchanged.

## Capability interfaces

`aliasStore` (`service.go`) is a local, unexported interface —
`SetAlias(name, folder string) error` / `GetAlias(name string) (string,
bool, error)` — that the daemon probes for via a type assertion on the
`xkms.StaticPasswordStore` it was constructed with. The daemon stores all
aliases as one record, and still reads the one-record-per-alias form of an
earlier version.
Implemented by `staticpw.DAOStore` (the canonical store, which xkey always
opens over its barrier backend); a `Store` implementation that lacks it
(in-memory test doubles, or the scoped store) simply cannot
persist an alias — `SetAlias` still succeeds (it is not an error to lack
optional persistence) and the alias holds until the daemon stops. For a name
with no alias, `ReadAlias` answers the folder that `default`, `login` or a
`CollectionFolderMap` name stands for, if it exists, else `/`.

## Errors

All sentinel errors are typed values in `errors.go` — no inline
`errors.New`/`fmt.Errorf` at call sites. Two are mapped onto the Secret
Service API's own D-Bus error names rather than the generic
`org.freedesktop.DBus.Error.Failed`, because libsecret inspects these
specific names to decide whether to retry after a prompt:

| Sentinel(s) | D-Bus error name |
|---|---|
| `ErrCollectionLocked` | `org.freedesktop.Secret.Error.IsLocked` |
| `ErrCollectionNotFound` (`SetAlias` with a path that is not served), `ErrItemNotFound`, `ErrSessionNotFound`, `ErrPromptNotFound`, and a failed store lookup of an item's entry (`Item` property `Get`/`GetAll`/`Set`, `SetSecret`) | `org.freedesktop.Secret.Error.NoSuchObject` |

## Known limitations

- **Collection rename is unimplemented.** `Collection.Set("Label", …)`
  always returns `ErrPropertyReadOnly`: renaming a collection means renaming
  its underlying folder, which regenerates the ID (and D-Bus path) of every
  item inside it. Neither of this feature's verification targets
  (`secret-tool`, `git-credential-libsecret`) ever calls it. `Item.Set("Label", …)`
  and `Item.Set("Attributes", …)` ARE implemented (they change only
  `Title`/`Attributes`, never `Name`/`FolderPath`, so the item's path is
  stable).
- **Collection `Created`/`Modified` are derived, not stored**: the min/max
  of its items' own `CreatedAt`/`UpdatedAt` (0 for an empty folder).
  `pkg/staticpw`'s folder marker carries no timestamp of its own.
- **No per-collection lock** — see architecture.md.
- **An alias stored by an earlier version may have no object at first.** The
  store cannot list the one-record-per-alias form, so the daemon looks up only
  `default`, `login`, the `CollectionFolderMap` names and the names of the
  folders. Any other alias of that form has no
  `/org/freedesktop/secrets/aliases/<alias>` object until a client reads it
  with `ReadAlias` or sets it again.

## Tests

- `pkg/secretservice/*_test.go` — unit tests, including a loopback
  in-process D-Bus bus (`newLoopbackBus`/`newBusDaemon` in
  `service_dbus_test.go`) that exercises real object export and signal
  emission without a session bus, a real barrier
  (`newTestBarrier`) for every locked/unlocked-path test, and a
  `failingAuditLogger` double (`audit_failure_test.go`) that exercises the
  audit-failure-fails-the-call and re-seal-on-unauditable-unlock paths.
- `cmd/xkey/cmd/secret_service_test.go` and
  `cmd/xkey/cmd/secret_service_password_test.go` — password resolution
  precedence and command registration.
- `test/integration/secretservice_test.go` — `secret-tool`
  store/lookup/clear and `git-credential-libsecret` store/get/erase against
  a live daemon under `dbus-run-session`. The file is in the
  `./test/integration/` package that `make integration-test-cli` runs, but
  no Makefile target wraps it in `dbus-run-session`, so it fails there
  (`requireDBusSession`) unless the caller provides a session bus. The
  devcontainer image installs `libsecret-tools` and builds git's libsecret
  credential helper (see `build/docker/devcontainer/Dockerfile`); without
  either tool the test fails (`requireTool`) rather than skip.

Run the unit suite with `make test GO_TEST_PKGS=./pkg/secretservice/...`
(the target composes `TEST_TAGS`); no special hardware or bus is required.
