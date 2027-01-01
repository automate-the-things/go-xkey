# Secret Service — API

> **Status: NORMATIVE** · Feature: `secret-service` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Transport: D-Bus only

This feature's API **is** the D-Bus surface — there is no REST, gRPC, QUIC,
MCP, or embedded-SDK equivalent, by design: the whole point is to speak the
protocol existing Secret Service clients (`secret-tool`,
`git-credential-libsecret`, browsers) already use. Well-known bus name:
`org.freedesktop.secrets`. Full protocol:
[Secret Service API specification](https://specifications.freedesktop.org/secret-service/).

## `org.freedesktop.Secret.Service` — object `/org/freedesktop/secrets`

| Method | Signature | Notes |
|---|---|---|
| `OpenSession` | `(s algorithm, v input) -> (v output, o result)` | `algorithm` is `plain` or `dh-ietf1024-sha256-aes128-cbc-pkcs7`; the latter is refused under FIPS enforcement (engineering.md) |
| `CreateCollection` | `(a{sv} properties, s alias) -> (o collection, o prompt)` | Persists a `pkg/staticpw` folder named from `alias` (via the alias map) or else `properties["org.freedesktop.Secret.Collection.Label"]`; neither given returns the default collection; a given `alias` is also set as `SetAlias` does, and if that fails the call returns the error, although the folder exists by then; `prompt` is always `/`; refuses `IsLocked` while sealed |
| `SearchItems` | `(a{ss} attributes) -> (ao unlocked, ao locked)` | Searches every collection; `locked` is always empty — a sealed barrier fails the whole call with `IsLocked` instead of a partial answer (architecture.md) |
| `Unlock` | `(ao objects) -> (ao unlocked, o prompt)` | Immediate when already unsealed; otherwise returns a `Prompt` (engineering.md) |
| `Lock` | `(ao objects) -> (ao locked, o prompt)` | Always seals the whole barrier; `prompt` is always `/` |
| `GetSecrets` | `(ao items, o session) -> (a{o(oayays)} secrets)` | Refuses `IsLocked` while sealed |
| `ReadAlias` | `(s name) -> (o collection)` | The collection a client gave the alias to, else the one `default`, `login` or a `CollectionFolderMap` name stands for if its folder exists, else `/`. A folder counts only when its collection object is exported. A folder of that name is not an alias. If a stored alias cannot be served again, the call returns that error. While sealed: see "Aliases" below |
| `SetAlias` | `(s name, o collection)` | `collection` is a path from `Collections`, the path of an alias that exists (`/org/freedesktop/secrets/aliases/<name>`), or `/` to remove the alias (a removed `default` names the default collection again); any other path fails with `NoSuchObject`, also that of a folder whose collection object is not exported. The alias object reaches the new collection only once the change is stored; until then, and if storing it fails, calls reach the old one. Kept after a restart when the store supports it (engineering.md "Capability interfaces"), otherwise until the daemon stops; refuses `IsLocked` while sealed |

Property: `Collections` (`ao`, read-only) — the default collection first,
then the root folder and every other folder, each once; only the default
collection while sealed. Introspection declares it as a property, but the
service object exports no `org.freedesktop.DBus.Properties`: the value is
served by the `Collections` method exported on
`org.freedesktop.Secret.Service`.

Signals: `CollectionCreated(o)`, `CollectionDeleted(o)`, `CollectionChanged(o)`.

### Aliases

A sealed daemon cannot read the stored aliases or the list of folders. It
answers `ReadAlias` for every name with the path the folder of that name
would have (`default`, `login` and `CollectionFolderMap` names: the folder
they stand for), and does not check that the folder exists. It does not
answer `/`, because `/` tells a client that the alias does not exist, and a
client may then create a collection or give up instead of asking for an
unlock. After the unlock, call `ReadAlias` again: a stored alias can name
another collection, and an unknown name is `/`.

## `org.freedesktop.Secret.Collection` — one object per folder

Every folder has an object, whatever its name. The default collection is
`collection/default`. A folder whose name has only `A`-`Z`, `a`-`z`, `0`-`9`
and `_` is normally `collection/<name>`; any other folder is
`collection/_/_<encoded name>`, for example `collection/_/_Work_20Passwords`
for `Work Passwords`. The rules are in engineering.md, "Collection paths".

Clients must not build these paths or keep them across an upgrade: a path
from before the upgrade can name another folder now. Read `Collections` or
`ReadAlias` again.

A collection is also served on the path of each of its aliases, if the alias
has only `A`-`Z`, `a`-`z`, `0`-`9` and `_`.
`/org/freedesktop/secrets/aliases/default` is the default collection unless a
client points that alias at another one. If that other collection cannot be
served and the path has lost its object, it stays without one, also when the
default collection is created again, until the other collection is served or the
alias is removed.

If the store cannot be read at the start or after an unlock, an alias has no
object until the daemon can read its target and the list of folders. This is
also true for `/org/freedesktop/secrets/aliases/default`, which then loses the
object it had while the store was sealed. There are two exceptions:

- An alias whose target was read before a lock keeps its object after the next
  unlock.
- If the store is unsealed at the start and only the list of folders cannot be
  read, `/org/freedesktop/secrets/aliases/default` serves the default
  collection when that is its stored target or when no target is stored.

The daemon tries again in the background, first after 1 second and then
with pauses of up to 30 seconds, until it is stopped or the store is sealed.

| Method | Signature | Notes |
|---|---|---|
| `Delete` | `() -> (o prompt)` | Deletes the aliases of the collection, the folder marker, and then every item directly in the folder; `prompt` is always `/` (immediate). If the call fails, the collection and its aliases still answer, with one exception: if the bus also refuses to export the `default` alias again, `/org/freedesktop/secrets/aliases/default` has no object. The client can call `Delete` again, on the collection's own path (the one `Collections` and `ReadAlias` give) and not through an alias: the alias can name another collection by then, and `Delete` would delete that one. A client that does not know the path of the collection it meant calls `ReadAlias` while the store is unlocked, confirms that the answer is that collection, and calls `Delete` on the path it got. After a restart, the stored aliases decide (engineering.md "Capability interfaces"): an alias that is not stored, or that the store refused to take back after the failed call, is gone, with one exception: without a stored `default` alias, `/org/freedesktop/secrets/aliases/default` serves the default collection. The root folder and the default collection only lose their items: they stay served, keep their aliases, and send `CollectionChanged`, not `CollectionDeleted`. An item that cannot be deleted (read-only) is logged and kept. Refuses `IsLocked` while sealed |
| `SearchItems` | `(a{ss} attributes) -> (ao results)` | Scoped to this folder only |
| `CreateItem` | `(a{sv} properties, (oayays) secret, b replace) -> (o item, o prompt)` | `properties["org.freedesktop.Secret.Item.Label"]` (required) and `["...Attributes"]` (optional `a{ss}`); an item matches when its stored attributes equal the given ones (without attributes, the label must be the same too), and with `replace` true also when the attributes it reports do; with `replace` true a matching item is updated (secret, label, and attributes unless it already reports the given ones) and keeps its path; with `replace` false a matching item of the same label makes the call fail (`ErrNameConflict`); in every other case a new item is added, and when the folder already has an entry of that name the new entry's name gets a number (`<label> (2)`) while its label stays as given; refuses an empty secret (`ErrSecretValueEmpty`) or while sealed; if the collection is deleted, or the alias of the call moves, before the item is stored, the call fails with `NoSuchObject` and stores nothing |

Properties: `Items` (`ao`, read-only), `Label` (`s`, **read-only** — see
engineering.md "Known limitations"), `Locked` (`b`, read-only, live
`barrier.IsSealed()`), `Created`/`Modified` (`t`, read-only, derived).

## `org.freedesktop.Secret.Item` — one object per password entry

| Method | Signature | Notes |
|---|---|---|
| `Delete` | `() -> (o prompt)` | `prompt` always `/`; refuses on a read-only entry (TPM-policy-generated) or while sealed |
| `GetSecret` | `(o session) -> ((oayays) secret)` | Delegates to `Service.GetSecrets` for one item |
| `SetSecret` | `((oayays) secret)` | Refuses an empty value (`ErrSecretValueEmpty`) or while sealed |

Properties: `Locked` (`b`, read-only), `Attributes` (`a{ss}`, writable),
`Label` (`s`, writable — changes `Title` only, never `Name`/`FolderPath`,
so the item's D-Bus path never changes), `Created`/`Modified` (`t`,
read-only). There is no `Type` property; the schema is reported as the
`xdg:schema` attribute (`org.freedesktop.Secret.Generic` unless the client
stored its own).

## `org.freedesktop.Secret.Session`

| Method | Signature | Notes |
|---|---|---|
| `Close` | `()` | Ends the session; further `GetSecret(s)`/`SetSecret` calls against it fail `NoSuchObject` |

## `org.freedesktop.Secret.Prompt`

| Method | Signature | Notes |
|---|---|---|
| `Prompt` | `(s window_id)` | Resolves the pending operation (always an `Unlock`); `window_id` is accepted but unused (no GUI dialog is wired) |
| `Dismiss` | `()` | Cancels without attempting the operation |

Signal: `Completed(b dismissed, v result)` — `result` is `ao` (the objects
that were unlocked) on success; on dismissal or a failed unlock `dismissed`
is `true` and `result` is empty. A resolved prompt first becomes unusable:
from then on, a new `Prompt` or `Dismiss` on it fails. Then the daemon sends
`Completed`, and only after that it removes the object. So the object can
still be there for a moment when the client gets the signal.

## Error names

See engineering.md's "Errors" table:
`org.freedesktop.Secret.Error.IsLocked` and
`org.freedesktop.Secret.Error.NoSuchObject` are used where the spec
distinguishes them from a generic failure; everything else surfaces as
`org.freedesktop.DBus.Error.Failed`.
