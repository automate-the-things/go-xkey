# Secret Service — API

> **Status: NORMATIVE** · Feature: `secret-service` · Module: `go-xkey` · Last verified: 2026-12-23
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
| `CreateCollection` | `(a{sv} properties, s alias) -> (o collection, o prompt)` | Persists a `pkg/staticpw` folder named from `alias` (via the alias map) or else `properties["org.freedesktop.Secret.Collection.Label"]`; neither given returns the default collection; a given `alias` is also set as `SetAlias` does, and a failure to do so is only logged; `prompt` is always `/`; refuses `IsLocked` while sealed |
| `SearchItems` | `(a{ss} attributes) -> (ao unlocked, ao locked)` | Searches every collection; `locked` is always empty — a sealed barrier fails the whole call with `IsLocked` instead of a partial answer (architecture.md) |
| `Unlock` | `(ao objects) -> (ao unlocked, o prompt)` | Immediate when already unsealed; otherwise returns a `Prompt` (engineering.md) |
| `Lock` | `(ao objects) -> (ao locked, o prompt)` | Always seals the whole barrier; `prompt` is always `/` |
| `GetSecrets` | `(ao items, o session) -> (a{o(oayays)} secrets)` | Refuses `IsLocked` while sealed |
| `ReadAlias` | `(s name) -> (o collection)` | Persisted alias, else one set since the daemon started (both consulted only while unsealed), else the built-in default/login/`CollectionFolderMap` heuristics; an unknown alias returns the path of a folder of that name, which may not exist, not `/` |
| `SetAlias` | `(s name, o collection)` | Persisted when the store supports it (engineering.md "Capability interfaces"), else kept until the daemon stops; the collection is then also served on `/org/freedesktop/secrets/aliases/<name>`; `/` removes the alias, and a removed `default` names the default collection again; a path that is neither a collection nor an alias path fails with `NoSuchObject`; refuses `IsLocked` while sealed |

Property: `Collections` (`ao`, read-only) — the default collection plus
every folder as a collection path; only the default collection while
sealed. Introspection declares it as a property, but the service object
exports no `org.freedesktop.DBus.Properties`: the value is served by the
`Collections` method exported on `org.freedesktop.Secret.Service`.

Signals: `CollectionCreated(o)`, `CollectionDeleted(o)`, `CollectionChanged(o)`.

## `org.freedesktop.Secret.Collection` — one object per folder

Every folder has an object, whatever its name; characters other than `A`-`Z`,
`a`-`z` and `0`-`9` are encoded in the path (engineering.md, object table). A
collection is also served on the path of each of its aliases, and
`/org/freedesktop/secrets/aliases/default` is the default collection unless a
client points that alias at another one.

| Method | Signature | Notes |
|---|---|---|
| `Delete` | `() -> (o prompt)` | Deletes every item directly in the folder plus the folder marker, and removes the aliases the daemon serves for it; `prompt` is always `/` (immediate); refuses `IsLocked` while sealed |
| `SearchItems` | `(a{ss} attributes) -> (ao results)` | Scoped to this folder only |
| `CreateItem` | `(a{sv} properties, (oayays) secret, b replace) -> (o item, o prompt)` | `properties["org.freedesktop.Secret.Item.Label"]` (required) and `["...Attributes"]` (optional `a{ss}`); an item matches when its stored attributes equal the given ones (without attributes, the label must be the same too); with `replace` true a matching item is updated (secret, attributes, label) and keeps its path; with `replace` false a matching item of the same label makes the call fail (`ErrNameConflict`); in every other case a new item is added, and when the folder already has an entry of that name the new entry's name gets a number (`<label> (2)`) while its label stays as given; refuses an empty secret (`ErrSecretValueEmpty`) or while sealed |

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
is `true` and `result` is empty. A second `Prompt` or `Dismiss` on a
resolved prompt fails (`ErrPromptAlreadyResolved`).

## Error names

See engineering.md's "Errors" table:
`org.freedesktop.Secret.Error.IsLocked` and
`org.freedesktop.Secret.Error.NoSuchObject` are used where the spec
distinguishes them from a generic failure; everything else surfaces as
`org.freedesktop.DBus.Error.Failed`.
