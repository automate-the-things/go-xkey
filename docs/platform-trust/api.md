# Platform Trust — API

> **Status: NORMATIVE** · Feature: `platform-trust` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Transport shapes:
[`go-xkms/docs/key-management/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/key-management/api.md).

## Mostly a client, with one endpoint it calls

Both halves are **library calls**, not two different protocols: `xkey trust
bootstrap` runs `go-xkms/pkg/trust/bootstrap.Fetch`, which speaks DNS, Noise or
pinned TLS to reach an anchor by trying an ordered method chain. `xkey trust
fetch`/`import-platform` run `go-xkms/pkg/trust/fetcher.Fetch`
(`xkms.TrustFetcherFetch`), a single-method HTTPS client that only ever
verifies by SPKI pin — no dispatch, no fallback. The truststore half is local
state, for both, unless an xkmsd endpoint is configured: then every `trust`
verb that reads or writes the store calls xkmsd's trust-root RPCs instead
(see [Local state, not an API](#local-state-not-an-api)).

The one endpoint involved:

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Fetch CA bundle (bootstrap route) | `GET /v1/ca/bootstrap` | — (HTTP only by design, see below) | same as REST | — (HTTP only by design, see below) | `bootstrap.Fetch(ctx, cfg)` | **public** |
| Fetch CA bundle (authenticated) | `GET /api/v1/ca/bundle` | `GetCABundle` | same as REST | `xkms.ca.bundle` | `CAService.GetCABundle` | session |

`xkey trust fetch <url>` hits whatever URL the operator supplies.
`xkey trust import-platform <host:port>` builds and hits
`https://<host:port>/v1/ca/bootstrap` — the **public, unauthenticated**
bootstrap route, the same one `trust bootstrap`'s `direct`/`spki` modes reach,
not the session-authenticated `/api/v1/ca/bundle` row above. Both go through
`go-xkms/pkg/trust/fetcher.Fetch` over **SPKI-pinned TLS**, never through
`go-xkms/pkg/trust/bootstrap`'s dispatch chain. There is **no Go import** between
xkey and whatever go-xkms-based server it bootstraps trust from, in either
direction — the wire contract is exactly this: a pinned GET of a public
bundle.

`go-xkms/pkg/trust/fetcher`'s doc comment on `DefaultBundlePath` (`go-xkms/pkg/trust/fetcher/fetcher.go`) records
why the default moved off `/api/v1/ca/bundle`: that route only worked
unauthenticated while adaptive authentication served it anonymously, and the
canonical first-boot ceremony closes that window by creating the
administrator at startup. `trust fetch <url>` will still send a GET to
whatever URL you give it, including `/api/v1/ca/bundle`, but the fetcher
attaches no session credential (no `--extra-headers`-equivalent CLI flag
exists) — once first-boot has run, that route answers with an auth failure
rather than a bundle for an unauthenticated caller, which is the intended
effect of the route move, not a `trust fetch` limitation to work around.

Why the bootstrap route has no gRPC or MCP form is covered in
[`go-xkms/docs/trust-bootstrap/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/api.md):
a client with no trust and no credentials has HTTP and little else. The same
reasoning applies to `go-xkms/pkg/trust/fetcher`: it has no gRPC, QUIC or MCP form
either, for the same reason — first contact has no credentials to authenticate
any of those transports with.

## Bootstrap modes

`--method dane,noise,spki,direct` maps to the dispatch library's `Mode` values,
which are deliberately identical to the CLI verb and SDK accessor names so the
three cannot drift. Semantics, anchors and the per-mode configuration are in
[`go-xkms/docs/trust-bootstrap/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/api.md).

`--timeout` (default `60s`) bounds the whole operation including fallbacks;
`trust.bootstrap.per_method_timeout` in the configuration file bounds one method
(`Config.PerMethodTimeout` in the library).

## SPKI-pinned fetch (`fetch`/`import-platform`)

`go-xkms/pkg/trust/fetcher.Options` (`xkms.TrustFetcherOptions`) maps directly onto
the shared `fetch`/`import-platform` flag set:

| `Options` field | CLI flag | Default |
|---|---|---|
| `SPKIPin` | `--spki-pin` | — (required; `ErrPinRequired`/`ErrInvalidPin` otherwise) |
| `Timeout` | `--timeout` | `trustfetcher.DefaultTimeout` = `30s` |
| `HTTPClient` | — (not exposed) | `nil` — the fetcher builds a client pinned to `SPKIPin` |
| `ExtraHeaders` | — (not exposed) | none |

`Bundle.Source` is `"platform:" + host`, but the CLI does not record it: the
default source comes from `truststore.BootstrapImportOptions(url)`, which
yields the same `platform:<host>` string (`host` includes the port), and that
is what `--source` overrides;
`Bundle.LeafSPKI` is the value echoed in `Bundle fetched from ...` output and
is always equal to the supplied pin on success.

The client requests `Accept: application/x-pem-file, application/json;q=0.5`
and accepts either: a raw PEM response, or the platform's
`{code,error,success,payload:{bundle}}` / bare `{bundle}` JSON envelope,
base64-decoded (`decodeBundle` in `go-xkms/pkg/trust/fetcher/fetcher.go`).
The URL must be `https`; anything else is `ErrInvalidURL`.

## Local state, not an API

| Thing | Where | Notes |
|---|---|---|
| Stored certificates, purposes, sources | `go-xkms/pkg/attestation/truststore` | keyed by fingerprint |
| OS trust store | system-dependent, through `truststore.NewOSCertStore` | mutated by `trust install` / `uninstall` and `--install-system` |

xkey serves no network API for its truststore. With an xkmsd endpoint
configured, the `trust` verbs act on the server's trust-root store through its
RPCs instead of the local store, and never fall back to it:

| Verb | RPC |
|---|---|
| `add`, `bootstrap`, `fetch`, `import-platform` | `TrustRootImport` |
| `list` | `TrustRootList` |
| `show`, `install` | `TrustRootGet` |
| `remove` | `TrustRootRemove` |
| `classify --purpose synced` | `TrustRootQuarantine` |

`uninstall` touches only the OS trust store.

## Error mapping

Bootstrap returns the library's typed errors — `ErrInvalidMode`,
`ErrModeNotConfigured`, `ErrServerURLRequired`, and `*FetchError` (carrying the
attempted `Mode`, matching `ErrFetch`, unwrapping to the truststrap cause).
`trust bootstrap` always runs the library in `auto` mode, so its `*FetchError`
has the `Mode` `auto`. When the methods fail, the cause names each of them.
Before that, `trust bootstrap` checks its settings. A server URL that is not
`https` or has no host name is `ErrTrustServerURLNotHTTPS`, and nothing is sent.
A server that does not prove the configured identity is
`ErrTrustServerIdentity`, and a redirect to an unencrypted connection is
`ErrTrustUnencryptedRedirect`. Both end the command.

The `fetch`/`import-platform` path fails closed the same way, through its own,
separate error set: CLI-level sentinels `ErrTrustFetchInvalidArgs`,
`ErrTrustFetchFailed`, `ErrTrustImportPlatformFailed`, `ErrTrustHostRequired`
(`cmd/xkey/cmd/trust_fetch.go:30-43`), wrapping `go-xkms/pkg/trust/fetcher`'s own
`ErrInvalidURL`, `ErrInvalidPin`, `ErrPinRequired`, `ErrPinMismatch`,
`ErrHTTPStatus`, `ErrEmptyBundle`, `ErrInvalidPEM`, `ErrInvalidJSON`,
`ErrNoLeafCert` (`go-xkms/pkg/trust/fetcher/errors.go`) — all reachable through
`errors.Is` on the CLI-level error.

| Condition | Result |
|---|---|
| SPKI pin, TLSA record or Noise key does not match the server (`trust bootstrap`) | `ErrTrustServerIdentity`; nothing stored; no other method is tried; **investigate rather than retry** |
| SPKI pin mismatch (`trust fetch`/`import-platform`) | `ErrPinMismatch`; nothing stored; TLS handshake itself fails, so no bytes are ever read from the server |
| DNS does not return a validated TLSA record | that method fails; others may still be tried |
| method not configured | skipped silently under multi-method dispatch |
| unknown fingerprint | local error |
| missing `--purpose` on classify | flag validation error |
| missing `--spki-pin` on `fetch`/`import-platform` | `ErrTrustFetchInvalidArgs`; rejected before any network call |
| empty `<host:port>` on `import-platform` | `ErrTrustHostRequired`; rejected before a URL is built |

## Versioning

`/v1/ca/bootstrap` sits on its own prefix, deliberately — it is the one route a
bare client hard-codes, versioned independently of the authenticated API.

The purpose vocabulary comes from `go-xkms/pkg/attestation/truststore` and is a closed set. Adding a purpose is
additive; removing or renaming one invalidates existing classifications, which
is a data migration rather than a code change.
