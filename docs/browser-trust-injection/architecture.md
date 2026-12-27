# Browser Trust Injection — Architecture

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem

When xkey operates as (or trusts) a CA, browsers need to trust that CA's
certificates to open TLS connections without warnings. `SSL_CERT_FILE` does
not solve this: it reaches OpenSSL-based child processes, but Chrome reads
its trust roots from an NSS `cert9.db`/`key4.db` pair and Firefox reads its
own profile's `cert9.db` — neither consults the OpenSSL environment at all
(`TrustSyncer` doc comment, `pkg/gui/services/browser_service.go:37-50`). Setting only the variable
leaves the browser showing a TLS interstitial for a CA the user was just told
to trust.

## Where this lives

The whole feature lives in this repository, under `pkg/gui/services/` and
`pkg/nssdb/`, with a CLI entry point at `cmd/xkey/cmd/browser.go`. From
go-xkms it uses only the trust store (`go-xkms/sdk/go/truststore`), the
launch-URL check (`go-xkms/sdk/go/urlsafety`) and atomic file writes
(`go-xkms/sdk/go/fsutil`) — this is an xKey product
surface, not shared library code, so its documentation is this folder (see
[`../README.md`](../README.md)).

## Shape chosen: a pure-Go NSS writer plus a Firefox-policy exporter, both driven by one trust-hash gate

Two independent browser families, two independent mechanisms, one shared
gate:

- **Chrome family** (Chrome, Chromium, Brave, Edge, Opera, Vivaldi — matched
  by binary-name substring in `classifyBrowser`,
  `secure_browser_service.go:868-888`) reads NSS `cert9.db`/`key4.db`.
  `pkg/nssdb.Writer` (`nssdb.go:154-423`) is a from-scratch, pure-Go
  writer for that format — no `certutil` dependency — built directly on
  `database/sql` against `modernc.org/sqlite` (a pure-Go SQLite driver), with
  hand-rolled PKCS#11-attribute-shaped rows, PBES2/PBMAC1 ASN.1 structures
  for the password/signature metadata, and NSS's own
  `sftkdb_HMACSDB`-compatible HMAC construction for trust-object signatures
  (`writeTrustSignatures` through `encodeSignatureData`, `nssdb.go:687-776`,
  citing `lib/softoken/sftkdb.c` by name).
- **Firefox family** (Firefox, LibreWolf, Waterfox) does not take its
  trust from `policies.json` or `MOZ_POLICIES_FILE`: "Firefox
  enterprise policies (policies.json) are NOT used because Mozilla only loads
  policies.json from system-protected paths (`/etc/firefox/policies/`,
  `<install>/distribution/`) — there is no env var or per-user override that
  Firefox honors" (`secure_browser_service.go:507-510`). Firefox trust is
  established the same way Chrome's is: `pkg/nssdb.Writer` populates the
  isolated Firefox profile's own `cert9.db` directly
  (`injectFirefoxNSSDB`, `secure_browser_service.go:574-584`). `policies.json`
  and per-certificate PEM exports are written alongside it, but only as
  an operator-inspection aid and a manual fallback for a system administrator
  who wants to deploy the supported system-wide policies path — not as the
  mechanism the launched browser itself reads.
- **Change detection**: `computeTrustHash` (`secure_browser_service.go:902-910`)
  is a SHA-256 over an implementation-version tag and the sorted SHA-256
  fingerprints of every trust-store certificate. It is tracked **per
  resolved target store** — keyed by browser family *and* the currently
  configured profile mode — not globally, because the on-disk store a sync
  writes to depends on both (`secure_browser_service.go:39-52`,
  `:831-842`). A single global hash would let a launch in one profile mode
  mark a *different* mode's store falsely up to date, leaving that store with
  stale CAs. `browserStorePresent`
  (`secure_browser_service.go:790-799`) additionally probes for the
  resolved store's `cert9.db` on disk, so a store wiped externally after its
  hash was recorded still gets resynced rather than silently skipped. The
  hash is stored only after every certificate was written. When a certificate
  cannot be added, it is logged and skipped, and any stored hash is removed,
  so the next launch writes the store again (`recordSync`,
  `secure_browser_service.go:385-399`).
- **Automatic rebuild on trust-store mutation**: the GUI wires
  `trustSvc.SetOnMutate(func() { secureBrowserSvc.Rebuild() })`
  (`pkg/gui/app.go`), so adding, importing, or removing a CA
  certificate through `TrustService` triggers `Rebuild()`
  (`secure_browser_service.go:332-364`), which resyncs both families
  unconditionally rather than waiting for the hash check on next launch.

## Profile modes

Each family independently supports **isolated** (default — a dedicated
profile under `~/.xkey/browsers/<family>/profile/`, fully separated from the
user's normal browser state) and **shared** (the browser's own default
profile; for shared-mode Chrome this targets the user's real
`~/.pki/nssdb`, and for shared-mode Firefox no NSS injection happens at all
— "the user's own profile must not be mutated by us",
`secure_browser_service.go:561-567`). `targetNSSDBDir`
(`secure_browser_service.go:810-829`) is the single function resolving which
of the four (family × mode) combinations a sync writes to.

## Chrome extension import (isolated mode only)

A separate, optional capability layered on top of the same isolated Chrome
profile: `LaunchBrowserWithOptions` can copy user-installed extensions (the
documented motivating case is a browser-automation extension) from the
system default Chrome profile into the isolated one, so automation that
depends on an extension being present still works inside the sandboxed
profile (`secure_browser_extensions.go:29-56`). It materializes the
extension's unpacked version directory and its `extensions.settings.<id>`
registration entry the way Chrome's own installer would — `--load-extension`
is ignored by branded Chrome 137+, so this is the only mechanism that still
works — and separately regenerates native-messaging-host manifests with a
HOME-restoring wrapper script, because the isolated launch redirects `HOME`
to the profile directory for NSS purposes and that redirection would
otherwise break any native-messaging host that resolves its own state under
the real `$HOME` (`mirrorNativeMessagingHosts` and `generateNativeMessagingHost`,
`secure_browser_extensions.go:290-408`). Only the
extension's unpacked files, its registration entry, and its two state
directories (`Local Extension Settings`, `IndexedDB`) are copied — cookies,
history, login data, and every other profile artifact stay in the source
profile.

## Why HOME redirection, not `--user-data-dir` alone, for Chrome

`--user-data-dir` controls where Chrome stores its profile, but Chrome on
Linux reads its NSS trust database from `$HOME/.pki/nssdb` **regardless** of
`--user-data-dir`. Isolated-mode Chrome launches with `HOME` set to the
profile directory so that `$HOME/.pki/nssdb` resolves to a directory inside
the managed profile rather than the user's real home
(`buildLaunchArgs`, `secure_browser_service.go:627-634`).

## Rejected alternatives

- **`SSL_CERT_FILE` / a system trust-bundle file.** Rejected: neither Chrome
  nor Firefox reads it; both use NSS. `BrowserService.applyTrustBundle`
  still sets `SSL_CERT_FILE` for whatever *non-browser* child processes it
  launches (OpenSSL/curl/native-messaging helpers), but its own doc comment
  says explicitly that browser trust comes from `syncBrowserTrust`, not this
  (`browser_service.go:463-466`).
- **Shelling out to `certutil`.** Rejected in favor of the pure-Go
  `nssdb.Writer`, removing a runtime dependency on the NSS command-line
  tools being installed.
- **Firefox `policies.json` via `MOZ_POLICIES_FILE`.** Rejected: Firefox
  loads `policies.json` only from system-protected paths and honors no
  environment variable or per-user override, so it cannot carry trust for a
  per-user, per-profile launcher — see above.
- **A single global trust-hash.** Rejected in favor of the
  per-resolved-target-store keying described above: one hash for every store
  lets a sync of one profile mode mark a different mode's store up to date,
  leaving that store with stale CAs.
