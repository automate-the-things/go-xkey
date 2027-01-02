# Platform Trust — Engineering Contract

> **Status: NORMATIVE** · Feature: `platform-trust` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

| Piece | Package |
|---|---|
| Local truststore | `go-xkms/pkg/attestation/truststore` |
| OS trust store integration | `go-xkms/pkg/attestation/truststore` (`NewOSCertStore`) |
| Bootstrap dispatch (consumed) | `go-xkms/pkg/trust/bootstrap`, re-exported as `xkms.TrustBootstrap*` in `go-xkms/sdk/go/trust.go` |
| SPKI-pinned CA-bundle fetcher (consumed) | `go-xkms/pkg/trust/fetcher`, re-exported as `xkms.TrustFetcher*` in `go-xkms/sdk/go/trust.go` |
| Attestation anchors (consumed) | `go-xkms/pkg/attestation/truststore` |
| CLI | `cmd/xkey/cmd/trust.go` (`list`/`add`/`remove`/`show`/`bootstrap`/`classify`/`install`/`uninstall`), `cmd/xkey/cmd/trust_fetch.go` (`fetch`/`import-platform`) |

`go-xkms/pkg/trust/bootstrap` and `go-xkms/pkg/trust/fetcher` are two separate go-xkms
packages, not one library used two ways: `trust bootstrap` runs the
DANE/Noise/SPKI/Direct dispatch chain; `trust fetch`/`trust import-platform`
call the fetcher directly and only ever verify by SPKI pin — there is no
dispatch, no DANE, no Noise on that path.

## Certificate purposes

The closed set that `truststore.ParsePurpose` accepts
(`go-xkms/pkg/attestation/truststore`):

```
general | tpm-manufacturer | android-hardware | user-ca | bootstrap-ca | idevid-issuer | image-signer | vm-vendor | synced
```

`synced` is the quarantine every certificate arriving through sync is stored
under (`pkg/sync/service.go`, `QuarantineImportOptions`, through
`TrustStoreAccessor.ImportPEM`). `truststore.IsAnchorPurpose` is false for it,
and the attestation verifier's pool builder refuses it with
`ErrUnsupportedPurpose` (`go-xkms/pkg/attestation`); it is absent from `tlsAnchorPurposes`.

`--purpose` is **required** on `trust classify`
(`MarkFlagRequired("purpose")`), and optional on `trust add`.

## CLI contract

| Verb | Flags |
|---|---|
| `trust list` | — |
| `trust add <pem-file>` | `--purpose`, `--source` (e.g. `manual`, `url:…`, `file:…`) |
| `trust remove <fingerprint>` | — |
| `trust show <fingerprint>` | — |
| `trust bootstrap` | `--method` (string slice: `dane`, `noise`, `spki`, `direct`), `--timeout` (default `60s`) |
| `trust classify <fingerprint> --purpose <purpose>` | `--purpose` **required** |
| `trust install <fingerprint>` | — |
| `trust uninstall <fingerprint>` | — |
| `trust fetch <url>` | `--spki-pin` **required**, `--purpose` (default `bootstrap-ca`), `--source` (default `platform:<host>`), `--install-system`, `--timeout` (default `30s`) |
| `trust import-platform <host:port>` | same flag set as `trust fetch` — `--spki-pin` **required** |

There is no `trust test` verb. `trustCmd.AddCommand` registers exactly the ten
verbs above (`cmd/xkey/cmd/trust.go:392`,
`cmd/xkey/cmd/trust_fetch.go:110`); `trustTestCmd` in
`tpm_signer_trust_test.go` is an unrelated Go-test helper function name, not a
CLI command.

`fetch`/`import-platform` register their flags through the single
`registerTrustFetchFlags` function (`cmd/xkey/cmd/trust_fetch.go:116`),
so the two verbs can never drift on flag names or defaults.

`--method` takes the same mode names as the dispatch library, which is the point:
`Mode` values there are pinned to the CLI verb and SDK accessor names so the
three cannot drift
([`go-xkms/docs/trust-bootstrap/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/engineering.md)).

## Invariants

- **Bootstrap is delegated, never reimplemented.** `trust bootstrap` calls
  `go-xkms/pkg/trust/bootstrap`. A second protocol implementation in xkey is a
  boundary violation.
- **Purpose gates use.** A certificate classified `general` must not be accepted
  as a `tpm-manufacturer` anchor. Widening a purpose to make something work
  removes the guarantee the purpose existed for.
- **A paired device never picks an anchor.** Sync writes only through
  `TrustStoreAccessor.ImportPEM` with `PurposeSynced`; the accessor does not
  expose the auto-classifying `AddPEM` at all
  (`TestSyncTrustStore_ForgedGoogleRootAnchorsNothing`,
  `cmd/xkey/cmd/sync_trust_quarantine_test.go`).
- **A fetched bundle is filed under `bootstrap-ca`.** `trust bootstrap`,
  `trust fetch`/`import-platform` and the GUI's `ImportFromTrustStrap` all file
  through `truststore.BootstrapImportOptions(server)` — purpose `bootstrap-ca`,
  source `platform:<host>` — never auto-classified. For `trust bootstrap` the
  host is the one of the method that succeeded
  (`TestRunTrustBootstrap_FilesBundleUnderBootstrapCA`,
  `TestTrustFetch_PinnedHappyPath`,
  `TestImportFromTrustStrap_FilesUnderBootstrapCA`).
- **Restore honours the recorded purpose.** `backup.RestoreTrustStore` writes
  through `TrustStoreWriter.ImportPEM` with the archive's recorded purpose,
  source and tags. A missing or unrecognized recorded purpose is refused
  before any certificate is written, with `*backup.RecordedPurposeError`
  matching `backup.ErrRestoreFailed` and `ErrMissingRecordedPurpose` /
  `ErrInvalidRecordedPurpose`. There is no fallback purpose: restoring a
  certificate under a guessed purpose could grant it trust the archive never
  recorded (`TestRestoreTrustStore_PreservesEveryRecordedPurpose`,
  `TestRestoreTrustStore_RefusesUnrecordedOrInvalidPurpose`,
  `TestBackupLifecycle_CreateContentsRestore`).
- **`android-hardware` is never inferred from the certificate.**
  `ClassifyCertificate` grants it for an exact match against the embedded
  Google roots only — not for issuer names, and not for the Android key
  attestation extension OID, which belongs on device leaves and is anyone's to
  mint (`TestClassifyCertificate_ForgedGoogleAttestationRootIsNotAndroidHardware`,
  `TestClassifyCertificate_AndroidAttestationOIDIsNotAndroidHardware`,
  `TestClassifyCertificate_EmbeddedGoogleRootsAreAndroidHardware`).
- **`import-platform` verifies by SPKI pin before storing. No TOFU.**
- **`fetch`/`import-platform` never accept an unpinned connection.**
  `--spki-pin` is validated before the HTTP client is even built
  (`executeTrustFetch`, `cmd/xkey/cmd/trust_fetch.go:166`); there is no
  `--insecure-first-touch` flag, and a fresh command build never has one
  (`TestTrustFetchCmd_NoTOFUFlag`, `TestRegisterTrustFetchFlags`,
  `cmd/xkey/cmd/trust_fetch_test.go:157,465`).
- **Session resumption is disabled on the pinned fetch path**, deliberately.
  `go-xkms/pkg/trust/fetcher` builds its TLS configuration with
  `go-xkms/pkg/trust/bootstrap.PinTLSConfig`, which enforces the pin in
  `VerifyConnection` and, because the pin is the sole verifier, sets
  `SessionTicketsDisabled` with a TLS 1.3 floor.
- **Fingerprints identify certificates**, everywhere in this surface. Never key
  on subject or a friendly name.
- **`trust install` mutates system state** — the OS trust store — and
  affects every application that uses that store. It must be
  reversible: `uninstall` is not optional.
- **`--timeout` bounds the whole bootstrap**, across method fallbacks, not each
  attempt.
- **`trust add` reports added and skipped separately.** `TrustRootImport`
  returns both counts (locally through the store's own `ImportPEM`, which
  `FileStore` and `BackendStore` share), and a certificate already in the store is a skip, not a
  silent nothing. A bare `added: 0` cannot distinguish "already present" from a
  parse failure, an empty file, or a permissions problem, so a file that yields
  no certificate at all is `ErrTrustNoCertificates` rather than a zero count.
- **The trust store is the CA source `xkey auth` uses for TLS.** A certificate
  added here is trusted by `auth register` and `auth login`; see
  [`../headless-webauthn/engineering.md`](../headless-webauthn/engineering.md).
  The store is read, not merely written.
- **Concurrency.** Truststore operations serialise; `install`/`uninstall` touch
  shared system state and must not run concurrently with each other.

## Error semantics

When every method fails, `trust bootstrap` returns a `*FetchError` with the
`Mode` `auto`. Its cause is a truststrap `*AggregateError` with one
`AttemptError` for each method tried — `errors.Is(err,
ErrFetch)` for any fetch failure. Local failures are `go-xkms/pkg/attestation/truststore`'s.

`trust add` fails with `ErrTrustPEMReadFailed` (unreadable file),
`ErrTrustAddFailed` wrapping `ErrTrustNoCertificates` (the file held no
certificate), or `ErrTrustAddFailed` wrapping the store's own error.

The distinction that matters under `--method a,b,c`: a mode that was **not
configured** is skipped silently, while a mode that was tried and **failed** is
reported. Those have completely different remediations, and the `Method` of each
`AttemptError` is what tells them apart.

**Fail closed:** an SPKI mismatch, a DANE record that does not validate, a Noise
key mismatch, or an unverifiable bundle all refuse to store anything.
`trust bootstrap` also stops there: it returns `ErrTrustServerIdentity` and does
not try the next method (`fetchBootstrapBundle`, `cmd/xkey/cmd/trust.go`). A
redirect to an unencrypted connection stops it with
`ErrTrustUnencryptedRedirect`; the connection is closed before a request is
sent.

The loop over the methods is in xkey, because one `bootstrap.Fetch` call does
not report which method succeeded and does not stop at a mismatch. The default
order comes from `truststrap.DefaultMethodOrder`.

Settings that `trust bootstrap` refuses fail before any connection, and the
store does not change: `ErrTrustInvalidMethod`, `ErrTrustServerURLNotHTTPS`, `ErrTrustServerURLConflict`,
`ErrTrustInvalidBootstrapSettings` and `ErrTrustInvalidPerMethodTimeout`
(`cmd/xkey/cmd/trust.go`).

`fetch`/`import-platform` errors are all typed sentinels declared in
`cmd/xkey/cmd/trust_fetch.go:30-43`:

| Sentinel | When |
|---|---|
| `ErrTrustFetchInvalidArgs` | missing/blank `--spki-pin`, or an unparseable `--purpose` |
| `ErrTrustFetchFailed` | the HTTP/TLS fetch failed, a fetched certificate could not be added to the store, or `--install-system` could not install a root |
| `ErrTrustImportPlatformFailed` | wraps a failure from the underlying `fetch` call, or a malformed built URL |
| `ErrTrustHostRequired` | `import-platform`'s `<host:port>` argument was empty or all whitespace |

Below that, `go-xkms/pkg/trust/fetcher` (a separate go-xkms package, not xkey's) has
its own sentinels surfaced through the wrapped error chain:
`ErrInvalidURL`, `ErrInvalidPin`, `ErrPinRequired`, `ErrPinMismatch`,
`ErrHTTPStatus`, `ErrEmptyBundle`, `ErrInvalidPEM`, `ErrInvalidJSON`,
`ErrNoLeafCert` (`go-xkms/pkg/trust/fetcher/errors.go`). All are reachable via
`errors.Is` through the `SentinelCauseError` that joins them to `ErrTrustFetchFailed`.

An HTTP 5xx reads as `trust: platform CA bundle fetch
failed: trust/fetcher: unexpected HTTP status: 500 ...`. A connection failure has
no fetcher sentinel and reads as `trust: platform CA bundle fetch failed: Get
"https://...": ...`. An already-present
certificate is not an error at all — it increments the `skipped` count in the
success output instead
(`errors.Is(err, truststore.ErrCertificateExists)`,
`cmd/xkey/cmd/trust_fetch.go:223`).

## Configuration

`trust bootstrap` reads the `trust.bootstrap` section of the configuration file
(`TrustBootstrapConfig`, `pkg/config/config.go`); [`cli.md`](cli.md) has an
example and the keys. Every server URL must start with `https://` and have
a host name. `--method` selects and
orders the bootstrap modes and wins over `method_order`; `--timeout` (default
`60s`) bounds the whole operation. The loader does not convert types in this
section, so a number is not a text. A value of the wrong type does not fail the
load: only `trust bootstrap` reports it and refuses.

`--source` on `trust add` records provenance —
`manual`, `url:…`, `file:…` — which is the only record of where an anchor came
from once it is in the store.

`fetch`/`import-platform` have their own, independent `--timeout` (default
`30s`, `xkms.TrustFetcherDefaultTimeout`) — it bounds a single HTTP
transaction, not a multi-method fallback, so the default is shorter than
bootstrap's.

## Persistence

`go-xkms/pkg/attestation/truststore` holds certificates with their fingerprint, purpose and
source. Its `NewOSCertStore` handles installation into the OS trust store.

Installation is **outside** xkey's data: uninstalling xkey does not by itself
remove what `trust install` put into the system store.

`fetch`/`import-platform` persist through the same `go-xkms/pkg/attestation/truststore`
`FileStore` every other `trust` verb uses (`openTrustStore`,
`cmd/xkey/cmd/trust.go`): the directory in `trust.store_path`, or `trust` in the
data directory when the key is not set. A relative path in the configuration
file starts at the directory of that file; one from the environment is refused
(`TrustConfig.ResolveStorePath`, `pkg/config/config.go`). There is no separate store for
platform-fetched certificates.

With an xkmsd endpoint configured, no local store is opened: every `trust`
verb that reads or writes certificates, `fetch`/`import-platform` included,
persists in the server's trust-root store through `TrustRootImport`,
`TrustRootList`, `TrustRootGet`, `TrustRootRemove` and `TrustRootQuarantine`
(`openTrustRoots`, `cmd/xkey/cmd/trust.go`).

## Test strategy

- **Unit** — the `go-xkms/pkg/attestation/truststore` suite upstream, and
  `cmd/xkey/cmd/trust_test.go` for the verbs.
- **Bootstrap** — covered upstream in `go-xkms/pkg/trust/bootstrap/*_test.go`
  and `go-xkms/test/integration/bootstrap`; xkey's tests cover dispatch and
  storage, not the protocols.
- **`fetch`/`import-platform`** — `go-xkms/pkg/trust/fetcher/fetcher_test.go` and
  `fetcher_gaps_test.go` cover the HTTP/TLS/pin layer directly (bad pin, PEM
  vs. JSON decoding, HTTP status handling, no-leaf-cert). The CLI layer is
  `cmd/xkey/cmd/trust_fetch_test.go`: a happy path against a real
  `httptest.NewTLSServer` bound to the fetcher's own
  `xkms.TrustFetcherDefaultBundlePath` constant (a regression guard that keeps
  the fixture and the client on the same route, not the session-authenticated
  `/api/v1/ca/bundle`), pin
  validation, purpose validation, `import-platform`'s scheme-stripping and
  empty-argument handling, and an explicit regression test that
  `--insecure-first-touch` is never reintroduced
  (`TestTrustFetchCmd_NoTOFUFlag`).

## Observability

`trust list` and `trust show` are the audit surface: fingerprint, purpose and
source per anchor. The `--source` field is the provenance record — an anchor
with `manual` and no context is one nobody will be able to justify later.

`trust install` should be logged wherever the machine's configuration is
tracked, because it changes trust for every application that uses the OS store,
not just this one.
