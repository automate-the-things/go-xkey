# Browser Trust Injection — Engineering Contract

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `pkg/gui/services`

- `NewBrowserService(configPath string, logger *slog.Logger) (*BrowserService,
  error)` (`browser_service.go:122-156`). Empty `configPath` defaults to
  `~/.xkey/config/browser.json`. `BrowserConfig` fields:
  `DefaultBrowser string` (default `BrowserSystem = "system"`),
  `CustomCommand string`, `IncludeTrustBundle bool`,
  `ChromeProfileMode`/`FirefoxProfileMode string` (`ProfileModeIsolated =
  "isolated"` default, or `ProfileModeShared = "shared"`),
  `IncludeExtensions bool` (`browser_service.go:60-89`; JSON keys `default_browser`,
  `custom_command`, `include_trust_bundle`, `chrome_profile_mode`,
  `firefox_profile_mode`, `include_extensions`).
- `BrowserService.OpenURL(url string) error`, `GetConfig()`/`SetConfig()`,
  `DetectBrowsers() []BrowserInfo`, `SetTrustSyncer(TrustSyncer)`,
  `SetTrustBundlePath(path string)`/`GetTrustBundlePath()`,
  `SetContext(ctx context.Context)`.
- `TrustSyncer` interface: `Rebuild() error` — `*SecureBrowserService`
  satisfies it (`browser_service.go:44-48`).
- `NewSecureBrowserService(baseDir string, browserSvc *BrowserService,
  trustSvc *TrustService, logger *slog.Logger) *SecureBrowserService`
  (`secure_browser_service.go:132-148`).
- `SecureBrowserService.LaunchBrowser(browserPath, url string)
  (*LaunchResult, error)` and `LaunchBrowserWithOptions(browserPath, url
  string, opts LaunchOptions) (*LaunchResult, error)`
  (`secure_browser_service.go:162-280`). `LaunchOptions{IncludeExtensions
  bool, ExtensionIDs []string, SourceProfile string}`
  (`secure_browser_service.go:77-95`). `LaunchResult{Browser, Family, Mode
  string, CertCount, PID, ExtensionsImported int}`
  (`secure_browser_service.go:61-72`). Both launch methods refuse a URL
  that `urlsafety.ValidateLaunchURL` rejects (anything but `http`/`https`
  with a host) with `ErrSecureBrowserInvalidURL`, and an empty trust store
  with `ErrSecureBrowserNoCerts`.
- `SecureBrowserService.DetectBrowsers() []BrowserInfo` — like
  `BrowserService.DetectBrowsers` but filtered to browsers `classifyBrowser`
  can place in the Chrome or Firefox family, and without the `system` entry
  (`secure_browser_service.go:285-298`).
- `SecureBrowserService.Rebuild() error` — force-resyncs both families
  regardless of the trust hash (`secure_browser_service.go:303-328`).
- `SecureBrowserService.SetContext(ctx context.Context)` — the Wails startup
  hook (`secure_browser_service.go:151-153`).

## Exported surface — `pkg/nssdb`

- `InitDir(nssdbDir string) error` — creates the directory, writes
  `pkcs11.txt`, and opens/closes a `Writer` once to create schema and the
  password entry (`nssdb.go:428-449`).
- `NewWriter(nssdbDir string) (*Writer, error)` — directory must already
  exist. `Writer.AddTrustedCA(cert *x509.Certificate, label string) error`,
  `Writer.RemoveByPrefix(prefix string) error`, `Writer.Close() error`
  (`nssdb.go:164-423`). `NewWriter` and `InitDir` refuse to run when
  FIPS 140-only mode is enforced (`ErrFIPSUnsupported`): the format needs
  SHA-1 and MD5.

`AddTrustedCA` writes a certificate object and a matching trust object into
`cert9.db` (`CKA_CLASS` = `CKO_CERTIFICATE` / the NSS trust-object class
`0xCE534353`), then writes PBMAC1 HMAC signatures for the trust attributes
into `key4.db`'s `metaData` table (`nssdb.go:226-266`). `RemoveByPrefix`
matches on the certificate label column (`a3`), then separately locates and
removes every trust object sharing that certificate's issuer+serial pair —
plural, because a certificate re-synced multiple times without this could
accumulate stale trust objects, one of which NSS might pick instead of the
fresh one, silently producing `",,"` (untrusted) trust flags for a
certificate whose current trust object is valid (`nssdb.go:283-403`).

## Invariants

- **Labels are prefixed `"xkey-"` for every certificate this package
  writes** (`nssdbCertLabelPrefix`, `secure_browser_service.go:53-55`), so
  `RemoveByPrefix("xkey-")` can remove exactly the xkey-managed set on
  resync without touching any certificate a user or another tool added to
  the same NSS database.
- **Trust-object signatures cover only the attributes NSS itself verifies**
  — `CKA_TRUST_SERVER_AUTH`/`CLIENT_AUTH`/`CODE_SIGNING`/
  `EMAIL_PROTECTION`/`STEP_UP_APPROVED` and the SHA-1/MD5 cert-hash
  attributes (`nssSignsAttribute`, `nssdb.go:722-734`); structural
  attributes (class/token/private/label/issuer/serial/override) are
  deliberately left unsigned to match what `certutil` itself writes.
- **The HMAC input has no length prefixes** — `objectID (uint32 BE) ||
  attrType (uint32 BE) || attrValue`, matching NSS's `sftkdb_HMACSDB`
  exactly (`encodeSignatureData`, `nssdb.go:766-776`). NSS silently rejects any
  other encoding as untrusted.
- **Shared-mode Chrome's `~/.pki/nssdb` is only ever probed for existence,
  never written to as xkey bookkeeping** (`browserStorePresent`,
  `secure_browser_service.go:733-742`) — the trust-hash file itself always
  lives under xkey's own `baseDir`, never inside the user's real NSS
  directory.
- **`Writer.Close()` is idempotent**: the first call sets `closed` and
  closes both databases; later calls return `nil`. `AddTrustedCA` and
  `RemoveByPrefix` on a closed writer return `ErrWriterClosed`
  (`nssdb.go:227-228`, `:284-285`, `:406-423`).
- **Extension import only fires for Chrome in isolated mode.** Any other
  combination (Firefox, or Chrome in shared mode) returns
  `ErrSecureBrowserExtImportUnsupported` before any extension file is
  copied; the certificate sync has already run by then
  (`secure_browser_service.go:232-235`).

## Errors

`pkg/gui/services/browser_errors.go`: `ErrBrowserEmptyURL`,
`ErrBrowserInvalidURL`, `ErrBrowserLaunchFailed`, `ErrBrowserInvalidConfig`, `ErrBrowserConfigSave`,
`ErrBrowserConfigLoad`, `ErrBrowserTrustBundleExport`,
`ErrBrowserTrustBundleManifestWrite`.

`pkg/gui/services/secure_browser_errors.go`: `ErrSecureBrowserEmptyURL`,
`ErrSecureBrowserEmptyPath`, `ErrSecureBrowserInvalidURL`,
`ErrSecureBrowserUnknownFamily`,
`ErrSecureBrowserLaunchFailed`, `ErrSecureBrowserCertSync`,
`ErrSecureBrowserNoCerts`, `ErrSecureBrowserPolicyWrite`,
`ErrSecureBrowserNSSDB`, `ErrSecureBrowserHashRead`,
`ErrSecureBrowserHashWrite`, `ErrSecureBrowserCertExport`,
`ErrSecureBrowserInvalidMode`, `ErrSecureBrowserHomeDir`,
`ErrSecureBrowserExtImportUnsupported`, `ErrSecureBrowserSourceProfile`,
`ErrSecureBrowserExtImport`.

`pkg/nssdb/errors.go`: `ErrDirNotExist`, `ErrOpenDatabase`,
`ErrCloseDatabase`, `ErrCreateSchema`, `ErrWriterClosed`,
`ErrNilCertificate`, `ErrEmptyLabel`, `ErrInsertCertificate`,
`ErrInsertTrust`, `ErrRemoveCertificate`, `ErrRemoveTrust`,
`ErrEmptyPrefix`, `ErrBeginTx`, `ErrCommitTx`, `ErrSerialEncode`,
`ErrPasswordInit`, `ErrSignatureInsert`, `ErrASN1Marshal`, `ErrEncrypt`,
`ErrInitDir`, `ErrWritePKCS11Txt`, `ErrFIPSUnsupported`. All typed sentinels; `DetailError`
and `WrappedError` in the same file provide `Unwrap()`-preserving
wrapping without inline `fmt.Errorf`, and `MessageError` carries a message
with no cause.

## Configuration

`BrowserConfig` is JSON-persisted at `<os-config-dir>/xkey/browser.json`
(GUI: `configDir()` in `pkg/gui/config.go`, `~/.config/xkey/browser.json` on
Linux; a file that fails to load is deleted and replaced by defaults,
`NewApp` in `pkg/gui/app.go`) or `<xkey-home>/config/browser.json` (CLI,
resolved via `xhome.Resolve()`; `NewBrowserService("")` also defaults to
`~/.xkey/config/browser.json`). The GUI and the CLI therefore read
different files: a profile mode set in the GUI's Browser panel does not
reach `xkey browser launch`.
There is no separate on-disk configuration file for
`SecureBrowserService`; its only configuration input is `baseDir` (GUI:
`~/.xkey/browsers`; CLI: `<xkey-home>/browsers`), and it reads the profile
mode fields (`ChromeProfileMode`, `FirefoxProfileMode`) live off the
`BrowserService` it was constructed with.

### On-disk layout under `baseDir`

| Path | Written by | Source |
|---|---|---|
| `trust_hash.<family>.<mode>` | last-synced trust hash, one per resolved target store, mode `0600` | `trustHashPath`, `writeTrustHash` (`secure_browser_service.go:781`, `:799`) |
| `chrome/profile/` | isolated Chrome profile; HOME is redirected here | `buildLaunchArgs` (`secure_browser_service.go:571-577`) |
| `chrome/profile/.pki/nssdb/` | isolated Chrome NSS database | `chromeNSSDBDir` (`:698`) |
| `firefox/profile/` | isolated Firefox profile; its `cert9.db` sits directly in it | `firefoxNSSDBDir` (`:715`) |
| `firefox/certs/<sha256-fingerprint>.pem` | one PEM per CA, operator aid only | `firefoxCertsDir` (`:703`), `:461-462` |
| `firefox/policies.json` | operator aid only, not read by the launched browser | `firefoxPoliciesPath` (`:708`) |

Shared-mode Chrome writes the user's `~/.pki/nssdb` instead; no bookkeeping
file is ever written there (`targetNSSDBDir`, `:753`).

### Auto-detection candidates

`DetectBrowsers` walks a fixed per-OS list (`knownBrowsersForGOOS`,
`browser_service.go:480`): on Linux `/usr/bin/firefox`, `/usr/bin/chromium`,
`/usr/bin/chromium-browser`, `/usr/bin/google-chrome` and
`/usr/bin/brave-browser`; on macOS the Safari, Firefox, Google Chrome and
Brave app bundles; no other OS. Any other binary is reachable by passing its
path with `--browser`. Its family is then the first keyword its base name
contains (`classifyBrowser`, `secure_browser_service.go:811`): `chrome`,
`chromium`, `brave`, `edge`, `opera`, `vivaldi` for Chrome; `firefox`,
`librewolf`, `waterfox` for Firefox.

## What is absent, half-built, or misdescribed

- **Firefox trust is not established via `policies.json`/`MOZ_POLICIES_FILE`**;
  the mechanism is direct NSS `cert9.db` injection
  into the isolated profile — see [`architecture.md`](architecture.md).
  `policies.json` is still written, but only as an operator-facing artifact.
- **No REST/gRPC/network transport surface** — this feature is reachable
  only through the xkey CLI and the Wails-bound GUI service methods. See
  [`api.md`](api.md).
- **Shared-mode Firefox gets no CA injection at all** — by design
  (`secure_browser_service.go:480-486`), not a gap, but worth stating
  plainly: choosing shared mode for Firefox means the launched browser does
  not trust the xkey CA any differently than it would unlaunched.
- **GUI and CLI resolve `baseDir` through two different paths** — the GUI
  hardcodes `filepath.Join(home, ".xkey", "browsers")`
  (`resolveBrowsersDir` in `pkg/gui/app.go`) while the CLI resolves
  it through `xhome.Resolve()` (`cmd/xkey/cmd/browser.go:113-151`). In the
  common case these resolve to the same directory, but a deployment with a
  non-default `xhome` root (`XKEY_HOME`, a `.xkey-home` marker, `/etc/xkey/`)
  would see the CLI and GUI manage separate browser profile trees.
- **GUI and CLI read different `browser.json` files** — see
  [Configuration](#configuration).
- **An omitted URL is refused** — the CLI's `about:blank` default and the
  Browser panel's empty-field fallback both fail
  `urlsafety.ValidateLaunchURL`; see [`cli.md`](cli.md).

## Tests

`pkg/gui/services/browser_service_test.go`,
`secure_browser_service_test.go`, `secure_browser_extensions_test.go`;
`secure_browser_service_cov_test.go`, `secure_browser_copy_coverage_test.go`,
`secure_browser_extensions_cov_test.go`; `pkg/nssdb/nssdb_test.go`,
`nssdb_failure_test.go` (error-injection coverage for the writer),
`nssdb_damaged_db_test.go` and `nssdb_fips_test.go`;
`cmd/xkey/cmd/browser_test.go`, `browser_cov704c_test.go` and
`browser_launch_cov704c_test.go` for the CLI verb. Frontend end-to-end coverage:
`frontend/tests/e2e/browser-settings.spec.ts`,
`secure-browser.spec.ts`, `truststrap-to-browser.spec.ts`.
