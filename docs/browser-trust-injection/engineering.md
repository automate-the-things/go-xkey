# Browser Trust Injection — Engineering Contract

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `pkg/gui/services`

- `NewBrowserService(configPath string, logger *slog.Logger) (*BrowserService,
  error)` (`browser_service.go:182-216`). Empty `configPath` defaults to
  `~/.xkey/config/browser.json`. `BrowserConfig` fields:
  `DefaultBrowser string` (default `BrowserSystem = "system"`),
  `CustomCommand string`, `IncludeTrustBundle bool`,
  `ChromeProfileMode`/`FirefoxProfileMode string` (`ProfileModeIsolated =
  "isolated"` default, or `ProfileModeShared = "shared"`),
  `IncludeExtensions bool` (`browser_service.go:62-91`; JSON keys `default_browser`,
  `custom_command`, `include_trust_bundle`, `chrome_profile_mode`,
  `firefox_profile_mode`, `include_extensions`).
- `NewSharedBrowserService(logger *slog.Logger) (*BrowserService, error)`,
  `BrowserConfigPath() (string, error)` and `BrowserConfigSource() (string,
  error)` (`browser_service.go:124-177`) — the service on the `browser.json`
  that the GUI and the CLI share, the path it is saved to, and the path it is
  read from; see [Configuration](#configuration).
- `BrowserService.OpenURL(url string) error`, `GetConfig()`/`SetConfig()`,
  `DetectBrowsers() []BrowserInfo`, `SetTrustSyncer(TrustSyncer)`,
  `SetTrustBundlePath(path string)`/`GetTrustBundlePath()`,
  `SetContext(ctx context.Context)`.
- `TrustSyncer` interface: `Rebuild() error` — `*SecureBrowserService`
  satisfies it (`browser_service.go:46-50`).
- `NewSecureBrowserService(baseDir string, browserSvc *BrowserService,
  trustSvc *TrustService, logger *slog.Logger) *SecureBrowserService`
  (`secure_browser_service.go:158-177`).
- `SecureBrowserService.LaunchBrowser(browserPath, url string)
  (*LaunchResult, error)` and `LaunchBrowserWithOptions(browserPath, url
  string, opts LaunchOptions) (*LaunchResult, error)`
  (`secure_browser_service.go:191-312`). `LaunchOptions{IncludeExtensions
  bool, ExtensionIDs []string, SourceProfile string}`
  (`secure_browser_service.go:81-99`). `LaunchResult{Browser, Family, Mode
  string, CertCount, PID, ExtensionsImported int}`
  (`secure_browser_service.go:65-76`). `CertCount` is the number of
  trust-store certificates in the target store after the sync, and 0 when the
  mode has no store (`syncForLaunch`, `secure_browser_service.go:366-383`).
  Both launch methods accept exactly `about:blank`, refuse any other URL
  that `urlsafety.ValidateLaunchURL` rejects (anything but `http`/`https`
  with a host) with `ErrSecureBrowserInvalidURL`, and refuse an empty trust
  store with `ErrSecureBrowserNoCerts`.
- `SecureBrowserService.DetectBrowsers() []BrowserInfo` — like
  `BrowserService.DetectBrowsers` but filtered to browsers `classifyBrowser`
  can place in the Chrome or Firefox family, and without the `system` entry
  (`secure_browser_service.go:317-330`).
- `SecureBrowserService.Rebuild() error` — force-resyncs both families
  regardless of the trust hash (`secure_browser_service.go:335-364`).
- `SecureBrowserService.SetContext(ctx context.Context)` — the Wails startup
  hook (`secure_browser_service.go:180-182`).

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
  writes** (`nssdbCertLabelPrefix`, `secure_browser_service.go:54-56`), so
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
  `secure_browser_service.go:790-799`) — the trust-hash file itself always
  lives under xkey's own `baseDir`, never inside the user's real NSS
  directory.
- **The trust hash is stored only after a complete sync.** A certificate that
  cannot be added is logged and skipped (`writeCertificates`,
  `secure_browser_service.go:466-502`). The launch continues, any stored hash
  is removed, and the next launch writes the store again (`recordSync`,
  `secure_browser_service.go:385-399`).
- **`Writer.Close()` is idempotent**: the first call sets `closed` and
  closes both databases; later calls return `nil`. `AddTrustedCA` and
  `RemoveByPrefix` on a closed writer return `ErrWriterClosed`
  (`nssdb.go:227-228`, `:284-285`, `:406-423`).
- **Extension import only fires for Chrome in isolated mode.** Any other
  combination (Firefox, or Chrome in shared mode) returns
  `ErrSecureBrowserExtImportUnsupported` before any extension file is
  copied; the certificate sync has already run by then
  (`secure_browser_service.go:264-267`).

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

`BrowserConfig` is JSON-persisted at `<xkey-home>/config/browser.json`,
resolved via `xhome.Resolve()` (`BrowserConfigPath`). The GUI and the CLI both
use this file, so a profile mode set in the GUI's Browser panel also applies
to `xkey browser launch`. While the file does not exist, both read the one that
earlier versions of the GUI kept at `<os-config-dir>/xkey/browser.json`
(`~/.config/xkey/browser.json` on Linux; `BrowserConfigSource`). That earlier
file is only read: a changed configuration is saved to the shared path.
When a file fails to load, the GUI deletes it and starts with defaults
(`openBrowserService` in `pkg/gui/app.go`), and the CLI launch fails. When the
xKey home cannot be resolved, the GUI uses the file in the OS config directory.
`NewBrowserService("")` defaults to `~/.xkey/config/browser.json`.
There is no separate on-disk configuration file for
`SecureBrowserService`; its only configuration input is `baseDir` (GUI:
`~/.xkey/browsers`; CLI: `<xkey-home>/browsers`), and it reads the profile
mode fields (`ChromeProfileMode`, `FirefoxProfileMode`) live off the
`BrowserService` it was constructed with.

### On-disk layout under `baseDir`

| Path | Written by | Source |
|---|---|---|
| `trust_hash.<family>.<mode>` | trust hash of the last complete sync, one per resolved target store, mode `0600`; removed after an incomplete sync | `trustHashPath`, `writeTrustHash` (`secure_browser_service.go:838`, `:856`) |
| `chrome/profile/` | isolated Chrome profile; HOME is redirected here | `buildLaunchArgs` (`secure_browser_service.go:628-634`) |
| `chrome/profile/.pki/nssdb/` | isolated Chrome NSS database | `chromeNSSDBDir` (`:755`) |
| `firefox/profile/` | isolated Firefox profile; its `cert9.db` sits directly in it | `firefoxNSSDBDir` (`:772`) |
| `firefox/certs/<sha256-fingerprint>.pem` | one PEM per CA, operator aid only | `firefoxCertsDir` (`:760`), `:542-543` |
| `firefox/policies.json` | operator aid only, not read by the launched browser | `firefoxPoliciesPath` (`:765`) |

Shared-mode Chrome writes the user's `~/.pki/nssdb` instead; no bookkeeping
file is ever written there (`targetNSSDBDir`, `:810`).

### Auto-detection candidates

`DetectBrowsers` walks a fixed per-OS list (`knownBrowsersForGOOS`,
`browser_service.go:540`): on Linux `/usr/bin/firefox`, `/usr/bin/chromium`,
`/usr/bin/chromium-browser`, `/usr/bin/google-chrome` and
`/usr/bin/brave-browser`; on macOS the Safari, Firefox, Google Chrome and
Brave app bundles; no other OS. Any other binary is reachable by passing its
path with `--browser`. Its family is then the first keyword its base name
contains (`classifyBrowser`, `secure_browser_service.go:868`): `chrome`,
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
  (`secure_browser_service.go:561-567`), not a gap, but worth stating
  plainly: choosing shared mode for Firefox means the launched browser does
  not trust the xkey CA any differently than it would unlaunched.
- **GUI and CLI resolve `baseDir` through two different paths** — the GUI
  hardcodes `filepath.Join(home, ".xkey", "browsers")`
  (`resolveBrowsersDir` in `pkg/gui/app.go`) while the CLI resolves
  it through `xhome.Resolve()` (`cmd/xkey/cmd/browser.go:117-154`). In the
  common case these resolve to the same directory, but a deployment with a
  non-default `xhome` root (`XKEY_HOME`, a `.xkey-home` marker, `/etc/xkey/`)
  would see the CLI and GUI manage separate browser profile trees.

## Tests

`pkg/gui/services/browser_service_test.go`,
`secure_browser_service_test.go`, `secure_browser_extensions_test.go`;
`secure_browser_service_cov_test.go`, `secure_browser_copy_coverage_test.go`,
`secure_browser_extensions_cov_test.go`; `pkg/nssdb/nssdb_test.go`,
`nssdb_failure_test.go` (error-injection coverage for the writer),
`nssdb_damaged_db_test.go` and `nssdb_fips_test.go`;
`cmd/xkey/cmd/browser_test.go`, `browser_cov704c_test.go` and
`browser_launch_cov704c_test.go` for the CLI verb;
`pkg/gui/app_startup_test.go` for the `browser.json` the GUI starts with. Frontend end-to-end coverage:
`frontend/tests/e2e/browser-settings.spec.ts`,
`secure-browser.spec.ts`, `truststrap-to-browser.spec.ts`.
