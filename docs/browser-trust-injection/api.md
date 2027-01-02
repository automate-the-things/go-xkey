# Browser Trust Injection — API

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

**No REST, gRPC, QUIC, or MCP surface.** This feature is reachable only
through the `xkey` CLI (see [`cli.md`](cli.md)) and the Wails IPC bindings
the desktop GUI's frontend calls. It has no network transport because it has
no remote caller: the browser it launches and the trust store it reads both
live on the same machine as the GUI/CLI process.

## Wails-bound service methods

Two Go services are bound to the frontend via Wails and exposed as generated
TypeScript bindings under `frontend/wailsjs/go/services/`:

### `BrowserService` (`frontend/wailsjs/go/services/BrowserService.d.ts`)

| Method | TypeScript signature |
|---|---|
| `DetectBrowsers` | `() Promise<BrowserInfo[]>` |
| `GetConfig` | `() Promise<BrowserConfig>` |
| `SetConfig` | `(BrowserConfig) Promise<void>` |
| `GetTrustBundlePath` | `() Promise<string>` |
| `SetTrustBundlePath` | `(string) Promise<void>` |
| `OpenURL` | `(string) Promise<void>` |
| `SetContext` | `(context.Context) Promise<void>` — Wails startup lifecycle hook, not caller-invoked |
| `SetTrustSyncer` | `(TrustSyncer) Promise<void>` — exported for the Go-side wiring below; generated but not meaningful to call from the frontend |

### `SecureBrowserService` (`frontend/wailsjs/go/services/SecureBrowserService.d.ts`)

| Method | TypeScript signature |
|---|---|
| `DetectBrowsers` | `() Promise<BrowserInfo[]>` — `BrowserService.DetectBrowsers` minus the `system` entry and any binary that is not Chrome- or Firefox-family |
| `LaunchBrowser` | `(browserPath: string, url: string) Promise<LaunchResult>` |
| `LaunchBrowserWithOptions` | `(browserPath: string, url: string, opts: LaunchOptions) Promise<LaunchResult>` |
| `Rebuild` | `() Promise<void>` |
| `SetContext` | `(context.Context) Promise<void>` |

`LaunchResult` carries explicit `json` tags — `browser`, `family`, `mode`,
`cert_count`, `pid`, `extensions_imported`
(`secure_browser_service.go:65-76`) — so the frontend sees exactly those
snake_case keys. `cert_count` is the number of trust-store certificates in
the browser's certificate database after the sync: a certificate that could
not be added is not counted, and Firefox in shared mode reports `0`.
`LaunchOptions` (`secure_browser_service.go:81-99`) has no
`json` tags of its own, so Wails marshals its fields under their Go names:
the generated `frontend/wailsjs/go/models.ts` declares `IncludeExtensions`,
`ExtensionIDs` and `SourceProfile`.

Both launch methods require either exactly `about:blank` or an
`http`/`https` URL with a host (checked by `urlsafety.ValidateLaunchURL`;
`ErrSecureBrowserInvalidURL` otherwise), and a non-empty trust store
(`ErrSecureBrowserNoCerts`). The Browser panel sends `about:blank` when its
URL field is empty, which opens a blank page.

The frontend calls these through the `callBackend` / `callBackendWithError`
helpers from `$lib/api/backend` (`frontend/src/views/Browser.svelte:95-176`:
`SecureBrowserService.DetectBrowsers`, `BrowserService.GetConfig` /
`SetConfig`, `SecureBrowserService.LaunchBrowser`), not by importing
the generated bindings directly in every call site — that indirection is a
frontend implementation detail, not part of this feature's contract.

## GUI wiring

`pkg/gui/app.go` constructs `BrowserService` from the `browser.json` that the
app shares with the CLI (`openBrowserService`; a config that fails to load is
deleted and the service rebuilt with defaults; see
[`engineering.md`](engineering.md#configuration)), then
`SecureBrowserService`, wires `browserSvc.SetTrustSyncer(secureBrowserSvc)`
so `BrowserService.OpenURL`'s optional trust-bundle sync
(`IncludeTrustBundle`) reaches the browser certificate stores rather than
only `SSL_CERT_FILE`, and registers `trustSvc.SetOnMutate(func() {
secureBrowserSvc.Rebuild() })` so every certificate that `TrustService` adds,
imports or removes resyncs both browser families immediately. A manufacturer
CA imported with `TPMService.ImportManufacturerCA` does not start a resync;
the next launch syncs it.

## Embedded Go usage

Both services are ordinary exported Go types; embedding the go-xkey
`pkg/gui/services` package does not require Wails:

```go
browserSvc, _ := services.NewBrowserService("", logger)
trustSvc := services.NewTrustService(store)
secureSvc := services.NewSecureBrowserService(baseDir, browserSvc, trustSvc, logger)

result, err := secureSvc.LaunchBrowserWithOptions("/usr/bin/google-chrome", "https://example.com",
    services.LaunchOptions{})
```

See [`engineering.md`](engineering.md) for the full method and error
surface.
