# Browser Trust Injection — CLI

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Group: `browser`. Source: `cmd/xkey/cmd/browser.go`.

## `xkey browser launch`

```
xkey browser launch [url] [flags]
```

Detects or resolves the target browser, synchronizes CA certificates from the
xkey trust store into that browser's certificate store, and launches it.
When `url` is omitted the command passes `about:blank`
(`browser.go:112-115`) and the browser opens a blank page. Any other URL must
be an `http` or `https` URL with a host: the service checks it with
`urlsafety.ValidateLaunchURL` before handing it to the browser and fails with
`secure_browser: URL failed launch validation` otherwise. The launch also
fails when the trust store holds no certificates
(`secure_browser: no certificates in trust store`).

| Flag | Type | Default | Notes |
|---|---|---|---|
| `--browser` | string | `""` | absolute path to a browser binary; empty auto-detects the first available Chrome- or Firefox-family browser; a binary whose name is neither family fails with `secure_browser: unrecognized browser family` |
| `--include-extensions` | bool | `false` | import user-installed extensions from the system default Chrome profile; Chrome + isolated mode only. `"include_extensions": true` in `browser.json` turns it on as well |
| `--extension` | string (repeatable) | none | restrict `--include-extensions` to specific extension IDs; default is all |
| `--source-profile` | string | `""` | source Chrome profile directory to import extensions from; default `~/.config/google-chrome/Default` |

(`browser.go:82-93`.)

```bash
# Auto-detect and launch with trust store certificates injected
xkey browser launch https://example.com

# Open a blank page
xkey browser launch

# A specific browser binary
xkey browser launch --browser /usr/bin/firefox https://internal.corp.local
xkey browser launch --browser /usr/bin/brave-browser https://myapp.local

# Import browser-automation extensions into the isolated Chrome profile
xkey browser launch --include-extensions https://app.local
xkey browser launch --include-extensions --extension <extension-id> https://app.local
```

When `--browser` is empty, the command first prints the detected browser,
`Auto-detected: <name> (<path>)`; if none is found it fails with
`browser: no Chrome or Firefox browsers detected` (`ErrBrowserNoBrowsers`).
Any other failure is wrapped in `browser: launch failed`
(`ErrBrowserLaunchFailed`) (`browser.go:31-32`, `:158-167`).

Output reports the resolved family, profile mode, and certificate/extension
counts. The certificate count is the number of trust-store certificates in the
browser's certificate database after the sync. A certificate that could not be
added is logged and not counted, and the next launch tries it again. Firefox
with a shared profile gets none. Examples: `Launched chrome (isolated
mode, 4 certificates)`, when extensions were imported `Launched chrome
(isolated mode, 4 certificates, 2 extensions)`, or when the count is zero
`Launched firefox (shared mode, no certificates injected)`
(`browser.go:181-194`).

## What this command does not expose

There is no `--mode` flag to force isolated vs. shared profile mode from the
CLI — that is configured through `BrowserConfig.ChromeProfileMode` /
`FirefoxProfileMode` (JSON keys `chrome_profile_mode` / `firefox_profile_mode`,
values `isolated` or `shared`, default `isolated`), persisted at
`<xkey-home>/config/browser.json`, which this command group has no verb to
edit directly. The GUI's Browser panel (`frontend/src/views/Browser.svelte`)
edits the same file, so a mode set there applies to this command too; see
[`user.md`](user.md) and
[`engineering.md`](engineering.md#configuration).
There is also no `xkey browser rebuild`
verb — a forced resync happens automatically on trust-store mutation inside
the GUI process (`SetOnMutate`), or implicitly on the next `launch` whose
trust hash has changed, whose last sync was incomplete, or whose `cert9.db` is
missing; a CLI-only workflow
that mutates the trust store without ever launching a browser through this command will not proactively
resync a browser's certificate store until the next `launch`.
