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
The URL must be an `http` or `https` URL with a host: the service checks it
with `urlsafety.ValidateLaunchURL` before handing it to the browser and
fails with `secure_browser: URL failed launch validation` otherwise. When
`url` is omitted the command passes `about:blank` (`browser.go:108-111`),
which that check refuses, so in practice a URL is required. The launch also
fails when the trust store holds no certificates
(`secure_browser: no certificates in trust store`).

| Flag | Type | Default | Notes |
|---|---|---|---|
| `--browser` | string | `""` | absolute path to a browser binary; empty auto-detects the first available Chrome- or Firefox-family browser; a binary whose name is neither family fails with `secure_browser: unrecognized browser family` |
| `--include-extensions` | bool | `false` | import user-installed extensions from the system default Chrome profile; Chrome + isolated mode only. `"include_extensions": true` in `browser.json` turns it on as well |
| `--extension` | string (repeatable) | none | restrict `--include-extensions` to specific extension IDs; default is all |
| `--source-profile` | string | `""` | source Chrome profile directory to import extensions from; default `~/.config/google-chrome/Default` |

(`browser.go:78-89`.)

```bash
# Auto-detect and launch with trust store certificates injected
xkey browser launch https://example.com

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
(`ErrBrowserLaunchFailed`) (`browser.go:31-32`, `:155-164`).

Output reports the resolved family, profile mode, and certificate/extension
counts. The certificate count is the number in the trust store, not the number
added to the browser: a certificate that could not be added is only logged, and
Firefox with a shared profile gets none. Examples: `Launched chrome (isolated
mode, 4 certificates)` or, when extensions were imported, `Launched chrome
(isolated mode, 4 certificates, 2 extensions)` (`browser.go:178-186`).

## What this command does not expose

There is no `--mode` flag to force isolated vs. shared profile mode from the
CLI — that is configured through `BrowserConfig.ChromeProfileMode` /
`FirefoxProfileMode` (JSON keys `chrome_profile_mode` / `firefox_profile_mode`,
values `isolated` or `shared`, default `isolated`), persisted at
`<xkey-home>/config/browser.json`, which this command group has no verb to
edit directly. The GUI's Browser panel (`frontend/src/views/Browser.svelte`)
edits the GUI's own copy, `<os-config-dir>/xkey/browser.json`, which this
command does not read; see [`user.md`](user.md) and
[`engineering.md`](engineering.md#configuration).
There is also no `xkey browser rebuild`
verb — a forced resync happens automatically on trust-store mutation inside
the GUI process (`SetOnMutate`), or implicitly on the next `launch` whose
trust hash has changed or whose `cert9.db` is missing; a CLI-only workflow
that mutates the trust store without ever launching a browser through this command will not proactively
resync a browser's certificate store until the next `launch`.
