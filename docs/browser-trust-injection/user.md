# Browser Trust Injection — User Guide

> **Status: NORMATIVE** · Feature: `browser-trust-injection` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Launch a browser that trusts your xkey CA

The trust store must hold at least one certificate first:

```
xkey trust add /path/to/ca.pem --purpose user-ca
xkey browser launch https://internal.example.com
```

`xkey` auto-detects the first available Chrome- or Firefox-family browser,
syncs the certificates in your xkey trust store into that browser's certificate
database, and opens the URL. Without a URL it opens a blank page. A certificate
that cannot be added is logged as a warning and the launch continues; the next
launch tries again. The certificate count that the launch prints leaves it out.
Firefox with a shared profile gets no
certificates. A URL must be an `http` or `https` URL with a host, and the
trust store must hold at least one certificate. `xkey browser launch` reads
only the local trust store. When an xkmsd server is configured, `xkey trust
add` writes to the server's store instead, and the launch does not see that
certificate.

Auto-detection checks fixed paths in this order: on Linux
`/usr/bin/firefox`, `/usr/bin/chromium`, `/usr/bin/chromium-browser`,
`/usr/bin/google-chrome`, `/usr/bin/brave-browser`; on macOS the Firefox,
Google Chrome and Brave app bundles. So on Linux an installed Firefox is
picked before Chrome. Any other browser needs `--browser`. The family is
read from the binary's name: Chrome family for names containing `chrome`,
`chromium`, `brave`, `edge`, `opera` or `vivaldi`; Firefox family for
`firefox`, `librewolf` or `waterfox`.

```
xkey browser launch --browser /usr/bin/firefox https://internal.example.com
```

## Isolated vs. shared profiles

By default, `xkey browser launch` opens the browser with a dedicated,
isolated profile under `~/.xkey/browsers/<family>/profile/` (the CLI uses
`$XKEY_HOME/browsers/` instead when `XKEY_HOME` is set) — separate
bookmarks, history, and extensions from your normal browsing. This is the
recommended mode for anything security-sensitive.

Switch a family to **shared mode** (your existing default browser profile,
with xkey's CA certificates injected into it) from the GUI's Browser panel,
per-family. The GUI and `xkey browser launch` both keep this in
`~/.xkey/config/browser.json` (`$XKEY_HOME/config/browser.json` when set), so
a mode chosen in the GUI also applies to the CLI. Until that file exists, both
read the file of earlier versions, `~/.config/xkey/browser.json` (the OS config
directory). Without the GUI, set
`chrome_profile_mode` / `firefox_profile_mode` to `shared` in the file.
There is no CLI flag for this — see [`cli.md`](cli.md).

Shared-mode Chrome injects certificates into your real
`~/.pki/nssdb`. **Shared-mode Firefox does not inject anything** — xkey will
not modify your real Firefox profile's certificate database, by design.

## Bring browser-automation extensions into the isolated profile

If your isolated Chrome profile needs an extension you already have
installed in your normal Chrome profile (a browser-automation extension is
the motivating example):

```
xkey browser launch --include-extensions https://app.local
```

Restrict to specific extensions:

```
xkey browser launch --include-extensions --extension <extension-id> https://app.local
```

Only the extension's own files, its registration entry in `Preferences` /
`Secure Preferences`, its `chrome.storage.local`/IndexedDB state, and your
user-level native-messaging host manifests (with a wrapper that restores
your real `HOME` for the host) are copied — cookies, history, and everything
else from your source profile stay there. The source profile defaults to
`~/.config/google-chrome/Default`; `--source-profile <dir>` picks another.
This only works for Chrome-family browsers in isolated mode; any other
combination fails with
`secure_browser: extension import is only supported for Chrome in isolated mode`.

## Certificates go stale — when do they resync?

If you're using the desktop GUI, adding, importing, or removing a certificate
in the trust store view automatically resyncs every managed browser's certificate
store, with no extra step. If you're driving everything from the CLI, a
resync happens automatically the next time you run `xkey browser launch`
after the trust store has changed — there is no
separate "resync now" verb.

When the automatic resync in the GUI ends with an error, the window shows a
warning. Your change to the trust store is saved, but the browsers may not
trust a new certificate yet, or may still trust a removed one. The window also
warns when the GUI opens a link with the trust bundle turned on and the resync
before it ends with an error; the browser still opens. The warnings name no
file and no cause: those are in the log.

## Troubleshooting

- **A launched "trusted" browser still shows a certificate warning.** Confirm
  you launched it through `xkey browser launch` (or the GUI's launch button)
  rather than the browser's normal shortcut — untouched browser launches get
  no certificate injection at all. If you recently flipped a family between
  isolated and shared mode, close the browser and launch it again through
  xKey after changing the mode; every launch checks the current mode's
  store first and syncs it when it is out of date or missing. Firefox in
  shared mode has no such store and gets no certificates.
- **Firefox specifically.** If a system-wide Firefox policy
  deployment reads `~/.xkey/browsers/firefox/policies.json`, note that the *launched* isolated-profile
  Firefox does not depend on that file at all — it reads its own profile's
  certificate database directly. The `policies.json` file is written for
  operators who want to deploy the trust bundle through Firefox's supported
  system-wide policy mechanism separately; it is not what makes
  `xkey browser launch --browser /usr/bin/firefox` work.
