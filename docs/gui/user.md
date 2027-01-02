# xKey Desktop GUI — User Guide

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Launching it

```
xkey            # launches the GUI if a display is available, otherwise the CLI
xkey --gui      # force the GUI
xkey --no-gui   # force the CLI, even with a display available
```

The release binaries `xkey-<version>-linux-<arch>` and
`xkey-<version>-linux-<arch>-fips` hold the desktop app. They need GTK 3 and
WebKitGTK 4.1:

```
sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0   # Debian 12 or later, Ubuntu 24.04 or later
sudo dnf install gtk3 webkit2gtk4.1               # Fedora
```

The `xkey-cli` binaries have no desktop app and need no library; take one of
them for a server without a desktop. Releases up to `v0.67.29-alpha`
have no desktop app in any binary.

To build the app from a checkout of this repository and start it from there:

```
make build   # needs Docker; without it use make build-local (needs Node.js and the webkit, libusb and bluetooth development packages)
build/bin/xkey --gui
```

Running any subcommand (`xkey oath list`, `xkey fido2`, ...) always uses the
CLI, regardless of display. See [cli.md](cli.md) for the full dispatch rule
and what happens on a binary built without GUI support.

## First run

The first launch walks you through the **Setup Wizard** — see
[../setup-wizard/](../setup-wizard/) for quick vs. manual personal setup and
enterprise SO provisioning. Everything below assumes setup is complete.

## Getting around

The GUI is organized as a set of views, one per capability area: Dashboard,
Pairing (phone), FIDO2, OATH, PIV, TPM 2.0 (only when a TPM is found), SSH,
Passwords, Certificates, Keys, Sealed Data, OIDC, ACME, Browser, API Explorer, Trust Store,
Audit Log, Admin, and Settings. Which of these are visible depends on what
you have set up and on the mode: Admin is available in personal mode; in
enterprise mode the Admin view is hidden, and the enterprise policy can hide
others such as Audit Log. OIDC and API Explorer appear only when developer
tools are turned on.

## System tray

If your desktop supports it, xkey runs a tray icon with quick status and
actions: connection status, a Phone submenu (connect/disconnect/attest),
managed-key count, storage status, a FIDO2 submenu (start/stop the phone
bridge, Credentials), OATH, PIV and TPM entries, and Settings and Audit Log
entries. The FIDO2 Credentials, OATH Accounts, PIV, TPM, Settings and Audit Log
entries show the main window. They do not switch the page yet, so the open page
stays selected.
Closing the main window hides it to the tray rather than quitting, unless you
choose Quit from the tray menu. This is the `auto_tray` setting, on by
default; with it off there is no tray icon, and closing the window quits.

## Pairing a phone

See [../phone/user.md](../phone/user.md) — pairing itself, attestation, and
using the phone as your FIDO2 key backend. In the GUI this is the
**Pairing** view.

## Settings

Theme (light/dark/system), window behavior, and the settings covered in each
feature's own user guide (barrier/seal, PIN, SSH, autofill, and so on) live
under **Settings**. Application-lock behavior is covered by `AppLockService`
([engineering.md](engineering.md)); if you have a barrier, locking the app
seals it and unlocking the app unseals it.

### Let other apps use your keys

Off by default. Turn on **Settings → Browser → Let other apps use my keys
while xKey is open** (or run `xkey app-access enable` and restart xKey) to
let the browser extension and the PKCS#11 module reach your keys. xKey then
opens a private local socket, only while it is open and unlocked. Locking
xKey, sealing the barrier, turning the setting off or quitting removes the
socket at once.

## Working with no network

The window works with no network. Its pages, pictures and fonts (Inter and
JetBrains Mono) are all in the program, so opening a screen asks no server
for anything.

xKey makes a network request only for something you do or have set up:

- **Your xkmsd server** (**Settings → Server Connection**): when you connect,
  and for what you do while connected. With **Auto-connect** on, xKey also
  connects each time it starts. It is off by default.
- **OIDC**: when you log in to a provider or ask for a new token. A provider
  with an **Auto-Refresh** interval gets new tokens on its own after a login;
  0 turns this off.
- **SSH**, **ACME**, and an import in the **Trust Store** from a server: the
  hosts you name there.
- **API Explorer**: the request you send. The preview of an answer that is a
  web page loads nothing that the page names on a server, such as its
  pictures, styles or scripts, so it can look plainer than in a browser. A
  link in it that opens a new window still makes its request when you click it.
- **A cloud key service or storage**, if you set one up.

The SSH console in the window talks to xKey itself over `127.0.0.1`; this does
not leave your computer. A web address that you open from xKey opens in your
browser, which makes its own requests.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `xkey` opens a terminal help screen instead of the window | No display detected (`$DISPLAY`/`$WAYLAND_DISPLAY` unset on Linux), or a subcommand was given. Use `xkey --gui` to force it. |
| "this binary was built without GUI support" | It is an `xkey-cli` binary, or a release without the desktop app (`v0.67.18-alpha` is one). Install `xkey-<version>-linux-<arch>` of a newer release, or rebuild from the repository root with `make build-local`, or with `-tags 'ble usb production codec_json'` (the build tags of `BUILD_TAGS` in `Makefile`, without the PKCS#11, WebKit and object-store tags it adds for the build host) — see [cli.md](cli.md) |
| "error while loading shared libraries", with `libwebkit2gtk-4.1.so.0` or `libgtk-3.so.0` | GTK 3 or WebKitGTK 4.1 is not installed: see [Launching it](#launching-it) for the packages. On a server without a desktop use `xkey-cli` |
| The Admin view is missing | xKey is in enterprise mode, where the Admin view is always hidden; it is shown only in personal mode |
| The browser extension or PKCS#11 module cannot reach xKey | Local app access is off, or xKey is locked or closed. Turn the setting on and unlock xKey |
| A view's action fails with a barrier-related error | A barrier is initialized on this host but not currently unsealed. Open the Dashboard: it opens the **Unseal Barrier** dialog when the barrier is sealed. If you cancelled the dialog, choose **Unseal barrier** there. You can also lock xKey and unlock it again with the password or PIN you unlock xKey with; unlocking also unseals the barrier. `xkey barrier unseal` runs in its own process and does not unseal the window's barrier |

## See also

- [../phone/user.md](../phone/user.md) — phone pairing and attestation
- [../setup-wizard/](../setup-wizard/) — first-run setup
- [../seal/user.md](../seal/user.md) — the barrier and auto-unseal
