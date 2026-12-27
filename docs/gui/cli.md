# xKey Desktop GUI — CLI

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The GUI has no launch subcommand of its own (`xkey app-access`, below, only
changes one of its settings) — `xkey` is one binary that launches
either the GUI or the Cobra CLI tree depending on how it is invoked. This page
documents that dispatch, implemented by `run` in `cmd/xkey/main.go`.

## Dispatch rules

| Condition | Result |
|---|---|
| `--gui` passed | Launch GUI (unless `--no-gui`, `--help` or `-h` also passed) |
| `--no-gui`, `--help`, or `-h` passed | Launch CLI |
| A subcommand is present (e.g. `xkey oath list`) and `--gui` was not passed | Launch CLI — subcommand intent overrides environment detection (`hasSubcommand`) |
| None of the above, and a GUI environment is detected | Launch GUI |
| None of the above, and no GUI environment is detected | Launch CLI |

`hasGUIEnvironment()` (through `guiEnvironmentFor`): always true on macOS and Windows;
on Linux, true only if `$DISPLAY` or `$WAYLAND_DISPLAY` is set; false on any
other `GOOS`.

```
xkey                 # GUI if a display is available, else CLI
xkey --gui           # force GUI
xkey --no-gui        # force the CLI, even when a display is available
xkey oath list        # CLI — a subcommand always means CLI intent
```

## Binaries without GUI support

A binary built without one of Wails' required tags (`production`, `dev`, or
`bindings`) cannot start the GUI. Attempting to (via `--gui` or GUI-environment
auto-detection) prints build guidance and exits with status 2 rather than
Wails' own opaque build-tag error (`printGUIBuildHelp`). Of the release
binaries, `xkey-cli` is built this way; the others hold the GUI
([../release.md](../release.md#the-binaries)):

```
xkey: this binary was built without GUI support.

The Wails GUI requires one of the build tags 'production', 'dev', or 'bindings'.

Rebuild with:
  make -C xkey build-local           # recommended; installs frontend + GUI
  make -C xkey build                 # builds inside the Docker builder image

Or pass tags directly:
  cd xkey && go build -tags 'ble production codec_json' -o xkey ./cmd/xkey

Or run the CLI explicitly with --no-gui.
```

The message still names an `xkey` subdirectory; in this repository the
Makefile is at the root, so the targets are `make build-local` and
`make build`, and the direct build is
`go build -tags 'ble usb production codec_json' -o xkey ./cmd/xkey`
(the tags of `BUILD_TAGS` in `Makefile`, without the PKCS#11, WebKit and
object-store tags it adds for the build host).

## GUI-mode logging flags

When the GUI launches, `--log-level` and `--log-file` are parsed from the
CLI args *before* Wails starts, so they configure the global `slog` logger
for the whole GUI process (`initGUILogging`, called from `run`)
— the same flags the CLI subcommands use. A logging setup error prints
`logging setup error: <cause>` and exits with status 1 before the GUI starts.

## `xkey app-access status|enable|disable`

Shows or changes **local app access**, the Settings → Browser toggle "Let
other apps use my keys while xKey is open" (`cmd/xkey/cmd/app_access.go`).
It writes `local_app_access_enabled` in the GUI settings file. When it is on,
the GUI opens its IPC socket while it is open and unlocked. When it is off
(the default), nothing listens and `xkey extension serve` refuses to start.
No flags.

```
xkey app-access status    # Local app access: off
xkey app-access enable    # Local app access: on
xkey app-access disable   # Local app access: off
```

A running GUI reads the file only at startup, so restart xKey after
changing the setting here, or use the Settings toggle, which applies at
once. An unreadable settings file fails with `ErrAppAccessLoadFailed`, and a
failed write fails with `ErrAppAccessSaveFailed`.

## Browser native messaging

`xkey` invoked the way a browser launches a native-messaging host (Chrome:
`xkey chrome-extension://<id>/`; Firefox: an argument containing the host
name `com.automatethethings.xkey`, the manifest path) is rewritten to
`xkey extension host`
before dispatch (`isNativeMessagingInvocation`); this is unrelated to GUI/CLI selection
and always resolves to the CLI's `extension host` command. See
[../autofill/cli.md](../autofill/cli.md).
