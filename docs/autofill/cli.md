# Browser Extension AutoFill — CLI

> **Status: NORMATIVE** · Feature: `autofill` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Every flag below is read from `cmd/xkey/cmd/extension.go`/`extension_serve.go`'s
`init()` and matches `xkey extension <verb> --help` built from this
checkout. `--socket` is the root command's persistent flag, so every
`xkey extension` verb accepts it; it matters to `host` and `serve`. See [architecture.md](architecture.md) for the native-messaging
and pairing concepts these verbs manage.

## `xkey extension install [chrome|firefox|all]`

Installs the native messaging manifest so a browser can launch the host.
`chrome` installs to every detected Chromium-based browser (Chrome,
Brave, Chromium, Edge, Opera, Vivaldi), `firefox` to every detected
Firefox-family browser (Firefox, LibreWolf, Waterfox); `all` is the default.
With `--profile-dir`, two xKey instances run by the same OS user can each pair
with their own Chrome profile.

| Flag | Default | Description |
|---|---|---|
| `--allowed-origin` | | Override the Chrome extension origin (e.g. for an unpacked dev build's generated ID) |
| `--profile-dir` | | Pair one Chrome profile's user-data directory with this xKey instance: the manifest goes into that profile and launches a generated script, under this instance's home, that pins the host to this instance's socket and data. Requires the `chrome` argument (`ErrExtensionProfileDirChromeOnly` otherwise) |

```bash
xkey extension install
xkey extension install chrome
xkey extension install firefox
xkey extension install chrome --allowed-origin "chrome-extension://your_extension_id/"
xkey extension install chrome --profile-dir ~/agents/agent-a/chrome-profile
```

## `xkey extension uninstall [chrome|firefox|all]`

Removes the manifest(s). A missing manifest is reported, not an error.

| Flag | Default | Description |
|---|---|---|
| `--profile-dir` | | Remove the manifest written by `install --profile-dir` for that profile. Requires the `chrome` argument |

```bash
xkey extension uninstall
xkey extension uninstall chrome
xkey extension uninstall chrome --profile-dir ~/agents/agent-a/chrome-profile
```

## `xkey extension status`

Table of manifest installation status per detected browser (each Chromium
and Firefox derivative is listed on its own line). A browser with no
configuration directory is not listed.

```bash
xkey extension status
# BROWSER    INSTALLED  PATH
# Chrome     yes        /home/alice/.config/google-chrome/NativeMessagingHosts/com.automatethethings.xkey.json
# Firefox    no         /home/alice/.mozilla/native-messaging-hosts/com.automatethethings.xkey.json
```

## `xkey extension host` (hidden; invoked by the browser)

Runs the native messaging host process for one browser-launched connection.
Not intended to be run manually.

| Flag | Default | Description |
|---|---|---|
| `--socket` (global) | auto-detect | IPC socket path |
| `--no-pairing` | `false` | Skip extension identity verification (development only) |

## `xkey extension unpair`

Removes the paired browser-extension Ed25519 identity, requiring a fresh
pairing ceremony before the extension can reconnect. No flags.

```bash
xkey extension unpair
```

## `xkey extension pair-status`

Shows whether any extension is paired, and each paired origin's pairing
timestamp. No flags.

```bash
xkey extension pair-status
```

## `xkey extension serve`

Runs a production-grade headless autofill IPC server — the non-GUI
equivalent of the desktop app's extension-facing side, for servers and SSH
sessions with no desktop environment.

It requires local app access, the same setting the GUI's socket follows (see
[../gui/cli.md](../gui/cli.md)). When the setting is off, `serve` checks it
before anything else and exits with `ErrServeLocalAppAccessDisabled`
(the first step of `runExtensionServe`): it opens no socket and creates nothing. An
unreadable settings file fails with `ErrAppAccessLoadFailed`; when the policy
seal in the config directory cannot be looked up either, the error is
`ErrServePolicyRefused`. Unlike the GUI,
`serve` keeps its socket for as long as it runs.

| Flag | Default | Description |
|---|---|---|
| `--socket` (global) | auto-detect | IPC Unix socket path |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--log-file` | stderr | Log file path |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input |
| `--barrier-password-file` | | Read the barrier password from a file (first line) |
| `--no-barrier` | `false` | Plain file storage, no encryption (testing/development) |
| `--auto-lock-minutes` | `15` | Inactivity lock timeout (`0` disables) |
| `--pin-state` | | PIN state directory path |
| `--no-auth` | `false` | Disable CTAP2 authentication for autofill (credentials returned without PIN/touch). Ignored with a warning when the enterprise policy requires authentication. When the policy does not require it but sets `user_can_configure_extension` to `false`, `serve` refuses to start (`ErrServeNoAuthRefused`) |
| `--no-pairing` | `false` | No effect on `serve`, which only logs it: the browser starts `xkey extension host`, which does the pairing check (`xkey extension host --no-pairing` turns it off) |
| `--so-pin-stdin` | `false` | Read the SO PIN from stdin, to verify a sealed enterprise policy (no `--so-pin` value flag exists, deliberately — see `xkey pin --help`) |
| `--tpm-device` | `$TPM_DEVICE_PATH` or `/dev/tpmrm0` | TPM device for the `tpm2` barrier strategy, the sealed token PIN of the `pkcs11` strategy, and a user PIN kept in the TPM; a software TPM (swtpm) is named by its socket path (`*.sock`), its address `tcp://host:port`, or its device path |

The barrier password comes from, in order, `--barrier-password-stdin`,
`--barrier-password-file`, `XKEY_BARRIER_PASSWORD`, and a no-echo prompt when
stdin is a terminal (`resolveBarrierPassword`, `cmd/xkey/cmd/extension_serve.go`). There is no
`--barrier-password` value flag.

The barrier strategy is read from the stored root key:

- `software` (Argon2id passphrase) uses the barrier password. With no barrier
  initialized yet, `serve` initializes one with this strategy.
- `tpm2` tries the TPM auto-unseal policy first, then a direct TPM unseal
  with an empty password, which works only for a barrier created without a
  password; `xkey barrier init` always sets one, so a `tpm2` barrier it made
  needs an enrolled auto-unseal policy (`xkey tpm policy auto-unseal`).
- `pkcs11` releases the token PIN that `xkey barrier init` sealed under the
  TPM platform policy, so no one types it.
- `aws_kms`, `gcp_kms`, `azure_kv` and `vault` rebuild the backend from the
  settings `xkey barrier init` saved and use the provider's credentials; see
  [../seal/cli.md](../seal/cli.md).
- `shamir` is refused with `ErrServeShamirStrategyUnavailable`: a headless
  process cannot collect an operator quorum. Unseal with `xkey barrier unseal`.
  See [engineering.md](engineering.md)'s error table.

With an empty `--pin-state` the PIN state lives in `<data dir>/pin`. In an
enterprise deployment with a sealed config directory, the SO policy is honoured
only after it verifies with the SO PIN (`--so-pin-stdin` or `XKEY_SO_PIN`).
With no SO PIN, `serve` starts with the built-in default policy and logs a
warning; the sealed policy, including its domain lists, is not applied. A
wrong SO PIN or an unverifiable policy stops the command
(`ErrServePolicyRefused`), and so does a failed lookup of the policy seal, with
or without an SO PIN. The default policy requires authentication, so
`--no-auth` is ignored under it. A verified policy that does not require
authentication lets `--no-auth` turn it off, unless it sets
`user_can_configure_extension` to `false`: then the command stops
(`ErrServeNoAuthRefused`); start without the flag.

The global `--socket` defaults to `$XKEY_HOME/run/xkey.sock` when `XKEY_HOME`
is set (a path too long for a Unix socket moves to a short `xkey-<hash>`
directory in the runtime directory), otherwise `$XDG_RUNTIME_DIR/xkey/xkey.sock`. Without
`XDG_RUNTIME_DIR` it uses a per-user directory: `/run/user/$SUDO_UID` under
sudo, `$TMPDIR` on macOS (`~/Library/Caches` when it is unset), `~/.xkey/run` elsewhere. It never falls back to a
shared directory such as `/tmp` (`pkg/ipc/socket.go`). The `XKEY_IPC_SOCKET`
environment variable overrides all of these.

The socket's directory must be owned by you and have mode `0700`; `serve`
creates a missing one with that mode and refuses one that does not match, so
a socket directly under `/tmp` is refused. The browser starts
`xkey extension host` without `--socket`. If you use `--socket`, set
`XKEY_IPC_SOCKET` to the same path in the browser's environment, or the
extension will not connect.

```bash
# Once: allow local apps to use your keys
xkey app-access enable

# Production: barrier-encrypted
echo -n "my-secret" | xkey extension serve --barrier-password-stdin
XKEY_BARRIER_PASSWORD=secret xkey extension serve

# Honor a sealed enterprise policy
XKEY_SO_PIN=... xkey extension serve

# Development: no barrier, no CTAP2 auth
xkey extension serve --no-barrier --no-auth

# Unseal a tpm2-strategy barrier
xkey extension serve --tpm-device /dev/tpm0
xkey extension serve --tpm-device /run/swtpm/swtpm.sock

# Custom socket and log level
xkey extension serve --socket "$XDG_RUNTIME_DIR/xkey-dev/xkey.sock" --log-level debug
```

## Native messaging host manifest

Name: `com.automatethethings.xkey`. Chrome manifests use `allowed_origins`
(default `chrome-extension://ogbhdplieldlomhnokdapcopejmkelkl/`, overridable
with `--allowed-origin`); Firefox manifests use `allowed_extensions`
(`xkey@automatethethings.com`). Manifest directories are created mode
`0750`, files mode `0644`.

The file is `com.automatethethings.xkey.json` in each browser's directory
(`manifestFileName`, `pkg/nativemsg/manifest.go`), for example:

| Browser | Linux | macOS |
|---|---|---|
| Chrome | `~/.config/google-chrome/NativeMessagingHosts/` | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` |
| Firefox | `~/.mozilla/native-messaging-hosts/` | `~/Library/Application Support/Mozilla/NativeMessagingHosts/` |

Each other Chromium or Firefox-family browser has its own directory beside
these.
