# xkey CLI

> **Status: REFERENCE** · Last verified: 2026-12-23
> Scope: the xkey desktop CLI command index, derived from the cobra tree in `cmd/xkey/cmd/`.

`xkey` is the desktop CLI. The same binary serves the GUI and the CLI; it
dispatches on whether a subcommand was given, so `xkey <command>` runs the CLI
and a bare `xkey` starts the GUI — provided the binary was built with a GUI
build tag and a graphical session is present. See Building, below.

This page indexes the command groups. Run `xkey <command> --help` for the
authoritative flag list — the tree below is derived from the cobra
registrations in `cmd/xkey/cmd/`.

> **Not to be confused with `xkmsctl`**, the go-xkms server admin CLI for
> `xkmsd`: keys, certificates, users, backends, tenants and the cluster. Its
> commands are documented in go-xkms, one `cli.md` per feature folder, indexed
> from the [go-xkms documentation](https://github.com/automate-the-things/go-xkms/blob/main/docs/README.md)
> (go-xkms `v0.67.0-alpha`, the version `go.mod` pins); the flags every
> `xkmsctl` command inherits are in `go-xkms/docs/key-management/cli.md`. `xkmsctl` and
> `xkey` both have `barrier`, `ca`, `cert`, `pin`, `piv` and `fido2` command
> groups, with **different** surfaces on each side.

## Building

Build from the repository root:

```bash
make build-cli      # CLI only: build/bin/xkey-cli
make build-local    # GUI and CLI: build/bin/xkey (needs the WebKit, libusb and BlueZ dev packages)
make build          # GUI and CLI in the Docker builder image: build/bin/xkey
```

`make build-cli` builds with the `nogui` tag, so the binary links no Wails,
WebKit or frontend; a bare `xkey` from it prints build instructions and exits
2 rather than opening a window. `make build-cli-fips` builds it FIPS-capable
to `build/bin/xkey-cli-fips`. The GUI half
needs one of the Wails build tags `production`, `dev` or `bindings`;
`make build` and `make build-local` build the frontend and the browser
extension first and compile with the production tag set, which
`make print-build-tags` prints (`make print-cli-tags` prints the CLI-only
set). Build through these targets rather than a bare `go build ./cmd/xkey`,
which leaves out `codec_json`, the tag the go-qrdb JSON codec needs.

Some commands sit behind build tags — notably the phone/BLE commands under
`xkey device`, which need the `ble` tag. Without the tag the binary carries a
stub that reports the feature is unavailable rather than omitting the command.

Two meta-flags are consumed before cobra sees the arguments, so they appear in
no `--help` output: `--gui` forces the GUI even when a subcommand was given,
and `--no-gui` forces the CLI even with none. Otherwise any subcommand (or
`--help` / `-h`) selects the CLI, and no subcommand plus a graphical session
(`DISPLAY` or `WAYLAND_DISPLAY` on Linux) selects the GUI.

## Automation primitives

These three are what make xkey drivable without a human present.

```bash
# Unlock a running instance (stdin > XKEY_PIN; there is no --pin value flag,
# which would be visible in the process list)
printf '%s' "$PIN" | xkey unlock --pin-stdin
XKEY_PIN="$PIN" xkey unlock

# Approve a pending user-presence request, or type a stored password
xkey touch
xkey touch --password DatabaseProd

# Run the authenticator so a PIN-verified ceremony never blocks on a touch;
# a ceremony with no PIN still waits for `xkey touch`
sudo xkey fido2 --require-touch=false --notify none
```

`unlock` reports what it released, for example `Unlocked: app lock, barrier`,
confirms that state against the daemon's own view of its lock, and exits
non-zero when the daemon rejected the PIN, when a subsystem it governs is
still locked, or when the daemon still reports itself locked. A script may
gate on its exit status: an unlock that reported success while the barrier
stayed sealed would surface much later as an unrelated `operation denied`
from the authenticator, which reads as a declined touch.

Both `unlock` and `touch` accept `--socket` to override IPC socket
auto-detection.

## Command groups

### Authentication and identity

| Command | Subcommands |
|---------|-------------|
| `xkey auth` | `register`, `login`, `logout`, `refresh`, `status`, `token` |
| `xkey oidc` | `login`, `token`, `refresh`, `logout`, `status`, `stop`, `providers`, `import`, `aws` |
| `xkey pin` | `set-so`, `set-user`, `change-so`, `change-user`, `verify`, `status`, `reset-lockout` |
| `xkey unlock` | (unlock a running instance) |

`xkey auth register` and `xkey auth login` run the WebAuthn ceremony against a
local CTAP2 authenticator with no browser involved — a real security key, or
`xkey fido2` running. They fail rather than fabricating a credential.

The server is verified against the system roots, the xKey trust store, and any
`--tls-ca` bundle; `--spki-pin` pins the key directly for a server whose CA is
nowhere on this host and is recorded on the server entry for reuse. See
[auth.md](auth.md#server-trust).

```bash
xkey auth register --server https://xkms.example.com:8443 --email alice@example.com
xkey auth register --server https://xkms.example.com:8443 --email alice@example.com --spki-pin abc123
xkey auth register --server https://xkms.example.com:8443 --email alice@example.com --setup-token TOKEN
xkey auth login --server https://xkms.example.com:8443 --email alice@example.com
xkey auth token --server https://xkms.example.com:8443
```

`xkey oidc providers` takes `list`, `add` and `remove`.

### FIDO2 / WebAuthn

| Command | Subcommands |
|---------|-------------|
| `xkey fido2` | `start`, `status`, `init-token`, `change-so-pin`, `provision-attestation`, `policy`, `profile` |
| `xkey touch` | (approve presence / type a password) |
| `xkey uhid` | `setup` (Linux, root; hidden from `--help`) |

The bare `xkey fido2` *is* the daemon; `start` is a named alias for it and
accepts the same flags. The daemon flags are local rather than persistent, so
they are not available on `policy` or `profile`. `policy` takes
`list`/`set`/`get`/`delete` per relying party; `profile` takes
`set`/`show`. `status` honours the global `--socket`. See
[../../virtual-authenticator/cli.md](../../virtual-authenticator/cli.md).
`xkey uhid setup` grants the `input` group access to `/dev/uhid` and loads the
`uhid` module; the GUI normally runs it through privilege escalation
(`cmd/xkey/cmd/uhid_setup.go:81`).
(`xkmsctl fido2` is a different thing: it drives *external* FIDO2 hardware
keys, and go-xkms documents it in `go-xkms/docs/fido2-ctap2/cli.md`.)

### Secrets

| Command | Subcommands |
|---------|-------------|
| `xkey password` | `add`, `list`, `get`, `remove`, `type`, `unlock`, `lock`, `status`, `access-mode`, `vault` |
| `xkey oath` | `add`, `list`, `generate`, `remove`, `scan`, `sync`, `push`, `pull` |
| `xkey platform-store` | `put`, `get`, `delete`, `list`, `reseal`, `status` |

```bash
echo BASE32SECRET | xkey oath add --name GitHub --issuer GitHub --secret-stdin
xkey oath add --uri 'otpauth://totp/...'
xkey oath generate GitHub     # the current TOTP code
xkey oath scan                # read a QR code off the screen
```

`xkey oath sync`, `push` and `pull` move credentials to and from a paired
phone. Note the removal verb is `remove`, not `delete`, for both `password`
and `oath`. `xkey password vault` takes `enroll`, `status`, `rotate`,
`recover` and `remove`.

### Certificates and trust

| Command | Subcommands |
|---------|-------------|
| `xkey ca` | `info`, `issue`, `sign-csr`, `revoke`, `crl`, `check-revocation`, `bundle` |
| `xkey cert` | `request`, `show`, `export` |
| `xkey trust` | `list`, `add`, `remove`, `show`, `bootstrap`, `classify`, `install`, `uninstall`, `fetch`, `import-platform` |
| `xkey acme` | `account` (`register`, `update`, `deactivate`), `revoke`, `renew`, `enroll`, `endorse` |
| `xkey key` | `ota-image` (`create`, `rotate`, `export`, `sign`), on xkmsd |

### Hardware

| Command | Subcommands |
|---------|-------------|
| `xkey tpm` | `status`, `info`, `pcrs`, `quote`, `ek`, `iak`, `idevid`, `lak`, `srk`, `provision`, `install`, `clear`, `policy`, `authority` |
| `xkey piv` | `list`, `show`, `store`, `import`, `export`, `delete`, `generate`, `csr`, `status`, `phone-generate`, `phone-list`, `phone-push-cert`, `phone-pull-cert` |
| `xkey usb` | `create`, `status`, `update`, `device` |

```bash
xkey tpm pcrs            # PCR values
xkey tpm ek show         # endorsement key
xkey tpm quote           # signed quote
```

`xkey tpm ek` takes `show`, `export`, `backup` and `restore`; `iak` and
`idevid` take `show`/`create`/`export`/`csr`. Under `idevid`, `cert` has the
single subcommand `import` (a CA-signed IDevID certificate; self-signed is
refused), and the PEM-format CSR export is a subcommand of `csr` --
`xkey tpm idevid csr export`, alongside the bare `csr` that emits TCG-CSR-IDEVID.
`lak` takes `show`/`create`/`cert`. `policy` takes `create`, `list`, `get`,
`describe`, `update`, `revoke`, `verify`, `delete`, `objects`, `key` and
`auto-unseal`; `authority` takes `rotate`. `xkey usb device` takes
`start`/`stop`/`status`.

### Phones

`xkey device` (alias `phone`) covers paired Android devices: `list`, `status`, `pair`,
`unpair`, `scan`, `enroll`, `enroll-phone`, `connect`, `listen`, `relay`,
`attest`, `attest-device`, `device-info`, `share`, `share-policy`, `import`,
`sync`, `sync-status`, `sync-push`, `sync-pull`.

```bash
xkey device pair --device "John's Pixel"
xkey device relay --enable-tcp  # serve the paired phone on 127.0.0.1:8444 (TCP is opt-in)
xkey device list
```

`xkey device pair` pairs over BLE and takes `--device`, `--timeout` and
`--force`, plus the barrier password and SO PIN input flags. `xkey device relay`
is not a pairing mechanism: it serves an already-paired phone's session over
TCP when BLE is out of range, bound to loopback unless `--listen` names another
address. The commands that need the phone link are built only with the `ble`
tag; without it they are stubs that report the feature unavailable. See
[../../device/cli.md#device-relay](../../device/cli.md#device-relay).

### SSH

`xkey ssh` covers `keys`, `host-keys`, `authorized-keys`, `connect`, `console`,
`profile`, `local` and `sessions`. `keys` takes
`generate`/`import`/`list`/`get`/`delete`/`export`; `host-keys` and
`authorized-keys` take `add`/`list`/`remove`; `profile` takes
`add`/`list`/`get`/`remove`/`mv`.

### Disk encryption

`xkey luks2` covers `seal`, `unseal`, `lock`, `wipe`, `migrate` and
`import-data`.

### Barrier and backup

| Command | Subcommands |
|---------|-------------|
| `xkey barrier` | `init`, `seal`, `unseal`, `status` |
| `xkey backup` | `create`, `restore`, `list`, `contents`, `to-device`, `from-device` |

### Browser integration

| Command | Subcommands |
|---------|-------------|
| `xkey extension` | `install`, `uninstall`, `status`, `serve`, `unpair`, `pair-status` |
| `xkey browser` | `launch` |

`install` and `uninstall` accept `chrome`, `firefox` or `all`. See
[extension.md](extension.md).

### Miscellaneous

| Command | Subcommands |
|---------|-------------|
| `xkey agent` | `start`, `stop`, `status`, `code`, `pending`, `approve`, `reject`, `remove` |
| `xkey config` | `show`, `init`, `path` |
| `xkey version` | (version info) |
| `xkey app-access` | `enable`, `disable`, `status` |
| `xkey provision` | (provision a fresh instance for one agent) |
| `xkey secret-service` | (run the freedesktop Secret Service daemon) |

## See Also

- [xkey auth](auth.md) -- server authentication in detail
- [Browser Extension](extension.md)
- [FIDO2 Daemon Overview](../../fido2/architecture.md)
- [FIDO2 Daemon Configuration](../../virtual-authenticator/cli.md)
- [Device relay](../../device/cli.md#device-relay)
