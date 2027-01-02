# xKey documentation

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the documentation in this repository: every [SPEC.md](SPEC.md) feature with the folder or SPEC row that holds its detail, then the cross-cutting folders.

[SPEC.md](SPEC.md) lists every feature, its requirements and its status. Each
feature's folder holds its detail: `architecture.md`, `engineering.md`,
`cli.md`, `api.md` and `user.md`, each only when it has content. Read the
folder before the code, and change it in the same commit as the behaviour.
Add a row here in the commit that creates a folder.

The shared logic xKey builds on is documented in go-xkms: the
[password vault](https://github.com/automate-the-things/go-xkms/tree/main/docs/password-vault/),
the [WebAuthn relying party](https://github.com/automate-the-things/go-xkms/tree/main/docs/webauthn/),
the [FIDO2/CTAP2 client](https://github.com/automate-the-things/go-xkms/tree/main/docs/fido2-ctap2/),
[PIV](https://github.com/automate-the-things/go-xkms/tree/main/docs/piv-smartcard/)
and [trust bootstrap](https://github.com/automate-the-things/go-xkms/tree/main/docs/trust-bootstrap/).
So are key import and export, certificate storage, the ECIES and ECDH
helpers, how each backend reaches xkmsd's transports, and the library examples
in `go-xkms/examples/`: see the
[go-xkms documentation index](https://github.com/automate-the-things/go-xkms/blob/main/docs/README.md).
A path written `go-xkms/pkg/...` in these documents is in that repository;
any other path is in this one.

## Quick start

A first run on a Linux desktop, from a fresh install to an OATH code and a
running FIDO2 virtual authenticator. It needs `xkey` on `$PATH`, the `uhid`
kernel module and `sudo` rights once, for the `/dev/uhid` setup.

Each `read -rs` line below is a block of its own: it waits for typed input,
so a pasted line after it would be read as the password or the PIN.

```bash
read -rs XKEY_BARRIER_PASSWORD && export XKEY_BARRIER_PASSWORD
```

`xkey barrier init` asks for the password twice in the terminal, so it is a
block of its own too: paste it and type the password you exported, twice.

```bash
xkey barrier init --strategy software
```

Then store the secret, read a code and set up `/dev/uhid`:

```bash
echo JBSWY3DPEHPK3PXP | xkey oath add --name GitHub --issuer GitHub --secret-stdin
xkey oath generate GitHub
sudo xkey uhid setup          # then log out and back in
```

After logging back in, run the first block again, then:

```bash
read -rs XKEY_PIN && printf '%s\n' "$XKEY_PIN" | xkey fido2 --storage barrier --set-pin-stdin; unset XKEY_PIN
```

`JBSWY3DPEHPK3PXP` is a public example secret; use the one your service gives
you.

1. The first line reads the barrier password without echo and exports it as
   `XKEY_BARRIER_PASSWORD`. Every later command that opens the barrier reads
   it from there; `oath add` cannot ask for it, because its stdin is the pipe
   that carries the secret. The variable stays set for the rest of the shell
   session; `unset XKEY_BARRIER_PASSWORD` when you are done.
2. `xkey barrier init` encrypts xkey's data directory at rest. Run it once,
   before `xkey tpm`, `xkey pin` or any store on a fresh data directory. Every
   strategy asks for the password twice in the terminal (type the one you
   exported). `--strategy software` seals the root key with that password
   alone. Without `--strategy`, `init` picks TPM 2.0 when there is one and
   binds the password to the sealed object; `oath add`, `oath generate` and
   `fido2 --storage barrier` then unseal through the TPM with an empty
   password, which fails unless a TPM auto-unseal policy is enrolled, so this
   quick start uses `software`. See [seal/user.md](seal/user.md).
   A reader who did the [Quick start](../README.md#quick-start) in the project README
   already has a barrier and the `GitHub` credential, so they skip
   `xkey barrier init`, which refuses a second run on the same data
   directory, and `xkey oath add`, which refuses a second credential with
   the same name as a duplicate.
3. `xkey oath add` reads the secret from stdin (`--secret-stdin`) or
   `XKEY_OATH_SECRET`; there is no value flag, because a command-line value is
   visible to other processes. See [oath/user.md](oath/user.md).
4. A normal user cannot open `/dev/uhid`. `sudo xkey uhid setup` loads the
   `uhid` module, installs the udev rule
   `/etc/udev/rules.d/99-xkey-uhid.rules` (read and write for group `input`)
   and adds the user who ran `sudo` to group `input`. Log out and back in so
   the group applies, then export `XKEY_BARRIER_PASSWORD` again in the new
   session.
5. `xkey fido2` shows up in the browser as a USB security key while it runs.
   `--storage barrier` keeps the PIN, the credential records and the signing
   keys of the `software` (default) and `tpm2` backends in the barrier, so passkeys still
   work after a restart. `--storage memory` (the default) loses everything on
   exit, and `--storage file` keeps the PIN and the records but not the
   signing keys of these two backends, so its passkeys stop working after a restart.
   `--set-pin-stdin` sets the first PIN, read from stdin without echo, and is
   for the first start only: once the store holds a PIN, `xkey fido2` refuses
   it, so start it later with `xkey fido2 --storage barrier`. The PIN is
   saved before `/dev/uhid` is opened, so if the open fails, the retry drops
   `--set-pin-stdin`. See
   [virtual-authenticator/user.md](virtual-authenticator/user.md).

To run certificate and secret commands against an xkmsd server, see
[configuration/README.md](configuration/README.md#connecting-to-an-xkmsd-server).

## The CLI

`xkey` is one binary for the GUI and the CLI. Any subcommand (or `--help` /
`-h`) runs the CLI; no subcommand in a graphical session (`DISPLAY` or
`WAYLAND_DISPLAY` on Linux) opens the GUI, if the binary was built with it.
Two meta-flags are read before cobra sees the arguments, so no `--help` shows
them: `--gui` forces the GUI even with a subcommand, `--no-gui` forces the CLI
even without one. `xkey <command> --help` is the authoritative flag list; each
feature's `cli.md` documents its verbs.

`xkmsctl`, the go-xkms admin CLI for `xkmsd` (keys, certificates, users,
backends, tenants, the cluster), is a different program. Its commands are in
go-xkms, one `cli.md` per feature folder, indexed from the
[go-xkms documentation](https://github.com/automate-the-things/go-xkms/blob/main/docs/README.md);
the flags every `xkmsctl` command inherits are in
`go-xkms/docs/key-management/cli.md`. Both CLIs have `barrier`, `ca`, `cert`,
`pin`, `piv` and `fido2` groups, with different surfaces. `xkmsctl fido2`
drives external FIDO2 hardware keys.

### Building

```bash
make build-cli      # CLI only: build/bin/xkey-cli
make build-local    # GUI and CLI: build/bin/xkey (needs the WebKit, libusb and BlueZ dev packages)
make build          # GUI and CLI in the Docker builder image: build/bin/xkey
```

`make build-cli` builds with the `nogui` tag: no Wails, WebKit or frontend,
and a bare `xkey` prints build instructions and exits 2. `make build-cli-fips`
builds it FIPS-capable to `build/bin/xkey-cli-fips`. The GUI needs one of the
Wails tags `production`, `dev` or `bindings`; `make build` and
`make build-local` build the frontend and the browser extension first and use
the production tag set, which `make print-build-tags` prints
(`make print-cli-tags` prints the CLI set). Build through these targets, not a
bare `go build ./cmd/xkey`, which sets no tag and so leaves out the desktop GUI
(`production`: `cmd/xkey/gui_disabled.go` is built instead of
`gui_enabled.go`), the phone's BLE transport (`ble`) and USB (AOA) transport
(`usb`), the PKCS#11 backend (`pkcs11`) and the object-storage backends
(`awss3`, `gcpstorage`, `azureblob`, `glacier`, `azurearchive`). `codec_json`
changes no file of that build: go-codec v1.5.1-alpha registers its JSON codec
without a build tag. The phone and BLE commands under `xkey device` need the `ble`
tag; without it they are stubs that report the feature unavailable, except
`xkey device attest-device` and `xkey device enroll-phone`, which have no stub
and are missing from such a build.

### Command groups

| Command | Subcommands | Docs |
|---|---|---|
| `xkey auth` | `register`, `login`, `logout`, `refresh`, `status`, `token` | [headless-webauthn/cli.md](headless-webauthn/cli.md) |
| `xkey oidc` | `login`, `token`, `refresh`, `logout`, `status`, `stop`, `providers` (`list`, `add`, `remove`), `import`, `aws` | [oidc/cli.md](oidc/cli.md) |
| `xkey pin` | `set-so`, `set-user`, `change-so`, `change-user`, `verify`, `status`, `reset-lockout` | [setup-wizard/cli.md](setup-wizard/cli.md), [setup-wizard/user.md](setup-wizard/user.md) |
| `xkey unlock`, `xkey touch` | unlock a running instance; approve a presence request or type a password | [agent-automation/cli.md](agent-automation/cli.md) |
| `xkey fido2` | the daemon itself; `start` (an alias with the same flags), `status`, `init-token`, `change-so-pin`, `provision-attestation`, `policy`, `profile` | [virtual-authenticator/cli.md](virtual-authenticator/cli.md), [fido2/cli.md](fido2/cli.md) |
| `xkey uhid` | `setup` (Linux, root, hidden from `--help`; see [Quick start](#quick-start)) | [virtual-authenticator/cli.md](virtual-authenticator/cli.md) |
| `xkey password` | `add`, `list`, `get`, `remove`, `type`, `unlock`, `lock`, `status`, `access-mode`, `vault` | [password/cli.md](password/cli.md) |
| `xkey oath` | `add`, `list`, `generate`, `remove`, `scan`, `sync`, `push`, `pull` | [oath/cli.md](oath/cli.md) |
| `xkey platform-store` | `put`, `get`, `delete`, `list`, `reseal`, `status` | [architecture/platform-store.md](architecture/platform-store.md) |
| `xkey ca` | `info`, `issue`, `sign-csr`, `revoke`, `crl`, `check-revocation`, `bundle` | [platform-trust/cli.md](platform-trust/cli.md#xkey-ca) |
| `xkey cert` | `request`, `show`, `export` | [piv/cli.md](piv/cli.md), [`cert show`](piv/cli.md#xkey-cert-show) |
| `xkey trust` | `list`, `add`, `remove`, `show`, `bootstrap`, `classify`, `install`, `uninstall`, `fetch`, `import-platform` | [platform-trust/cli.md](platform-trust/cli.md) |
| `xkey acme` | `account` (`register`, `update`, `deactivate`), `revoke`, `renew`, `enroll`, `endorse` | [acme/user.md](acme/user.md), [acme/cli.md](acme/cli.md) |
| `xkey key` | `ota-image` (`create`, `rotate`, `export`, `sign`), on xkmsd | [seal/cli.md](seal/cli.md#xkey-key-ota-image) |
| `xkey tpm` | `status`, `info`, `pcrs`, `quote`, `ek`, `iak`, `idevid`, `lak`, `srk`, `provision`, `install`, `clear`, `policy`, `authority` | [seal/tpm.md](seal/tpm.md), [seal/cli.md](seal/cli.md#other-xkey-tpm-flags) |
| `xkey piv` | `list`, `show`, `store`, `import`, `export`, `delete`, `generate`, `csr`, `status`, `phone-generate`, `phone-list`, `phone-push-cert`, `phone-pull-cert` | [piv/](piv/) |
| `xkey usb` | `create`, `status`, `update`, `device` (`start`, `stop`, `status`) | [usb/](usb/) |
| `xkey device` (alias `phone`) | `list`, `status`, `pair`, `unpair`, `scan`, `enroll`, `enroll-phone`, `connect`, `listen`, `relay`, `attest`, `attest-device`, `device-info`, `share`, `share-policy`, `import`, `sync`, `sync-status`, `sync-push`, `sync-pull` | [device/cli.md](device/cli.md) |
| `xkey ssh` | `keys`, `host-keys`, `authorized-keys`, `connect`, `console`, `profile`, `local`, `sessions` | [ssh/cli.md](ssh/cli.md) |
| `xkey luks2` | `seal`, `unseal`, `lock`, `wipe`, `migrate`, `import-data` | [luks/cli.md](luks/cli.md) |
| `xkey barrier` | `init`, `seal`, `unseal`, `status` | [seal/cli.md](seal/cli.md) |
| `xkey backup` | `create`, `restore`, `list`, `contents`, `to-device`, `from-device` | [configuration/backup.md](configuration/backup.md) |
| `xkey extension` | `install`, `uninstall`, `status`, `serve`, `unpair`, `pair-status` | [autofill/cli.md](autofill/cli.md) |
| `xkey browser` | `launch` | [browser-trust-injection/cli.md](browser-trust-injection/cli.md) |
| `xkey agent` | `start`, `stop`, `status`, `code`, `pending`, `approve`, `reject`, `remove` | [agent/cli.md](agent/cli.md) |
| `xkey config` | `show`, `init`, `path` | [configuration/](configuration/) |
| `xkey app-access` | `enable`, `disable`, `status` | [autofill/cli.md](autofill/cli.md) |
| `xkey provision` | provision a fresh instance for one agent | [agent-automation/](agent-automation/) |
| `xkey secret-service` | run the freedesktop Secret Service daemon | [secret-service/](secret-service/) |
| `xkey version` | version information | |

The `xkey fido2` daemon flags are local, not persistent, so `policy` and
`profile` do not take them; `policy` takes `list`, `set`, `get` and `delete`
per relying party, `profile` takes `set` and `show`, and `status` honours the
global `--socket`, as do `unlock` and `touch`. The GUI normally runs
`xkey uhid setup` through privilege escalation
(`FIDO2DeviceService.FixUHIDPermissions`,
`pkg/gui/services/fido2_device_service.go`). The removal verb of `password` and `oath`
is `remove`, not `delete`.
`xkey password vault` takes `enroll`, `status`, `rotate`, `recover` and
`remove`. Under `xkey tpm`: `ek` takes `show`, `export`, `backup` and
`restore`; `iak` and `idevid` take `show`, `create`, `export` and `csr`;
`idevid cert` has the one subcommand `import` (a CA-signed IDevID certificate;
self-signed is refused), and `xkey tpm idevid csr export` writes the PEM CSR
beside the bare `csr`, which emits TCG-CSR-IDEVID; `lak` takes `show`,
`create` and `cert`; `policy` takes `create`, `list`, `get`, `describe`,
`update`, `revoke`, `verify`, `delete`, `objects`, `key` and `auto-unseal`;
`authority` takes `rotate`. Under `xkey ssh`: `keys` takes `generate`,
`import`, `list`, `get`, `delete` and `export`; `host-keys` and
`authorized-keys` take `add`, `list` and `remove`; `profile` takes `add`,
`list`, `get`, `remove` and `mv`.

## Features

| SPEC feature | Folder | What it covers |
|---|---|---|
| acme | [acme/](acme/) | The `xkey acme` namespace in the CLI and the GUI |
| agent | [agent/](agent/) | The network agent server; enrolment is in progress |
| agent-automation | [agent-automation/](agent-automation/) | PIN and touch automation for headless agents and CI |
| autofill | [autofill/](autofill/) | Browser-extension password and TOTP autofill, pairing, policy |
| ble | [ble/](ble/) | The BLE transport for the phone pairing protocol |
| browser-trust-injection | [browser-trust-injection/](browser-trust-injection/) | CA certificates into Chrome- and Firefox-family browsers |
| device | [device/](device/) | `xkey device`: phone pairing over Bluetooth, paired-device commands and agent certificates |
| fido2 | [fido2/](fido2/) | The `xkey fido2` daemon, its IPC verbs, the GUI's FIDO2 host |
| backup | [configuration/backup.md](configuration/backup.md) | Encrypted backup and restore, to a file or a paired phone |
| gui | [gui/](gui/) | The Wails desktop app, its bound services, IPC, events, the Svelte frontend |
| headless-webauthn | [headless-webauthn/](headless-webauthn/) | WebAuthn ceremonies without a browser or a person |
| xkey-luks | [luks/](luks/) | The fail-closed LUKS2 lock gate shared by the CLI and the GUI |
| oath | [oath/](oath/) | TOTP and HOTP credentials, QR scanning, storage under the barrier |
| oidc | [oidc/](oidc/) | OIDC login and the CLI's session token store |
| password | [password/](password/) | Static passwords, folders, autofill data, session access modes |
| phone | [phone/](phone/) | The phone FIDO2 key backend and its BLE and TCP transports |
| phone-hsm | [phone-hsm/](phone-hsm/) | The phone as an HSM and its pairing protocol |
| phone-hsm | [phone-hsm/live-pairing.md](phone-hsm/live-pairing.md) | Runbook: xkey, xkmsd and the phone app together, through restarts |
| live-pairing | [phone-hsm/live-pairing.md](phone-hsm/live-pairing.md) | The same runbook, with its end-to-end test |
| phone-verify-user | [phone-hsm/engineering.md](phone-hsm/engineering.md) | On-demand user verification on the phone |
| piv | [piv/](piv/) | `xkey piv` in the CLI and the GUI |
| pkcs11 | [pkcs11/](pkcs11/) | PKCS#11 modules, slots and tokens, transports, `--backend pkcs11` |
| pkcs11-manager | [pkcs11-manager/](pkcs11-manager/) | The module and token manager and its backend-registry sync |
| platform-trust | [platform-trust/](platform-trust/) | Trust bootstrap, the classified trust store, pinned CA import |
| seal | [seal/](seal/) | The barrier, auto-unseal through a TPM policy, sealed blobs |
| secret-service | [secret-service/](secret-service/) | The `org.freedesktop.secrets` D-Bus service |
| setup-wizard | [setup-wizard/](setup-wizard/) | First-run personal and enterprise setup, the SO PIN |
| ssh | [ssh/](ssh/) | SSH keys, profiles, host keys, connect and console, local discovery |
| usb | [usb/](usb/) | The virtual USB CCID smartcard and portable USB images |
| virtual-authenticator | [virtual-authenticator/](virtual-authenticator/) | The virtual FIDO2 authenticator over Linux UHID |
| xkeysigner | [xkeysigner/](xkeysigner/) | `crypto.Signer` over IPC to the GUI's PIV slot |
| device-policy-source, signed-policy-file | [configuration/enterprise-mode.md](configuration/enterprise-mode.md) | The SO-sealed policy and its sources |
| tcg-enrollment-interop | [phone-hsm/](phone-hsm/) | IAK and IDevID enrolment against the phone's wire format |
| phone-tcp-opt-in, e2eprobe-usb | [phone/](phone/) | The TCP opt-in and USB in `cmd/e2eprobe` |
| usb-store-scheme | [password/](password/) | `usb://` store URLs |
| oidc-dpop-hardware-key | [oidc/](oidc/) | A TPM or phone DPoP key for the AWS Console login |
| media-signing | [roadmap/media.md](roadmap/media.md) | Future: photo and video signing |
| piv-i | [roadmap/piv.md](roadmap/piv.md) | Future: PIV-I profiles |
| browser-mode | [roadmap/web.md](roadmap/web.md) | Future: the GUI as a browser web app |
| continual-attestation | [phone-hsm/](phone-hsm/), [agent/](agent/) | Planned: xkey verifies a device at a connection or an operation that needs an attested one, with an accepted age, and runs no timer; requirements in its SPEC row |
| tpm-auto-config | [setup-wizard/](setup-wizard/) | In progress: one TPM configuration from go-xkms with `auto: true`; requirements in its SPEC row |
| tpm-simulator-tests-only | [configuration/](configuration/) | The TPM simulator is for tests only; a software TPM (swtpm) is named by socket path, address or device path; status in its SPEC row |
| tls-no-fallback | [agent/](agent/) | The agent connection: neither side starts without its certificate, TLS 1.3 only, no early data |
| tpm-honest-results | [phone-hsm/](phone-hsm/), [setup-wizard/](setup-wizard/) | The attestation answer to the phone, which claims no verified boot state, and what the wizard does when TPM provisioning fails |
| share-custody | [share-custody/](share-custody/) | A share holder's keys and sealed shares of a split unseal or recovery key: `xkey share request`, `list` and `delete`. Planned: `claim`, `submit`, `export`, `import` and a view in the window; requirements in its SPEC row |
| tpm-policy-reference-values | [seal/](seal/) | Planned: a branch of a TPM policy set from a signed CoRIM with no server; requirements in its SPEC row |
| barrier-pin-binding | [seal/](seal/) | Planned: the record of whether the barrier is bound to the user PIN; requirements in its SPEC row |
| pin-change-atomic, password-key-derivation | [seal/](seal/) | Planned: requirements in their SPEC rows |
| local-vault, phone-vault-read | [password/](password/) | Planned: requirements in their SPEC rows |
| xkey-ci-coverage | [testing/](testing/) | The CI coverage gate, in [testing/coverage.md](testing/coverage.md) |
| ca, xkey-sdk-only, authz-xkey-uid0 | none | No folder: each one's SPEC row holds its detail |
| sbom, public-surface-stability | none | Planned, no folder: each one's SPEC row holds its requirements |
| maintenance | none | Standing, no folder: dependency updates, scan findings and CI; its SPEC row holds its requirements |
| docs-match-main | none | This index's own row: the documentation describes what `main` does today |

## Cross-cutting

| Folder | What it covers |
|---|---|
| [architecture/](architecture/) | How the app is put together: backend selection, stores, setup and unlock |
| [configuration/](configuration/) | The CLI's and the desktop app's config files, enterprise mode and enterprise setup, the xkmsd connection, [backup and restore](configuration/backup.md) |
| [testing/](testing/) | The coverage gate ([coverage.md](testing/coverage.md)) and the suites that need a phone ([phone-e2e.md](testing/phone-e2e.md), by hand: [phone-handset.md](testing/phone-handset.md)) or a live xkmsd ([xkmsd-suites.md](testing/xkmsd-suites.md)) |
| [roadmap/](roadmap/) | Designs for the future SPEC features |
| [reference/](reference/) | The standards the code implements |
| [release.md](release.md) | The `-alpha` release on every green push to `main`, the release App, the binaries |

## Tools

| Tool | Purpose |
|---|---|
| [xkey-agent skill](../skills/xkey-agent/SKILL.md) | An AI agent skill that drives the `xkey` CLI |
