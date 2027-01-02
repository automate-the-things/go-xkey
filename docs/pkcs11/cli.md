# PKCS#11 — CLI

> **Status: NORMATIVE** · Feature: `pkcs11` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. **There is no `xkey pkcs11` command.** PKCS#11 is a backend
choice accepted by several otherwise-unrelated commands. Every flag name
and default below is from its `cobra.Command` definition.

`--backend pkcs11` needs a binary built with `-tags pkcs11`. `make build`
includes that tag unless you pass `WITH_PKCS11=0`.

## `xkey piv` — PKCS#11-backed PIV certificate storage and key generation

`xkey piv`'s persistent flags (inherited by every `piv` subcommand:
`list`, `show`, `store`, `delete`, `export`, `status`, `generate`, `csr`,
`import`, and the phone subcommands):

| Flag | Default | Description |
|---|---|---|
| `--backend` | `software` | Key backend: `software`, `tpm2`, or `pkcs11` |
| `--piv-storage` | *(empty)* | Certificate storage type override: `file`, `tpm2`, or `pkcs11` (default: matches backend) |
| `--storage-path` | *(empty)* | Path for file storage (default: `~/.xkey/data/piv`, see `XKEY_DATA_DIR`) |
| `--tpm-device` | `/dev/tpmrm0` | TPM device path for `tpm2` backend/storage |
| `--pkcs11-library` | `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library path |
| `--pkcs11-token` | *(empty)* | PKCS#11 token label |
| `--pkcs11-pin-stdin` | `false` | Read the PKCS#11 PIN from standard input |
| `--pkcs11-so-pin-stdin` | `false` | Read the PKCS#11 Security Officer PIN from standard input |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input (the `software` backend's keys live in the barrier-protected key store) |
| `--barrier-password-file` | *(empty)* | Read barrier password from file (first line) |

There is no `--pkcs11-pin` or `--pkcs11-so-pin` value flag: a PIN on the
command line is visible to every other process through `ps`. Each PIN
comes from standard input when its `-stdin` flag is given, otherwise from
its environment variable: `XKEY_PIV_PKCS11_PIN` for the user PIN,
`XKEY_PIV_PKCS11_SO_PIN` for the Security Officer PIN. Only a YubiKey needs
the Security Officer PIN: for generating a key and for storing or deleting a
certificate. It is the YubiKey's PIV management key.

```bash
xkey piv --backend pkcs11 --pkcs11-library /usr/lib/libykcs11.so \
  --pkcs11-token "YubiKey PIV" --pkcs11-pin-stdin status <<< "123456"

xkey piv --backend pkcs11 --pkcs11-library /usr/lib/libykcs11.so \
  --pkcs11-token "YubiKey PIV" --pkcs11-pin-stdin csr 9a --cn "user@example.com" <<< "123456"
```

With `--backend pkcs11` and no `--piv-storage` override, every `piv`
subcommand except the phone subcommands needs a token label
(`--pkcs11-token` or its config key) for the library `--pkcs11-library`
names; without one it fails with `ErrPIVPKCS11TokenRequired`. `status` does
not fail: it prints the error as the storage status.

An explicit flag beats the key's environment variable (for example
`XKEY_PIV_PKCS11_TOKEN` for `piv.pkcs11_token`), which beats the xkey config
file, which beats the default:
`--backend`, `--piv-storage`, `--storage-path`, `--tpm-device`,
`--pkcs11-library` and `--pkcs11-token` fall back to the config keys
`piv.backend`, `piv.storage`, `piv.storage_path`, `piv.tpm_device`,
`piv.pkcs11_library` and `piv.pkcs11_token`. The PINs have no config key.

## `xkey auth login` — PIV-over-mTLS with a PKCS#11 slot

| Flag | Default | Description |
|---|---|---|
| `--piv` | `false` | Authenticate with a PIV slot certificate over mTLS instead of WebAuthn |
| `--slot` | `9a` | PIV slot to authenticate with (used with `--piv`) |
| `--backend` | `software` | PIV key backend: `software` or `pkcs11` (used with `--piv`) |

`auth login` has no `--pkcs11-*` flags: with `--backend pkcs11` it reads
the library and token from the config keys `piv.pkcs11_library` and
`piv.pkcs11_token`, and the token PIN from `XKEY_PIV_PKCS11_PIN`.

```bash
xkey auth login --server https://xkms.example.com:8443 --piv --slot 9c --backend pkcs11
```

A `--backend software` slot's private key persists in xKey's encrypted key
store, which needs `xkey barrier init --strategy software` first (otherwise the command fails
with `ErrPIVSoftwareKeyStoreRequiresBarrier`). `--backend pkcs11` keeps the
key on the token.

## `xkey barrier init` — PKCS#11 HSM token as a sealing strategy

| Flag | Default | Description |
|---|---|---|
| `--strategy` | *(auto-detect)* | Sealing strategy: `software`, `tpm2`, `pkcs11`, `aws_kms`, `gcp_kms`, `azure_kv`, `vault` |
| `--pkcs11-library` | *(empty)* | PKCS#11 module path for the `pkcs11` strategy |
| `--pkcs11-token` | *(empty)* | PKCS#11 token label for the `pkcs11` strategy |

```bash
xkey barrier init --strategy pkcs11 --pkcs11-library /usr/lib/softhsm/libsofthsm2.so \
  --pkcs11-token xkey-barrier
```

This uses PKCS#11 to seal the barrier's root key, not to store xkms keys —
see [`../seal/`](../seal/) for the barrier itself. With `--strategy
pkcs11`, `barrier init` reads the token PIN (prompted for, or the first line
of piped standard input) and seals it to this host's TPM, then saves the
library and token to the config keys `barrier.pkcs11.library` and
`barrier.pkcs11.token`. Every later unseal logs in to the token without
asking again. The PIN is never a flag and never written to the config
file. The barrier password prompt comes after the PIN.

`barrier init` saves those keys to the file the CLI reads: the `--config`
file, else `~/.xkey/config.yaml` (or `$XKEY_HOME/config.yaml`). `xkey barrier
unseal` finds them there.

## `xkey ssh keys generate` — SSH keys on a PKCS#11 token

| Flag | Default | Description |
|---|---|---|
| `--backend` | *(server default)* | Crypto backend to generate the key on, e.g. `software`, `tpm2`, `pkcs11`: a backend of the xkmsd (`--server` or a configured one), or, without one, a key backend of this machine, which needs an initialized barrier |

```bash
xkey ssh keys generate --server https://xkms.example.com:8443 \
  --name yubikey-ssh --type ecdsa-p256 --backend pkcs11
```

Without a server, the key is generated on this machine's own token and
recorded in the local SSH store. That needs an initialized barrier
(`ErrSSHKeyBackendRequiresBarrier`) and the barrier password. `xkey ssh` has
no `--pkcs11-*` flags: the token label and module come from
`piv.pkcs11_token` and `piv.pkcs11_library` in the config file, the user PIN
from `XKEY_PIV_PKCS11_PIN`. A configured token that does not open or refuses
the login fails with `ErrSSHKeyStoreOpenFailed`. A backend this machine does
not have, for example `pkcs11` with no token configured, fails with
`SSHKeyBackendError`.

See [`../ssh/cli.md`](../ssh/cli.md) for the rest of `xkey ssh keys`.

## `xkey usb device start` — PKCS#11-backed virtual CCID device

| Flag | Default | Description |
|---|---|---|
| `--device-backend` | `software` | PKCS#11 backend: `software`, `tpm2`, or `pkcs11` |
| `--transport` | `uhid` | USB transport: `uhid` or `gadget` |
| `--udc` | *(empty)* | UDC controller name for gadget mode (auto-detect if empty) |

```bash
xkey app-access enable          # once; then open (or restart) and unlock xKey
sudo HOME="$HOME" XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}" \
  XKEY_IPC_SOCKET="$XKEY_IPC_SOCKET" xkey usb device start --device-backend pkcs11
```

`start` needs root or access to `/dev/uhid`. It picks the PKCS#11
transport from the local app access setting
(`usbDevicePKCS11Transport`, `cmd/xkey/cmd/usb_device.go`) and hands it to
`ccid.NewPKCS11Bridge`, which translates smartcard APDUs presented over
the virtual USB device into PKCS#11 operations — see
[architecture.md](architecture.md):

| Local app access | Transport | No GUI listening |
|---|---|---|
| off (default) | `pkcs11.EmbeddedTransport`, which needs the xkms service initialized; `start` never initializes it, so it fails with `xkey/pkcs11: xkms service not initialized` | — |
| on | `pkcs11.IPCTransport`: the unlocked GUI's keys, over its socket | Fails with `ErrUSBDeviceGUINotListening` (wrapping `ErrIPCConnectionFailed`) |

It never falls back from one transport to the other, so local app access
must be on: run `xkey app-access enable`, open and unlock xKey, then start
the device. `app-access enable` only writes the settings file, and an xKey
app that is already open reads it at startup: restart it after the command,
or turn the setting on in the app's Settings, which applies at once. Under `sudo`, pass your own `HOME`, `XDG_CONFIG_HOME` and
`XKEY_IPC_SOCKET` so the process reads your settings file and finds your
xKey's socket. Over IPC a sealed barrier fails each PKCS#11 operation.

## `xkey password` — a vault key factor on a PKCS#11 token

`xkey password vault enroll`, `xkey password vault recover` and
`xkey password unlock` can use a key on a token as a vault key factor:

| Flag | Default | Description |
|---|---|---|
| `--key-backend` | *(empty)* | Backend holding the key, e.g. `pkcs11` (`enroll` and `recover`, with `--key-factor`) |
| `--key` | `false` | Unlock with a key factor (`unlock`) |
| `--pkcs11-library` | `piv.pkcs11_library`, else `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library path |
| `--pkcs11-token` | `piv.pkcs11_token` | PKCS#11 token label |

The token PIN comes from `XKEY_PIV_PKCS11_PIN`.

## Commands that read the `piv.*` config keys

`xkey cert`, `xkey provision`, `xkey device listen` and `xkey device relay`
have no `--pkcs11-*` flags. They take the library and token from the same `piv.*` config keys as
`xkey piv`, and the PINs from the same environment variables. `cert` and
`provision` take the backend from `--backend` or `piv.backend`; for the
two `device` commands the phone's request names it.

## GUI-only: no CLI equivalent

Registering a PKCS#11 library, enumerating its slots, initializing a
token, and opening an authenticated session (`PKCS11Service` — see
[api.md](api.md)) are GUI-only operations reachable through the xkey
desktop app's PKCS#11 setup flow. There is no CLI verb for any of them;
the CLI paths above (`piv`, `auth login`, `barrier init`) take an
already-known library path and token label from flags or the config file,
and the PIN from standard input or an environment variable, instead of
walking an interactive registration flow.

## See also

- [Architecture](architecture.md) — why PKCS#11 has no `xkey pkcs11` verb
  group
- [API](api.md) — the GUI bindings and IPC wire protocol that do exist
- [User Guide](user.md) — task-oriented usage
