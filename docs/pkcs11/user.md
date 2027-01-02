# PKCS#11 — User Guide

> **Status: NORMATIVE** · Feature: `pkcs11` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this is

xkey can use a PKCS#11-compatible hardware token — a YubiKey, a SoftHSM2
software token for testing, or any HSM that ships a PKCS#11 shared
library — as the crypto backend for PIV certificates, SSH keys, and the
barrier's sealing strategy. There is no dedicated `xkey pkcs11` command.
In the desktop app you register and connect a token. On the command line you
select `pkcs11` as the backend and name the library, token label and PIN; no
registration in the app is needed.

## Register and connect a token (GUI)

Available in personal mode. In enterprise mode the Admin view is hidden.

1. In the xkey desktop app, open **Admin** and click **Add Backend**.
2. Choose **YubiKey** or **PKCS#11 / HSM**. Choosing **YubiKey** looks for
   `libykcs11.so` on common install paths automatically and probes its
   slots; for **PKCS#11 / HSM** you enter the library path and its slots
   are probed. A SoftHSM2 library (`libsofthsm2.so`) gets its token
   directory auto-configured if `SOFTHSM2_CONF` is not already set and no
   SoftHSM2 config exists in `/etc` or `~/.config/softhsm2`.
3. **Test Connection** validates the library and PIN against the chosen
   slot before you commit to it. A **PKCS#11 / HSM** slot can instead be
   initialized (**Initialize token**, with a token label, an SO PIN and a user
   PIN). That happens when you click **Add Backend**, not on **Test
   Connection**, and it erases what is on the token.
4. **Add Backend** registers the module and connects an authenticated
   session to the slot. Registering persists the module to the xkey config
   file, so it is available again after a restart without re-entering the
   library path. A YubiKey requires its PIV management key as the SO PIN
   (the dialog's **Management Key** field) — key generation and
   certificate writes fail under the user PIN alone.
5. The backend's **Connect** and **Disconnect** buttons in the Admin view
   reopen or close that session later.
6. **Configure** shows the details of the backend. For a module on this
   machine, **Tokens** lists the label, manufacturer, model and serial number
   of each token of that module, with its slot; the entry of a single slot
   shows the token of that slot only. For a connected token that uses the PIV
   slots, such as a YubiKey, the dialog also shows which PIV slots are in
   use, with the key algorithm and whether there is a certificate. If the
   tokens or the PIV slots cannot be read, the dialog shows the error in
   their place and the other details stay usable.

## Use a token on the command line

`pkcs11` is a backend value on the commands below, in a binary built with
`-tags pkcs11` (`make build` includes it unless you pass `WITH_PKCS11=0`):

For PIV certificates and key generation, type the token PIN; the `read -rs`
line waits for typed input, so paste it on its own:

```bash
read -rs PKCS11_PIN
```

```bash
# PIV certificates and key generation
printf '%s\n' "$PKCS11_PIN" | xkey piv --backend pkcs11 \
  --pkcs11-library /usr/lib/libykcs11.so --pkcs11-token "YubiKey PIV" \
  --pkcs11-pin-stdin status

# PIV-over-mTLS login (library and token label from piv.pkcs11_library and
# piv.pkcs11_token in the config file, PIN from XKEY_PIV_PKCS11_PIN)
xkey auth login --server https://xkms.example.com:8443 --piv --slot 9c --backend pkcs11

# SSH keys (on an xkmsd's token; without a server, on this machine's token)
xkey ssh keys generate --server https://xkms.example.com:8443 \
  --name yubikey-ssh --type ecdsa-p256 --backend pkcs11
```

Barrier sealing saves the module and token to `~/.xkey/config.yaml`, the file
the CLI reads (see the note below). It asks for the
token PIN, then the barrier password twice, in the terminal, so run it on
its own:

```bash
xkey barrier init --strategy pkcs11 --pkcs11-library /usr/lib/libykcs11.so \
  --pkcs11-token "YubiKey PIV"
```

```bash
# Virtual CCID smartcard device backed by the token (needs the open,
# unlocked xKey app and local app access on; root or /dev/uhid access;
# restart an xKey app that is already open after app-access enable)
xkey app-access enable
sudo HOME="$HOME" XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}" \
  XKEY_IPC_SOCKET="$XKEY_IPC_SOCKET" xkey usb device start --device-backend pkcs11
```

Except for `usb device start`, none of these needs the GUI running to
reach the token, as long as the token itself is plugged in and the PIN is
correct. `ssh keys generate --backend pkcs11` uses the token of the xkmsd
(`--server` or a configured one). Without an xkmsd it uses the token named by
`piv.pkcs11_token` in the config file, with the PIN from
`XKEY_PIV_PKCS11_PIN`; that needs an initialized barrier and its password.
`xkey app-access enable` only writes the settings file: an xKey app that is
already open reads it at startup, so restart the app afterwards, or turn
the setting on in the app's Settings, which applies at once. `usb device start` uses the keys of the open, unlocked xKey app
over its socket, and fails with `xkey/pkcs11: xkms service not
initialized` while local app access is off. `piv` takes the library
path and token label as `--pkcs11-library` and `--pkcs11-token` (or the
config keys `piv.pkcs11_library` and `piv.pkcs11_token`, which `auth login`
also reads), and the PIN from `--pkcs11-pin-stdin` or the
`XKEY_PIV_PKCS11_PIN` environment variable — never as a flag value. `barrier
init` prompts for the token PIN once and seals it to this host's TPM. It
saves the module and token label to the file the CLI reads
(`~/.xkey/config.yaml`, or the `--config` file), so `xkey barrier unseal` finds
them. See
[CLI](cli.md) for every flag.

## When to use the GUI vs. the CLI

Use the **GUI** to discover and validate a token before committing to
it — probing slots, testing a PIN, and initializing a brand-new token (SO
PIN + user PIN) are interactive flows with no CLI equivalent. Use the
**CLI** once you already know the library path, token label, and PIN, for
scripted or headless PIV/SSH/barrier operations.

## Limitations

- **The socket works only while xKey is unsealed.** An external
  application reaching xkey over its local IPC socket (the PKCS#11 module,
  a `crypto.Signer` helper) can use every key operation — generate, sign,
  verify, encrypt, decrypt, derive, wrap, import, and PIV key and
  certificate management — but each one fails while the barrier is sealed.
  Keys marked non-exportable stay non-exportable over the socket.
- **The IPC socket is off by default.** Turn on **Settings → Browser → Let
  other apps use my keys while xKey is open** (or run `xkey app-access
  enable` and restart an xKey app that is already open, since the command
  only writes the settings file) and unlock xKey before an external application can reach it. `xkey usb
  device start` also needs the setting on: it uses the open xKey's keys and
  fails if no unlocked xKey is listening; with the setting off, it fails
  with `xkey/pkcs11: xkms service not initialized`.
- **Token initialization and slot browsing are GUI-only.** There is no
  `xkey pkcs11 init-token` or equivalent CLI verb.

## See also

- [CLI](cli.md) — the commands that can use a PKCS#11 token
- [Architecture](architecture.md) — why the surface is split this way
- Root PKCS#11 module (for embedding xkey behind a system PKCS#11
  library): [`go-xkms/docs/pkcs11-provider-module/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/pkcs11-provider-module/user.md)
