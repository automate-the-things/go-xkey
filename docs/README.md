# xKey documentation

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the documentation in this repository: one folder per [SPEC.md](SPEC.md) feature, then the cross-cutting folders.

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
A path written `go-xkms/pkg/...` in these documents is in that repository;
any other path is in this one.

## Quick start

A first run on a Linux desktop, from a fresh install to an OATH code and a
running FIDO2 virtual authenticator. It needs `xkey` on `$PATH`, the `uhid`
kernel module and `sudo` rights once, for the `/dev/uhid` setup.

```bash
xkey barrier init
echo JBSWY3DPEHPK3PXP | xkey oath add --name GitHub --issuer GitHub --secret-stdin
xkey oath generate GitHub
sudo xkey uhid setup          # then log out and back in
xkey fido2 --storage file
```

`JBSWY3DPEHPK3PXP` is a public example secret; use the one your service gives
you.

1. `xkey barrier init` encrypts xkey's data directory at rest. Run it once,
   before `xkey tpm`, `xkey pin` or any store on a fresh data directory. It
   picks TPM 2.0 when there is one, otherwise the password-based `software`
   strategy; `--strategy` forces one. See [seal/user.md](seal/user.md).
2. `xkey oath add` reads the secret from stdin (`--secret-stdin`) or
   `XKEY_OATH_SECRET`; there is no value flag, because a command-line value is
   visible to other processes. See [oath/user.md](oath/user.md).
3. A normal user cannot open `/dev/uhid`. `sudo xkey uhid setup` loads the
   `uhid` module, installs the udev rule
   `/etc/udev/rules.d/99-xkey-uhid.rules` (read and write for group `input`)
   and adds the user who ran `sudo` to group `input`. Log out and back in so
   the group applies.
4. `xkey fido2` shows up in the browser as a USB security key while it runs.
   `--storage` is `memory` (the default, lost on exit), `file` or `barrier`.
   To set a PIN at startup, pass it on stdin without echo:
   `read -rs XKEY_PIN && printf '%s\n' "$XKEY_PIN" | xkey fido2 --storage file --set-pin-stdin; unset XKEY_PIN`.
   See [virtual-authenticator/user.md](virtual-authenticator/user.md).

To run certificate and secret commands against an xkmsd server, see
[configuration/README.md](configuration/README.md#connecting-to-an-xkmsd-server).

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
| gui | [gui/](gui/) | The Wails desktop app, its bound services, IPC, events, the Svelte frontend |
| headless-webauthn | [headless-webauthn/](headless-webauthn/) | WebAuthn ceremonies without a browser or a person |
| xkey-luks | [luks/](luks/) | The fail-closed LUKS2 lock gate shared by the CLI and the GUI |
| oath | [oath/](oath/) | TOTP and HOTP credentials, QR scanning, storage under the barrier |
| oidc | [oidc/](oidc/) | OIDC login and the CLI's session token store |
| password | [password/](password/) | Static passwords, folders, autofill data, session access modes |
| phone | [phone/](phone/) | The phone FIDO2 key backend and its BLE, USB and TCP transports |
| phone-hsm | [phone-hsm/](phone-hsm/) | The phone as an HSM and its pairing protocol |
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

`ca`, `xkey-sdk-only`, `xkey-ci-coverage` and `authz-xkey-uid0` have no
folder yet; their SPEC rows hold their detail. `docs-match-main` is this
index's own row: the documentation describes what `main` does today.

## Cross-cutting

| Folder | What it covers |
|---|---|
| [architecture/](architecture/) | How the app is put together: backend selection, stores, setup and unlock |
| [configuration/](configuration/) | The CLI's and the desktop app's config files, enterprise mode and enterprise setup |
| [testing/](testing/) | Test suites that need a phone or a live xkmsd |
| [roadmap/](roadmap/) | Designs for the future SPEC features |
| [reference/](reference/) | The standards the code implements |
| [release.md](release.md) | The `-alpha` release on every green push to `main`, the release App, the binaries |

## Tools

| Tool | Purpose |
|---|---|
| [xkey-agent skill](../skills/xkey-agent/SKILL.md) | An AI agent skill that drives the `xkey` CLI |
