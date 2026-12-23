![xKey Logo](assets/logo.svg)

# xKey

[![CI](https://github.com/automate-the-things/go-xkey/actions/workflows/ci.yml/badge.svg)](https://github.com/automate-the-things/go-xkey/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/automate-the-things/go-xkey?include_prereleases)](https://github.com/automate-the-things/go-xkey/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/automate-the-things/go-xkey)](go.mod)
[![License: AGPL-3.0 or commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20commercial-blue)](#license)

xKey is a security key on your computer. One `xkey` binary is a desktop app
and a command-line tool. It holds FIDO2 passkeys, PIV certificates, SSH keys,
one-time codes and passwords, and can keep their keys in software, a TPM, a
PKCS#11 token, a cloud KMS or your phone.

xKey works on its own, against its local encrypted store. It can also work
against a [go-xkms](https://github.com/automate-the-things/go-xkms) server,
go-quicbaas or go-trusted-platform. It never needs a server. It reaches
go-xkms only through its Go SDK, `github.com/jeremyhahn/go-xkms/sdk/go`.

- Every feature and its status: [docs/SPEC.md](docs/SPEC.md)
- Documentation index: [docs/README.md](docs/README.md)
- Quick start: [docs/usage/quickstart.md](docs/usage/quickstart.md)
- CLI reference: [docs/usage/cli/](docs/usage/cli/)
- Releases: [docs/release.md](docs/release.md)
- The plan: [ROADMAP.md](ROADMAP.md)

## Components

### Apps and setup

| Component | What it does | Docs |
|---|---|---|
| Desktop app | The Wails desktop app with a Svelte frontend. `xkey` with no arguments opens it in a graphical session; `xkey --gui` asks for it. | [gui/](docs/gui/) |
| CLI | Every feature from the shell. `xkey --no-gui` or any subcommand. | [usage/cli/](docs/usage/cli/) |
| Setup wizard | First-run personal or enterprise setup and the Security Officer PIN. | [setup-wizard/](docs/setup-wizard/) |
| Configuration | `xkey.yaml`, enterprise mode and the SO-sealed policy. | [configuration/](docs/configuration/) |

### Authenticators

| Component | What it does | Docs |
|---|---|---|
| FIDO2 / WebAuthn | The `xkey fido2` daemon: a FIDO2 authenticator for browsers and apps. | [fido2/](docs/fido2/) |
| Virtual authenticator | A FIDO2/CTAP2 authenticator over Linux UHID. | [virtual-authenticator/](docs/virtual-authenticator/) |
| Headless WebAuthn | WebAuthn ceremonies with no browser and no person, for tests and automation. | [headless-webauthn/](docs/headless-webauthn/) |
| Agent automation | PIN and touch automation for headless agents and CI. | [agent-automation/](docs/agent-automation/) |
| OATH | TOTP and HOTP codes, QR import, stored under the barrier. | [oath/](docs/oath/) |

### Keys and certificates

| Component | What it does | Docs |
|---|---|---|
| PIV | PIV slots and certificates: generate, CSR, store, export. | [piv/](docs/piv/) |
| PKCS#11 | PKCS#11 modules, slots and tokens, and `--backend pkcs11`. | [pkcs11/](docs/pkcs11/) |
| PKCS#11 manager | The module and token manager and its per-slot backend sync. | [pkcs11-manager/](docs/pkcs11-manager/) |
| SSH | SSH keys, profiles and host keys, `xkey ssh connect`, and discovery of local `ssh_config` and agents. | [ssh/](docs/ssh/) |
| ACME | `xkey acme`: accounts, enrolment, renewal and revocation. | [acme/](docs/acme/) |
| xkeysigner | A Go `crypto.Signer` that signs with the desktop app's PIV slot over IPC, for mTLS. | [xkeysigner/](docs/xkeysigner/) |

### Secrets and storage

| Component | What it does | Docs |
|---|---|---|
| Seal | The encrypted barrier, auto-unseal through a TPM policy, and sealed blobs. | [seal/](docs/seal/) |
| Passwords | Static passwords, folders and autofill data. | [password/](docs/password/) |
| Autofill | The browser extension: password and TOTP autofill over native messaging. | [autofill/](docs/autofill/) |
| Secret Service | The `org.freedesktop.secrets` D-Bus service over the password store. | [secret-service/](docs/secret-service/) |
| LUKS | LUKS2 encrypted volumes behind a fail-closed lock gate. | [luks/](docs/luks/) |
| OIDC | OpenID Connect login and a session token store under the barrier. | [oidc/](docs/oidc/) |

### Trust

| Component | What it does | Docs |
|---|---|---|
| Platform trust | Trust bootstrap, the classified trust store and pinned CA import. | [platform-trust/](docs/platform-trust/) |
| Browser trust injection | Adds trusted CA certificates to Chrome- and Firefox-family browsers. | [browser-trust-injection/](docs/browser-trust-injection/) |

### Phone and devices

| Component | What it does | Docs |
|---|---|---|
| Phone | A paired phone as a FIDO2 key backend (`--backend phone`). | [phone/](docs/phone/) |
| Phone as HSM | The phone as a hardware security module, its pairing protocol and on-demand user verification. | [phone-hsm/](docs/phone-hsm/) |
| BLE | The Bluetooth Low Energy path to the phone. | [ble/](docs/ble/) |
| USB | A virtual USB CCID smartcard and portable USB disk images. | [usb/](docs/usb/) |
| Device | `xkey device`: agent enrolment and QR pairing. | [device/](docs/device/) |
| Network agent | Agent enrolment, revocation checks at connect time, and removal. | [agent/](docs/agent/) |

### In progress and planned

These SPEC features are not finished. Their status and requirements are in
[docs/SPEC.md](docs/SPEC.md).

| Feature | Status | Docs |
|---|---|---|
| Local CA (`xkey ca --local`) | planned | SPEC row `ca` |
| Device policy from go-xkms | in progress | [enterprise mode](docs/configuration/enterprise-mode.md) |
| SDK-only access to go-xkms | in progress | SPEC row `xkey-sdk-only` |
| Audit reads through go-qrdb RBAC | in progress | SPEC row `authz-xkey-uid0` |
| TCG enrolment interop test | planned | [phone-hsm/](docs/phone-hsm/) |
| TCP pairing off by default | planned | [phone/](docs/phone/) |
| Signed policy file | planned | [enterprise mode](docs/configuration/enterprise-mode.md) |
| USB in `cmd/e2eprobe` | planned | [phone/](docs/phone/) |
| `usb://` store URLs | planned | [password/](docs/password/) |
| Hardware DPoP key for OIDC | planned | [oidc/](docs/oidc/) |
| Media signing | future | [roadmap/media.md](docs/roadmap/media.md) |
| PIV-I | future | [roadmap/piv.md](docs/roadmap/piv.md) |
| Browser mode | future | [roadmap/web.md](docs/roadmap/web.md) |

CI coverage (SPEC row `xkey-ci-coverage`) is shipped: CI fails when unit-test
coverage falls below the Makefile's `COVERAGE_THRESHOLD`, and when a package
with tests is in neither CI's unit-test shards (`UNIT_TEST_PKGS`) nor
`GO_TEST_EXEMPT_PKGS` (`make assert-tests-in-ci`). How the test suites run is
in [docs/testing/](docs/testing/).

## Install

Every push to `main` whose CI passes is tagged with the next `-alpha` version
(the highest `v*` tag with its pre-release dropped and PATCH incremented:
`v0.67.1-alpha` gives `v0.67.2-alpha`) and published as a pre-release
([docs/release.md](docs/release.md)). Each release on the
[releases page](https://github.com/automate-the-things/go-xkey/releases)
carries `xkey` for Linux amd64 and arm64 (`.github/workflows/release.yml`) in
four variants, each binary with a `.sha256` file:

| Asset | What it is |
|---|---|
| `xkey-<version>-linux-<arch>` | standard |
| `xkey-<version>-linux-<arch>-fips` | FIPS 140-3 capable (`GOFIPS140=latest`, `fips` tag; set `GODEBUG=fips140=only` for strict mode) |
| `xkey-cli-<version>-linux-<arch>` | CLI only, no desktop GUI (`make build-cli`, the `nogui` tag) |
| `xkey-cli-<version>-linux-<arch>-fips` | CLI only, FIPS 140-3 capable (`make build-cli-fips`) |

None is built with the Makefile's desktop tags (`production`, `webkit2_41`):
for the desktop app, build from source with `make build` (see [Build](#build)).

```sh
sha256sum -c xkey-<version>-linux-amd64.sha256
install -m 0755 xkey-<version>-linux-amd64 ~/.local/bin/xkey
xkey --help
```

## Build

The desktop build needs CGO and the WebKitGTK, libusb and BlueZ headers.
`make build` builds inside a Docker image that has them.

```sh
make build           # desktop app and CLI, built in Docker -> build/bin/xkey
make build-local     # the same on the host (needs the dev packages)
make build-minimal   # on the host, every optional feature off (WITH_*=0)
make build-full      # on the host, every optional feature on
make build-cli       # CLI only, no desktop GUI -> build/bin/xkey-cli
make build-cli-fips  # CLI only, FIPS 140-3 capable -> build/bin/xkey-cli-fips
```

With `XKEY_NATIVE_BUILD=1`, as in the toolchain image CI uses, `make build`
compiles on the host instead of in Docker.

Optional features are build toggles: `WITH_PKCS11`, `WITH_AWS_S3`,
`WITH_MINIO`, `WITH_GCP_STORAGE`, `WITH_AZURE_BLOB`, `WITH_GLACIER` and
`WITH_AZURE_ARCHIVE`, each on by default. `WITH_AWS`, `WITH_GCP` and
`WITH_AZURE`, unset by default, set a provider's whole object-storage family
at once. `make print-build-tags` shows the tags a build uses,
`make print-cli-tags` those of `make build-cli`. `make help` lists every
target.

## License

xKey is dual-licensed: the GNU Affero General Public License v3.0
([LICENSE](LICENSE)) or a commercial licence
([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). See [NOTICE](NOTICE) for
third-party components.
