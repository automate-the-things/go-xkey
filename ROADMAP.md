# go-xkey roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-10-18

## Mission

xkey's CLI, desktop GUI, browser extension and local IPC over go-xkms `sdk/go`.
Scope and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Milestones

- None yet: go-xkey's milestones are the Software Department's to open.

## Complete

- **agent** — network agent enrollment, revocation checking and removal — [#671](https://github.com/automate-the-things/go-xkms/issues/671) — done
- **agent-automation** — PIN and touch automation for headless agents and CI — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **autofill** — browser-extension credential and TOTP autofill — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **ble** — the BLE transport for the phone-as-HSM pairing protocol — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **browser-trust-injection** — trust-store CA injection into Chrome- and Firefox-family browsers — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **device** — client-side agent enrollment and QR-code pairing — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **fido2** — the `xkey fido2` daemon, its IPC verbs and the GUI device host — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **gui** — the Wails desktop GUI — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **headless-webauthn** — programmatic WebAuthn ceremonies — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **xkey-luks** — the fail-closed LUKS2 lock gate shared by CLI and GUI — [#1427](https://github.com/automate-the-things/go-xkms/issues/1427) — done
- **oath** — TOTP/HOTP credentials, QR scanning and barrier-backed storage — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **oidc** — OIDC relying-party login and the barrier-backed session token store — [#4](https://github.com/automate-the-things/go-xkms/issues/4) — done
- **password** — static passwords, folders, autofill metadata and session access modes — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **phone** — the phone FIDO2 key backend and its transports — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **phone-hsm** — the phone-as-HSM backend and its pairing protocol — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **piv** — the `xkey piv` CLI and GUI — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **pkcs11** — GUI token management, `PKCS11Transport` and `--backend pkcs11` — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **pkcs11-manager** — the PKCS#11 module/token manager and per-slot registry sync — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **platform-trust** — trust bootstrap, classified truststore and SPKI-pinned platform CA import — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **seal** — go-qrdb's barrier with TPM-policy auto-unseal and the sealed-blob store — [#669](https://github.com/automate-the-things/go-xkms/issues/669) — done
- **secret-service** — the `org.freedesktop.secrets` D-Bus daemon — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **setup-wizard** — first-run personal and enterprise setup and SO provisioning — [#432](https://github.com/automate-the-things/go-xkms/issues/432) — done
- **ssh** — SSH keys, profiles, host keys, connect/console and the GUI SSH services — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **usb** — the virtual USB CCID smartcard and portable USB disk images — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **virtual-authenticator** — the virtual FIDO2/CTAP2 authenticator over Linux UHID — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **xkeysigner** — `crypto.Signer` over IPC to the GUI's PIV slot — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **acme** — the `xkey acme` namespace (account, enroll, endorse, renew, revoke) over `pkg/acme/client` through `sdk/go` — [#2085](https://github.com/automate-the-things/go-xkms/issues/2085), [SPEC](docs/SPEC.md#features) — done

## Now

- **device-policy-source** — xkey applies the stricter of its SO-sealed and the go-xkms device policy — [SPEC](docs/SPEC.md#features) — open
- **phone-verify-user** — on-demand user verification from the paired phone — [SPEC](docs/SPEC.md#features) — open

## Next

- None.

## Later

- **ca** — standalone xkey CA, local or remote-only — [#729](https://github.com/automate-the-things/go-xkms/issues/729) — blocked: decision pending
- **xkey-sdk-only** — xkey on `sdk/go` only, every feature kept in both modes and nothing removed: standalone on the embedded transport, against a server on the remote transport. 176 xkey `.go` files, all `_test.go`, import 34 root `pkg/` packages, most `pkg/pairingproto` (70), `pkg/attestation/truststore` (35), `pkg/trust/bootstrap` (31), `pkg/oidc` (27) and `pkg/fido2/authenticator` (24). One PR per package set, in order: pairing and trust (`pairingproto`, `trust/bootstrap`, `attestation/*`), FIDO2 (`fido2/*`), OIDC (`oidc/*`), storage and keys (`storage`, `types`, `xkms`, `backend/software`, `auth`, `autofill`), CA and API (`ca/*`, `certstore`, `crypto/spki`, `api/*`), TPM (`tpm2/*`, `localtpm`), test helpers (`testutil/*`, `testing/enclavetest`) — [Dev complete](https://github.com/automate-the-things/go-xkms/milestone/14) — open
- **xkey-ci-coverage** — Nested Module Tests runs xkey with `-cover` against its `COVERAGE_THRESHOLD` of 90; today no CI workflow measures xkey coverage, and the root `make coverage` gate cannot reach the nested module — [Dev complete](https://github.com/automate-the-things/go-xkms/milestone/14) — open
- **xkey-sdk-only** — after RC, xkey moves to its own repository, pinned on a released go-xkms; xkey-android is already separate — [SPEC](docs/SPEC.md#features) — blocked: after RC

## Future

- **media-signing** — multi-signer photo and video signing — [xkey/docs/roadmap/media.md](docs/roadmap/media.md) — open
- **piv-i** — PIV-I profiles on FIPS-validated hardware — [xkey/docs/roadmap/piv.md](docs/roadmap/piv.md) — open
- **browser-mode** — the GUI as a WebAuthn-authenticated web app — [xkey/docs/roadmap/web.md](docs/roadmap/web.md) — open

## Dependencies

- Up: go-xkms `sdk/go` v0.67.0-alpha (and go-xkms v0.67.0-alpha through it).
- Down: none.
