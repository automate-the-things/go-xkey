# go-xkey roadmap

> **Status: REFERENCE** · Last verified: 2026-12-23

## Mission

xkey's CLI, desktop GUI, browser extension and local IPC over go-xkms `sdk/go`.
Scope and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Milestones

None open.

## Complete

- **agent-automation** — PIN and touch automation for headless agents and CI — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **backup** — encrypted backup and restore of the trust store, OATH accounts and passwords, to a file or a paired phone — [SPEC](docs/SPEC.md#features) — done
- **browser-trust-injection** — trust-store CA injection into Chrome- and Firefox-family browsers — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **fido2** — the `xkey fido2` daemon, its IPC verbs and the GUI device host — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **xkey-luks** — the fail-closed LUKS2 lock gate shared by CLI and GUI — [#1479](https://github.com/automate-the-things/go-xkms/issues/1479), [#272](https://github.com/automate-the-things/go-xkey/issues/272) — done
- **oath** — TOTP/HOTP credentials, QR scanning and barrier-backed storage — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **piv** — the `xkey piv` CLI and GUI — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **pkcs11** — GUI token management, `PKCS11Transport` and `--backend pkcs11` — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **pkcs11-manager** — the PKCS#11 module/token manager and per-slot registry sync — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **platform-trust** — trust bootstrap, classified truststore and SPKI-pinned platform CA import — [v0.9.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.9.0-alpha) — done
- **secret-service** — the `org.freedesktop.secrets` D-Bus daemon — [v0.25.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.25.0-alpha) — done
- **xkeysigner** — `crypto.Signer` over IPC to the GUI's PIV slot — [v0.3.0-alpha](https://github.com/automate-the-things/go-xkms/releases/tag/v0.3.0-alpha) — done
- **acme** — the `xkey acme` namespace (account, enroll, endorse, renew, revoke) over `go-xkms/pkg/acme/client` through `sdk/go` — [#2085](https://github.com/automate-the-things/go-xkms/issues/2085), [SPEC](docs/SPEC.md#features) — done
- **phone-verify-user** — on-demand user verification from the paired phone — [#1764](https://github.com/automate-the-things/go-xkms/issues/1764), [SPEC](docs/SPEC.md#features) — done
- **xkey-ci-coverage** — the unit suite with `-race` and coverage in shards, held to `COVERAGE_THRESHOLD` 90 by `image-coverage` — [#2629](https://github.com/automate-the-things/go-xkms/issues/2629), [#2906](https://github.com/automate-the-things/go-xkms/issues/2906), [SPEC](docs/SPEC.md#features) — done
- **tls-no-fallback** — no plaintext agent connection, TLS 1.3 only, no early data — [#75](https://github.com/automate-the-things/go-xkey/issues/75), [SPEC](docs/SPEC.md#features) — done
- **tpm-honest-results** — no unproven attestation answer to the phone, no ignored TPM provisioning failure — [#76](https://github.com/automate-the-things/go-xkey/issues/76), [SPEC](docs/SPEC.md#features) — done

## Now

- **agent** — a laptop or desktop pairs with another xkey as a phone does, in place of the network agent; two hosts cannot pair yet — [#103](https://github.com/automate-the-things/go-xkey/issues/103), [SPEC](docs/SPEC.md#features) — open
- **device** — client-side agent enrollment, and pairing and management of paired devices; with no xkms, this xkey is the authority of a pairing — [#40](https://github.com/automate-the-things/go-xkey/issues/40), [#103](https://github.com/automate-the-things/go-xkey/issues/103), [#120](https://github.com/automate-the-things/go-xkey/issues/120), [SPEC](docs/SPEC.md#features) — open
- **phone** — the phone FIDO2 key backend and its transports; BLE and the TCP relay ship; USB, the choice among several phones, the phone's passkeys in the virtual authenticator, `device status --check` and the views remain — [#102](https://github.com/automate-the-things/go-xkey/issues/102), [SPEC](docs/SPEC.md#features) — open
- **device-policy-source** — xkey applies the stricter of its SO-sealed and the go-xkms device policy — [#45](https://github.com/automate-the-things/go-xkey/issues/45), [go-xkms#3214](https://github.com/automate-the-things/go-xkms/issues/3214), [SPEC](docs/SPEC.md#features) — open; the remote source waits for go-xkms `device-policy-document`
- **oidc** — an AWS login changes only its own profile in the credentials file — [#287](https://github.com/automate-the-things/go-xkey/issues/287), [SPEC](docs/SPEC.md#features) — in review
- **authz-xkey-uid0** — audit reads authorized through go-qrdb identity and RBAC; production binds no desktop identity yet — [#106](https://github.com/automate-the-things/go-xkey/issues/106), [go-xkms#4059](https://github.com/automate-the-things/go-xkms/issues/4059), [go-xkms#3078](https://github.com/automate-the-things/go-xkms/issues/3078), [SPEC](docs/SPEC.md#features) — open
- **xkey-sdk-only** — xkey on `sdk/go` only, every feature kept in both modes; the one embedded client and six test files remain — [#121](https://github.com/automate-the-things/go-xkey/issues/121), [go-xkms#4059](https://github.com/automate-the-things/go-xkms/issues/4059), [go-xkms#4060](https://github.com/automate-the-things/go-xkms/issues/4060), [go-xkms#4061](https://github.com/automate-the-things/go-xkms/issues/4061), [#2084](https://github.com/automate-the-things/go-xkms/issues/2084), [SPEC](docs/SPEC.md#features) — open
- **phone-tcp-opt-in** — the TCP pairing transport and relay off by default; the policy fields and audit event remain — [#39](https://github.com/automate-the-things/go-xkey/issues/39), [#224](https://github.com/automate-the-things/go-xkey/issues/224), [SPEC](docs/SPEC.md#features) — open
- **ssh** — SSH keys, profiles, host keys, connect/console and the GUI SSH services ship; git signing with an xkey key, host key pins and authorized keys in the window remain — [#112](https://github.com/automate-the-things/go-xkey/issues/112), [docs/plans/112.md](docs/plans/112.md), [SPEC](docs/SPEC.md#features) — open
- **usb** — `xkey usb device start` with local app access off — [#113](https://github.com/automate-the-things/go-xkey/issues/113), [SPEC](docs/SPEC.md#features) — open
- **headless-webauthn** — refresh and logout without a registry entry — [#105](https://github.com/automate-the-things/go-xkey/issues/105), [SPEC](docs/SPEC.md#features) — open
- **virtual-authenticator** — the daemon's PIN is the installation's user PIN — [#98](https://github.com/automate-the-things/go-xkey/issues/98), [SPEC](docs/SPEC.md#features) — open
- **gui** — the Playwright run of the app is in CI — [#227](https://github.com/automate-the-things/go-xkey/issues/227), [SPEC](docs/SPEC.md#features) — open
- **password** — one password store for the app and the CLI, folders, match patterns, import and backup in the CLI — [#97](https://github.com/automate-the-things/go-xkey/issues/97), [SPEC](docs/SPEC.md#features) — open; the one store comes with xkey-sdk-only
- **e2eprobe-usb** — `cmd/e2eprobe` over USB — [#226](https://github.com/automate-the-things/go-xkey/issues/226), [SPEC](docs/SPEC.md#features) — open; the USB transport waits for device choice and timeouts in go-xkms's USB transport (go-xkms#1775, go-xkms#3731)
- **sbom** — a signed SBOM for every released artifact and a dependency licence check on every pull request — [#54](https://github.com/automate-the-things/go-xkey/issues/54), [SPEC](docs/SPEC.md#features) — open; the licence allowlist and `make licence-inventory` exist, the SBOM and the pull request check remain
- **docs-match-main** — every document describes what main does today — [#67](https://github.com/automate-the-things/go-xkey/issues/67), [SPEC](docs/SPEC.md#features) — open
- **release** — `main` is published as an `-alpha` after a green CI run, in four Linux variants; a run replaced by a newer one has no release of its own; left: every binary loads glibc, and the desktop binaries libusb, at start, with neither built in — [#543](https://github.com/automate-the-things/go-xkey/issues/543), [SPEC](docs/SPEC.md#features) — open
- **tcg-enrollment-interop** — the desktop side of IAK and IDevID enrollment against the phone's wire format — [#38](https://github.com/automate-the-things/go-xkey/issues/38), [SPEC](docs/SPEC.md#features) — open; the desktop departs from xkey-android's pinned no-EK-certificate fixture until that fixture changes
- **oidc-dpop-hardware-key** — the AWS Console login's DPoP key on a TPM or the phone — [SPEC](docs/SPEC.md#features) — open; the phone key waits for xkey-android #453
- **setup-wizard** — first-run personal and enterprise setup and SO provisioning — [#53](https://github.com/automate-the-things/go-xkey/issues/53), [#432](https://github.com/automate-the-things/go-xkms/issues/432), [SPEC](docs/SPEC.md#features) — open; the wizard makes its PINs with go-xkms's generator, repairs remain
- **seal** — the help of `xkey tpm pcrs` names each register as the TCG firmware profile defines it; the barrier, its TPM-policy auto-unseal and the sealed-blob store ship — [#646](https://github.com/automate-the-things/go-xkey/issues/646), [SPEC](docs/SPEC.md#features) — open
- **tpm-simulator-tests-only** — the in-memory simulator leaves the main path; a software TPM is swtpm — [#74](https://github.com/automate-the-things/go-xkey/issues/74), [SPEC](docs/SPEC.md#features) — open; the device path form of swtpm has no recorded pass
- **phone-hsm** — the phone-as-HSM backend and its pairing protocol ship; a TLS 1.3 link with pinned keys over BLE, USB and TCP in place of Noise remains — [#261](https://github.com/automate-the-things/go-xkey/issues/261), [docs/plans/261.md](docs/plans/261.md), [SPEC](docs/SPEC.md#features) — open
- **ble** — the GATT link carries the TLS device session — [#261](https://github.com/automate-the-things/go-xkey/issues/261), [SPEC](docs/SPEC.md#features) — blocked: with phone-hsm
- **autofill** — the browser link on a negotiated HPKE suite; the identity key never exported — [#262](https://github.com/automate-the-things/go-xkey/issues/262), [SPEC](docs/SPEC.md#features) — blocked: [go-qrdb#2721](https://github.com/automate-the-things/go-qrdb/issues/2721) and [go-xkms#3211](https://github.com/automate-the-things/go-xkms/issues/3211)
- **virtual-authenticator** — the app's window says when passkeys are lost at the end of the session — [#98](https://github.com/automate-the-things/go-xkey/issues/98), [docs/plans/98.md](docs/plans/98.md) — open
- **live-pairing** — one runbook and one end-to-end test for daily use of xkmsd, the desktop and the phone together — [#70](https://github.com/automate-the-things/go-xkey/issues/70), [SPEC](docs/SPEC.md#features) — blocked: first release-signed xkey-android build (xkey-android #655), go-xkms row single-node-install
- **maintenance** — the standing row of dependency updates, scan findings, CI configuration and repairs of main — [#575](https://github.com/automate-the-things/go-xkey/issues/575), [#468](https://github.com/automate-the-things/go-xkey/issues/468), [#469](https://github.com/automate-the-things/go-xkey/issues/469), [SPEC](docs/SPEC.md#features) — open

## Next

- None.

## Later

- **unattested-phone** — a phone that cannot be verified can be used where the setting allows it, off by default, and is marked as unattested — [#545](https://github.com/automate-the-things/go-xkey/issues/545), [plan](docs/plans/545.md), [SPEC](docs/SPEC.md#features) — open
- **signed-policy-file** — the SO-signed policy file the desktop and the phone both verify — [#40](https://github.com/automate-the-things/go-xkey/issues/40), [#225](https://github.com/automate-the-things/go-xkey/issues/225), [SPEC](docs/SPEC.md#features) — open
- **policy-phone-push** — `xkey policy push` hands the organization's signed policy to a paired phone and reports its answer — [#628](https://github.com/automate-the-things/go-xkey/issues/628), [docs/plans/628.md](docs/plans/628.md) — blocked: waits on `signed-policy-file` and [go-xkms#4677](https://github.com/automate-the-things/go-xkms/issues/4677)
- **phone-boot-key-list** — a phone with its own, self-signed system is accepted when its boot key is on a kept list — [#566](https://github.com/automate-the-things/go-xkey/issues/566), [SPEC](docs/SPEC.md#features) — open
- **continual-attestation** — a device is verified at a connection and at an operation that needs it, within an accepted age — [#72](https://github.com/automate-the-things/go-xkey/issues/72), [SPEC](docs/SPEC.md#features) — with a server: go-xkms `identity-standing` and `attestation-verdict-api`
- **tpm-auto-config** — go-xkms chooses the TPM's algorithms and handles — [#73](https://github.com/automate-the-things/go-xkey/issues/73), [SPEC](docs/SPEC.md#features) — blocked: go-xkms `tpm-auto-configuration`
- **barrier-pin-binding** — a user PIN change stops when a PIN-bound barrier does not verify the current PIN — [#8](https://github.com/automate-the-things/go-xkey/issues/8), [SPEC](docs/SPEC.md#features) — open
- **share-custody** — xkey keeps a share holder's share of a split unseal or recovery key and hands it in — [#337](https://github.com/automate-the-things/go-xkey/issues/337), [SPEC](docs/SPEC.md#features) — open; the claim waits for [go-xkms#4126](https://github.com/automate-the-things/go-xkms/issues/4126)
- **phone-vault-read** — one entry of a paired phone's own vault read from the command line — [#338](https://github.com/automate-the-things/go-xkey/issues/338), [SPEC](docs/SPEC.md#features) — blocked: [go-xkms#4131](https://github.com/automate-the-things/go-xkms/issues/4131) and [xkey-android#759](https://github.com/automate-the-things/xkey-android/issues/759)
- **pin-change-atomic** — a user PIN change ends with the PIN and the barrier on one credential, whatever stops it — [#221](https://github.com/automate-the-things/go-xkey/issues/221), [SPEC](docs/SPEC.md#features) — blocked: after barrier-pin-binding
- **password-key-derivation** — keys from passwords and PINs through go-xkms's one hasher, PBKDF2 in FIPS mode — [#265](https://github.com/automate-the-things/go-xkey/issues/265), [SPEC](docs/SPEC.md#features) — open; the refusal of an Argon2id record in FIPS mode comes with [go-xkms#3211](https://github.com/automate-the-things/go-xkms/issues/3211)
- **password-role-sharing** — an entry of a server's vault is shared with users and roles; the window's team list goes — [#624](https://github.com/automate-the-things/go-xkey/issues/624), [plan](docs/plans/624.md), [SPEC](docs/SPEC.md#features) — open; waits on go-xkms `password-role-sharing` ([go-xkms#4128](https://github.com/automate-the-things/go-xkms/issues/4128))
- **local-vault** — standalone xkey's passwords in a vault with the user's own factor — [#314](https://github.com/automate-the-things/go-xkey/issues/314), [SPEC](docs/SPEC.md#features) — blocked: [go-xkms#4059](https://github.com/automate-the-things/go-xkms/issues/4059)
- **public-surface-stability** — every public surface listed with its version and guarded — [#315](https://github.com/automate-the-things/go-xkey/issues/315), [SPEC](docs/SPEC.md#features) — blocked: go-xkms `public-surface-stability`
- **xkey-pq** — every algorithm from the go-xkms allowed set, hybrid where the policy asks — [#383](https://github.com/automate-the-things/go-xkey/issues/383), [SPEC](docs/SPEC.md#features) — blocked: waits for go-xkms `pq-envelopes` and `pq-kem-wrap` in a release
- **oidc-phone-refresh-wrap** — a login's refresh token sealed to a key on the paired phone — [#393](https://github.com/automate-the-things/go-xkey/issues/393), [SPEC](docs/SPEC.md#features) — blocked: waits for go-xkms `phone-key-decapsulation` and xkey-android #454
- **tenant-owner-key** — a card, a token or a TPM behind xKey opens a sealed tenant, on the command line and for a page — [#577](https://github.com/automate-the-things/go-xkey/issues/577) — blocked: go-xkms `passkey-held-tenant`
- **usb-store-scheme** — the `usb://` server URL for the phone's stores — [#123](https://github.com/automate-the-things/go-xkey/issues/123), [go-xkms#1775](https://github.com/automate-the-things/go-xkms/issues/1775), [SPEC](docs/SPEC.md#features) — blocked: after e2eprobe-usb
- **tpm-policy-reference-values** — a TPM policy's branch set from a signed CoRIM with no server too — [#312](https://github.com/automate-the-things/go-xkey/issues/312), [docs/plans/312.md](docs/plans/312.md), [SPEC](docs/SPEC.md#features) — open
- **key-placement** — a new key lives in the strongest place unless the user chose one, every key shows its place, and a backup names the keys it does not hold — [#576](https://github.com/automate-the-things/go-xkey/issues/576), [docs/plans/576.md](docs/plans/576.md) — blocked: go-xkms `crypto-backends` (go-xkms#4500)
- **ca** — a local user CA in standalone xkey as well as a server's CA, in both modes — [#120](https://github.com/automate-the-things/go-xkey/issues/120), [go-xkms#4019](https://github.com/automate-the-things/go-xkms/issues/4019), [#2627](https://github.com/automate-the-things/go-xkms/issues/2627), [SPEC](docs/SPEC.md#features) — open

## Future

- **media-signing** — multi-signer photo and video signing — [docs/roadmap/media.md](docs/roadmap/media.md) — open
- **piv-i** — PIV-I profiles on FIPS-validated hardware — [docs/roadmap/piv.md](docs/roadmap/piv.md) — open
- **browser-mode** — the GUI as a WebAuthn-authenticated web app — [docs/roadmap/web.md](docs/roadmap/web.md) — open

## Dependencies

- Up: go-xkms `sdk/go` v0.70.25-alpha (and go-xkms v0.70.25-alpha through it).
- Down: none.
