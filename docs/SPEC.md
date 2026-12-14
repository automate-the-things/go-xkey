# go-xkey specification

> **Status: NORMATIVE** · Last verified: 2026-10-18
> What go-xkey is, and every feature it has, with requirements and status. The plan by issue is [ROADMAP.md](../ROADMAP.md).

**Rule 1.** This file lists what the project is and every feature, with requirements and status. A feature listed here, in any status, is never deleted: not its docs, its code or its issues. Removing or re-scoping a feature needs the owner's change to this file.

Each feature's folder (`docs/<feature>/`) is the detail behind its row and is normative for that feature.

## Purpose

xkey (`go-xkey`) is a product surface: CLI, desktop GUI, browser extension and local IPC. Reusable logic lives in `go-xkms/pkg/*` and xkey consumes it through `go-xkms/sdk/go`.

xkey, the desktop GUI and CLI in this repository, works standalone against its local store, or against go-xkms, go-quicbaas and go-trusted-platform alike; it never requires a remote xkms.

## Boundaries

- Not stated yet: go-xkms's SPEC.md carried none for xkey; the owner's to write.

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| agent | shipped | Network agent enrollment, connection-time revocation checking and removal. | [agent/](agent/) |
| agent-automation | shipped | PIN and touch automation for headless agents and CI. | [agent-automation/](agent-automation/) |
| autofill | shipped | Browser-extension credential and TOTP autofill: native messaging, pairing, CTAP2 assertion verification, policy. | [autofill/](autofill/) |
| ble | shipped | The BLE transport for the phone-as-HSM pairing protocol: GATT wire shape, both roles, BlueZ. | [ble/](ble/) |
| browser-trust-injection | shipped | Inject trust-store CA certificates into Chrome- and Firefox-family browsers through a pure-Go NSS `cert9.db` writer. | [browser-trust-injection/](browser-trust-injection/) |
| acme | shipped | The `xkey acme` namespace (account, enroll, endorse, renew, revoke) in CLI and GUI, a thin caller of `pkg/acme/client` through `sdk/go` with no client logic of its own. CLI: `xkey/cmd/xkey/cmd/acme.go:53`, renew `acme_renew.go:83`. GUI: `services.ACMEService` `xkey/pkg/gui/services/acme_service.go:96`, the shared enrollment dispatch `RunACMEEnrollment` `acme_service.go:548`, the shared TPM `NewACMETPMSource` `acme_client.go:246`. Renewal sets only the http-01 listen address (`SetACMERenewSolver` `acme_service.go:319`); the client serves http-01 itself (`pkg/acme/client/client.go:1070`). Tests: `xkey/cmd/xkey/cmd/acme_renew_http01_test.go:76`, `acme_enroll_ek_test.go:37`; `xkey/pkg/gui/services/acme_dispatch_test.go:37`, `acme_shutdown_test.go:42`; `pkg/acme/client/request_authz_test.go:223`, `register_account_ctx_test.go:37` (root unit tests, `make coverage`); `xkey/frontend/src/views/ACME.test.ts:57`. | [acme/](acme/) automate-the-things/go-xkms#2085 |
| ca | planned | Standalone xkey either hosts a local `TrustedCA` (`xkey ca --local`) or stays remote-only with the GUI `CAService` wired for remote mode; decision pending on local `TrustedCA` versus remote-only. | none automate-the-things/go-xkms#2627 |
| device | shipped | The `xkey device` namespace: client-side agent enrollment and QR-code pairing. | [device/](device/) |
| device-policy-source | in progress | xkey reads its device-share policy (device-share-policy) from the go-xkms backend in remote mode and from its local store in embedded mode. The host applies the stricter of its SO-sealed local policy (the `policy:` section, [enterprise-mode](configuration/enterprise-mode.md)) and the go-xkms policy, which it caches signed for offline use. Ships: the device-share policy as one value and its SO-sealed local source, `DeviceSharePolicy` and `VerifiedPolicy.DeviceSharePolicy` (`xkey/pkg/config/device_share_policy.go:29`, `:44`), which reads the device-share fields of a sealed, verified `policy:` section and reports no SO policy for an unsealed one; the stricter-of merge `Stricter` (`:65`), which allows a permission only when both sides do and keeps only the applications and pinned digests both allow. Tests: `TestDeviceSharePolicy_StricterTakesTheNarrowerAnswer` (`xkey/pkg/config/device_share_policy_test.go:83`), `TestDeviceSharePolicy_NoSOPolicyWithoutASealedSection` (`:61`). Open: the go-xkms backend source in remote mode, the signed offline cache, and routing pairing and phone sync through the merged policy. | automate-the-things/go-xkms#2628 |
| fido2 | shipped | The `xkey fido2` daemon, its IPC verbs, and the GUI's FIDO2 device host. | [fido2/](fido2/) |
| gui | shipped | The Wails desktop GUI: the `App` root, the bound service surface, opt-in unix-socket IPC, events, the Svelte frontend. | [gui/](gui/) |
| headless-webauthn | shipped | Programmatic WebAuthn ceremonies without a browser or a human. | [headless-webauthn/](headless-webauthn/) |
| xkey-luks | shipped | The fail-closed LUKS2 lock gate shared by CLI and GUI, over the root `pkg/luks`. | [luks/](luks/) |
| oath | shipped | TOTP/HOTP credentials, QR scanning, barrier-backed storage. | [oath/](oath/) |
| oidc | shipped | OIDC relying-party login and the CLI's barrier-backed session token store. | [oidc/](oidc/) |
| password | shipped | Static passwords, folders, autofill metadata and xkmsd-backed session access modes. | [password/](password/) |
| phone | shipped | The phone FIDO2 key backend (`--backend phone`), its BLE/USB/TCP transports and the xkmsd bridge. | [phone/](phone/) |
| phone-hsm | shipped | The phone-as-HSM backend and its pairing protocol. | [phone-hsm/](phone-hsm/) |
| phone-verify-user | in progress | On-demand user verification (ruling 167): `local.verifyUser` gets a fresh biometric signature from a dedicated per-use-auth Keystore key (the UVK) over the version 2 transcript with the purpose `verify-user` (`pkg/pairingproto/verify_user.go:46`); the desktop verifies the UVK chain to the Google hardware root, its per-use authentication and the signature before the authenticator mints a `pinUvAuthToken` (CTAP 2.1 §6.5.5.7). The wire definition ships; the desktop verifier and authenticator wiring wait on the Android extension parser exposing tags 503 to 506. xkey-android automate-the-things/go-xkms#13 implements the phone side after this. | [phone-hsm/engineering.md](phone-hsm/engineering.md#on-demand-user-verification-ruling-167) automate-the-things/go-xkms#1764 |
| piv | shipped | The `xkey piv` CLI and GUI over the SDK's PIV certificate manager. | [piv/](piv/) |
| pkcs11 | shipped | GUI module/slot/token management, the embedded and IPC `PKCS11Transport`, and `--backend pkcs11`. | [pkcs11/](pkcs11/) |
| pkcs11-manager | shipped | The PKCS#11 module/token manager and its per-slot backend-registry sync. | [pkcs11-manager/](pkcs11-manager/) |
| platform-trust | shipped | Trust bootstrap, the classified truststore and SPKI-pinned platform CA import. | [platform-trust/](platform-trust/) |
| seal | shipped | go-qrdb's barrier, its auto-unseal through a named TPM policy, and the sealed-blob store. | [seal/](seal/) |
| secret-service | shipped | The `org.freedesktop.secrets` D-Bus daemon over the password store, locked and unlocked with the barrier. | [secret-service/](secret-service/) |
| setup-wizard | shipped | First-run personal and enterprise setup, SO provisioning and where the SO PIN may live. | [setup-wizard/](setup-wizard/) |
| ssh | shipped | SSH keys, profiles and host keys, connect/console, local discovery and the GUI SSH services. | [ssh/](ssh/) automate-the-things/go-xkms#2284 |
| usb | shipped | The virtual USB CCID smartcard device and portable USB disk images. | [usb/](usb/) |
| virtual-authenticator | shipped | The virtual FIDO2/CTAP2 authenticator over Linux UHID. | [virtual-authenticator/](virtual-authenticator/) |
| xkeysigner | shipped | `crypto.Signer` over IPC to the GUI's PIV slot, for the SDK's `WithXKeyAuth` mTLS option. | [xkeysigner/](xkeysigner/) |
| xkey-sdk-only | planned | xkey keeps every feature it has in both modes: standalone against its local store, and remote against an xkms server. It never requires a remote xkms, and nothing is removed. xkey reaches go-xkms through `sdk/go` only: the embedded transport (`NewEmbeddedClient`, `sdk/go/embedded.go:94`) standalone, the remote transport against a server. Today standalone xkey is wired per feature and never through `NewEmbeddedClient`: local TPM (`xkey/cmd/xkey/cmd/tpm_policy.go:94-117`), SSH `sshsdk.NewEmbedded` (`ssh.go:330-345`), the file password store (`password.go:1070-1080`); CA verbs and the GUI connection are remote only (`ca.go:87-95`, `xkey/pkg/gui/services/connection_service.go:285`). No non-test xkey file imports root `pkg/*`; xkey tests that do move to the `sdk/go` surface, and a surface `sdk/go` lacks becomes an `sdk/go` row, never a raw import. | none automate-the-things/go-xkms#2084 |
| xkey-ci-coverage | planned | CI's Nested Module Tests job runs xkey with `-cover` and enforces xkey's Makefile `COVERAGE_THRESHOLD` (90, `xkey/Makefile:151`). | none automate-the-things/go-xkms#2629 |
| media-signing | future | Multi-signer, region- and segment-aware signing and verification of photos and videos, and a contacts store. | [roadmap/media.md](roadmap/media.md) |
| piv-i | future | PIV-I (FIPS 201-3, SP 800-73-4) profiles with every PIV key on FIPS-validated hardware. | [roadmap/piv.md](roadmap/piv.md) |
| browser-mode | future | Run the same Svelte GUI as a browser web app over a pluggable transport, authenticated with WebAuthn. | [roadmap/web.md](roadmap/web.md) |

Cross-cutting documentation, not features: [architecture/](architecture/), [configuration/](configuration/), [testing/](testing/), [usage/](usage/).

## Interfaces

- **CLI**: [`xkey`](../cmd/xkey/), reference in [usage/cli/](usage/cli/).
- **SDK consumed**: `github.com/jeremyhahn/go-xkms/sdk/go`, from a released go-xkms version.

## Release criteria

- Not stated yet: go-xkms's release criteria cover the repository as a whole; the owner's to write for go-xkey.
