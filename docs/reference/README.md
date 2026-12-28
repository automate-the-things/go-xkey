# Standards reference

> **Status: NORMATIVE** · Scope: go-xkey · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.
> The standards the code implements. A conflict between the code and a standard listed here is a defect.

The code implements the standards below and designs nothing in their place. For CTAP, the pinned version is newer than the version the code was written against: the code follows CTAP 2.1, and [Not yet implemented from CTAP 2.3](#not-yet-implemented-from-ctap-23) lists what 2.3 added or changed that the code does not have. This directory holds no copy of a standard: each one is copyrighted by its publisher, so the entry links to the publisher's own page.

| Standard | Revision | Publisher | Implementing package |
|---|---|---|---|
| Client to Authenticator Protocol (CTAP) 2.3 | Proposed Standard, 26 February 2026 (`fido-v2.3-ps-20260226`) | [FIDO Alliance](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) | `github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator`, imported through its SDK re-export `github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator` at the go-xkms version pinned in `go.mod`. In this repository: the CLI device `fido2Device` in `cmd/xkey/cmd/fido2.go`, and the CTAPHID transport over a USB HID gadget, `HIDGadgetTransport` in `pkg/gadget/hid_gadget.go`. |
| Smart Card CCID (Specification for Integrated Circuit(s) Cards Interface Devices) | 1.1 (`bcdCCID` `0x0110`, `CCIDBCDVersion` in `pkg/ccid/descriptor.go:49`) | [USB-IF](https://www.usb.org/document-library/smart-card-ccid-version-11) | `pkg/ccid`, with the USB CCID class descriptors for the gadget in `pkg/gadget` (`BuildCCIDDescriptors`). |

## Not yet implemented from CTAP 2.3

The list covers what CTAP 2.3 added or changed after CTAP 2.1. Section numbers are those of 2.3. Except for the hybrid transport, each item belongs to `github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator`.

| Item | Section | Optional for an authenticator | What the code does today |
|---|---|---|---|
| Version string `FIDO_2_3` | 6.4, 9 | Yes. An authenticator that reports it must meet the mandatory features of section 9. | Does not report it (`getVersions`). |
| `authenticatorConfigCommands` (`0x1F`) in `authenticatorGetInfo` | 6.4, 6.11 | No, if the authenticator supports a subcommand of `authenticatorConfig`: the member must list it. | Handles `enableEnterpriseAttestation`, `toggleAlwaysUv` and `setMinPINLength` (`handleConfig`), and does not report the member (`handleGetInfo`). |
| Attestation format preference, `attestationFormatsPreference` (`0x0B`) | 6.1, 6.1.2 | Support for several formats is optional. Leaving out the attestation when the only entry is `none` is a step of the algorithm. | Defines no such request parameter. The configuration chooses the format. |
| Encrypted device identifier and credential store state, `encIdentifier` (`0x19`) and `encCredStoreState` (`0x1E`) | 6.4, 6.6 | The members are optional. Section 6.6 makes new values for both a step of every reset. | Has neither value, so a reset renews neither. |
| Persistent PIN/UV auth token: permission `pcmr` (`0x40`), option `perCredMgmtRO` | 6.5.2.2, 6.5.5.7, 6.8 | Yes | Has only the `pinUvAuthToken`. Does not report the option. |
| PIN complexity policy: `pinComplexityPolicy` as an `authenticatorGetInfo` member, a `setMinPINLength` parameter and an extension | 6.11.4, 7.5, 12.6 | Yes | `setMinPINLength` reads only the new minimum length. |
| Long touch for reset: `longTouchForReset` (`0x18`), subcommand `enableLongTouchForReset` (`0x04`) | 6.11.5, 7.7 | Yes | A reset asks for an ordinary user presence check. The subcommand is refused as invalid. |
| hmac-secret at credential creation, `hmac-secret-mc` | 12.8 | Yes | `hmac-secret` gives an output only for an assertion. At creation it only enables the credential for it. |
| Large blob in the assertion, `largeBlob` | 12.4 | Yes. It excludes `largeBlobKey`. | Has only the `authenticatorLargeBlobs` command and `largeBlobKey`, both off unless configured. |
| Third-party payment, `thirdPartyPayment` | 12.9 | Yes | Does not have the extension. |
| Hybrid (QR) transport | 11.5 | Yes | No package implements it. A device profile accepts `hybrid` as a transport name (`cmd/xkey/cmd/fido2_policy.go`), which changes only what `authenticatorGetInfo` reports. |

## Notes

- CTAP: `authenticatorGetInfo` reports the versions `FIDO_2_0`, `FIDO_2_1_PRE` and `FIDO_2_1`, and not `FIDO_2_3`. The first three are checked by `test/integration/fido2/chrome_ctap21_test.go`. The authenticator is owned and documented by go-xkms; this repository documents only how it wires the authenticator in ([../fido2/architecture.md](../fido2/architecture.md)).
- CCID: `pkg/ccid` carries ISO 7816 APDUs inside CCID messages to the xKey PKCS#11 service ([../usb/architecture.md](../usb/architecture.md#1-virtual-ccid-device)).
- No standard here is a draft, so none has a pinned draft revision to watch.
