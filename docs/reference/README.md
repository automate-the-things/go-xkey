# Standards reference

> **Status: NORMATIVE** · Scope: go-xkey · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The standards the code implements. A conflict between the code and a standard listed here is a defect.

The code implements each standard below as published and designs nothing in its place. This directory holds no copy of a standard: each one is copyrighted by its publisher, so the entry links to the publisher's own page.

| Standard | Revision | Publisher | Implementing package |
|---|---|---|---|
| Client to Authenticator Protocol (CTAP) 2.1 | Proposed Standard, 15 June 2021 (`fido-v2.1-ps-20210615`) | [FIDO Alliance](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html) | `github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator`, imported through its SDK re-export `github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator` at the go-xkms version pinned in `go.mod`. In this repository: the CLI device `fido2Device` in `cmd/xkey/cmd/fido2.go`, and the CTAPHID transport over a USB HID gadget, `HIDGadgetTransport` in `pkg/gadget/hid_gadget.go`. |
| Smart Card CCID (Specification for Integrated Circuit(s) Cards Interface Devices) | 1.1 (`bcdCCID` `0x0110`, `CCIDBCDVersion` in `pkg/ccid/descriptor.go:49`) | [USB-IF](https://www.usb.org/document-library/smart-card-ccid-version-11) | `pkg/ccid`, with the USB CCID class descriptors for the gadget in `pkg/gadget` (`BuildCCIDDescriptors`). |

## Notes

- CTAP 2.1: `authenticatorGetInfo` reports the versions `FIDO_2_0`, `FIDO_2_1_PRE` and `FIDO_2_1`, checked by `test/integration/fido2/chrome_ctap21_test.go`. The authenticator is owned and documented by go-xkms; this repository documents only how it wires the authenticator in ([../fido2/architecture.md](../fido2/architecture.md)).
- CCID: `pkg/ccid` carries ISO 7816 APDUs inside CCID messages to the xKey PKCS#11 service ([../usb/architecture.md](../usb/architecture.md#1-virtual-ccid-device)).
- No standard here is a draft, so none has a pinned draft revision to watch.
