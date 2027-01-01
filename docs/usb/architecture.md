# USB — Architecture

> **Status: NORMATIVE** · Feature: `usb` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

This folder covers two unrelated xKey features that both live under
`xkey usb` and the packages a "USB" search turns up:

1. **Virtual CCID smartcard device** (`pkg/ccid`, `pkg/gadget`,
   `xkey usb device *`) — xKey presents itself to the OS as a USB CCID
   smartcard reader with a card inserted, translating ISO 7816 APDUs to
   PKCS#11 operations.
2. **Portable USB disk images** (`pkg/usb`, `xkey usb create` /
   `status` / `update`) — a two-partition disk image (FAT32 launcher +
   LUKS2 data) for carrying xKey and its encrypted state on a physical
   drive.

They share nothing at the code level beyond the `xkey usb` command prefix
and the theme of "acting like a piece of USB hardware." Do not confuse
either of them with the phone-pairing protocol's **USB AOA transport**
(`go-xkms/pkg/pairingproto/usb_transport.go`, build tag `usb` — a different tag
namespace entirely, documented in [`docs/phone-hsm/`](../phone-hsm/)): that is a wired
alternative to BLE for reaching a paired phone, not a virtual device or a
disk image.

## 1. Virtual CCID device

### Two transports, one CCID/APDU stack

`CCIDDevice` (`pkg/ccid/ccid.go`) is transport-agnostic: it depends on
`gadget.Transport` (`Read`/`Write`/`Close`), not directly on `/dev/uhid`.
Two implementations exist (`pkg/gadget`):

- **`UHIDTransport`** (`uhid_transport.go`) — software HID emulation via
  Linux's `/dev/uhid`. Works on any Linux host, no special hardware. This
  is the default (`xkey usb device start`'s `--transport` defaults to
  `uhid`).
- **`FunctionFSTransport`** / the ConfigFS gadget stack (`configfs.go`,
  `functionfs.go`, `gadget.go`, `descriptor.go`) — a real USB device built
  through Linux's ConfigFS/FunctionFS gadget framework. The package can
  build a CCID (class `0x0B`) and HID composite device; `xkey usb device
  start` enables only the CCID function. This requires OTG-capable hardware with a
  UDC (USB Device Controller) — the CLI help text names a Raspberry Pi
  Zero 2W as an example. Selected with `--transport gadget`, optionally
  `--udc <controller>` to pick a specific UDC when more than one is
  present.

[cli.md](cli.md#virtual-ccid-device) gives the flags and the status output for both
transports.

```
+-------------------+    Read/Write/Close    +------------------+     APDU      +----------------+
| Smartcard Client   | <--------------------> | CCIDDevice       | <-----------> | PKCS11Bridge   |
| (OpenSC, GPG,      |  gadget.Transport       | (ccid.go)        |  HandleAPDU   | (bridge.go)    |
|  pcscd, browser)   |  UHID or ConfigFS/      | CCID framing,    |               | AID/session    |
|                     |  FunctionFS             | event loop       |               | state, PSO     |
+-------------------+                         +------------------+               +-------+--------+
                                                                                          |
                                                                                pkcs11 transport
                                                                                          |
                                                                                  +-------v--------+
                                                                                  | xKey backend   |
                                                                                  | (software,     |
                                                                                  |  tpm2, pkcs11) |
                                                                                  +----------------+
```

### APDU bridge

`PKCS11Bridge` (`pkg/ccid/bridge.go`) implements the handler
`CCIDDevice` calls per `XfrBlock` message, dispatching by APDU instruction
byte (`bridge.go:164-169`): `SELECT` (`0xA4`), `VERIFY` (`0x20`), `PSO`
(`0x2A`), `READ BINARY` (`0xB0`), `GENERATE ASYMMETRIC KEY PAIR` (`0x47`),
`GET DATA` (`0xCA`). `SELECT` recognizes two applet AIDs — PIV
(`A0 00 00 03 08 00 00 10 00 01 00`) and OpenPGP
(`D2 76 00 01 24 01`) — and records the selected applet.

### Device identity

In `uhid` mode the virtual reader identifies itself with vendor/product IDs in the
test/prototype range (`pkg/ccid/descriptor.go:20-37`): vendor
`0xF1D0`, product `0x0004`, name "xKey CCID Smartcard Reader", serial
`XKEYCCID001`, CCID spec version 1.1 (`bcdCCID` `0x0110`), max IFSD 254 bytes. The ATR
identifies the emulated card as `xKey CCID v1.0`, using direct convention
with the T=1 protocol; the reader advertises T=0 and T=1 (`CCIDProtocols`).

In gadget mode the USB identity comes from `gadget.DefaultGadgetConfig()`:
vendor `0xF1D0`, product `0x0001`, product name "xKey OTP+FIDO+CCID",
serial `XKEY001`.

### Purpose

In gadget mode the operating system sees a standard smartcard reader with an
inserted card. In `uhid` mode it sees a HID device that carries the CCID
messages in HID reports, so an application must know this format. In both
modes ISO 7816 APDU commands are translated into PKCS#11 operations
through the xkey backend. This enables VM passthrough, integration with
smartcard-aware applications (OpenSC, GnuPG, ssh-agent), and PIV/OpenPGP
applet emulation.

The stack has three layers: `CCIDDevice` receives PC_to_RDR messages,
extracts APDU payloads from XfrBlock messages and sends RDR_to_PC responses
back; `PKCS11Bridge` implements the `APDUHandler` interface and manages card
sessions and applet selection state; `PKCS11Transport` (`pkg/ccid/bridge.go`)
is the backend abstraction. When local app access is on, it is the
running xKey's socket (`usbDevicePKCS11Transport`,
`cmd/xkey/cmd/usb_device.go`). When it is off, the command asks for the
in-process transport, but nothing in `xkey usb device start` initializes
the xkms service, so `pkcs11.NewEmbeddedTransport` returns
`ErrServiceNotInitialized` and the start fails: in practice the device
works only with local app access on.

### PSO sub-operations

| P1 | P2 | Operation | PKCS#11 Mapping |
|----|----|-----------|-----------------|
| `0x9E` | `0x9A` | Compute Digital Signature | C_Sign (SHA-256) |
| `0x00` | `0xA8` | Verify Digital Signature | C_Verify |
| `0x86` | `0x80` | Encipher | C_Encrypt |
| `0x80` | `0x86` | Decipher | C_Decrypt |

`VERIFY` maps to C_Login (PIN authentication, creates the session),
and `GENERATE ASYMMETRIC KEY PAIR` to C_GenerateKeyPair. `READ BINARY` and
`GET DATA` do not reach the backend. Before an applet is selected, both
answer "conditions not satisfied". After that, `READ BINARY` always answers
"file not found", and `GET DATA` answers only tag `0x004F`, with the AID of
the selected applet.

### CCID message protocol

The device implements the USB CCID 1.1 specification. Messages use a
10-byte header (`CCIDHeaderLength`):

```
Offset  Field           Size    Description
0       bMessageType    1       Message type identifier
1-4     dwLength        4       Data length (little-endian)
5       bSlot           1       Slot number (always 0)
6       bSeq            1       Sequence number
7-9     (varies)        3       Message-specific fields
```

Supported PC_to_RDR (host to reader) messages: IccPowerOn, IccPowerOff,
GetSlotStatus, XfrBlock, GetParameters, Abort. Escape is recognized, but
always answered with a failed command status.

### Requirements

- UHID mode: Linux kernel with UHID support (`CONFIG_UHID`) and access to `/dev/uhid`
- Gadget mode: OTG-capable hardware with a UDC
- Local app access on (`xkey app-access enable`); with it off, the start
  fails with `xkey/pkcs11: xkms service not initialized`
- An open and unlocked xKey; otherwise the start fails with
  `ErrUSBDeviceGUINotListening`. Under `sudo`, the caller's own `HOME` and
  `XDG_CONFIG_HOME` must reach the process, and `XKEY_IPC_SOCKET` or
  `XKEY_HOME` if the caller's xKey uses one

### CLI wiring and the LUKS-exempt group

`cmd/xkey/cmd/usb_device.go` wires `--device-backend` (PKCS#11 backend:
`software`/`tpm2`/`pkcs11`), `--transport` (`uhid`/`gadget`), and `--udc`.
The whole `usb` command group is one of the groups exempt from the LUKS
unlock gate ([`docs/luks/cli.md`, "The unlock gate"](../luks/cli.md#the-unlock-gate-every-other-command); the
group is listed in `luksExemptGroups`, `cmd/xkey/cmd/root.go`) — `xkey usb device
start` and the image commands do not themselves need an unlocked home
directory. The running xKey that the device uses must still be unlocked
(see [Requirements](#requirements)).

## 2. Portable USB disk images

### Layout

An image is written to a physical USB flash drive (or used as a file), so
xkey and all its encrypted data travel on a single USB device. The image
does not boot: `populateFAT32` (`pkg/usb/image.go`) writes only the
`.xkey-home` marker, `xkey.sh`, `README.txt` and the binaries to the first
partition, with no bootloader, kernel or operating system. The partition's
`EF00` type does not make it bootable. An image file can be attached as a
raw disk to a virtual machine that runs its own operating system, where
`xkey.sh` is run from the first partition as on a real drive.

```
+---------------------------+-----------------------------------+
| Partition 1: FAT32 (512MB)| Partition 2: LUKS2 (remainder)    |
| Label: XKEY               | Label: xkey-data                  |
| Type:  EFI System (EF00)  | Type:  Linux (8300)               |
|                            |                                   |
| - xkey binaries            | - Encrypted data partition        |
| - xkey.sh launcher         | - go-luks2 default parameters     |
| - .xkey-home marker        | - ext4 filesystem inside          |
| - README.txt               |                                   |
+---------------------------+-----------------------------------+
```

The FAT32 partition is readable on any OS and contains multi-architecture
xkey binaries with a launcher script that auto-detects the host CPU; it is
**not encrypted**. The LUKS2 partition stores all credentials, keys, and
configuration encrypted at rest. The GPT partition table is created with
`sgdisk`, the FAT32 partition with `mkfs.vfat`. The LUKS2 header is written
by go-luks2 with its default format parameters (`luks2.FormatParams{}` in
`formatAndInitLUKS`, `pkg/usb/image.go:355`); the ext4 filesystem inside it
is labelled `xkey-data`. `ValidateBlockDevice` prevents accidental writes
to system disks by checking `/proc/mounts`.

`CreateImage` (`pkg/usb/image.go`) partitions a file or block device
with `sgdisk` into two GPT partitions:

| Partition | Filesystem | Size | GPT type | Contents |
|---|---|---|---|---|
| 1 | FAT32, label `XKEY` | fixed 512 MB (`FAT32PartitionSize`) | `EF00` (EFI System) | xkey binaries, `xkey.sh` launcher, README |
| 2 | LUKS2 + ext4, label `xkey-data` | remainder | `8300` (Linux) | encrypted xKey home directory |

Minimum total image size is 1 GB (`MinImageSize`, `pkg/usb/size.go:34`) —
the FAT32 partition alone needs 512 MB, plus room for LUKS2 headers and
usable data. For a block device (the positional argument, e.g. `/dev/sdX`), the full device size
is used and `--size` is ignored.

### Relationship to the LUKS2 feature

The data partition is a standard LUKS2 container — the same format and
the same `pkg/luks` lifecycle documented in [`docs/luks/`](../luks/), just
created directly by `pkg/usb/image.go`'s `formatLUKS` rather than
through `xkey luks2 seal`. Once written to a drive, xKey's ordinary home
resolution (`$XKEY_HOME`, `pkg/xhome`) treats it identically to any
other LUKS-backed home: the `xkey.sh` launcher sets `XKEY_HOME` to the
script's own directory, a binary run directly from the drive without
`XKEY_HOME` finds the `.xkey-home` marker instead, and everything downstream (the Barrier, LUKS unlock gate)
behaves exactly as it does for a fixed installation.

### Portable launcher

`GenerateLauncher()` (`pkg/usb/launcher.go`) produces a POSIX shell
script written onto the FAT32 partition that detects host architecture
(`x86_64`/`amd64`, `aarch64`/`arm64`, `armv7l`/`armv6l`) and execs the matching bundled binary, with
`XKEY_HOME` set to its own directory.

## Rejected/out-of-scope for this folder

- Neither sub-feature has a network (xkmsd) or GUI (Wails) surface: no
  `pkg/gui/services` file imports `pkg/usb`, `pkg/ccid` or `pkg/gadget`, so
  this folder has no `api.md`. What a running virtual CCID device presents
  to other software is the standard PC/SC and ISO 7816 surface.
- Only the UHID transport needs `go-xkms/sdk/go/fido2/uhid` (backed by
  `go-xkms/pkg/fido2/uhid`: `uhid_linux.go` / `uhid_stub.go`, split on the
  `linux` build constraint, not a custom tag); the ConfigFS/FunctionFS
  path talks to the kernel gadget subsystem directly and does not use
  `/dev/uhid` at all.
