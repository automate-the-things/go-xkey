# Phone Transport

> **Status: REFERENCE** · Last verified: 2026-10-13
> Transport background for the xkey phone link; superseded by [phone/architecture.md](architecture.md), [ble/](../ble/architecture.md) and [usb/](../usb/architecture.md). Where they disagree, the feature folders win. Phone-side (Android app) behaviour is unverified here.

## Overview

xkey reaches a paired phone over three transports. All carry the same Noise XX encrypted JSON-RPC 2.0 protocol, so `local.*` and `remote.*` methods work identically over each.

```
+----------------------------+
|   JSON-RPC 2.0 Protocol    |
+----------------------------+
|   Noise XX Encryption      |
+----------------------------+
|   Transport Abstraction    |
+------+----------+----------+
| BLE  | USB/AOA  | TCP      |
| GATT | (bulk)   | (relay)  |
+------+----------+----------+
```

| Transport | Code | Build tag |
|-----------|------|-----------|
| BLE GATT | `xkey/pkg/phone/ble_transport.go`, `ble_peripheral.go` | `ble` |
| USB (Android Open Accessory) | `pkg/pairingproto/usb_transport.go`, `aoa.go` | `usb` |
| TCP | `xkey/pkg/phone/tcp_server.go` | none |

Without the tag, the BLE and USB files are replaced by stubs
(`ble_transport_stub.go`, `usb_transport_stub.go`).

---

## BLE Transport

### GATT Service

UUIDs from `xkey/pkg/phone/phone.go:53-63`:

```
xkey Service
UUID: f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d0f1d0

+-- Control Point
|   UUID: f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00001
|   Purpose: Send encrypted requests to phone
|
+-- Response
|   UUID: f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00002
|   Purpose: Receive encrypted responses from phone
|
+-- Status
    UUID: f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00003
    Purpose: Connection status, device info, error signaling
```

### Fragmentation

Messages larger than the BLE MTU are fragmented before transmission and
reassembled on the receiver side (`pkg/pairingproto/fragmentation.go`).

**Fragment header (7 bytes, `FragmentHeaderSize`):**

```
+----------+----------+----------+----------+
|  Flags   | Sequence |  Total   | Length   |
|  1 byte  | 2 bytes  | 2 bytes  | 2 bytes  |
+----------+----------+----------+----------+
|  Payload                                  |
+-------------------------------------------+
```

| Field | Size | Description |
|-------|------|-------------|
| Flags | 1 byte | `0x01` first, `0x02` last, `0x03` single, `0x00` middle |
| Sequence | 2 bytes | Fragment index (0-based, big-endian) |
| Total | 2 bytes | Total number of fragments (big-endian) |
| Length | 2 bytes | Payload length in this fragment (big-endian) |

**Default MTU:** 247 bytes (`DefaultMTU`, `phone.go:66`)
**Minimum MTU:** 23 bytes (`MinMTU`, `pkg/pairingproto/constants.go:19`)

**Reassembly** (`Reassembler.AddFragment`, `fragmentation.go:210`):

1. Fragments are stored by sequence number, so arrival order does not matter
2. Duplicate fragments are ignored
3. A sequence number at or past `Total`, or a first fragment that changes `Total`, fails with `ErrSequenceNumber`
4. The message is complete when every fragment up to `Total` has arrived

### Connection Flow

```
Laptop (Central)                       Phone (Peripheral)
     |                                       |
     | 1. Scan for service UUID              |
     |-------- BLE Scan ------------------>  |  Phone advertising
     |                                       |
     | 2. Connect, discover services         |
     |-------- Connect -------------------> |
     |<------- Service + Characteristics ---|
     |                                       |
     | 3. Subscribe to Response + Status     |
     |                                       |
     | 4. Noise XX Handshake                 |
     |-------- e (ephemeral) -------------->| via Control Point
     |<------- e, ee, s, es ----------------| via Response
     |-------- s, se ---------------------->| via Control Point
     |                                       |
     | 5. Encrypted session established      |
     |<======= JSON-RPC Messages =========>|
```

The Noise XX handshake runs again on every reconnection, with new ephemeral keys.

---

## USB Transport (Android Open Accessory)

Built with the `usb` tag. The laptop switches the phone into accessory mode
and talks to it over USB bulk endpoints, with no ADB or debug mode. Accessory
devices are matched by Google's AOA IDs (`pkg/pairingproto/aoa.go:30-36`):
vendor `0x18D1`, product `0x2D00` (accessory) or `0x2D01` (accessory + ADB).

Each message is framed with a 2-byte big-endian length prefix
(`usbFrameHeaderSize`, `usb_transport.go:46`). The default per-operation
timeout is 60 s (`DefaultUSBOperationTimeout`, `usb_transport.go:38`).

See [usb/architecture.md](../usb/architecture.md).

---

## TCP Transport

`xkey device relay` serves a paired phone's session over TCP instead of BLE
(`xkey/cmd/xkey/cmd/device_relay.go:44-45`). It listens on `--listen`, else
`phone.relay_listen_address`, else `127.0.0.1:8444`
(`DefaultTCPListenAddr`, `xkey/pkg/phone/tcp_server.go:69`). Each accepted
connection performs a Noise XX handshake and then serves JSON-RPC requests
(`TCPPairingServer`, `tcp_server.go:165`).

How the phone reaches the listener (for example ADB port forwarding over a USB
cable) is phone-side and not verified here.

### Off by default

The TCP transport is off by default. `pairing.NewTCPTransport` and
`phone.NewTCPPairingServer` refuse with `pairing.ErrTCPTransportDisabled`
before any dial or bind unless their config carries a `TCPOptIn`
(`xkey/pkg/pairing/tcp_optin.go`). `xkey device relay` and `cmd/e2eprobe`
build one through the same decision, `config.ResolveTCPTransport`
(`xkey/pkg/config/tcp_transport.go`), and only when one of these is given:

- the config key `phone.tcp_transport_enabled: true`, or
- the flag `--enable-tcp`.

Both commands read the key the way every xkey command loads its config:
`--config` if given, otherwise the xkey home's `config.yaml`, then the system
config. The probe only looks for an existing xkey home
(`xhome.ResolveExisting`), so checking the opt-in never creates a directory;
with no home it reads the XDG `xkey.yaml`, then the system config. If that
config cannot be loaded, the probe refuses rather than reading the key as
false.

A policy seal (`xkey_policy.hmac`) counts in either of two places
(`config.TCPTransportInputsFor`):

- the xkey home, which holds `devices.yaml` and the barrier. Its seal covers
  the home's `config.yaml`, or an `xkey.yaml` beside it (the `/etc/xkey`
  layout);
- the XDG config directory (`config.ConfigDir()`). Its seal covers that
  directory's `xkey.yaml`, the file SO provisioning saves.

Only a confirmed absence in both is unsealed, so pointing `XDG_CONFIG_HOME`
somewhere else does not unseal a sealed home. With an SO PIN, every seal
present must verify the section of the file it covers. If that file is
missing or cannot be read, the PIN cannot verify anything and TCP is
refused (`config.ErrPolicyUnverifiable`). The home's policy governs, except
that a locked denial from either seal wins, so a second seal never widens
TCP.

Both commands refuse TCP under `sudo` as another account (`SUDO_USER` or
`SUDO_UID` set, and `SUDO_UID` not the effective uid;
`config.CheckTCPIdentity`). The refusal names `phone.tcp_transport_enabled`
and `--enable-tcp`: run the command as your own account, without `sudo`. A
readable home owned by another account, such as the `/etc/xkey` fallback,
is not refused; its seal applies as above.

The seal lookup fails closed: if `xkey_policy.hmac` cannot be checked in
either place for any reason other than "does not exist" (a permission
error, a directory that is not a directory), the policy is treated as
sealed and unverifiable (`config.ErrPolicySealLookupFailed`) and TCP is
refused. The lookup does not follow a symlink, so a dangling seal link
counts as sealed.

The refusal names both. Two enterprise policy fields follow the lock pattern
of the other phone policies (see
[enterprise-mode.md](../configuration/enterprise-mode.md#phone-pairing-and-sync)):

| Policy seals | `lock_phone_transport_policy` | `phone_allow_tcp_transport` | Result |
|---|---|---|---|
| none in either place | any (ignored) | any | The key or flag decides. If the policy does not allow TCP, a warning is logged. |
| sealed, not verified (no SO PIN) | unknown | unknown | Refused even with the key or flag. Supply the SO PIN to verify the policy. |
| sealed and verified | false | any | The key or flag decides. If the policy does not allow TCP, a warning is logged. |
| sealed and verified | true | true | The key or flag decides. |
| sealed and verified | true | false | Refused even with the key or flag. The error names the policy fields. |

`xkey device relay` takes the SO PIN from `--so-pin-stdin` or
`XKEY_SO_PIN`; `cmd/e2eprobe` takes it from `XKEY_SO_PIN`. Without one, a
sealed policy refuses, and the refusal names `phone.tcp_transport_enabled`,
`--enable-tcp` and those inputs. The relay verifies the policy once at
startup and its live attestation of each phone uses that verified policy.

`pairing.TCPOptIn` is opaque: only `config.ResolveTCPTransport` issues one.
The gate refuses a value it did not issue (the zero value or one built by
hand), and an opt-in it cannot account for: an unrecognized source or
policy state, or a locked policy that was not verified.

`phone_allow_tcp_transport` never enables TCP by itself. Each enable writes
one `phone_tcp_transport_enabled` audit event at security severity. The
constructors write it themselves (`pairing.EnableTCPTransport`), so a Go
caller that builds a transport or server directly cannot skip it. The event
records the command, the source (flag or config key) and the policy state.
The two commands write it as one JSON line on stderr through
`audit.WriterLogger`, which ignores `--log-level`. If the event cannot be
written, the enable is refused before anything is dialled or bound. The
audit logger must confirm its writes (`audit.ConfirmingLogger`, which
`audit.WriterLogger` implements): a logger that can drop the event without
an error, such as `audit.SlogLogger` behind a handler filtered above its
level, is refused.

SO provisioning (the setup wizard's `ApplySOProvisioning`, its enterprise
policy step "Phone Transport") writes both fields, so an SO can provision a
sealed denial with the lock set. It writes the policy and the seal only
after the SO PIN was set or the existing SO PIN verified; with a rejected
PIN both files are left unchanged and the result reports failure.

The seal is written over the wizard's in-memory section and verified over
the section read back from YAML. `config.PolicyCanonicalJSON` therefore
encodes an empty list the same as an absent one, so both sides sign the
same bytes.

Adding the two policy fields, and that list rule, change the canonical
policy JSON that the seal covers. An enterprise deployment must re-seal its policy after upgrading;
until then the policy reads as tampered (see
[Canonical JSON](../configuration/enterprise-mode.md#canonical-json)).

### Framing over TCP

BLE fragmentation is not needed over TCP. Each Noise-encrypted message is
prefixed with a 2-byte big-endian length (`tcpFrameHeaderSize`,
`tcp_server.go:59`), so a message is at most 65535 bytes
(`maxTCPMessageSize`, `tcp_server.go:60`):

```
+----------+----------------------------+
|  Length  |  Noise Encrypted Payload   |
|  2 bytes |  (Length bytes)            |
+----------+----------------------------+
```

### Key Reuse

The same Noise static key pair is used on every transport. Pairing over one transport creates a trust relationship that works on the others.

---

## Transport Comparison

| Feature | BLE | USB (AOA) | TCP (relay) |
|---------|-----|-----------|-------------|
| Wireless | Yes | No | Depends on the network path |
| USB debug required | No | No | Only if the path is ADB |
| Fragmentation | Yes (MTU) | No (length prefix) | No (length prefix) |
| Build tag | `ble` | `usb` | none |

---

## Timeouts

| Constant | Value | Source |
|----------|-------|--------|
| `ScanTimeout` | 30s | `xkey/pkg/phone/phone.go:69` |
| `ConnectTimeout` | 10s | `phone.go:72` |
| `OperationTimeout` (includes biometric wait) | 60s | `phone.go:75` |
| `DefaultUSBOperationTimeout` | 60s | `usb_transport.go:38` |
| `DefaultHandshakeTimeout` (TCP) | 30s | `tcp_server.go:74` |
| `DefaultRequestTimeout` (TCP) | 30s | `tcp_server.go:80` |
| `DefaultIdleTimeout` (TCP) | 5m | `tcp_server.go:77` |
| `DefaultLiveAttestTimeout` | 120s | `xkey/pkg/phone/errors.go:33` |

Biometric operations share the same timeout regardless of transport, since the bottleneck is user interaction on the phone.

---

## See Also

- [Protocol Specification](protocol.md) - JSON-RPC method reference
- [BLE Architecture](../ble/architecture.md) - Detailed BLE GATT and Noise design
- [BLE Protocol](../ble/protocol.md) - FIDO2 BLE protocol
- [Phone Backend](backend/README.md) - xkmsd phone backend reference
