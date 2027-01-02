# Phone Backend — Architecture

> **Status: NORMATIVE** · Feature: `phone` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Scope: this folder vs. [phone-hsm](../phone-hsm/)

Two folders cover the phone integration and they split at a specific seam:

- **[phone-hsm](../phone-hsm/)** documents `pkg/pairing` — the Noise XX
  session, the JSON-RPC protocol and its desktop-side bridges
  (`protocol*.go`/`bridge*.go`), and the `xkey device *` CLI group (`scan`,
  `pair`, `list`, `status`, `unpair`, `listen`, `relay`, `attest-device`, and
  more).
- **This folder** documents `pkg/phone` — the package that turns a
  paired phone into a `keybackend.FIDO2KeyBackend` (`PhoneKeyBackend`,
  `pkg/phone/phone.go`), the transports that package owns (BLE central
  and peripheral roles, USB AOA, a TCP relay responder), device-fingerprint
  continuity checking, and the GUI's `PhoneService`
  (`pkg/gui/services/phone_service.go`) that drives pairing and
  attestation from the desktop UI.

Where the two overlap — the Noise session, the wire protocol, the `device`
CLI verbs — this folder links to phone-hsm rather than restating it. BLE GATT
characteristics and the Android app are covered by
[../ble/](../ble/architecture.md); this folder links there too.

## The problem `pkg/phone` solves

`xkey fido2` needs a `keybackend.FIDO2KeyBackend` to generate and use
credential keys. Three backends exist: software, TPM 2.0, and phone
(`cmd/xkey/cmd/fido2.go` validates exactly those three names:
`software`, `tpm2` and `phone`).
`pkg/phone.PhoneKeyBackend` is the phone one: it holds a
`pairingproto.Transport` and a `bootstrap.NoiseSession` and turns
`GenerateCredentialKey`/`Sign`/`LoadKey`/`DeleteKey` into encrypted JSON-RPC
round trips against the connected phone
(`pkg/phone/phone.go:199-270`, `:978-1235`).

Private key material never crosses the wire in either direction: keys are
generated inside the phone's TEE/StrongBox and the backend's
`Capabilities()` reports `SupportsExport: false`, `SupportsImport: false`
(`pkg/phone/phone.go:478-494`).

## Package shape

```
pkg/phone/
    phone.go              PhoneKeyBackend: keybackend.FIDO2KeyBackend impl
    transport.go           BLECapableTransport (extends pairingproto.Transport)
    ble_transport.go        BLE central role (build tag: ble)
    ble_transport_stub.go    stub for builds without "ble" (ErrBLEUnavailable)
    ble_peripheral.go       BLE peripheral/GATT-server role (build tag: ble)
    ble_peripheral_stub.go   stub for builds without "ble"
    tcp_server.go           TCP relay responder: TCPPairingServer
    fingerprint.go          device-fingerprint continuity check
    errors.go               sentinel errors (most re-exported from pairingproto and bootstrap)
```

The USB Accessory Mode (AOA) client — `usb_transport.go` (build tag `usb`),
its `usb_transport_stub.go` and the `aoa.go` constants — lives in
`go-xkms/pkg/pairingproto` beside the wire protocol, because root's
`go-xkms/pkg/api/transport/usb` wraps it too.

`ble_notify.go` carries desktop-notification wiring for pending biometric
approvals. Everything under `pairingproto.Transport` is one of four concrete
transports; `PhoneKeyBackend` is transport-agnostic and is constructed either
with a BLE transport it manages itself (`NewPhoneKeyBackend`,
`pkg/phone/phone.go:275-307`) or with any pre-connected
`pairingproto.Transport` (`NewPhoneKeyBackendWithTransport`,
`pkg/phone/phone.go:314-329`) — which is how USB and TCP get used.

## Two build tags gate two hardware dependencies

| Tag | Enables | Why gated |
|---|---|---|
| `ble` | `BLETransport` (central), `BLEPeripheral` (peripheral) | `tinygo.org/x/bluetooth` and BlueZ D-Bus are Linux/BlueZ-specific |
| `usb` | `pairingproto.USBTransport`, AOA constants (`go-xkms/pkg/pairingproto/aoa.go`) | `google/gousb` needs cgo and libusb. The release files with the desktop app (`xkey-<version>-linux-<arch>` and its `-fips` file) are built with the tag and link libusb statically; the `xkey-cli-…` files are built without it and hold the stub (`go-xkms/pkg/pairingproto/usb_transport_stub.go`) |

Without a tag, the corresponding type still compiles (stub files mirror the
real exported surface field-for-field) but every method returns
`ErrBLEUnavailable` or `pairingproto.ErrUSBUnavailable`
(`pkg/phone/ble_transport_stub.go`, `go-xkms/pkg/pairingproto/usb_transport_stub.go`).
This is why `xkey fido2 --backend phone` on a build without `ble` fails with
`ErrFIDO2BLENotAvailable` rather than a panic
(`cmd/xkey/cmd/fido2_phone_stub.go:25-31`).

## Bidirectional roles, not a fixed client/server split

Nothing here is a fixed "phone is always the server" design:

- **Desktop as BLE central, phone as GATT peripheral** — the ordinary case.
  `BLETransport` scans, connects, and drives the Noise XX handshake as
  initiator (`pkg/phone/phone.go:501-721`). With several phones nearby, see
  [Which phone is the paired one](#which-phone-is-the-paired-one).
- **Desktop as BLE peripheral, phone as GATT central** — `BLEPeripheral`
  advertises and accepts a connection, driving the handshake as responder.
  Wired into `xkey device listen` (`cmd/xkey/cmd/device_listen.go:249`);
  see phone-hsm's [cli.md](../phone-hsm/cli.md) for the verb.
- **TCP relay** — `TCPPairingServer` is this host's Noise responder over a
  plain TCP listener (default loopback-only, `127.0.0.1:8444`,
  `DefaultTCPListenAddr`, `pkg/phone/tcp_server.go:72`), for networks where BLE does not reach.
  Wired into `xkey device relay`: pinned to a specific paired
  device's Noise static key (`TCPPairingConfig.ExpectedRemoteStatic`) and
  gated on the same live attestation proof `xkey device listen` requires
  (`TCPPairingConfig.LiveAttest`) before it serves any request. It is not a
  pairing mechanism -- there is no TCP path for `xkey device pair`, only for
  an already-paired device's later sessions. Also covered in phone-hsm's
  cli.md.
- **USB AOA** — `USBTransport` is the desktop acting as USB host while the
  phone switches into Android Open Accessory mode
  (`go-xkms/pkg/pairingproto/usb_transport.go`, `aoa.go`). The same low-level
  transport is wrapped by the SDK-facing `go-xkms/pkg/api/transport/usb`
  package that xkmsd uses to reach a phone directly (see phone-hsm's
  api.md, "The seventh transport").

Every one of these is a `pairingproto.Transport`; the Noise session and JSON-RPC
framing above the transport are identical regardless of which one carries
it (phone-hsm's [architecture.md](../phone-hsm/architecture.md)).

## Which phone is the paired one

Every xKey phone advertises the same service, and a phone changes its BLE
address, so neither the address nor the name proves which phone it is. A BLE
connect with a pairing record (an expected static key or device fingerprint)
treats both as hints for the order only:

1. The scan collects every phone within the scan time, and ends early when it
   finds the one at the saved address. It uses at most half of the time that
   is left to the connect.
2. The phone at the saved address is tried first, then those with the saved
   name, then the others.
3. The identity check decides: the handshake with the expected static key, the
   device fingerprint, and the live attestation where it is required. A phone
   that fails it is disconnected and not tried again in that connect. Its BlueZ
   entry stays.
4. A connection that fails for another reason gets the usual recovery, and the
   phones are scanned again, at most three times.

One connect makes at most eight connections, and with several phones each one
has the connect timeout to finish its key exchange. Without a pairing record the
connect uses the first phone found.

## Device-fingerprint continuity vs. live attestation

Two distinct checks bind a connection to the phone it was paired with, and
this package owns only the first:

1. **Fingerprint continuity** (`pkg/phone/fingerprint.go`) —
   `DecodeDeviceFingerprint` decodes the SHA-256 of the paired device's
   attestation leaf SubjectPublicKeyInfo, stored from pairing time, into the
   bytes the pre-handshake identity exchange compares against what the peer
   presents. It fails closed: a non-empty value that does not decode to
   exactly `DeviceFingerprintSize` (32) bytes returns
   `*InvalidDeviceFingerprintError`, never a silent "no fingerprint
   configured" (`pkg/phone/fingerprint.go:47`, `:168`). This is a
   continuity check, not a live proof — the value is a public key hash and
   the connection has no verified chain at the moment it is compared.
2. **Live attestation** (`PhoneKeyBackendConfig.RequireLiveAttestation`
   and `.LiveAttest`, `pkg/phone/phone.go:155-176`) — the
   challenge-response proof that the peer currently holds the attested key,
   run once per connection via `proveLiveness`
   (`pkg/phone/phone.go:733-771`) immediately after the Noise
   handshake and before the backend serves any request. A device whose
   pairing record requires this and supplies no verifier gets
   `ErrLiveAttestationUnavailable` rather than a silently skipped check
   (`pkg/phone/errors.go:35-44`) — a deliberate fail-closed choice: the
   whole point of `RequireLiveAttestation` is that a missing verifier must
   never look like "no live-attestation policy".

The attestation protocol itself (`local.attestKey`, `remote.attestDevice`,
the certificate-chain verification) is `pkg/pairing`'s
`protocol_attestation.go`/`bridge_attestation.go`, documented in phone-hsm's
engineering.md. This host answers `remote.attestDevice` with a TPM2 quote or
with an error: -32010 when it has no TPM evidence, and -32009 when it has a
TPM that is present but unreachable or a quote that failed. The error
messages are fixed text; the cause is logged on this host (see phone-hsm's
[engineering.md](../phone-hsm/engineering.md#this-hosts-device-attestation-remoteattestdevice)).

Both checks above are the laptop-as-INITIATOR direction. `BLEPeripheral` and
`TCPPairingServer` (this package) are the opposite direction -- the phone
dials in -- and each carries its own `LiveAttest` field running the same
proof on a phone-initiated connection; see phone-hsm's
engineering.md, "Live attestation on a phone-initiated connection".

## Bidirectional key sharing at the FIDO2-daemon layer

`xkey fido2 --backend phone` can additionally bridge the phone to this
host's own xkmsd, so the phone can also act as a client against this
machine's key backends:

1. `createFIDO2PhoneKeyBackend` (`cmd/xkey/cmd/fido2_device.go`)
   resolves the paired device from `devices.yaml`, builds a
   `PhoneKeyBackendConfig` (with the stored fingerprint and
   `RequireLiveAttestation` wired in via `newPairedDeviceBackendConfig`),
   connects, then calls `connectXKMSdBridge`.
2. `connectXKMSdBridge` (`cmd/xkey/cmd/fido2_phone_bridge.go`)
   is a no-op unless `xkmsd.enabled` is true in the config file or
   `XKEY_XKMSD_ENABLED` is set to true
   ([engineering.md](engineering.md#bidirectional-xkmsd-bridge)). When enabled it
   dials xkmsd with the SDK client, builds a `pairing.Bridge`
   (`pairing.NewBridge`), and calls
   `PhoneKeyBackend.EnableBidirectional` — starting a `pairing.MessageRouter`
   goroutine that routes outbound `local.*` requests to the phone and
   dispatches inbound `remote.*` requests from the phone to the Bridge
   (comment at `fido2_phone_bridge.go:147-150`).
3. The returned backend is `phoneBackendWithBridge`, which embeds
   `*phone.PhoneKeyBackend` and additionally closes the xkmsd SDK client and
   any TPM handle opened for device-enrollment support and the OATH and sync
   stores the bridge opened on `Close()`
   (`cmd/xkey/cmd/fido2_phone_bridge.go:33-82`).

See [engineering.md](engineering.md) for the full `xkmsd.*` configuration
key list this depends on; there are no CLI flags for it.

## GUI layer: PhoneService

`pkg/gui/services/phone_service.go` is the Wails-bound service behind
the desktop GUI's **Pairing** view
(`frontend/src/views/Pairing.svelte`, `PairingDetail.svelte`,
`frontend/src/lib/components/PairBLEDialog.svelte`). It composes:

- `phone.BLETransport` for scan/connect (GUI pairing is BLE-only; USB AOA
  and TCP relay are CLI-only paths today — verified by the absence of any
  `USBTransport`/`TCPPairingServer` construction in
  `pkg/gui/services/phone_service.go`).
- `pkg/pairing` for the Noise session and attestation policy types.
- `pkg/attestation` (imported as `xkeyAttestation`) for attestation
  verification.
- The GUI's `BarrierService`, through `pairing.NoiseKeyBarrier`, to seal the
  local Noise static private key at rest rather than write it in plaintext
  (`SetBarrierService`, `resolveNoiseKeyBarrier`,
  `pkg/gui/services/phone_service.go:453-549`) — the same barrier
  rule phone-hsm's engineering.md documents for the CLI path.
- `pkg/gui/events` to push connection/pairing/attestation events to the
  Svelte frontend, and a `PhoneStatusChangeFunc` hook the systray uses to
  reflect connection state (`pkg/gui/app.go`).

See [engineering.md](engineering.md) for the exported method groups and
[api.md](api.md) for the Wails-facing surface.

## TCP is off by default

The TCP transport is off by default. `pairing.NewTCPTransport` and
`phone.NewTCPPairingServer` refuse with `*pairing.TCPTransportDisabledError`
(`errors.Is(err, pairing.ErrTCPTransportDisabled)`) before any dial or bind
unless their config sets `TCPEnabled` (`pairing.CheckTCPTransportEnabled`,
`pkg/pairing/tcp_optin.go`). A nil
config is refused too. `xkey device relay` and `cmd/e2eprobe` set it only when
one of these is given:

- the config key `phone.tcp_transport_enabled: true`, or
- the flag `--enable-tcp`.

The refusal names both. `xkey device relay` checks the opt-in before it reads
the SO PIN, the barrier or the devices file, so a refused relay binds nothing.

An opt-in is then checked against the enterprise policy, before anything is
dialled or bound (`config.ResolveTCPTransport`, `pkg/config/tcp_transport.go`).
A verified policy that sets `lock_phone_transport_policy` without
`phone_allow_tcp_transport` refuses TCP with `*config.TCPTransportPolicyError`,
which also matches `pairing.ErrTCPTransportDisabled`. A sealed policy that the
run cannot verify (no SO PIN, or a PIN that does not match) refuses TCP with
`*config.TCPTransportPolicyUnverifiedError`, which matches it too. No policy
turns TCP on.
See [enterprise-mode.md](../configuration/enterprise-mode.md#phone-pairing-and-sync).

Each `xkey device relay` start with TCP enabled writes one `service_started`
audit event to the command's log at level info, with `enabled_by` (`key` or
`flag`; `flag` when both are set) and `listen_address`, the bound address. A
refused start writes none. A start whose event cannot be written is stopped.
`cmd/e2eprobe` has no audit log and writes no event.

## What is out of scope here

- `go-xkms/pkg/backend/phone` — the xkmsd-side `types.KeyProvider`
  implementation that lets an xkmsd server offer phone-backed keys through
  the general Backend API, proxying to the phone over `local.*` JSON-RPC
  (`go-xkms/pkg/backend/phone/backend.go`). It is a `go-xkms` root capability,
  listed as the `phone` row of the capability matrix in
  [`go-xkms/docs/crypto-backends/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/crypto-backends/engineering.md);
  phone-hsm's architecture.md also places it in its component table. This
  folder only names it as the destination on the other end of the
  bidirectional bridge above.
