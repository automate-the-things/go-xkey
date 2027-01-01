# Device Pairing and Enrollment — Architecture

> **Status: NORMATIVE** · Feature: `device` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem

`xkey device` is the single CLI namespace under which xkey brings a second
machine into its trust boundary. Two, quite different, second machines land
here:

- a **phone**, whose TEE/StrongBox becomes a hardware key backend reachable
  over BLE or TCP; and
- a **remote agent**, another host that wants to reuse this host's xkmsd
  backends over the network.

Both need a bootstrap step before any operation can be trusted, and both
happen to be invoked as `xkey device <verb>`. That shared front door is the
entire scope of this feature; the two bootstraps behind it are architecturally
unrelated and are owned by different documents.

## Shape chosen: one CLI namespace, two independent trust mechanisms

| | Phone pairing | Agent enrollment |
|---|---|---|
| Verbs | `pair`, `scan`, `list`, `unpair`, `status`, `listen`, `relay`, `attest`, `attest-device`, `device-info`, `enroll-phone`, `share`, `share-policy`, `import`, `sync*`; and the phone verbs under `xkey oath`, `xkey piv` and `xkey backup` | `enroll`, `connect` |
| Trust primitive | Noise XX mutual handshake (`pkg/pairing`) | X.509 client certificate signed by the xkmsd CA |
| Where the record lives | `devices.yaml` (`pairing.PairedDevice`) | PEM files under the agent certificate directory (`agent-key.pem`, `agent-cert.pem`, `ca-cert.pem`) |
| Build gate | `ble` build tag (`cmd/xkey/cmd/device_pair.go:14` `//go:build ble`), except `list`, `unpair`, `status`, `relay` and `share-policy` | none — always compiled |
| Owning feature folder | [phone-hsm](../phone-hsm/) | [agent](../agent/) (server side); this folder (client side) |

They share a command tree for discoverability — a user reaching for "how do I
connect another machine to xkey" should find every answer under `xkey
device` — but they share no code path below the CLI layer. `pairing.PairedDevice`
(`pkg/pairing/device.go`) is phone-only; the agent flow never
constructs one, and `cmd/xkey/cmd/device_enroll.go`'s `deviceEnrollCA`
interface never touches `pkg/pairing` at all.

## What this folder owns vs. what it links to

**This folder owns**: the `device enroll` / `device connect` client-side
agent-enrollment flow (the counterpart to [agent](../agent/)'s server side)
and the devices.yaml multi-record config format as a CLI artifact.
`pkg/qrgen`/`pkg/qrscan` are libraries; no CLI verb constructs a
`qrgen.PairingPayload`.

**[phone-hsm](../phone-hsm/) owns**: everything about *why* phone pairing is
shaped the way it is — the Noise XX protocol choice, the attestation model,
the barrier custody of the local Noise private key, the SO-PIN-gated
enterprise pairing policy, and the full verb-by-verb operational
reference for `pair`, `scan`, `listen`, `attest*`, `*-sync`, `share*`. Those
verbs are documented once, in [phone-hsm/cli.md](../phone-hsm/cli.md) and
[phone-hsm/architecture.md](../phone-hsm/architecture.md); this folder does
not repeat them, only locates them.

**[agent](../agent/) owns**: the master/server side of enrollment — the
enrollment store, one-time codes, admin approval, and the connection-time
revocation check. This folder owns the other end of that same protocol: the
device that runs `enroll` to obtain a certificate and `connect` to use it.

## Rejected: a unified device-type record

One record type for phones, agents, desktops and USB devices is rejected:
agents and phones enrol by different protocols and share no fields. `usb` names
a transport to a phone (USB AOA), not a device kind, and no xkey command opens a
phone over it. See
[engineering.md](engineering.md) for `PairedDevice`.

## `device relay` serves a paired device only

`xkey device relay` is the TCP counterpart of `device listen`. It serves an
already paired device's session, pinned to that device's stored Noise static
key and gated on live attestation. It is not a pairing mechanism: `xkey device
pair` (BLE) has no TCP counterpart. See
[phone-hsm/cli.md](../phone-hsm/cli.md#connectivity) and
[phone-hsm/user.md](../phone-hsm/user.md#when-the-phone-is-not-on-the-same-bus)
for the command.

No CLI verb constructs a `qrgen.PairingPayload` or drives
`qrscan.ScanModePairing`. A QR-based pairing flow would need a protocol
addition (a one-time code verified by both sides, at minimum) coordinated
with xkey-android.

## Build-tag boundary

A binary built without `-tags ble` still has a working `xkey device`
command: `list`, `unpair`, `status`, `relay`, `enroll`, `connect` and
`share-policy` all work, because their files (`device.go`, `device_relay.go`,
`device_enroll.go`, `device_share_policy.go`) carry no `ble` build
constraint. Most phone-pairing verbs compile instead from a `//go:build !ble`
stub (`cmd/xkey/cmd/device_pair_stub.go` and its siblings) that registers the
same flags — so `--help` lists the same flags either way — and returns
`ErrDeviceBLEUnavailable` when run. `attest-device` and `enroll-phone` have no
stub: a binary built without the tag does not have them. This is a compile-time capability split,
not a runtime feature flag. `go version -m <binary>` prints the `-tags` a
binary was built with.

## Trust boundaries

- **Agent enrollment never signs anything locally.** `device enroll` submits
  a CSR to the xkmsd certificate authority named by `--xkmsd-url`/`XKMSD_URL`
  and fails closed with no CA configured (`ErrAgentCAUnavailable` from
  `newAgentCA`, `cmd/xkey/cmd/agent_ca.go`, shared with `xkey agent`). The issued certificate is only trusted once this same command has
  confirmed the master named by `--server` accepts it in a real mTLS
  handshake (`deviceEnrollMasterProbe`).
- **One-time enrollment codes cannot be redeemed remotely.** `--code` on
  `device enroll` returns `ErrDeviceEnrollCodeUnsupported`: codes are
  consumed by the master's own enrollment service (see
  [agent/cli.md](../agent/cli.md#xkey-agent-code)), which exposes no RPC for
  a remote device to call.
- **Phone pairing's trust model — Noise XX, attestation binding, barrier
  custody of the local static key — is documented once, in
  [phone-hsm/architecture.md](../phone-hsm/architecture.md).**

## What this feature deliberately does not do

- **Agent enrollment has no GUI binding.** There is no Wails-bound
  equivalent of `device enroll` or `device connect`; the GUI's
  `services.AgentService` (`pkg/gui/services/agent_service.go`) is the
  master's side only. Phone pairing does have one: the GUI's
  `services.PhoneService` (`pkg/gui/services/phone_service.go`, bound in
  `pkg/gui/app.go`) lists, scans, pairs, unpairs and attests phones against
  the same `devices.yaml`; see [phone/api.md](../phone/api.md).
  `pkg/gui/services/pairing_service.go`'s `PairingService` is the
  browser-extension native-messaging pairing service, an unrelated feature
  that shares the word "pairing".
- **It does not implement the phone side.** That is xkey-android, per
  [phone-hsm/architecture.md](../phone-hsm/architecture.md#component-boundaries).
- **It does not persist agent enrollment records.** Those live in
  [agent](../agent/)'s `FileStore`, on the master; this folder's `enroll`
  only writes this device's own key, CSR, certificate and CA trust anchor.
