# BLE Transport — CLI

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

BLE is reached through `xkey device` (aliased `xkey phone`), the same
command group [phone-hsm](../phone-hsm/) documents for every transport. This
page covers only the three verbs whose implementation is BLE-specific —
`pair`, `scan`, and `listen` — and the build-tag gate that applies to
most of the `device` group. Every other `device` verb (`attest`,
`sync`, `share`, `enroll-phone`, ...) operates on an already-connected
session and is documented in [phone-hsm/cli.md](../phone-hsm/cli.md).
That includes the time `sync` and `sync-pull` wait for a password copy (120
seconds without `--timeout`), the message when the phone user does not agree,
and that xkey has no way around the phone's question: see
[Password copies](../phone-hsm/cli.md#password-copies).

## The `ble` build-tag gate

The verbs that need the radio or an open session live in `//go:build ble`
files. Most have a matching `//go:build !ble` stub: `device attest`,
`device-info`, `import`, `listen`, `pair`, `scan`, `share`, `sync`,
`sync-status`, `sync-push` and `sync-pull`, plus the phone verbs under
`xkey oath` (`device_oath_sync*.go`) and `xkey piv` (`phone-list`,
`phone-push-cert`, `phone-pull-cert`, `phone-generate`;
`device_piv_sync*.go`), and `xkey backup to-device` and `from-device`
(`backup_device*.go`). The `ble` file and its stub register flags from
one untagged `*_flags.go` file, so the flag sets cannot drift. The stub
keeps the same `Use` and flags, tells the reader to build with
`-tags ble` in its long help, and returns `ErrDeviceBLEUnavailable`
(`device.go:38`) from `RunE` (`device_pair_stub.go` and siblings).

`device attest-device` (`device_attest_device.go`) and
`device enroll-phone` (`device_enroll_phone.go`) are `ble`-only and have
no stub, so a binary without the tag does not list them. `list`, `unpair`
and `status` (`device.go`), `enroll` and `connect` (`device_enroll.go`),
`relay` (`device_relay.go`, TCP relay) and `share-policy`
(`device_share_policy.go`) carry no tag.

A bare `go build ./cmd/xkey` has no `ble` tag. `make build` adds it
(`BUILD_TAGS`, `Makefile:100`), so the binary it produces has BLE.

## `xkey device pair` — central: scan and connect

```bash
xkey device pair [flags]
```

Pairing is refused until the phone app is allow-listed in `devices.yaml`:
see [Before you pair](../phone-hsm/user.md#before-you-pair-allow-list-the-phone-app).
When an enterprise policy locks the pairing application policy, its own list
applies and the one in `devices.yaml` is ignored.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--device` | string | | Specific device name or address to pair |
| `--timeout` | duration | `30s` | Scan timeout; when unset, the `device.scan_timeout` config key applies |
| `--force` | bool | `false` | Force re-pairing even if already paired |
| `--so-pin-stdin` | bool | `false` | Read the SO PIN from standard input (enterprise policy verification); `XKEY_SO_PIN` is the env alternative |
| `--barrier-password-stdin` | bool | `false` | Read the barrier password, for sealing the new Noise static key, from standard input; `XKEY_BARRIER_PASSWORD` is the env alternative |
| `--barrier-password-file` | string | | Read the barrier password from the first line of this file |

```bash
xkey device pair                                 # pair with the first xKey phone found
xkey device pair --device "John's Pixel"
xkey device pair --timeout 60s
xkey device pair --device "John's Pixel" --force
echo -n "$SO_PIN" | xkey device pair --so-pin-stdin
xkey device pair --barrier-password-file pw.txt  # a software-strategy barrier is initialized on this host (pairing cannot use tpm2)
```

Without `--device`, the scan (`transport.Scan`) stops at the first xKey
phone it finds, and that phone is paired; a selection prompt appears only
if a second result arrives before the scan stops. With more than one phone
nearby, run `xkey device scan` and pass `--device <name or address>`.
When a barrier is initialized on this host, a barrier password
(`--barrier-password-stdin`, `--barrier-password-file` or
`XKEY_BARRIER_PASSWORD`) is required, and the check runs before the scan.

Steps (`cmd/xkey/cmd/device_pair.go`, `runDevicePair`): open the barrier if
one is initialized → enable the adapter → scan for the xKey GATT service
(first result, or the `--device` match) → BLE-connect
→ Noise XX handshake → confirmation from the phone → verify hardware attestation → save the pairing
record. `pairingTransport` is an injection seam
(`openPairingPhoneLink` opens the real `phone.NewBLETransport` in a
release build) so the command can be driven in tests without a radio.

## `xkey device scan` — central: discovery only

```bash
xkey device scan [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--timeout` | duration | `30s` | Scan timeout; when unset, the `device.scan_timeout` config key applies |

Lists nearby devices advertising the xKey GATT service without connecting
or pairing.

## `xkey device listen` — peripheral: accept phone-initiated connections

```bash
xkey device listen [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--device` | string | | Specific paired device to accept connections from |
| `--name` | string | (hostname) | Advertised device name |
| `--timeout` | duration | `0s` (indefinite) | Listen timeout |
| `--attestation-mode` | string | `auto` | `auto` \| `tpm2` \| `software` |
| `--tpm-enrollment` | bool | `false` | Also serve TCG-CSR-IDEVID device enrollment from this host's TPM |
| `--tpm-device` | string | (`/dev/tpmrm0`) | TPM2 device path |
| `--tpm-pcr-bank` | string | (SHA-256) | PCR bank for the platform policy digest; set only if this TPM's SHA-256 bank is not allocated |
| `--allow-sync` | bool | `false` | Let this session serve `remote.syncPasswords`, `remote.syncOATH` and `remote.syncAll`, which export the password vault and OATH secrets to the phone; without it they are refused (`pairingproto.ErrSyncApprovalRequired`). An enterprise policy that locks this decision overrides the flag |
| `--so-pin-stdin` | bool | `false` | Read the SO PIN from standard input; `XKEY_SO_PIN` is the env alternative |
| `--barrier-password-stdin` | bool | `false` | Read the barrier password from standard input; `XKEY_BARRIER_PASSWORD` is the env alternative |
| `--barrier-password-file` | string | | Read the barrier password from the first line of this file |

```bash
xkey device listen                          # default paired device, indefinite
xkey device listen --device "John's Pixel"
xkey device listen --name "My Laptop"
xkey device listen --timeout 5m
xkey device listen --attestation-mode tpm2
xkey device listen --tpm-enrollment
xkey device listen --allow-sync
```

`--attestation-mode` sets what the phone's `remote.attestDevice` is answered
with:

| Mode | Answer | Banner line |
|---|---|---|
| `auto` | A TPM2 quote when the host TPM opens; otherwise no device attestation | `Attestation mode: TPM2 (hardware)`, or `Attestation mode: none (no TPM evidence)` when the host has no TPM, or `Attestation mode: none (no TPM evidence; this host has a TPM that xkey cannot open)` |
| `tpm2` | A TPM2 quote; the command starts only with a working TPM and otherwise exits with `device: TPM2 initialization failed` | `Attestation mode: TPM2 (hardware)` |
| `software` | No device attestation; the TPM is not opened | `Attestation mode: none (no TPM evidence; --attestation-mode software does not use the TPM)` |

The banner line is printed by `attestationModeLine`
(`cmd/xkey/cmd/device_attestation_tpm.go`) when the command starts.

`xkey device relay` registers the same flags (`registerDeviceListenFlags`,
`device_listen_flags.go`), but it does not read `--name`: on `relay` that
flag has no effect.

Starts the desktop as a `BLEPeripheral`, advertising the xKey service.
Once the paired phone connects and completes the Noise handshake, this
laptop serves requests from it — the documented use case is the phone
asking for re-attestation, but any method the pairing protocol defines can
arrive this direction. With `--tpm-enrollment`, a `remote.attestDevice`
request can additionally drive TCG-CSR-IDEVID enrollment of this host's
TPM against the phone acting as CA; a host with no TPM still listens and
serves everything else, reporting enrollment as unavailable.

## Troubleshooting

- **"bluetooth unavailable"** (`ErrDeviceBLEUnavailable`, from `pkg/phone`
  `ErrBLEUnavailable`) — Bluetooth adapter could not be enabled, or the
  binary was built without `-tags ble`. In a binary without the tag, the
  `--help` of a stubbed verb says so.
- **Repeated scan failures against a previously-paired phone** — often BLE
  RPA rotation or a stale BlueZ D-Bus object
  ([architecture.md](architecture.md#bluez-integration-quirks)). `device pair`
  removes a stale object and then stops with an error: run it again.
  Commands that connect to a paired phone through `PhoneKeyBackend`
  (`pkg/phone/phone.go`), such as `xkey fido2 --backend phone`, scan again and
  retry automatically, up to three attempts. `bluetoothctl remove <address>` clears a stuck cache entry
  manually.
- **`xkey device listen` never sees the phone connect** — confirm the phone
  app is actively trying to reach this laptop (it is the one initiating);
  `listen` only advertises and waits, it does not scan.
