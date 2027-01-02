# Phone Backend — User Guide

> **Status: NORMATIVE** · Feature: `phone` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this does

Uses a paired Android phone's hardware security element (TEE, or StrongBox)
to generate and hold your FIDO2 credential keys, instead of software or a
local TPM. The phone never sends a private key off the device; it signs, and
xkey relays the signature.

## 1. Pair your phone

Pairing itself — scanning, confirming, and the attestation check — is a
`device` verb; see phone-hsm's [user guide](../phone-hsm/user.md) for the
full walkthrough. Pairing is refused until the phone app is allow-listed in
`~/.xkey/devices.yaml`: do
[Before you pair](../phone-hsm/user.md#before-you-pair-allow-list-the-phone-app)
first.

```
xkey device scan
xkey device pair
xkey device list
```

Or, from the desktop GUI, use the **Pairing** view.

## 2. Use the phone as your FIDO2 backend (CLI)

```
sudo xkey fido2 --backend phone
```

This needs root or access to `/dev/uhid`. If a barrier was initialized
when you paired the phone, the stored pairing key is sealed, and this
command needs the barrier password to unseal it. Pass
`--barrier-password-stdin` or `--barrier-password-file`, or set
`XKEY_BARRIER_PASSWORD` in the environment and keep it through `sudo`:

```
sudo --preserve-env=XKEY_BARRIER_PASSWORD xkey fido2 --backend phone
```

Or target a specific paired phone if you have more than one:

```
sudo xkey fido2 --backend phone --phone-device "Pixel-8"
```

`xkey fido2` connects to the phone before it starts serving requests, so a
phone that is out of range or not paired is reported immediately rather than
on your first sign-in attempt. Requires a build with `-tags ble`.

## 3. Use the phone from the desktop GUI

Open the **Pairing** view. Paired phones show connection state. Choose
**Connect** in a phone's menu first, then **Attest** to re-run the attestation
check. To require attestation on every later connection, open the phone's
**Details**, choose **Attest Now**, and after a verified result choose **Set as
Connection Policy**. **Clear Policy** removes the requirement.
The GUI keeps your phone's local session key (the desktop-side Noise
private key) sealed behind your barrier when one is set up, the same way
`xkey barrier` protects everything else.

## 4. No line of sight to your phone's BLE? Use the TCP relay

```
xkey device relay --enable-tcp
```

TCP is off by default: `--enable-tcp` turns it on for this run, and
`phone.tcp_transport_enabled: true` in the config turns it on for every run
([architecture.md](architecture.md#tcp-is-off-by-default)).

Serves an **already-paired** phone's session over plain TCP instead of BLE
— useful when the phone and desktop are not in Bluetooth range of each
other but can reach each other over a network. It is not a
pairing mechanism: pair the phone first with `xkey device pair` (BLE), then
use `xkey device relay` for later sessions. It pins to that paired device's
Noise static key and requires the same live attestation proof `xkey device
listen` requires, and binds to loopback only unless you pass `--listen` with
a non-loopback address. See phone-hsm's [cli.md](../phone-hsm/cli.md) for
every flag, including `--device` and `--allow-sync`; the config key
`phone.relay_listen_address` sets a default listen address
(`127.0.0.1:8444` when unset).

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `xkey fido2 --backend phone` fails immediately with a BLE-support error | Built without `-tags ble` |
| `device '<name>' not found in paired devices` | `--phone-device` does not match any name or address in your paired devices; run `xkey device list` |
| Pairing refuses with "barrier password required" | A barrier is initialized on this host and no password was given. Pass `--barrier-password-stdin` or `--barrier-password-file` to `xkey device pair`, or set `XKEY_BARRIER_PASSWORD`. In the GUI, unlock the barrier first. `xkey barrier unseal` only checks the password; it does not leave the barrier open for later commands |
| Connection drops when the phone's Bluetooth address changes | Expected on Android — it rotates its BLE address periodically; xkey rescans and updates the saved address automatically |
| Connecting takes as long as the scan time (30 seconds by default) | No phone with the saved address was found, so xkey looks at every xKey phone nearby to find the paired one. This is normal after the phone changed its address |
| `phones were found, but none is the paired one` | Other phones with the xKey app are nearby and the paired one is not, or its app was set up again and has a new key. Bring the paired phone near, or pair it again |

## See also

- [phone-hsm](../phone-hsm/user.md) — pairing, the Noise session, and the
  full `device` command group
- [ble](../ble/) — BLE GATT protocol and the Android app
