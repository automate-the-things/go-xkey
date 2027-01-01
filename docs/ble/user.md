# BLE Transport — User Guide

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This page covers pairing over Bluetooth specifically. For what pairing
gives you once it's done — using the phone as a FIDO2 backend, syncing
data, sharing keys, re-attesting — see [phone-hsm/user.md](../phone-hsm/user.md).

## Before you start

- Your phone needs the xKey Android app installed and running (a separate
  app, not part of this build — see the app's own documentation for
  install steps).
- This computer needs Bluetooth hardware and, on Linux, BlueZ (standard on
  any recent distribution) with `bluetoothctl` on `PATH`. macOS and Windows
  are unconfirmed. A binary built without Bluetooth support
  ([cli.md](cli.md#the-ble-build-tag-gate)) will tell you so
  clearly rather than fail silently.
- Bring the two devices physically close; BLE range is short.
- Pairing is refused until the phone app is allow-listed: create
  `~/.xkey/devices.yaml` (or `$XKEY_HOME/devices.yaml`) with an
  `attestation_policy.allowed_applications` entry first, as
  [Before you pair](../phone-hsm/user.md#before-you-pair-allow-list-the-phone-app) shows. If your
  organization's policy locks this list, its own list applies instead.
- xkey must be built with the `ble` tag: `make build` includes it, or
  `go build -tags ble ./cmd/xkey/` from the repository root.

## Pairing

```bash
xkey device pair
```

Open the app on your phone, then run the command above on the desktop.
Without `--device` it pairs with the first xKey phone it finds. If more
than one is nearby, run `xkey device scan` and pass `--device <name or
address>`:

```bash
xkey device scan
xkey device pair --device "John's Pixel"     # pair this phone, by name or address
xkey device pair --timeout 60s               # scan longer, e.g. in a noisy RF environment
xkey device pair --force                     # re-pair a device you already paired
```

Pairing does a few things you don't have to do by hand: it establishes an
encrypted channel to the phone, checks the phone's hardware attestation
(that it really is what it claims to be), and saves the pairing so future
commands don't need to repeat any of this.

If a barrier is initialized on this host (`xkey barrier init --strategy
software`), pairing
seals the new pairing key under it and needs the barrier password before it
scans. Pass `--barrier-password-file <path>` or `--barrier-password-stdin`,
or set `XKEY_BARRIER_PASSWORD`; without one, pairing stops with "barrier
password required". `xkey barrier unseal` does not leave the barrier open
for this command. Pairing cannot use a `tpm2` barrier, even with a TPM
auto-unseal policy enrolled: it opens the barrier only with the password.

If your organization requires a Security Officer PIN to allow pairing with
a phone that can't prove attestation:

```bash
echo -n "$SO_PIN" | xkey device pair --so-pin-stdin
```

## Checking the verification code

After the handshake the desktop prints a short verification code derived
from it. The Android app does not yet display a matching code, so there is
nothing to confirm against it today; treat the printed code as
informational until it does. `xkey phone pair` is the same command through
the `phone` alias ([phone-hsm/cli.md](../phone-hsm/cli.md)).

## Using the phone as a FIDO2 key

Start the virtual FIDO2 device with the phone backend. It needs root or
access to `/dev/uhid`:

```bash
sudo xkey fido2 --backend phone
sudo xkey fido2 --backend phone --phone-device "John's Pixel"   # a specific paired phone, by name or address
```

If a barrier was initialized when you paired, the stored pairing key is
sealed, and this command unseals it only from `XKEY_BARRIER_PASSWORD`. Set
the password in the environment and keep it through `sudo`:

```bash
sudo --preserve-env=XKEY_BARRIER_PASSWORD xkey fido2 --backend phone
```

Then use WebAuthn sites normally. When authentication is needed, the phone
receives the signing request, you confirm on the phone, the signature is
sent back to the desktop, and WebAuthn completes.

## Just looking for nearby devices

```bash
xkey device scan
```

Lists what's advertising nearby without connecting to anything — useful to
confirm the phone app is actually running and advertising before you try
to pair.

## Letting the phone connect to you

Most of the time your desktop initiates the connection (`pair`, and later
whatever operation you're running). Some things — chiefly, the phone
asking this laptop to prove its own integrity — go the other direction:

```bash
xkey device listen
```

This puts the laptop into a waiting state, advertising itself, until the
already-paired phone connects. It's not something you'd normally run
proactively; the app tells you when it needs this.

```bash
xkey device listen --timeout 5m       # give up after 5 minutes instead of waiting forever
```

## If pairing or connecting keeps failing

- **Nothing found when scanning**: make sure the app is open and actively
  advertising on the phone, Bluetooth is on on both ends, and you're
  within range.
- **Connects, then drops, then works on retry**: this usually comes from
  known BlueZ quirks around Android's rotating Bluetooth address (see
  [architecture.md](architecture.md#bluez-integration-quirks) if you're curious about the mechanics).
  `xkey fido2 --backend phone` scans again and retries by itself. If
  `xkey device pair` stops with a connection error, run it again. If it never
  recovers, `bluetoothctl remove <address>` (find the address with
  `xkey device scan` or `bluetoothctl devices`) clears a stuck cache entry.
- **"bluetooth unavailable"**: either this build wasn't made with Bluetooth
  support, or Bluetooth is disabled on this machine. Check `bluetoothctl
  show` or your desktop's Bluetooth settings.
