# Device Pairing and Enrollment — User Guide

> **Status: NORMATIVE** · Feature: `device` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This page covers the two things you bring a second machine into xkey's trust
boundary for: using a phone as a hardware key backend, and enrolling a remote
host as an agent of this one. Enrolment issues the certificate only: the agent
server offers no service, so a remote host cannot use this one's key backends.
For the day-to-day phone operations after pairing (signing, FIDO2, PIV sync,
OATH sync, sharing), see [phone-hsm/user.md](../phone-hsm/user.md).

## Pair a phone over Bluetooth

Requires a binary built with the `ble` tag. Current release binaries are built
with it. `go version -m <binary>` prints the build's `-tags` line, which must
name `ble`; otherwise take a current release, or build from source with
`make build`, or `make build-cli` for the CLI only (both include `ble`).

### Allow the phone app first

Pairing is refused until the phone app is on an allow-list. Before pairing,
create `~/.xkey/devices.yaml` (or `$XKEY_HOME/devices.yaml`):

```yaml
attestation_policy:
  allowed_applications:
    - package_name: com.automatethethings.xkey
      signing_digests:
        - <hex SHA-256 of the app's signing certificate>
```

No page yet gives the signing digest of the released app.

### Scan and pair

```
xkey device scan
xkey device pair
xkey device pair --device "Pixel-8" --timeout 60s
```

The phone must be running the xkey-android app and advertising. Pairing
performs a Noise XX handshake and, unless your policy says otherwise, refuses
to complete if the phone's hardware attestation cannot be verified.

## After pairing, reach the phone over the network instead of BLE

`xkey device relay` is **not** a way to pair a phone — there is no QR code.
Pair with `xkey device pair` (BLE) first. Once paired, if BLE proximity is
not available for a later session (a headless host, a phone on a different
network segment), `xkey device relay` serves that same paired device's
session over TCP instead:

```
xkey device relay --enable-tcp
xkey device relay --enable-tcp --device "Pixel-8"
```

TCP is off by default: `--enable-tcp` turns it on for one run, and
`phone.tcp_transport_enabled: true` in the config turns it on for every run.
It binds loopback only by default; see
[phone-hsm/user.md](../phone-hsm/user.md#when-the-phone-is-not-on-the-same-bus)
for reaching it from the network and the rest of its flags.

## Use a paired phone as a key backend

In the desktop app, open **Pairing**. Each paired phone has a switch in the
**Key Backend** column; browser extensions and remote agents have none. Turn
it on to list the phone with the other key backends in the admin views, and
turn it off to take it out of that list. The phone stays paired either way,
and the setting is kept when the app restarts.

The switch moves only after the setting is saved. If the change is refused,
the switch stays as it was and the app shows the error. When two paired
phones have the same name, the app refuses the change, because it finds the
phone by its name and could change the other one.

## Enroll this machine as a remote agent

On the machine that remote devices enroll with (the master), start the agent
server first — see [agent/user.md](../agent/user.md). Then, on the machine that
will connect remotely:

```
xkey device enroll --server master.example.com:9443 --xkmsd-url grpcs://xkms.example.com:8443
```

This device generates its own key pair, gets it signed by the xkmsd
certificate authority, and confirms the master accepts the resulting
certificate — all in one step. A successful `enroll` leaves the files `connect`
needs. `connect` prints `Connected to master` without calling the master:

```
xkey device connect master.example.com:9443
```

If enrollment fails with "the master did not accept the issued agent
certificate," check that the master's `agent start --tls-ca` trusts the same
xkmsd certificate authority this device enrolled against.

## List pairings, and unpair

```
xkey device list
xkey device status
xkey device unpair "Pixel-8"
```

`device status` prints the stored pairing record (name, address, pairing
time). It does not contact the phone: its Status line always reads
"Paired (stored pairing record; connection not checked)". With `--device`, a
name that none of your paired devices has is an error.

A handshake or attestation-fingerprint mismatch on a previously paired
device is a security event, not routine connectivity noise — find out why
the phone's identity changed before re-pairing with `--force`.
