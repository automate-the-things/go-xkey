# Device Pairing and Enrollment — CLI

> **Status: NORMATIVE** · Feature: `device` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Parent command: `xkey device` (also reachable as `xkey
phone`, its cobra alias — `cmd/xkey/cmd/device.go:Aliases`).

This page documents the verbs this feature owns: the base management verbs,
agent enrollment, and the TCP relay path for an already-paired device. The
full phone-pairing verb catalog (`pair`, `scan`, `listen`, `attest`,
`attest-device`, `device-info`, `enroll-phone`, `share`, `share-policy`,
`import`, `sync*`, the phone verbs under `xkey oath` and `xkey piv`, and the
barrier/SO-PIN flags shared across them) is documented once, in
[phone-hsm/cli.md](../phone-hsm/cli.md) — it is not repeated here.

## Always compiled (no `ble` tag required)

| Verb | Flags |
|---|---|
| `device list` | — |
| `device unpair <device-name>` | `--force` (skip confirmation) |
| `device status` | `--device` (name filter; a name none of the paired devices has fails with `ErrDeviceNotFound`); prints the stored pairing record and does not contact the phone. `--check` (off by default; needs a `ble` build, else `ErrDeviceBLEUnavailable`) connects to each shown phone; see [below](#device-status---check) |
| `device relay` | `--listen` (host:port; default `phone.relay_listen_address`, `127.0.0.1:8444`), `--device` (which paired device to serve), `--name` (accepted, but `relay` never reads it: no effect), `--timeout`, `--attestation-mode`, `--tpm-device`, `--tpm-enrollment`, `--tpm-pcr-bank`, `--allow-sync`, SO-PIN and barrier-password flags — the same set `device listen` registers — plus `--enable-tcp` (turn TCP on for this run; see below) |
| `device enroll` | `--server` (required, `host:port`), `--code` (rejected — see below), `--name` (default: hostname), `--cert-profile` (default `client`), `--validity-days` (default `0`, the CA's default) |
| `device connect <address>` | `--tls-cert`, `--tls-key`, `--tls-ca` |

Persistent flag on the whole group: `--trust-new-devices` (allow connecting
to a device with an empty Noise prologue). Resolution order: the flag when
given, else `device.trust_new_devices` in the unified config (env
`XKEY_DEVICE_TRUST_NEW_DEVICES`, then the CLI's config file: `--config`,
else `$XKEY_HOME/config.yaml` or `~/.xkey/config.yaml`, else
`/etc/xkey/xkey.yaml`), else
`false` (`GetTrustNewDevices`, `cmd/xkey/cmd/device.go`; see
[engineering.md](engineering.md#configuration)). `device status --device`
has no config-file source; it is read directly off the flag for that one
invocation.

```
xkey device list
xkey device status --device "Pixel-8"     # stored record only; no BLE contact
xkey device status --check                # ask every paired phone
xkey device status --check --device "Pixel-8"
xkey device unpair "Pixel-8"
xkey device unpair "Pixel-8" --force
```

## `device status --check`

Connects to each shown phone, one after the other, with the identity check and
the live attestation of every other device command, and asks it about itself.
The wait for each phone is limited to 60 seconds, and Ctrl-C ends the command.
A connection is closed before the next phone is asked.

| Status line starts with | Meaning | Error |
|---|---|---|
| `Connected (the phone answered` | The phone passed the identity check. Its name, version, credentials and algorithms follow, as the phone reports them | none |
| `Connected (the phone passed` | The phone passed the identity check but did not report about itself | `ErrDeviceNoReport` |
| `No answer` | The phone is off, out of range or silent | `ErrDeviceNoAnswer` |
| `Identity check failed` | What answered did not prove that it is the paired phone | `ErrDeviceIdentityCheckFailed` |
| `Not checked` | The check could not start (no Bluetooth, or the pairing key cannot be read), or it was stopped | `ErrDeviceNotChecked` |

A phone that fails does not keep the others from being asked, except after
Ctrl-C. The command exits non-zero when one of the phones failed. Control
characters in what a phone reports are replaced by spaces.

## `device relay`

`device relay` is **not** a pairing mechanism — there is no
QR code, and no `--scan` counterpart on the desktop side. It serves an
**already-paired** device's phone-initiated session over TCP, the exact
counterpart to `device listen`'s BLE peripheral: pinned to that device's
Noise static key (`TCPPairingConfig.ExpectedRemoteStatic`), gated on the
same live-attestation proof `device listen` requires
(`TCPPairingConfig.LiveAttest` — the host sends `local.attestDevice` to the
phone and requires a verified answer before serving anything), and serving
the same xkmsd bridge. Pair with `device pair` (BLE) first; use `device
relay` afterwards when BLE is not available.

`--attestation-mode` sets how the relay answers the phone's
`remote.attestDevice`, as on `device listen`: `auto` answers with a TPM2
quote when the host TPM opens, `tpm2` starts only with a working TPM, and
with `software` the TPM is not used and `remote.attestDevice` answers
-32010 (`this host gives no device attestation: no TPM evidence`). The
start-up banner prints the mode line (see
[the BLE CLI page](../ble/cli.md)).

```
xkey device relay --enable-tcp                          # serve the default paired device on 127.0.0.1:8444
xkey device relay --enable-tcp --device "Pixel-8"       # serve a specific paired device
xkey device relay --enable-tcp --listen 127.0.0.1:9443  # override the listen address (still loopback)
xkey device relay --enable-tcp --listen 0.0.0.0:8444    # accept connections from the network (explicit opt-in)
xkey device relay --enable-tcp --allow-sync             # also allow this session to export the password vault/OATH secrets
```

TCP is off by default: each example passes `--enable-tcp`, which can be left
out when the config sets `phone.tcp_transport_enabled: true`. A sealed
enterprise policy can refuse both (`lock_phone_transport_policy`), and on a
sealed host the relay also needs the SO PIN (`--so-pin-stdin` or `XKEY_SO_PIN`;
see [enterprise-mode.md](../configuration/enterprise-mode.md#phone-pairing-and-sync)).

The built-in default binds loopback only, `127.0.0.1:8444`; a bare `:port`
binds every interface, so reaching it from the network needs an explicit
non-loopback address. `--allow-sync` gates `remote.syncPasswords`,
`remote.syncOATH`, `remote.syncAll`, and a `remote.createBackup` that
includes the OATH or password store; every other bridge method is
unaffected. See [phone-hsm/cli.md](../phone-hsm/cli.md#connectivity) for
the full flag reference.

## `device enroll` / `device connect` — agent enrollment

```
xkey device enroll --server master.example.com:9443 --xkmsd-url grpcs://xkms.example.com:8443
xkey device enroll --server master.example.com:9443 --cert-profile client --validity-days 365
xkey device connect master.example.com:9443
```

`--xkmsd-url` is the root command's persistent flag, not a `device enroll`
flag.

`enroll` generates an ECDSA P-256 agent key pair, has the xkmsd certificate
authority named by `--xkmsd-url`/`XKMSD_URL` sign the resulting CSR, writes
the key, CSR, certificate and CA trust anchor under the agent certificate
directory (`agent-key.pem` 0600, `agent-csr.pem`, `agent-cert.pem`,
`ca-cert.pem`), and then opens a mutually authenticated TLS connection to
`--server` to confirm the master accepts the new certificate. A successful run
leaves the certificate files that `device connect` reads.

`--code` exists as a flag but always fails with
`ErrDeviceEnrollCodeUnsupported`: a one-time enrollment code is redeemed by
the master's own enrollment service (`xkey agent` — see
[agent/cli.md](../agent/cli.md)), which has no remote RPC for a device to
call it against. Drop `--code` and point `--xkmsd-url`/`XKMSD_URL` at the
certificate authority instead.

`connect` prepares a client for a previously enrolled master from the
certificate `enroll` wrote, prints `Connected to master at ...` and waits for a
signal. It makes no call to the master, so the message does not show that the
master was reached, and the master offers no service to call yet;
`--tls-cert`/`--tls-key`/`--tls-ca` override the default file locations when
needed.

No CLI verb corresponds to the master's side of this exchange — that is
`xkey agent start`/`stop`/`status`/`code`/`pending`/`approve`/`reject`/`remove`,
documented in [agent/cli.md](../agent/cli.md).

## Exit codes

`0` on success, `1` for any error. Examples of an error: `device pair` finds
no device before the scan timeout, a Noise
handshake or attestation mismatch (phone path — see phone-hsm), an invalid
`--server` address, an xkmsd certificate authority error, or the master
refusing the newly issued agent certificate
(`ErrDeviceEnrollMasterUnreachable`). `device scan` that finds no device
prints `No xKey devices found.` and exits `0`.

## Build-tag note

The `--help` flag list for `pair`, `scan`, `listen`, `attest`, `device-info`,
`share`, `import`, `sync*`, `xkey oath sync`/`push`/`pull`, and `xkey
piv phone-list`/`phone-push-cert`/`phone-pull-cert`/`phone-generate` looks
the same whether or not the binary was built with `-tags ble` — the flags
are registered either way (the latter two groups live under `oath`/`piv`,
not `device`, but share this same build-tag gate). Running one of them
without the tag returns `ErrDeviceBLEUnavailable` ("device: bluetooth
unavailable"); the `--help` text of a build without the tag says that it has
no BLE support. `attest-device` and
`enroll-phone` have no stub: a binary built without `-tags ble` has neither
verb. `share-policy` carries no build tag and runs in either build. See
[architecture.md](architecture.md#build-tag-boundary).
