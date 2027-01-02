# Phone as HSM — CLI

> **Status: NORMATIVE** · Feature: `phone-hsm` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`, group `device` (`cmd/xkey/cmd/device*.go`).

Every `device` verb takes the group's `--trust-new-devices` flag (allow a
connection to an unpaired device, with an empty prologue; default from the
config key `device.trust_new_devices`, `false`).

## Pairing

`device pair` is refused until the phone app is allow-listed in
`devices.yaml`: see [Before you pair](user.md#before-you-pair-allow-list-the-phone-app).

| Verb | Flags |
|---|---|
| `device scan` | `--timeout` (scan timeout; default from `device.scan_timeout`, `30s`) |
| `device pair` | `--device` (name or address), `--timeout` (scan timeout; default from `device.scan_timeout`, `30s`), `--force` (re-pair even if already paired), `--so-pin-stdin` / `XKEY_SO_PIN` (verify a sealed enterprise policy so it is honoured in both directions; see below), `--barrier-password-stdin` / `--barrier-password-file` / `XKEY_BARRIER_PASSWORD` (seal the new pairing's key, if a barrier exists; see *The barrier, when one exists* below) |
| `device list` | — |
| `device status` | `--device` (name filter; a name none of the paired devices has fails with `ErrDeviceNotFound`); prints the stored pairing record and does not contact the phone |
| `device unpair <device-name>` | `--force` (skip confirmation) |

```
xkey device scan
xkey device pair
xkey device pair --device "Pixel-8" --timeout 60s
XKEY_SO_PIN="$SO_PIN" xkey device pair   # sealed enterprise policy, verified
xkey device list
xkey device status --device "Pixel-8"
```

Pairing is the moment of trust: both ends exchange and verify static public
keys, and the phone's attestation fingerprint is recorded. Every later
session is bound to that fingerprint.

In an enterprise deployment the config directory is sealed (`xkey_policy.hmac`
is present) and the SO-controlled pairing policy is consulted only after it has
been verified with the Security Officer PIN. Supply it with `XKEY_SO_PIN`.
`--so-pin-stdin` verifies the policy for `allow_unattestable_devices` and for
phone sync, but the check of the phone's attestation reads the SO PIN from
`XKEY_SO_PIN` only. Without that variable, no phone passes the attestation
check on a sealed host (`ErrApplicationPolicyUnverifiable`), at pairing or
on a later connection. A sealed policy that does not verify refuses the
pairing (`ErrPairingPolicyRefused`). Without an SO PIN the sealed policy is
not consulted and the phone is refused whatever `devices.yaml` says.

`--force` only when you mean to replace an existing pairing — it discards the
old binding.

## The barrier, when one exists

`device pair`, `device listen`, `device relay` and `device attest-device` open this host's
barrier, if one has been initialized, **before** doing anything else with a
paired device's Noise static private key — pairing to seal the new key into
it, the others to unseal an existing one.

**A host that has never run `xkey barrier init` is not refused.** Pairing
writes the key in plaintext form (raw base64, no prefix) and
logs one warning naming the fix:

```
$ xkey device pair --device "Pixel-8"
...
level=WARN msg="pairing key stored unencrypted: no barrier is initialized on this host; run \`xkey barrier init\` to protect it" device=Pixel-8
```

`device listen`, `device relay` and `device attest-device` warn the same way when reading
such a record, and none of the four prompt for a barrier password in this
case — there is nothing to unseal.

**A barrier that exists but cannot currently be opened is always a
refusal.** A wrong or missing password against an initialized barrier
refuses the command; there is no fallback to plaintext once you have opted
into protecting this key. Supply the password with `--barrier-password-stdin`, a
file via `--barrier-password-file`, or `XKEY_BARRIER_PASSWORD` for unattended
use (e.g. `device listen` run from a service unit):

`xkey barrier init --strategy software` asks for the password twice in the
terminal, so run it on its own, once, to start protecting this key. `xkey
device pair` opens the barrier with the password and cannot use a `tpm2`
barrier:

```
xkey barrier init --strategy software
```

Then pair and listen:

```
xkey device pair --barrier-password-file /run/secrets/xkey-barrier
XKEY_BARRIER_PASSWORD="$(cat /run/secrets/xkey-barrier)" xkey device listen
```

**There is no migration between the two forms.** Which form a reader expects
is decided by this host's barrier state at read time, not by inspecting the
stored record: with a barrier open, only the sealed form is accepted; with
none open, only the plaintext form is. A device paired before a
barrier existed keeps connecting as long as that stays true — but running
`xkey barrier init` on a host with existing plaintext pairings does
**not** upgrade them: the next `device listen`, `device relay` or `device attest-device`
against one refuses with a re-pair message (`pairing:` `... re-pair this
device`) instead of connecting. Re-pair the device (`xkey device pair`) to
write a fresh sealed record.

The other verbs below that connect to the phone (`oath sync`, `share`,
`import`, `sync`, `device attest`, `enroll-phone`, `piv phone-*`) open a
sealed pairing key with `XKEY_BARRIER_PASSWORD` only. On the `oath` and
`sync` verbs, the `--barrier-password-*` flags do not open the pairing key.
`fido2 --backend phone` opens it with `XKEY_BARRIER_PASSWORD` or with its own
barrier password flags.

## Using the phone as the key backend

```
xkey fido2 --backend phone --phone-device "Pixel-8"
```

Key operations then run inside the phone's TEE or StrongBox. Private keys never
cross the channel; only operations and results do.

## Attestation and enrollment

`device enroll` (agent-certificate enrollment, unrelated to phone pairing)
is [device/cli.md](../device/cli.md#device-enroll--device-connect--agent-enrollment)'s;
the verbs below are the phone-specific ones this folder owns.

| Verb | Flags |
|---|---|
| `device attest <key-id>` | `--device` (specific paired device), `--no-verify` (skip certificate chain verification), `--timeout` (default `1m0s`, includes biometric wait) |
| `device attest-device` | `--device` (defaults to the default device), `--force` (ignore the grace period and re-attest anyway), `--set-grace-period` (duration, e.g. `5m`, `30m`; default `0s`), `--barrier-password-stdin` / `--barrier-password-file` (opens a barrier if one exists, see above) |
| `device device-info [device-name]` | — |
| `device enroll-phone` | `--device` (defaults to the default device), `--ca` (`local` or `xkms`, default `local`), `--subject` (subject DN to request), `--validity` (credential lifetime and re-attestation cadence; duration, default `0s` meaning 90 days), `--min-security-level` (`software`, `trusted_environment`, or `strongbox`; default `trusted_environment`), `--require-verified-boot` (default `true`), `--allow-package` (Android package name, repeatable; at least one is required, `devices.yaml` is not read for it), `--allow-signer` (hex SHA-256 signing digest, repeatable), `--allow-unpinned` (permit an allow-listed package with no signing digest; development only, default `false`) |

```
xkey device attest my-key
xkey device attest-device --device "Pixel-8"
xkey device device-info "Pixel-8"
xkey device enroll-phone --device "Pixel-8" --ca xkms --validity 2160h \
    --allow-package com.automatethethings.xkey --allow-signer <hex SHA-256>
```

## PIV on the phone

These live under `xkey piv`, not `xkey device` — see [piv/cli.md](../piv/cli.md)
for the rest of that group.

| Verb | Flags |
|---|---|
| `piv phone-list` | `--device`, `--timeout` (default `1m0s`) |
| `piv phone-generate <slot>` | `--algorithm`/`-a` (`ECDSA-P256`, `ECDSA-P384`, `RSA-2048`; default `ECDSA-P256`), `--device`, `--timeout` (default `1m0s`) |
| `piv phone-push-cert <slot> <cert-file>` | `--device`, `--timeout` (default `1m0s`) |
| `piv phone-pull-cert <slot>` | `--device`, `--output` (default stdout), `--timeout` (default `1m0s`) |

```
xkey piv phone-list --device "Pixel-8"
xkey piv phone-generate 9a --algorithm ECDSA-P384
xkey piv phone-pull-cert 9a --output cert.pem
```

## OATH, sharing and sync

`oath sync`/`push`/`pull` live under `xkey oath`, not `xkey device`; the
other verbs here are `xkey device` verbs. All are phone-backed, so they are
documented once, here.

| Verb | Flags |
|---|---|
| `oath sync` | `--device`, `--store` (default `~/.xkey/data/oath.json`), `--barrier-password-stdin` / `--barrier-password-file`, `--timeout` (default `1m0s`) |
| `oath push <name-or-id>` | Same flags as `oath sync` |
| `oath pull` | Same flags as `oath sync` |
| `device share <backend> <key-id>` | `--device`, `--label` (label for the shared key on the phone), `--timeout` (default `1m0s`) |
| `device import <key-id>` | `--backend` (target backend, default `software`), `--device`, `--timeout` (default `1m0s`) |
| `device share-policy list` | — |
| `device share-policy remove <backend> <key-id>` | — |
| `device share-policy set <backend> <key-id>` | `--allow` (default `false`), `--devices` (comma-separated fingerprints), `--share-public` (default `true`), `--share-private` (software keys only, default `false`), `--share-symmetric` (default `false`) |
| `device sync` | `--all` (default `true`), `--oath`, `--passwords`, `--trust-store` (select specific stores instead of all), `--dry-run`, `--device`, `--barrier-password-stdin` / `--barrier-password-file`, `--timeout` (default `1m0s`; a password copy waits up to `2m0s`, see [Password copies](#password-copies)) |
| `device sync-pull` | Same flags as `device sync`, pull direction only |
| `device sync-push` | Same flags as `device sync`, push direction only; `--timeout` is `1m0s` for every store |
| `device sync-status` | `--device`, `--barrier-password-stdin` / `--barrier-password-file`, `--timeout` (default `1m0s`) |

```
xkey oath sync --device "Pixel-8"
xkey oath push "GitHub" --device "Pixel-8"
xkey device share software my-key --device "Pixel-8" --label "backup key"
xkey device import my-key --device "Pixel-8"
xkey device share-policy set software my-key --allow --devices <fingerprint>
xkey device sync --device "Pixel-8" --passwords --oath
xkey device sync-status --device "Pixel-8"
```

### Password copies

A phone may ask its user before it gives this device all its passwords. A
setting in the phone's xKey app, or its organization's policy, decides whether
it asks. xkey has no flag or setting that skips the question or answers it for
the user.

`device sync` and `device sync-pull` print on standard error that the phone may
be asking, and wait up to 120 seconds for the password copy when `--timeout` is
not given. This is a limit: a copy that needs no answer ends as soon as the
phone replies. A `--timeout` that is given limits the whole command, also when
it is shorter.

| Result | Message | Passwords |
|---|---|---|
| The user refuses, or the phone reports that they did not answer | `the phone user did not agree to the password copy, and no password was copied` | Nothing is stored on either side |
| The phone sends nothing before the limit | `the phone user did not agree to the password copy in time, and no password was stored on this device` | Nothing is stored here. After `device sync` the phone may still store the entries it was sent, and the message says so |

Both messages name the setting, and the command exits with an error. Passwords
are the last store of `--all`: certificates and OATH credentials that were
synced before stay synced, and the summary shows `failed` for the passwords.

## Connectivity

| Verb | Purpose |
|---|---|
| `device connect <address>` | Connect to a specific address |
| `device listen` | Wait for an inbound connection (opens a barrier if one exists, see above); `--device`, `--name` (advertised name, default the hostname), `--timeout` (`0` waits indefinitely), `--attestation-mode` (`auto`, `tpm2` or `software`; default `auto`), `--tpm-device` (default `/dev/tpmrm0`), `--tpm-enrollment`, `--tpm-pcr-bank`, `--allow-sync`, `--so-pin-stdin`, `--barrier-password-stdin` / `--barrier-password-file` |
| `device relay` | Run the TCP relay path |

```
xkey device listen
xkey device relay --enable-tcp
xkey device relay --enable-tcp --device "Pixel-8"
xkey device relay --enable-tcp --listen 192.0.2.10:8444
xkey device relay --enable-tcp --allow-sync
```

(`device connect <address>` above is unrelated to phone pairing: it is the
agent-enrollment verb that reaches a previously enrolled master xkmsd using
the certificate obtained during enrollment -- see `device enroll`.)

`device relay` is the TCP counterpart to `device listen`'s
BLE peripheral, not a pairing mechanism: it serves an **already-paired**
device's phone-initiated session, pinned to that device's Noise static key
exactly the way `device listen` pins to it, and gated on the same live
attestation proof (the host sends `local.attestDevice` to the phone and
requires a verified answer) before serving anything. Pair with `device
pair` (BLE) first.

It shares every flag `device listen` registers -- `--device` (selects which
paired device to serve; falls back to the devices file's default device,
then the sole paired device), `--name`, `--timeout`, `--attestation-mode`,
`--tpm-device`, `--tpm-enrollment`, `--tpm-pcr-bank`, `--allow-sync`, the SO
PIN and barrier-password flags -- plus its own `--listen` and `--enable-tcp`.

On both `device listen` and `device relay`, the phone's
`remote.attestDevice` is answered with a TPM2 quote or with an error
(`attestDeviceErrorToRPC`, `cmd/xkey/cmd/device_listen_handler.go`):

| Code | Message | When |
|---|---|---|
| -32602 | `Nonce must be 32 bytes` | The nonce in the request is not 32 bytes |
| -32010 | `this host gives no device attestation: no TPM evidence` | No TPM evidence: the host has no TPM device node, or `--attestation-mode software` |
| -32010 | `TPM2 required but not available` | `--attestation-mode tpm2` and no usable TPM |
| -32009 | `this host has a TPM but xkey cannot reach it` | A TPM is present but would not open |
| -32009 | `TPM attestation failed` | The TPM2 quote failed |

The messages are fixed text; the cause is written to the log. xkey never
sends `bootStateVerified` in its answer.

`--enable-tcp` turns on the TCP pairing transport for one run; it is off by
default, and the config key `phone.tcp_transport_enabled` turns it on for
every run. Without one of them the relay refuses before it binds anything.

`--listen` binds `phone.relay_listen_address` from the xkey config
(`XKEY_PHONE_RELAY_LISTEN_ADDRESS`; default `127.0.0.1:8444`, loopback
only), and the flag overrides it for one run: flag over environment over
file over the built-in default. The address must be `host:port`; a bare
`:port` binds every interface. Reachable from the network is an explicit
choice -- pass a non-loopback address (for example `0.0.0.0:8444`) only when
you intend the relay to accept connections from other hosts.

`device listen` and `device relay` serve only ping and attestation unless the
config key `xkmsd.enabled` is `true` (default `false`). The other bridge
methods need it, with or without `--allow-sync`.

`--allow-sync` opts the session in to serving `remote.syncPasswords`,
`remote.syncOATH` and `remote.syncAll` -- the bridge methods that export the
password vault or OATH secrets to the phone. It also covers a
`remote.createBackup` that includes the OATH or password store. Without it
those requests are refused; every other bridge method (signing, FIDO2, PIV,
trust-store sync, and so on) is unaffected. An enterprise policy sealed under the SO PIN
can lock this decision either way (`phone_sync_allow_secret_export` /
`lock_phone_sync_policy`), overriding `--allow-sync`.

The relay is the host's end of the Noise session (`pkg/phone/tcp_server.go`
performs the handshake, decrypts each request and dispatches it), so it is
a trusted xkey host component that handles plaintext after decryption; only
the network between the phone and this host sees encrypted frames alone.

## One operation at a time

The channel is deliberately serialised. A Noise session advances a nonce per
message, and out-of-order frames are rejected by the phone — so parallel
commands against one paired device will not go faster, and may fail.

## Exit codes

`0` on success. A `device scan` that finds nothing also exits `0`. Non-zero
for a `device pair` that finds no device, a handshake mismatch, or a
phone-side error.

**A handshake or fingerprint mismatch is a security event**, not a connectivity
problem. Do not resolve it by re-pairing with `--force` without finding out why
the identity changed.

## Parity coverage

The `go-xkms` parity runner covers `xkmsctl`, not `xkey`. Coverage here is
`pkg/pairing` unit suites, the USB transport suite, the Android
compatibility suites, and the manual end-to-end procedure — a real phone is
required for the last of these.
