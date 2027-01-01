# Phone as HSM — API

> **Status: NORMATIVE** · Feature: `phone-hsm` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Transport shapes:
[`go-xkms/docs/key-management/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/key-management/api.md).

## The seventh transport

`usb` is a **seventh, product-specific transport** alongside the portfolio's
six. The "all six transports" completeness rule does not apply to it: it carries
what its device protocol can and nothing else.

| Property | Value |
|---|---|
| Channel | USB AOA, TCP relay, or BLE |
| Session | Noise XX — `Noise_XX_25519_ChaChaPoly_SHA256` |
| Payload | JSON-RPC over the encrypted session |
| Streaming | none — every operation is a unary `Request`; `ErrStreamNotSupported` is re-exported for callers that classify errors by it |
| Concurrency | serialised; one request at a time per session |
| Implementation | `go-xkms/pkg/api/transport/usb`, `go-xkms/pkg/pairingproto`, `pkg/pairing` |

## What the channel carries

The pairing protocol, split by concern in `go-xkms/pkg/pairingproto`:

| Domain | Protocol file |
|---|---|
| core operations | `protocol.go` |
| attestation | `protocol_attestation.go` |
| PIV | `protocol_piv.go` |
| OATH | `protocol_oath.go` |
| backup | `protocol_backup.go` |
| sharing | `protocol_sharing.go` |
| sync | `protocol_sync.go` |
| device enrollment | `protocol_device_enrollment.go` |
| IDevID | `protocol_idevid.go` |
| local / remote mode | `protocol_local.go`, `protocol_remote.go` |

The desktop side answers the phone's `remote.*` requests through the bridge in
this repository's `pkg/pairing` (`bridge.go` and `bridge_*.go`).
`go-xkms/pkg/pairingproto/fragmentation.go` splits messages the transport
cannot carry whole.

## What it carries of the server API, and what it does not

`go-xkms/pkg/api/transport/usb/transport.go` carries the password store
(`PasswordAdd`, `PasswordGet`, `PasswordList`, `PasswordUpdate`,
`PasswordDelete`, `PasswordGenerate`, `PasswordStoreStatus`,
`PasswordStoreUnlock` and `PasswordStoreLock`) and
the seal store (`SealStorePut`, `SealStoreGet`, `SealStoreList`,
`SealStoreDelete`, `SealStoreReseal`, `SealStoreStatus`) to the phone as
JSON-RPC requests over the Noise session.

Every other server method it implements (`PasswordStoreSetAccessMode`, and the TPM policy, crypto policy, trust root, OIDC
credential, attestation endorsement and reference value, quote appraisal,
release CoRIM signing, signing key binding, offline CA and tenant TPM methods) returns `ErrNotSupported`, *"operation not supported by
this protocol"*. That is a design statement rather than a gap, which is why it
is implemented as an explicit error rather than a missing method.

## Connect is a security operation

`Connect` (`transport.go`):

1. Fails with `ErrDirtyState` if the transport still holds a session or key
   from an earlier connection; it never reconnects in place.
2. Fails immediately with `ErrNoiseNotConfigured` if no pairing keys are set —
   **before touching the bus**.
3. Opens the AOA channel.
4. Runs the **identity exchange on every connection** — the phone's stream
   responder always expects it — binding the phone's attestation fingerprint
   into the Noise prologue.
5. Completes the Noise XX handshake against `ExpectedRemoteStatic` and
   `ExpectedDeviceFingerprint`.

Failure at any step closes the transport. There is no partially established
session.

**Where the local static key comes from is invisible on the wire, and that is
deliberate.** This host's Noise static private key is sealed at rest under
the barrier when one exists, or kept in plaintext form with a
warning logged when it does not (see `engineering.md`'s
*`LocalNoisePrivateKey` custody* section); by the time `Connect` runs, the
caller has already resolved it into protected memory either way, and the
protocol above never carries or references which. `ErrNoiseNotConfigured`
above still means exactly "no pairing keys are set" — a caller that could not
unseal a genuinely sealed record (a barrier exists but could not be opened)
reports that failure before ever calling `Connect`, through its own error,
not this transport's.

## Requests are serialised, by necessity

`Request` takes a mutex across encrypt → send → receive → decrypt. The reason is
in the code: a Noise cipherstate advances a monotonic nonce per message, so
concurrent senders would put frames on the wire out of nonce order and the phone
would reject them.

This is not a conservative default to be tuned away. Removing the mutex breaks
the session.

## Error mapping

| Condition | Error |
|---|---|
| no pairing keys | `ErrNoiseNotConfigured` |
| connect over residual session state | `ErrDirtyState` |
| not connected | `ErrNotConnected` |
| AOA channel could not be opened | `transport.ErrConnectionFailed` |
| handshake or fingerprint mismatch | `transport.ErrConnectionFailed` (detail: `noise handshake: …`) |
| send failed | `transport.ErrConnectionFailed`; **transport marked disconnected** |
| encrypt failed | `transport.ErrInvalidRequest` |
| decrypt or decode failed | `transport.ErrInvalidResponse` |
| phone returned a JSON-RPC error | `ErrRequestFailed` with `[code] message` |
| phone refused a password vault request | `*VaultError` with the phone's code and message; it also matches `ErrRequestFailed` |
| a server method not carried over USB | `ErrNotSupported` |

A failed send disconnects rather than retrying: a Noise session cannot be
resumed mid-nonce-sequence.

### A `remote.*` method can be unavailable on a specific host

Several `remote.*` methods depend on a collaborator the desktop CLI wires in
optionally: `remote.oath*` needs an OATH store, `remote.pivListSlots`/
`pivGetCert` need PIV certificate storage, and `remote.sync*` needs a sync
service, except `remote.syncStatus`, which reports an empty status without
one. A phone that calls one of these against a host where the
collaborator was never configured gets a JSON-RPC error with code `-32035`
(`ErrorCodeFeatureUnavailable`) rather than a fabricated empty success — treat
it as "not offered here," the same as a phone declining an operation its
hardware does not support. `remote.createBackup` and `remote.restoreBackup`
answer this way when none of their requested categories has a store on this
host. Both require a `password`, which seals and opens the backup exactly as
`xkey backup` does. `remote.listBackups` answers this way unconditionally.
See [`engineering.md`](engineering.md) §"Bridge collaborators are optional,
and say so honestly".

## The cross-repo wire contract

The phone side is **xkey-android**, a separate Kotlin repository with no Go
import in either direction. The coupling is wire compatibility alone, which
makes it a standing constraint rather than a build-time one: **a change to this
protocol must stay wire-compatible with xkey-android, or be made on both sides
in the same change.** The canonical contract lives in the company documentation.

## Versioning

`NoiseXXProtocolName` (`go-xkms/pkg/trust/bootstrap`) is a constant and there is **no suite negotiation**. Both
sides must agree exactly, which is why changing it is a coordinated release
rather than a version bump — and why the non-FIPS-approved ChaChaPoly suite is a
cross-repo problem rather than a local one
([`engineering.md`](engineering.md) §"The cipher suite is fixed").
