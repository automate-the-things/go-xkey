# Virtual FIDO2 Authenticator — API

> **Status: NORMATIVE** · Feature: `virtual-authenticator` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The API is CTAP2 over USB HID

This feature's public interface is the **FIDO CTAP2 protocol**, spoken over a
Linux UHID device. It is a standards-defined wire format, not one of the six
portfolio transports, and that is the entire point: the consumer is an
unmodified browser or WebAuthn client that already knows how to talk to a
security key.

The six-transport rule applies to go-xkms's control surfaces. An authenticator
does not have one — a remote "make a credential" RPC would be a request to use
someone else's security key.

## Commands implemented

| CTAP2 command | Implementation |
|---|---|
| `authenticatorMakeCredential` | `go-xkms/pkg/fido2/authenticator/cmd_makecredential.go` |
| `authenticatorGetAssertion` | `cmd_getassertion.go` |
| `authenticatorGetInfo` | `cmd_getinfo.go` |
| `authenticatorClientPIN` | `cmd_clientpin.go`, `pin_protocol.go`, `pin_protocol_v1.go`, `pin_protocol_v2.go` |
| `authenticatorCredentialManagement` | `cmd_credmgmt.go` |
| `authenticatorConfig` | `cmd_config.go` |
| `authenticatorReset` | `cmd_reset.go` |
| `authenticatorGetNextAssertion` | `cmd_getassertion.go` |
| `authenticatorSelection` | `authenticator.go`, `selection_presence.go` (waits for a touch) |
| `authenticatorLargeBlobs` | `cmd_largeblobs.go` |

`authenticatorBioEnrollment` is refused with `ErrCommandNotSupported`: there
is no fingerprint sensor.

Extensions: **`hmac-secret`** (`ext_hmac_secret.go`) — the derived-key extension
that lets a credential produce a stable secret from a salt — and a device-config
extension (`ext_deviceconfig.go`). `authenticatorGetInfo` always advertises
**`credProtect`**, and **`largeBlobKey`** when large blobs are on.

`authenticatorGetInfo` is what a client uses to discover all of the above;
capabilities are not assumed.

### Vendor subcommands of `authenticatorConfig`

`authenticatorConfig` (`0x0D`) carries one vendor subcommand,
`AuthConfigCmdVendorPrototype` (`0x80`). Its `vendorCmd` parameter selects an
operation that administers the token's Security Officer role
(`cmd_config.go`). The
lifecycle ones:

| Subcommand | Method it dispatches to | Requires |
|---|---|---|
| `VendorCmdSetSOPIN` (`0x01`) | `Authenticator.InitializeToken` | nothing — the token has no SO yet |
| `VendorCmdChangeSOPIN` (`0x02`) | `Authenticator.ChangeSOPIN` | the current SO PIN |
| `VendorCmdUnlockWithSOPIN` (`0x03`) | `Authenticator.UnlockSO` | the SO PIN |
| `VendorCmdGetTokenInfo` (`0x06`) | `Authenticator.TokenFlags` | nothing — read-only, returns no secret |

Every mutating vendor handler — `VendorCmdResetUserPIN` (`0x04`),
`VendorCmdReplaceAttestKey` (`0x05`), `VendorCmdSetAttestCert` (`0x0C`),
`VendorCmdSetRPPolicy` (`0x07`), `VendorCmdDeleteRPPolicy` (`0x09`),
`VendorCmdSetProfile` (`0x0B`) — begins at
`requireSOUnlocked`, which distinguishes the two refusals that would otherwise
look identical: a token with no Security Officer at all
(`ErrTokenUninitialized`) and a Security Officer who has not authenticated
(`ErrKeyManagerLocked`). It never permits. The read-only policy queries
(`VendorCmdGetRPPolicy` (`0x08`), `VendorCmdListRPPolicies` (`0x0A`)) return no secret and are not SO-gated.

`VendorCmdSetSOPIN` carries no `pinUvAuthParam` because there is nothing yet to
authenticate against. `InitializeToken` bounds that trust-on-first-use window
with the two conditions that CTAP 2.3 §6.6 sets for `authenticatorReset` — accepted only within
`Config.TokenInitWindow` (10 s) of power-up, and requiring user presence. The
offline CLI path (`xkey fido2 init-token`) constructs the authenticator itself,
so neither bound constrains it; `cli.md` records what does.

## Two front ends

| Front end | Transport | Use |
|---|---|---|
| **UHID** | Linux kernel HID → USB HID to userspace | the real path; every WebAuthn consumer |
| **CDP bridge** | Chrome DevTools Protocol on `--cdp-port` (default `9222`) | browser tests without a device on the bus |

The CDP bridge is a debugging surface. Anything that can reach that port can
drive the authenticator, so it is off by default and belongs on a loopback
interface.

## Local IPC

`xkey` exposes an IPC socket (`--socket`, default derived from `XKEY_HOME`,
else `$XDG_RUNTIME_DIR/xkey/xkey.sock`) used by other `xkey` verbs —
`xkey unlock`, `xkey touch` — and by the browser extension's native-messaging
host. It is a local Unix socket, not a network API, and its access control is
filesystem permissions and a check of the peer's user ID.

`go-xkms/sdk/go` reaches this socket through `XKEY_IPC_SOCKET`
(`go-xkms/sdk/go/options.go`) for its xkey-auth option, which is how an SDK consumer can
authenticate using a running xkey.

## Device status in the desktop app

The app's window reads the state of the virtual device with
`FIDO2DeviceService.GetStatus`, a call bound to the window only and not
reachable over the socket. Its field `passkey_notice` is the text that the FIDO2
page shows when passkeys made in the app are lost as it closes, or when the app
cannot tell whether they last. The field is left out when passkeys are kept.

## The relying-party side

Everything this authenticator produces is verified by a relying party, which is
documented in go-xkms:

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Registration ceremony | `POST /api/v1/webauthn/registration/begin` · `/finish` | `BeginRegistration` · `FinishRegistration` | same as REST | excluded by design (`mcp.ErrIdentityCeremonyExcluded`) | `FIDO2Service.*` |
| Authentication ceremony | `POST /api/v1/webauthn/login/begin` · `/finish` | `BeginAuthentication` · `FinishAuthentication` | same as REST | excluded by design (`mcp.ErrIdentityCeremonyExcluded`) | `FIDO2Service.*` |

Detail: [`go-xkms/docs/webauthn/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/api.md).

## Error mapping

CTAP2 status codes (`CTAP2_ERR_*`) go back to the consumer; there is no HTTP
mapping because there is no HTTP. In a browser these surface in the console
rather than as an application error, which is worth knowing when a login "just
does nothing".

| Situation | Result |
|---|---|
| no user presence within `--timeout` | CTAP2 timeout |
| wrong PIN | CTAP2 PIN-invalid, with retries remaining |
| PIN retries exhausted | CTAP2 PIN-blocked |
| credential not found for the RP | CTAP2 no-credentials |
| backend unavailable (TPM absent, phone unpaired) | operation error — **never a silent downgrade to software** |

## Versioning

CTAP2 is a FIDO Alliance specification; version and capability negotiation is
`authenticatorGetInfo`. The PIN protocol has versioned implementations
(`pin_protocol_v1.go`, `pin_protocol_v2.go`) because clients differ in which they use.

Stored state: [`engineering.md`](engineering.md#persistence).
