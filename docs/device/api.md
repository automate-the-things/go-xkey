# Device Pairing and Enrollment — API

> **Status: NORMATIVE** · Feature: `device` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST, gRPC or MCP transport surface of its own. The phone side has a
GUI (Wails) binding; client-side agent enrollment does not.

## CLI and GUI

Every verb under `xkey device` is a cobra command in
`cmd/xkey/cmd/device*.go`.

- `pkg/gui/services/phone_service.go`'s `PhoneService` is bound to the
  Wails frontend (`pkg/gui/app.go`). It lists, scans for, pairs, unpairs,
  connects to and attests paired phones (`ListDevices`, `GetDeviceStatus`,
  `Scan`, `Pair`, `Unpair`, `Connect`, `Disconnect`, `AttestDevice`,
  `SetAttestationPolicy`, `ClearAttestationPolicy`,
  `GetAttestationPolicy`), over the same `devices.yaml` records the CLI
  uses. Its methods are documented in [phone/api.md](../phone/api.md).
- `pkg/gui/services`'s `AgentService` covers only the master side of the
  agent feature. No GUI service runs the client-side `device enroll` CSR
  flow.
- `pkg/gui/services/pairing_service.go`'s `PairingService` is a **different
  feature** that happens to share the word "pairing" — it is the browser
  extension's native-messaging pairing verifier (`RequestPairing`,
  `VerifyPairingCode`, `InstallManifest`), documented under the AutoFill /
  headless-WebAuthn surface, and has no relationship to `xkey device`.
- `pkg/gui/services/fido2_device_service.go`'s `FIDO2DeviceService` manages
  the virtual FIDO2 UHID device, not a paired phone or agent.

An operator who wants to enroll an agent from the desktop GUI today has no
path other than a terminal running `xkey device enroll` alongside it.

## SDK

`pkg/qrgen` and `pkg/qrscan` are ordinary Go packages any Go
program in this module can import directly (payload encode/decode, terminal
QR rendering, screen scanning) — there is no separate SDK facade for them,
and none is needed since they have no network or IPC surface of their own.

`device enroll` makes two outbound connections: to the xkmsd certificate
authority, and then a TLS handshake with the master to confirm that it accepts
the certificate. It reaches the certificate authority through the same
`agent.CAService` / `*agent.XKMSdCA` client
[agent/api.md](../agent/api.md) documents for the master side
(`pkg/agent/xkmsd_ca.go`). It reuses that client rather than defining a
second one.

## Capabilities exercised by other surfaces

Outside `cmd/xkey/cmd`, only `PhoneService` (above) manages paired-device
records, and nothing drives the agent-enrollment CA client on this device's
behalf. The
[phone-hsm](../phone-hsm/) capability list documents the phone-operation
surface (`local.*`/`remote.*` JSON-RPC over the paired Noise session) that
*is* reachable once pairing has completed; this feature is only the
bootstrap that gets a device into that state.

Every request and response on that session carries a top-level `generation`
beside `id`. The requester assigns it from a per-connection counter
starting at 1, and the responder echoes it verbatim, including on errors. A
response is delivered only when both `id` and `generation` match; a missing
(`0`) or stale value is dropped. There is no compatibility path for a peer
that omits it. The one-shot `local.attestDevice` exchange
(`attestation.AttestOverSession`, used by pairing, reattestation and
`device attest-device`) runs outside the router and stamps the fixed generation
`math.MaxUint64`, which a router's counter never reaches, and refuses a
response whose `id` or `generation` differs with a `ResponseMismatchError`
wrapped in `ErrDeviceAttestFailed`. See
[phone-hsm/engineering.md](../phone-hsm/engineering.md#request-generation-matching).
