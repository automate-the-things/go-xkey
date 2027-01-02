# Phone Backend — API

> **Status: NORMATIVE** · Feature: `phone` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`pkg/phone` has no network-facing API of its own — it is a Go library
consumed by the `xkey fido2` daemon, by the phone commands (`xkey device` and
`xkey backup to-device`/`from-device`) and by the GUI. The two surfaces below are
where it becomes reachable from outside a Go process.

## The wire protocol (JSON-RPC over Noise XX)

`PhoneKeyBackend` and the phone's Android responder exchange the same
JSON-RPC-over-Noise protocol documented in phone-hsm's
[api.md](../phone-hsm/api.md) and [engineering.md](../phone-hsm/engineering.md)
— including the bare methods (`generateKey`, `sign`, `loadKey`, `deleteKey`,
`getInfo`, `ping`, `pairing.confirm`) that `PhoneKeyBackend` itself sends
(`go-xkms/pkg/pairingproto/protocol.go`, re-exported to go-xkey through
`go-xkms/sdk/go/pairingproto`), the `local.*` methods behind
`ListFido2Credentials`, `SignFido2Assertion` and `VerifyUser`, and the
`local.*`/`remote.*` bridge methods used once `EnableBidirectional` is active.
No command and no app view calls `GetDeviceInfo`, `SendPairingConfirm`,
`ListFido2Credentials`, `SignFido2Assertion` or `Ping`: they are Go API only.
This document does not restate that catalog.

## GUI: `PhoneService` (Wails-bound)

`pkg/gui/services/phone_service.go`'s `*PhoneService` is registered in
the Wails `Bind` list (`bindings` in `pkg/gui/app.go`), so every exported method
below is callable directly from the Svelte frontend
(`frontend/wailsjs/go/services/PhoneService`) — backing the **Pairing**
view (`frontend/src/views/Pairing.svelte`, `PairingDetail.svelte`,
`frontend/src/lib/components/PairBLEDialog.svelte`).

| Method | Signature | Line |
|---|---|---|
| `IsConnected` | `() bool` | `phone_service.go:551` |
| `ConnectedDeviceName` | `() string` | `phone_service.go:557` |
| `ListDevices` | `() ([]PairedDevice, error)` | `phone_service.go:565` |
| `GetDeviceStatus` | `(name string) (*DeviceStatus, error)`; always returns an error | `phone_service.go:587` |
| `Scan` | `(timeoutSeconds int) ([]DiscoveredDevice, error)` | `phone_service.go:595` |
| `Pair` | `(address string) (*PairedDevice, error)` | `phone_service.go:666` |
| `Unpair` | `(name string) error` | `phone_service.go:1008` |
| `SetDeviceAsBackend` | `(name string, enabled bool) error` | `phone_service.go:1113` |
| `GetBackendDevices` | `() ([]PairedDevice, error)` | `phone_service.go:1140` |
| `Connect` | `(name string) error` | `phone_service.go:1165` |
| `Disconnect` | `(name string) error` | `phone_service.go:1381` |
| `AttestDevice` | `(name string) (*AttestationResult, error)` | `phone_service.go:1396` |
| `SetAttestationPolicy` | `(deviceName string) error` | `phone_service.go:1772` |
| `ClearAttestationPolicy` | `(deviceName string) error` | `phone_service.go:1804` |
| `GetAttestationPolicy` | `(deviceName string) (*pairing.PairedDeviceAttestationPolicy, error)` | `phone_service.go:1824` |
| `RetainedKeyCount` | `() int` | `phone_service.go:1991` |
| `ResolvedApplicationPolicy` | `(userPolicy pairing.ApplicationPolicy) (pairing.ApplicationPolicy, error)` | `phone_service.go:2331` |

No view calls `IsConnected`, `ConnectedDeviceName`, `GetDeviceStatus`,
`SetDeviceAsBackend`, `GetBackendDevices`, `RetainedKeyCount` or
`ResolvedApplicationPolicy`.

`ResolvedApplicationPolicy` reports which attestation allow-list governs
pairing (the SO-verified policy, or `devices.yaml` in a personal deployment);
its callers are Go code and tests.

`SetPolicy`, `SetEnterpriseSealed`, `SetContext`, `SetEventEmitter`,
`SetStatusChangeFunc`, `SetTrustStore`, and `SetBarrierService`
(`phone_service.go:392-453`) are wiring calls the app makes during startup
(`pkg/gui/app.go`) or, for
`SetPolicy`, after an SO login verifies the enterprise policy
(`pkg/gui/enterprise_policy.go:240`), not part of the frontend-facing surface.

### View models (JSON-tagged, returned to the frontend)

```go
// phone_service.go:137-144  PairedDevice: Name, Address, PairedAt, LastSeen,
//                            Connected, IsBackend
// phone_service.go:165-172  DeviceStatus: Name, Address, Connected,
//                            BatteryLevel, RSSI, Firmware
// phone_service.go:175-179  DiscoveredDevice: Name, Address, RSSI
// phone_service.go:182-209  AttestationResult: DeviceName, Verified,
//                            ChainLength, AttestTime, ErrorMessage,
//                            SecurityLevel, BootState, BootHash,
//                            BootKeyHash, DeviceLocked, KeyAlgorithm,
//                            KeySize, KeyPurposes, KeyOrigin, ...,
//                            Certificates ([]AttestCertInfo),
//                            TrustAnchorSubject, TrustAnchorFingerprint
// phone_service.go:212-223  AttestCertInfo: Label, Subject, Issuer, ...
```

### Events

`PhoneEventEmitter` (`phone_service.go:123`) pushes `events.Event` values to
the frontend for scan results, connects and disconnects, attestation results
(also those of a pairing) and attestation policy violations
(`emitPolicyViolationEvent`, `emitAttestationEvent`,
`phone_service.go:1525, 1733`). The event type itself is
`pkg/gui/events`, shared across every GUI service — not phone-specific.

### Not exposed through the GUI

USB AOA and the TCP relay (`pairingproto.USBTransport`, `phone.TCPPairingServer`)
have no `PhoneService` construction site — GUI pairing and connection are
BLE-only. The TCP relay is a CLI command, `xkey device relay`. No xkey command
opens a phone over USB; only Go code can, by passing a transport to
`NewPhoneKeyBackendWithTransport`.

## xkmsd-side: `go-xkms/pkg/backend/phone`

`go-xkms/pkg/backend/phone.Backend` implements `types.KeyProvider` for an
xkmsd server, proxying operations to a phone over the `local.*` methods via
a `Sender` interface any `pairingproto.Transport`-backed sender can satisfy
(`go-xkms/pkg/backend/phone/backend.go`). This is a `go-xkms` root capability
consumed by xkmsd, not something `pkg/phone` calls into directly — see
[`go-xkms/docs/crypto-backends/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/crypto-backends/engineering.md) and
phone-hsm's architecture.md for where it sits in the stack.
