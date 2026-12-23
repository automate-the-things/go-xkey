# BLE Transport — API

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-23

No REST or gRPC surface: BLE is a local radio link between this host and a
paired phone, reachable through the CLI (`cli.md`) and the desktop GUI's
Wails IPC bridge. There is no remote **xkmsd** capability for it, and the
go-xkms SDK's transport contract in [phone-hsm/api.md](../phone-hsm/api.md) covers the
USB AOA transport specifically — the BLE-specific pieces of the GUI's
`services.PhoneService` are documented here instead, since no existing
feature folder covers them.

## GUI IPC — `services.PhoneService` (BLE-specific methods)

Bound to the Wails runtime the same way [luks/api.md](../luks/api.md) describes
for `StorageService`: every method below is callable from the frontend as
`window.go.services.PhoneService.<Method>(...)`.

| Method | Signature | Notes |
|---|---|---|
| `Scan` | `(timeoutSeconds int) ([]DiscoveredDevice, error)` | `timeoutSeconds` must be `1..120` or `ErrPhoneInvalidTimeout`; opens a fresh `phone.BLETransport`, calls `ScanAll`, closes it (`pkg/gui/services/phone_service.go:595-658`) |
| `Pair` | `(address string) (*PairedDevice, error)` | refuses first if a barrier is initialized but not open; generates a local Noise static key, connects the BLE transport to `address`, then hands off to `pairOverTransport` for the handshake, attestation and persist steps (`phone_service.go:666-743`) |

`Scan` also emits one `events.EventPhoneScanResult` event
(`events.PhoneScanResultPayload{Devices: []DiscoveredDevicePayload}`) with
the same results. It fires once, after the scan finishes and just before
the call returns; there are no per-device events.

### `DiscoveredDevice`

```go
type DiscoveredDevice struct {
    Name    string `json:"name"`
    Address string `json:"address"`
    RSSI    int    `json:"rssi"`
}
```

`Name` is `phone.ScanResult.DisplayName()` — the advertised local name, or
`"xKey (<last 5 chars of address>)"` when the phone advertises none.

### Errors

| Condition | Error |
|---|---|
| `timeoutSeconds` outside `1..120` | `ErrPhoneInvalidTimeout` |
| adapter unavailable / not built with `-tags ble` | `ErrPhoneBLEUnavailable` |
| scan started but failed | `ErrPhoneScanFailed` |
| empty `address`, key generation, connect or handshake failed | `ErrPhonePairFailed` |
| a barrier is initialized on this host but not open | `ErrPhoneBarrierRequired` |
| the phone declined the pairing confirmation | `phone.ErrPairingRejected` |
| the phone's advertised device name is invalid | `ErrPhoneInvalidDeviceName` |
| pairing-time attestation could not be verified | `ErrPhonePairAttestationRefused` |
| the name is already used by a different paired device | `ErrPhoneDeviceNameCollision` (in a `DetailError`) |

Every other `PhoneService` method (`Connect`, `Attest`, `Sync*`, `Share*`,
`Unpair`, ...) operates once a session exists and is not BLE-specific; it
belongs to [phone-hsm](../phone-hsm/), which does not yet document the GUI IPC
layer — only the go-xkms SDK transport contract. That gap is out of this
folder's scope.

## Frontend

`frontend/src/lib/components/PairBLEDialog.svelte` drives `Scan` on open
and `Pair` when the user selects a discovered device
(`selectAndPair`/`startScan` in that file) — it is the only frontend
component that calls these two BLE-specific methods directly.
