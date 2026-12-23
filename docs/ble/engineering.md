# BLE Transport — Engineering

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-23

## Exported surface

### `pkg/phone` — central (`ble_transport.go`, build tag `ble`)

| Symbol | Kind | Notes |
|---|---|---|
| `phone.BLETransportConfig` | type | `DeviceAddress`, `ScanTimeout`, `ConnectTimeout`, `OperationTimeout`, `MTU`, `Logger` |
| `phone.DefaultBLETransportConfig()` | func | `ScanTimeout=30s`, `ConnectTimeout=10s`, `OperationTimeout=60s`, `MTU=247` (`ble_transport.go:201`; the constants are in `phone.go:83-92`) |
| `phone.NewBLETransport(cfg)` | func | enables the default adapter; returns `ErrBLEUnavailable` if it can't |
| `phone.BLETransport` | type | implements `pairingproto.Transport` and the package-local `BLECapableTransport` |
| `(*BLETransport).Scan/ScanAll/ScanWithOptions(ctx, ...)` | methods | `Scan` stops on first match, `ScanAll` runs the full timeout |
| `phone.ScanResult` | type | `Address`, `LocalName`, `RSSI`; `DisplayName()` falls back to `"xKey (<last 5 of address>)"` |
| `(*BLETransport).Connect(ctx, address)` / `ConnectWithBondedAddress(ctx, address, bondedAddress)` | methods | see architecture.md "BlueZ integration quirks" |
| `(*BLETransport).Send/Receive/SendAndReceive(ctx, ...)` | methods | fragment, write with a 10s per-fragment timeout, reassemble |
| `(*BLETransport).Disconnect()` / `DisconnectAndRemove()` | methods | the latter also removes the BlueZ device object to clear stale GATT handles |
| `(*BLETransport).IsConnected/ConnectedAddress/StatusChannel/SetMTU/MTU/Close` | methods | — |
| `(*BLETransport).CleanStaleBlueZEntry(address)` | method | removes a stale classic-BT cache entry before a scan |

### `pkg/phone` — peripheral (`ble_peripheral.go`, build tag `ble`)

| Symbol | Kind | Notes |
|---|---|---|
| `phone.BLEPeripheralConfig` | type | `LocalStaticKey *bootstrap.NoiseStaticKey`, `OwnsStaticKey bool`, `ExpectedRemoteStatic []byte`, `DeviceName string`, `MTU int`, `AdapterID string`, `Logger *slog.Logger`, `RequestHandler PeripheralRequestHandler`, `LiveAttest pairingproto.LiveAttestFunc` (required: nil refuses every connection after the handshake with `ErrLiveAttestationUnavailable`), `LiveAttestTimeout time.Duration` |
| `phone.PeripheralRequestHandler` | interface | `HandleRequest(ctx, request []byte) ([]byte, error)`; the peripheral wipes the request and the returned response after encrypting, so the handler must not keep either |
| `phone.NewBLEPeripheral(cfg)` | func | — |
| `phone.BLEPeripheral` | type | GATT server; advertises `XKeyServiceUUID` |
| `(*BLEPeripheral).Start(ctx)` / `Stop()` | methods | `Start` is exclusive — a second concurrent `Start` fails (`reserveStart`) |
| `(*BLEPeripheral).AcceptConnection(ctx)` | method | performs the Noise handshake, then serves requests until disconnect |
| `(*BLEPeripheral).IsConnected()` / `LocalStaticPublicKey()` | methods | — |

### `pkg/phone` — stubs (`ble_transport_stub.go`, `ble_peripheral_stub.go`, build tag `!ble`)

Same type and method signatures as above; every method returns
`ErrBLEUnavailable` (transport) or the equivalent peripheral error. This is
what `make test` links against (architecture.md "Where BLE sits in the
build").

### `go-xkms/pkg/pairingproto`, `go-xkms/pkg/trust/bootstrap`, `pkg/pairing` — shared, no build tag

| Symbol | Kind | Notes |
|---|---|---|
| `pairingproto.Transport` | interface | `Send(ctx, []byte) error`, `Receive(ctx) ([]byte, error)`, `SendAndReceive(ctx, []byte) ([]byte, error)`, `IsConnected() bool`, `Close() error` — satisfied by `*BLETransport` and the USB/TCP transports alike |
| `pairingproto.Fragmenter` / `NewFragmenter(mtu)` | type/func | `Fragment(message) ([][]byte, error)` |
| `pairingproto.Reassembler` / `NewReassembler()` | type/func | `AddFragment`, `Assemble`, `Reset`, `IsComplete`, `Progress` |
| `pairingproto.DecodeFragment(data)` | func | wire → `*Fragment` |
| `pairingproto.FragmentHeaderSize` / `MinMTU` | const | `7`, `23` |
| `bootstrap.NoiseXXProtocolName` | const | `"Noise_XX_25519_ChaChaPoly_SHA256"` |
| `bootstrap.NoiseSession` | type | the Noise XX session; static keys are `bootstrap.NoiseStaticKey` |
| `pairing.NoiseKeyBarrier` | interface | how the local Noise static private key is sealed/unsealed (#42; full detail in [phone-hsm/engineering.md](../phone-hsm/engineering.md)) |

## Errors

BLE-only sentinels, from `pkg/phone/errors.go`:

| Sentinel | Meaning |
|---|---|
| `phone.ErrBLEUnavailable` | adapter could not be enabled, or built without the `ble` tag |
| `phone.ErrBLEPeripheralStopped` | peripheral was stopped |
| `phone.ErrAdapterDisabled` | Bluetooth adapter disabled |
| `phone.ErrServiceNotFound` / `ErrCharacteristicNotFound` | xKey GATT service/characteristics not found on the remote device |
| `phone.ErrDBusStaleObject` | BlueZ D-Bus cache conflict; caller should rescan |
| `phone.ErrShutdownIncomplete` | `Stop`/`Close` could not confirm every in-flight handler finished — see `OwnsStaticKey` above |
| `phone.ErrPeripheralAlreadyRunning` / `ErrPeripheralNotRunning` / `ErrPeripheralStartFailed` | peripheral lifecycle |
| `phone.ErrClientDisconnected` | the connected phone disconnected mid-session |
| `phone.ErrLiveAttestationUnavailable` | a peripheral or TCP session has no `LiveAttest` verifier, so it refuses the connection |
| `phone.ErrNotifyUnavailable` | GATT service not registered, or the Response characteristic handle never bound (`ble_notify.go`) |
| `pairingproto.ErrUSBUnavailable` | **not a BLE error** — "pairing: usb transport not built (build with `-tags usb`)"; the AOA transport's sentinel, listed here only to disambiguate it from BLE (architecture.md "Naming collision to avoid") |

Every generic pairing-session error (`ErrNotConnected`, `ErrConnectionFailed`,
`ErrDeviceNotFound`, `ErrTimeout`, `ErrBackendClosed`, `ErrNoiseHandshakeFailed`,
and the rest of `pairingproto.Err*`) is re-exported by value from
`go-xkms/pkg/pairingproto` and `go-xkms/pkg/trust/bootstrap` so `errors.Is` matches
identically regardless of transport (`pkg/phone/errors.go:55-124`); the full list belongs to
[phone-hsm/engineering.md](../phone-hsm/engineering.md), not duplicated here.

## Configuration

No dedicated config schema for BLE itself. There is no `--transport`
selector for the phone pairing protocol (unlike `xkey usb device start`'s
`--transport uhid|gadget`, a different feature): BLE is simply what
`device pair`, `device scan`, and `device listen` construct directly
(`newBLEPairingTransport`, `cmd/xkey/cmd/device_pair.go:136`;
`phone.NewBLEPeripheral` in `device_listen.go:249`). The USB AOA and TCP
relay alternatives are separate commands and flags documented in
[phone-hsm](../phone-hsm/).

## Tests

| Layer | File | What it proves |
|---|---|---|
| `pkg/phone` | `ble_stub_test.go` | `!ble` stub fails closed with `ErrBLEUnavailable` for both transport and peripheral; `ScanResult.DisplayName` fallback |
| `pkg/phone` | `ble_peripheral_test.go` | request/response notify path, large-response fragmentation, send-failure propagation, MTU selection, fragment reassembly, malformed-fragment handling, `IsConnected`, `LocalStaticPublicKey` |
| `pkg/phone` | `ble_peripheral_advertising_test.go`, `ble_peripheral_shutdown_test.go` | advertising lifecycle; shutdown / `OwnsStaticKey` release semantics |
| `pkg/phone` | `ble_transport_central_test.go`, `ble_transport_seams_test.go` | central connect, trust/remove/disconnect `bluetoothctl` calls and notification epochs, against fakes |
| `pkg/phone` | `phone_connect_ble_test.go` | central `Connect` retry logic: handshake retry, stale D-Bus recovery, scan-failure fallback to a saved address |
| `go-xkms/pkg/pairingproto`, `go-xkms/pkg/trust/bootstrap` | `fragmentation_test.go`; `noise_session_test.go`, `noise_session_android_test.go` | wire-format round-trips; Noise handshake compatibility with the Android app's expected byte sequences |
| `test/integration/ble` | `ble_integration_test.go` (build tags `integration linux ble`) | a virtual-HCI harness (`TestVirtualHCIHarness`) and peripheral round-trip and repeated-request tests against it (`TestBLEPeripheral_VirtualHCIRoundTrip`, `TestBLEPeripheral_VirtualHCIRepeatedRequests`) — no physical hardware, but a real BlueZ stack |

`make test` links the `!ble` stub (fast, no adapter) per architecture.md;
`make integration-test-ble` runs the virtual-HCI suite in a privileged
Docker Compose stack (`test/integration/ble/docker-compose.yml`).

## Non-goals

- No BLE-level pairing/bonding management — deliberately not used
  (architecture.md "Security model").
- No cross-platform (macOS/Windows) BLE central implementation verified in
  this codebase — every recovery path shells out to `bluetoothctl`.
- No REST/gRPC surface — BLE is a local transport between this host and a
  paired phone; see `api.md`.
