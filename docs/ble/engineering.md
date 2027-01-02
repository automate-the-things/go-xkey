# BLE Transport — Engineering

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### `pkg/phone` — central (`ble_transport.go`, build tag `ble`)

| Symbol | Kind | Notes |
|---|---|---|
| `phone.BLETransportConfig` | type | `DeviceAddress`, `ScanTimeout`, `ConnectTimeout`, `OperationTimeout`, `MTU`, `Logger` |
| `phone.DefaultBLETransportConfig()` | func | `ScanTimeout=30s`, `ConnectTimeout=10s`, `OperationTimeout=60s`, `MTU=247` (`ble_transport.go`; the constants are in `phone.go`) |
| `phone.NewBLETransport(cfg)` | func | enables the default adapter; returns `ErrBLEUnavailable` if it can't |
| `phone.BLETransport` | type | implements `pairingproto.Transport` and `phone.BLECapableTransport` (`transport.go`) |
| `(*BLETransport).Scan/ScanAll/ScanWithOptions(ctx, ...)` | methods | `Scan` stops on first match, `ScanAll` runs the full timeout |
| `phone.ScanResult` | type | `Address`, `LocalName`, `RSSI`; `DisplayName()` falls back to `"xKey (<last 5 of address>)"` |
| `(*BLETransport).Connect(ctx, address)` / `ConnectWithBondedAddress(ctx, address, bondedAddress)` | methods | see architecture.md "BlueZ integration quirks" |
| `(*BLETransport).Send/Receive/SendAndReceive(ctx, ...)` | methods | fragment, write with a 10s per-fragment timeout, reassemble |
| `(*BLETransport).Disconnect()` / `DisconnectAndRemove()` | methods | the latter also removes the BlueZ device object to clear stale GATT handles, but only when BlueZ reports the device as neither paired nor bonded, and never after `ConnectUnconfirmed`; otherwise it only disconnects the device |
| `(*BLETransport).IsConnected/ConnectedAddress/StatusChannel/SetMTU/MTU/Close` | methods | nothing outside the tests calls `StatusChannel` or `SetMTU` |
| `(*BLETransport).CleanStaleBlueZEntry(address)` | method | removes a stale classic-BT cache entry; it has no result |
| `(*BLETransport).RemoveStaleBlueZEntry(address)` | method | does the same and returns whether it removed the entry |
| `(*BLETransport).ConnectUnconfirmed(ctx, address)` | method | connects to a saved address where no scan found the phone; a failure disconnects the BlueZ entry and never removes it |
| `phone.StaleEntryRemover` | interface | optional for a `BLECapableTransport` (`transport.go`, no build tag): `RemoveStaleBlueZEntry(address) bool`; see "The saved BlueZ entry" below |
| `phone.UnconfirmedConnector` | interface | optional for a `BLECapableTransport` (`transport.go`, no build tag): `ConnectUnconfirmed(ctx, address) error`; see "The saved BlueZ entry" below |
| `(*BLETransport).KeepTrust()` | method | keeps the BlueZ trust granted for this connection; without it `Close` takes the trust back |
| `phone.XKeyServiceUUID` / `ControlPointUUID` / `ResponseUUID` / `StatusUUID` | vars | the GATT UUIDs (architecture.md "Two roles, one GATT service") |

#### The saved BlueZ entry

`PhoneKeyBackend.Connect` scans first (`connectBLE`, `pkg/phone/phone.go`).

- **The scan found the phone at the saved address.** The stale entry is cleaned
  once for each connect, and the phone is scanned again. A transport that
  implements `StaleEntryRemover` and reports that it removed nothing saves the
  second scan.
- **The scan found the phone at another address.** The saved entry is not
  cleaned, and there is no second scan for it. The connect goes to the address
  that the scan found. The saved address goes along only for the log.
- **The scan failed or found no phone.** The saved address is the fallback, and
  only a transport that implements `UnconfirmedConnector` connects to it. With
  any other transport that attempt is skipped, and the connect ends with
  `ErrDeviceNotFound` when no later scan finds the phone. The saved entry is
  kept: a failed attempt only disconnects it.

`BLETransport` implements both interfaces. A transport whose
`CleanStaleBlueZEntry` returns a bool is accepted too; `boolCleanupAdapter`
(`transport.go`) makes it a `StaleEntryRemover`.

### `pkg/phone` — peripheral (`ble_peripheral.go`, build tag `ble`)

| Symbol | Kind | Notes |
|---|---|---|
| `phone.BLEPeripheralConfig` | type | `LocalStaticKey *bootstrap.NoiseStaticKey`, `OwnsStaticKey bool`, `ExpectedRemoteStatic []byte`, `DeviceName string`, `MTU int`, `AdapterID string`, `Logger *slog.Logger`, `RequestHandler PeripheralRequestHandler`, `LiveAttest pairingproto.LiveAttestFunc` (required: nil refuses every connection after the handshake with `ErrLiveAttestationUnavailable`), `LiveAttestTimeout time.Duration` |
| `phone.PeripheralRequestHandler` | interface | `HandleRequest(ctx, request []byte) ([]byte, error)`; the peripheral wipes the request and the returned response after encrypting, so the handler must not keep either |
| `phone.NewBLEPeripheral(cfg)` | func | — |
| `phone.BLEPeripheral` | type | GATT server; advertises `XKeyServiceUUID` |
| `(*BLEPeripheral).Start(ctx)` / `Stop()` | methods | `Start` is exclusive — a second concurrent `Start` fails (`reserveStart`) |
| `(*BLEPeripheral).AcceptConnection(ctx)` | method | performs the Noise handshake, runs the live attestation, then serves requests until the context ends or `Stop` is called |
| `(*BLEPeripheral).IsConnected()` / `LocalStaticPublicKey()` | methods | — |

### `pkg/phone` — stubs (`ble_transport_stub.go`, `ble_peripheral_stub.go`, build tag `!ble`)

Same type and method signatures as above, but without `ScanWithOptions`,
`ErrPeripheralInvalidPin` and the UUID variables. The constructors and the
scan, connect, send, receive, `Start` and `AcceptConnection` methods return
`ErrBLEUnavailable`. `Disconnect`, `DisconnectAndRemove`, `Close` and `Stop`
return nil. The accessors return zero values, except `BLETransport.MTU`, which
returns `DefaultMTU`. The `ErrPeripheral*` sentinels equal `ErrBLEUnavailable`
here. This is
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
| `pairing.NoiseKeyBarrier` | interface | how the local Noise static private key is sealed/unsealed (full detail in [phone-hsm/engineering.md](../phone-hsm/engineering.md)) |

## Errors

BLE-only sentinels, from `pkg/phone/errors.go`, `ble_peripheral.go` and
`ble_notify.go`:

| Sentinel | Meaning |
|---|---|
| `phone.ErrBLEUnavailable` | adapter could not be enabled, or built without the `ble` tag |
| `phone.ErrBLEPeripheralStopped` | peripheral was stopped |
| `phone.ErrAdapterDisabled` | Bluetooth adapter disabled |
| `phone.ErrServiceNotFound` / `ErrCharacteristicNotFound` | xKey GATT service/characteristics not found on the remote device |
| `phone.ErrDBusStaleObject` | BlueZ D-Bus cache conflict; caller should rescan |
| `phone.ErrShutdownIncomplete` | `Stop`/`Close` could not confirm every in-flight handler finished, or `Stop` could not take the advertisement down — see `OwnsStaticKey` above |
| `phone.ErrPeripheralAlreadyRunning` / `ErrPeripheralNotRunning` / `ErrPeripheralStartFailed` | peripheral lifecycle |
| `phone.ErrClientDisconnected` | declared for a client disconnect; nothing returns it today |
| `phone.ErrPeripheralInvalidPin` | `ExpectedRemoteStatic` was supplied but is not exactly `NoiseKeySize` bytes |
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
`device pair`, `device scan`, and `device listen` use. In a release build
`device pair` opens `phone.NewBLETransport` through `openPairingPhoneLink`
(`cmd/xkey/cmd/device_pair.go`), `device scan` calls it directly, and
`device listen` builds `phone.NewBLEPeripheral` through `newBLEPeripheral`
(`device_listen.go`). The USB AOA and TCP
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
| `pkg/phone` | `ble_cache_entry_test.go` | a transport without the optional interfaces is scanned again after the cleanup (`TestPhoneKeyBackend_ConnectBLE_PlainTransport`) and never connects to a saved address no scan confirmed (`TestPhoneKeyBackend_ConnectBLE_PlainTransportKeepsTheSavedEntry`); a skipped attempt leaves an existing link alone (`TestPhoneKeyBackend_ConnectBLE_SkippedConnectKeepsTheLink`); the saved entry is only disconnected when no scan found the phone (`TestPhoneKeyBackend_ConnectBLE_RecoveryFollowsTheScan`) |
| `pkg/phone` | `ble_cleanup_test.go` | both forms of `CleanStaleBlueZEntry` are accepted (`TestNewPhoneKeyBackendWithTransport_CleanupForms`, `TestBoolCleanupAdapter_CleanStaleBlueZEntry`); the form with a bool keeps its optional methods (`TestNewPhoneKeyBackendWithTransport_BoolCleanupKeepsOptionalMethods`) |
| `go-xkms/pkg/pairingproto`, `go-xkms/pkg/trust/bootstrap` | `fragmentation_test.go`; `noise_session_test.go`, `noise_session_android_test.go` | wire-format round-trips; Noise handshake compatibility with the Android app's expected byte sequences |
| `test/integration/ble` | `ble_integration_test.go` (build tags `integration linux ble`) | a virtual-HCI harness (`TestVirtualHCIHarness`) and peripheral round-trip and repeated-request tests against it (`TestBLEPeripheral_VirtualHCIRoundTrip`, `TestBLEPeripheral_VirtualHCIRepeatedRequests`) — no physical hardware, but a real BlueZ stack |

`make test` links the `!ble` stub (fast, no adapter) per architecture.md;
`make integration-test-ble` runs the virtual-HCI suite in a privileged
Docker Compose stack (`test/integration/ble/docker-compose.yml`).

### Running the tests

The phone backend is `pkg/phone`; `pkg/pairing` holds the pairing
records and the Noise key barrier. The wire protocol, fragmentation and
Noise session are in go-xkms (`go-xkms/pkg/pairingproto`,
`go-xkms/pkg/trust/bootstrap`), and their tests run in that repository.

```bash
make test-phone                      # ./pkg/phone/... with TEST_TAGS
make test                            # every package, pkg/pairing included
```

`TEST_TAGS` leaves out `ble`, so these runs link the `!ble` stubs
([architecture.md](architecture.md#where-ble-sits-in-the-build)).

In a go-xkms checkout:

```bash
go test ./pkg/pairingproto/ ./pkg/trust/bootstrap/   # in a go-xkms checkout
go test ./pkg/trust/bootstrap/ -run TestNoiseSession_FullHandshake   # in a go-xkms checkout
```

| Area | Test files |
|------|-----------|
| Noise handshake and transport | `go-xkms/pkg/trust/bootstrap/noise_session_test.go`, `go-xkms/pkg/pairingproto/handshake_test.go` |
| JSON-RPC encoding | `go-xkms/pkg/pairingproto/protocol_test.go` and `protocol_*_test.go` |
| Fragment / reassemble | `go-xkms/pkg/pairingproto/fragmentation_test.go` |
| Backend, config, error paths | `pkg/phone/phone_test.go`, `phone_*_test.go`, `errors_test.go` |
| BLE central and peripheral (via seams and fakes, no hardware) | `pkg/phone/ble_transport_*_test.go`, `ble_peripheral_*_test.go` |
| Builds without the `ble` tag | `pkg/phone/ble_stub_test.go` |

Benchmarks:

```bash
go test -bench=. ./pkg/phone/                                # this repository
go test -bench=. ./pkg/pairingproto/ ./pkg/trust/bootstrap/  # a go-xkms checkout
```

- `BenchmarkNoiseHandshake`, `BenchmarkNoiseEncrypt` (`go-xkms/pkg/trust/bootstrap/noise_session_test.go`)
- `BenchmarkFragment`, `BenchmarkReassemble` (`go-xkms/pkg/pairingproto/fragmentation_test.go`)
- `BenchmarkPhoneKeyHandle_CredentialID`, `BenchmarkHexEncodeCredentialID` (`pkg/phone/phone_test.go:330`, `:342`)

### Phone integration tests

`make integration-test-phone` runs
`./test/integration/phone/...` with `INTEGRATION_TEST_FLAGS` (the
`integration`, `linux` and `tpm_simulator` tags plus `BUILD_TAGS`). No BLE hardware is involved:

| File | What it covers |
|------|----------------|
| `phone_integration_test.go` | `xkey device` CLI surface: help, list, status, unpair, relay, the `phone` alias |
| `tcp_e2e_test.go` | Full protocol over TCP against an in-process phone server (`tcp_phone_server.go`): handshake, ping, getInfo, generateKey, sign, deleteKey, loadKey, errors, concurrency, reconnect, all algorithms |
| `android_e2e_test.go` | Emulator boot and TCP pairing; needs the additional `androidemu` tag |

`mock_phone.go` and `mock_transport.go` simulate the phone and the transport
in-process. `make integration-test-ble` runs the virtual-HCI tests in Docker.

### Manual testing with a phone

Needs the xkey-android app and a desktop built with the `ble` tag
(`BUILD_TAGS`, `Makefile:100`). Without the tag the BLE transport is a stub
(`pkg/phone/ble_transport_stub.go`) and phone operations return
`ErrBLEUnavailable` (`pkg/phone/errors.go:131`).

```bash
xkey device pair                 # pair (prints the verification code)
xkey device status               # print the stored pairing record (does not contact the phone)
sudo --preserve-env=XKEY_BARRIER_PASSWORD xkey fido2 --backend phone       # then register/authenticate on a WebAuthn test site (--phone-device selects a phone)
```

`xkey fido2` opens `/dev/uhid`, so it needs root or access to that device.
A pairing key sealed under a barrier is unsealed only from
`XKEY_BARRIER_PASSWORD` (`unsealDeviceLocalKey`,
`cmd/xkey/cmd/device_session_shared.go`); `--preserve-env` keeps it through
`sudo`. With no barrier initialized at pairing time, plain `sudo` is enough.

The full procedure, with expected results and refusals, is [../testing/phone-handset.md](../testing/phone-handset.md).

Debugging on Linux:

```bash
sudo btmon                       # monitor BLE traffic
bluetoothctl show                # adapter status
bluetoothctl devices             # known devices
```

## Non-goals

- No BLE-level pairing/bonding management — deliberately not used
  (architecture.md "Security model").
- No cross-platform (macOS/Windows) BLE central implementation verified in
  this codebase — every recovery path shells out to `bluetoothctl`.
- No REST/gRPC surface — BLE is a local transport between this host and a
  paired phone; see `api.md`.
