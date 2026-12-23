# BLE Phone Backend Testing

> **Status: REFERENCE** · Last verified: 2026-12-23
> How the phone/BLE code is tested in this repository; the [ble](engineering.md) feature folder's test section is normative.

## Unit Tests

The phone backend is `pkg/phone`; `pkg/pairing` holds the pairing
records and the Noise key barrier. The wire protocol, fragmentation and
Noise session are in go-xkms (`go-xkms/pkg/pairingproto`,
`go-xkms/pkg/trust/bootstrap`), and their tests run in that repository.

```bash
make test-phone                      # ./pkg/phone/... with TEST_TAGS (Makefile:550)
make test                            # every package, pkg/pairing included
```

`TEST_TAGS` leaves out `ble`, so these runs link the `!ble` stubs
([architecture.md](architecture.md#where-ble-sits-in-the-build)).

In a go-xkms checkout:

```bash
go test ./pkg/pairingproto/ ./pkg/trust/bootstrap/
go test ./pkg/trust/bootstrap/ -run TestNoiseSession_FullHandshake
```

| Area | Test files |
|------|-----------|
| Noise handshake and transport | `go-xkms/pkg/trust/bootstrap/noise_session_test.go`, `go-xkms/pkg/pairingproto/handshake_test.go` |
| JSON-RPC encoding | `go-xkms/pkg/pairingproto/protocol_test.go` and `protocol_*_test.go` |
| Fragment / reassemble | `go-xkms/pkg/pairingproto/fragmentation_test.go` |
| Backend, config, error paths | `pkg/phone/phone_test.go`, `phone_*_test.go`, `errors_test.go` |
| BLE central and peripheral (via seams and fakes, no hardware) | `pkg/phone/ble_transport_*_test.go`, `ble_peripheral_*_test.go` |
| Builds without the `ble` tag | `pkg/phone/ble_stub_test.go` |

### Benchmarks

```bash
go test -bench=. ./pkg/phone/                                # this repository
go test -bench=. ./pkg/pairingproto/ ./pkg/trust/bootstrap/  # a go-xkms checkout
```

- `BenchmarkNoiseHandshake`, `BenchmarkNoiseEncrypt` (`go-xkms/pkg/trust/bootstrap/noise_session_test.go`)
- `BenchmarkFragment`, `BenchmarkReassemble` (`go-xkms/pkg/pairingproto/fragmentation_test.go`)
- `BenchmarkPhoneKeyHandle_CredentialID`, `BenchmarkHexEncodeCredentialID` (`pkg/phone/phone_test.go:330`, `:342`)

## Phone Integration Tests

`make integration-test-phone` (`Makefile:638`) runs
`./test/integration/phone/...` with `INTEGRATION_TEST_FLAGS` (the
`integration` tag plus `BUILD_TAGS`). No BLE hardware is involved:

| File | What it covers |
|------|----------------|
| `phone_integration_test.go` | `xkey device` CLI surface: help, list, status, unpair, relay, the `phone` alias |
| `tcp_e2e_test.go` | Full protocol over TCP against an in-process phone server (`tcp_phone_server.go`): handshake, ping, getInfo, generateKey, sign, deleteKey, loadKey, errors, concurrency, reconnect, all algorithms |
| `android_e2e_test.go` | Emulator boot and TCP pairing; needs the additional `androidemu` tag |

`mock_phone.go` and `mock_transport.go` simulate the phone and the transport
in-process.

## BLE Integration Tests

`make integration-test-ble` (`Makefile:758`) runs
`test/integration/ble/ble_integration_test.go` in a privileged Docker
Compose stack (`test/integration/ble/docker-compose.yml`) against virtual HCI controllers — a real BlueZ stack, no physical hardware:

- `TestVirtualHCIHarness`
- `TestBLEPeripheral_VirtualHCIRoundTrip`
- `TestBLEPeripheral_VirtualHCIRepeatedRequests`

## Manual Testing with a Phone

Needs the xkey-android app and a desktop built with the `ble` tag.

```bash
xkey device pair                 # pair (prints the verification code)
xkey device status               # show paired devices
xkey fido2 --backend phone       # then register/authenticate on a WebAuthn test site
```

## Debugging (Linux)

```bash
sudo btmon                       # monitor BLE traffic
bluetoothctl show                # adapter status
bluetoothctl devices             # known devices
```
