# BLE Transport — API

> **Status: NORMATIVE** · Feature: `ble` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST or gRPC surface: BLE is a local radio link between this host and a
paired phone, reachable through the CLI ([cli.md](cli.md)) and the desktop GUI's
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
| empty `address`, or key generation, connect, handshake, the pairing confirmation exchange or saving the record failed | `ErrPhonePairFailed` |
| a barrier is initialized on this host but not open | `ErrPhoneBarrierRequired` |
| the phone declined the pairing confirmation | `phone.ErrPairingRejected` |
| the device name in the phone's pairing confirmation is invalid | `ErrPhoneInvalidDeviceName` |
| pairing-time attestation could not be verified | `ErrPhonePairAttestationRefused` |
| the name is already used by a different paired device | `ErrPhoneDeviceNameCollision` (in a `DetailError`) |

The other `PhoneService` methods (`Connect`, `Disconnect`, `AttestDevice`,
`Unpair`, ...) work once a session exists and are not BLE-specific; they are
documented in [phone/api.md](../phone/api.md).

## Frontend

`frontend/src/lib/components/PairBLEDialog.svelte` drives `Scan` on open
and `Pair` when the user selects a discovered device
(`selectAndPair`/`startScan` in that file) — it is the only frontend
component that calls these two BLE-specific methods directly.

## Phone wire protocol

The frames the desktop and the phone exchange over the GATT link: fragment
framing and the core JSON-RPC key methods, from `go-xkms/pkg/pairingproto`.
The phone-side app must match them
([architecture.md](architecture.md#the-android-app-is-out-of-scope-for-this-repository)).
### Message Framing

#### Fragment Header (7 bytes)

`FragmentHeaderSize` and the flag constants (`FlagFirstFragment`, `FlagLastFragment`, `FlagSingleFragment`) are in `go-xkms/pkg/pairingproto/fragmentation.go`.

```
┌─────────┬──────────┬─────────┬──────────┐
│  Flags  │ Sequence │  Total  │  Length  │
│ 1 byte  │ 2 bytes  │ 2 bytes │ 2 bytes  │
└─────────┴──────────┴─────────┴──────────┘
```

**Flags:**
- `0x01` - First fragment
- `0x02` - Last fragment
- `0x03` - Single fragment (first + last)
- `0x00` - Middle fragment

**Sequence:** Fragment index (0-based)

**Total:** Total number of fragments

**Length:** Payload length in this fragment

#### MTU Handling

MTU: 247 bytes (`DefaultMTU`, `pkg/phone/phone.go:83`), used by both roles whatever the link negotiated
Minimum MTU: 23 bytes (`MinMTU`, `go-xkms/pkg/pairingproto/constants.go`)
Max payload per fragment: MTU - 7 (header)

Large messages are split across multiple fragments and reassembled in order.

### JSON-RPC 2.0 Protocol

All messages use JSON-RPC 2.0 format over the Noise-encrypted channel
(`Request`, `Response` and `RPCError` in `go-xkms/pkg/pairingproto`).
Both envelopes add a `generation` field: the sender assigns it from a
per-connection counter that starts at 1, and a response must echo the
request's `generation` verbatim, errors included. The receiver drops a
response whose `generation` is missing or does not match the pending
request. The examples below omit it for brevity; a real message carries
it.

#### Request Format

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "generation": 1,
  "method": "methodName",
  "params": { ... }
}
```

#### Response Format (Success)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "generation": 1,
  "result": { ... }
}
```

#### Response Format (Error)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "generation": 1,
  "error": {
    "code": -32000,
    "message": "error description",
    "data": "optional details"
  }
}
```

### Methods

The core methods are the `Method*` constants in
`go-xkms/pkg/pairingproto` (`MethodPing`, `MethodGetInfo`,
`MethodGenerateKey`, `MethodSign`, `MethodDeleteKey`, `MethodLoadKey`,
`MethodPairingConfirm`), with their `*Params` and `*Result` types in the
same package. Byte fields
(`credentialId`, `publicKey`, `dataHash`, `signature`) are `[]byte` and
therefore standard base64 in JSON. Further method families (attestation,
sync, PIV, OATH, backup, sharing, device enrollment, IDevID, `local.*` and
`remote.*`) live in the sibling `protocol_*.go` files, and user verification
in `verify_user.go`.

#### ping

Health check / keepalive.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "ping"
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": { "pong": true }
}
```

#### getInfo

Get device capabilities and status.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "getInfo"
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "version": "1.0.0",
    "deviceName": "Pixel 8 Pro",
    "supportedAlgorithms": [-7, -35, -36],
    "maxCredentials": 100,
    "currentCredentials": 5
  }
}
```

#### generateKey

Generate a new signing key pair.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "generateKey",
  "params": {
    "credentialId": "base64-encoded-credential-id",
    "algorithm": -7,
    "userVerificationRequired": true
  }
}
```

**Parameters:**
- `credentialId`: Base64-encoded credential identifier
- `algorithm`: COSE algorithm identifier (`COSEAlgES256`, `COSEAlgES384`, `COSEAlgES512`)
  - `-7` (ES256): ECDSA with P-256 and SHA-256
  - `-35` (ES384): ECDSA with P-384 and SHA-384
  - `-36` (ES512): ECDSA with P-521 and SHA-512
- `userVerificationRequired`: Whether the phone must verify the user

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "publicKey": "base64-encoded-cose-key"
  }
}
```

#### sign

Sign data with a stored key.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "sign",
  "params": {
    "credentialId": "base64-encoded-credential-id",
    "dataHash": "base64-encoded-hash",
    "userVerificationRequired": true
  }
}
```

**Parameters:**
- `credentialId`: Base64-encoded credential identifier
- `dataHash`: Base64-encoded hash to sign
- `userVerificationRequired`: Whether the phone must verify the user

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "signature": "base64-encoded-signature"
  }
}
```

#### deleteKey

Delete a stored key.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "deleteKey",
  "params": {
    "credentialId": "base64-encoded-credential-id"
  }
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "result": { "deleted": true }
}
```

#### loadKey

Load/verify a key exists.

**Request:**
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "method": "loadKey",
  "params": {
    "credentialId": "base64-encoded-credential-id",
    "algorithm": -7
  }
}
```

**Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "result": {
    "exists": true,
    "publicKey": "base64-encoded-cose-key"
  }
}
```

`publicKey` is omitted when `exists` is false.

#### pairing.confirm

Confirms a pairing. Params carry `deviceName` and `publicKeyHex`; the result
carries `confirmed` and `deviceName` (`PairingConfirmParams`,
`PairingConfirmResult`). A result with `confirmed: false` fails pairing
with `ErrPairingRejected`.

### Error Codes

#### Standard JSON-RPC Errors

| Code | Message | Description |
|------|---------|-------------|
| -32700 | Parse error | Invalid JSON |
| -32600 | Invalid request | Invalid JSON-RPC request |
| -32601 | Method not found | Unknown method |
| -32602 | Invalid params | Invalid method parameters |
| -32603 | Internal error | Internal server error |

Declared as `ErrorCodeParseError` through `ErrorCodeInternalError` in
`go-xkms/pkg/pairingproto`.

#### Application Errors

The key-operation codes:

| Code | Constant |
|------|----------|
| -32000 | `ErrorCodeKeyNotFound` |
| -32001 | `ErrorCodeUserCancelled` |
| -32002 | `ErrorCodeBiometricFailed` |
| -32003 | `ErrorCodeKeyExists` |
| -32004 | `ErrorCodeUnsupportedAlg` |
| -32005 | `ErrorCodeInvalidCredID` |
| -32006 | `ErrorCodeStorageFull` |
| -32007 | `ErrorCodeOperationTimeout` |

Codes -32008 through -32040 cover backend denial, attestation, ECDH/HMAC,
pairing, sharing, backup, OATH, PIV, sync, feature and platform
availability, attestation-protocol downgrade, sync approval and the
transport message limit (`ErrorCodeBackendDenied` through
`ErrorCodeMessageTooLarge`). Codes -32041 through -32043 are the user
verification refusals (`ErrorCodeVerifyUserNotEnrolled` through
`ErrorCodeNotPaired`), -32044 through -32054 the password vault refusals
(`ErrorCodeVaultNotInitialized` through `ErrorCodeVaultLocked`), and -32055
through -32065 the refusals of the phone's key store, session and PIN gate
(`ErrorCodeKeyGenerationFailed` through `ErrorCodePINLocked`).

### COSE Key Format

Public keys are returned in COSE_Key format (CBOR encoded):

#### EC2 Key (P-256, P-384, P-521)

```
{
  1: 2,      // kty: EC2
  3: -7,     // alg: ES256 (or -35, -36)
  -1: 1,     // crv: P-256 (or 2, 3)
  -2: h'...', // x: X coordinate (32/48/66 bytes)
  -3: h'...'  // y: Y coordinate (32/48/66 bytes)
}
```

### Timeouts

| Operation | Timeout |
|-----------|---------|
| BLE scan | 30 seconds (`ScanTimeout`, `pkg/phone/phone.go:86`) |
| Pairing, from connect through attestation | 60 seconds in total (`device pair` and the GUI's `Pair`) |
| `ConnectTimeout` config default | 10 seconds (`phone.go:89`); it does not set the pairing limit |
| Operation (sign, generate) | 60 seconds (`OperationTimeout`, `phone.go:92`) |

The operation timeout includes the wait for the user's biometric on the phone.
