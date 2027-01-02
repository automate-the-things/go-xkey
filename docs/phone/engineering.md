# Phone Backend — Engineering Contract

> **Status: NORMATIVE** · Feature: `phone` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

For the Noise session, JSON-RPC protocol, and `device` CLI verbs, see
[phone-hsm/engineering.md](../phone-hsm/engineering.md). This document covers
only `pkg/phone` and the GUI's `PhoneService`.

## Exported surface — `pkg/phone`

### The FIDO2 key backend

```go
// pkg/phone/phone.go
const BackendTypePhone xkms.BackendType = xkms.BackendTypePhone

type PhoneKeyBackendConfig struct {
	DeviceAddress             string
	LocalStaticKey            *bootstrap.NoiseStaticKey
	OwnsStaticKey              bool
	ExpectedRemoteStatic       []byte
	TrustNewDevices            bool
	ExpectedDeviceFingerprint  []byte
	ScanTimeout, ConnectTimeout, OperationTimeout time.Duration
	MTU                        int
	Logger                     *slog.Logger
	Notifier                   notify.Notifier
	AuditLogger                audit.Logger
	DeviceName                 string
	RequireLiveAttestation     bool
	LiveAttest                 pairingproto.LiveAttestFunc
	VerifyUser                 pairingproto.VerifyUserFunc
}

func DefaultPhoneKeyBackendConfig() *PhoneKeyBackendConfig
func NewPhoneKeyBackend(cfg *PhoneKeyBackendConfig) (*PhoneKeyBackend, error)
func NewPhoneKeyBackendWithTransport(cfg *PhoneKeyBackendConfig, transport pairingproto.Transport) (*PhoneKeyBackend, error)

type PhoneKeyBackend struct{ … } // implements keybackend.FIDO2KeyBackend
```

`PhoneKeyBackend` methods: `Type`, `HandlesUserVerificationFor`,
`HandlesUserPresenceFor`, `Capabilities`, `Connect`, `VerifyUser`,
`EnableBidirectional`, `SendRequest`, `GenerateCredentialKey`, `Sign`,
`LoadKey`, `DeleteKey`, `ExportPrivateKey`/`ImportPrivateKey` (both return
`ErrExportNotSupported`/`ErrImportNotSupported` — private keys never leave
the phone), `Close`, `IsConnected`, `ConnectedAddress`,
`LocalStaticPublicKey`, `RemoteStaticPublicKey`, `GetDeviceInfo`, `Ping`,
`SendPairingConfirm`, `ListFido2Credentials`, `SignFido2Assertion`,
`Notifier` (`pkg/phone/phone.go:460-1715`).

`ConnectedAddress` is empty until the phone has passed the identity check, so
an address that a caller saves is the one of the paired phone. `DeviceName` is
the name of the phone: audit events carry it, and a connect tries the phones
that advertise it before the others
([architecture.md](architecture.md#which-phone-is-the-paired-one)).

### Transports

```go
// pkg/phone/transport.go
type BLECapableTransport interface {
	pairingproto.Transport
	Scan(ctx context.Context) ([]ScanResult, error)
	ConnectWithBondedAddress(ctx context.Context, address, bondedAddress string) error
	Disconnect() error
	ConnectedAddress() string
	CleanStaleBlueZEntry(address string)
	DisconnectAndRemove() error
}
```

| Type | File | Build tag | Role |
|---|---|---|---|
| `BLETransport` | `ble_transport.go` | `ble` | BLE central (this host initiates) |
| `BLEPeripheral` | `ble_peripheral.go` | `ble` | BLE peripheral/GATT server (this host accepts) |
| `pairingproto.USBTransport` | `go-xkms/pkg/pairingproto/usb_transport.go` | `usb` | USB Accessory Mode client |
| `TCPPairingServer` | `tcp_server.go` | (none) | TCP relay responder, default `127.0.0.1:8444` (`DefaultTCPListenAddr`); refused unless `TCPEnabled` is set ([architecture.md](architecture.md#tcp-is-off-by-default)) |

Without the `ble`/`usb` tag, `BLETransport`/`BLEPeripheral`/`USBTransport`
still exist with the identical exported surface (constructors, config
structs, methods) but every method returns `ErrBLEUnavailable` /
`pairingproto.ErrUSBUnavailable` — callers compile against one surface
regardless of build (`ble_transport_stub.go`, `ble_peripheral_stub.go`,
`go-xkms/pkg/pairingproto/usb_transport_stub.go`).

### The conformance probe's transport — `cmd/e2eprobe`

The probe runs over TCP unless `-transport usb` is given. **No build has USB
support yet**, with or without the `usb` tag: a USB run stops with
`FAIL setup: usb transport: built without USB support` and exit status 1,
before the static key is loaded (`cmd/e2eprobe/usb_stub.go`).

| Argument | Default | Valid with | Meaning |
|---|---|---|---|
| `-transport` | `tcp` | — | `tcp` or `usb` |
| `--enable-tcp` | off | `tcp` | The TCP opt-in for this run |
| `[address]` | `localhost:8444` | `tcp` | The phone's `host:port` |
| `-usb-serial` | empty | `usb` | Use only the device with this serial |
| `-usb-enum-timeout` | `10s` | `usb` | Bounds the wait for the phone to come back in accessory mode |
| `-usb-open-timeout` | `60s` | `usb` | Bounds the first identity write: the phone opens the accessory only after its user taps the prompt |

The two timeouts bound separate waits, so either may be the longer. The
USB flags are parsed and checked today; the USB transport that applies them
is not built yet.

These are argument errors, reported as `FAIL setup: arguments: …` with exit
status 1; none is ignored:

- a `-transport` value other than `tcp` and `usb`;
- a `-usb-*` flag without `-transport usb`, even one set to its default;
- `--enable-tcp` or an address with `-transport usb`;
- a USB timeout that is zero or negative.

A value is checked at each occurrence of its flag, so a later valid one does
not hide an earlier invalid one.

A USB run needs no TCP opt-in, so it resolves no xKey home and loads no
configuration: `phone.tcp_transport_enabled` has no effect on it, and a
locked home does not stop it. A TCP run, and a run whose arguments do not
parse, check the home and load its configuration first, so an error there is
reported before an argument error.

A USB run also checks the phone's store status, after the checks every run
makes and on the same session (`cmd/e2eprobe/usb_checks.go`). A TCP run sends
neither request. Each is a required step:

| Step and method | Fields that must be present |
|---|---|
| `PasswordStoreStatus` | `access_mode`, `is_locked`, `barrier_sealed`, `auto_unsealed`, `password_count` |
| `SealStoreStatus` | `available`, `secret_count` (`sealer_id` and `secret_names` may be left out) |

The checks are of the methods, not of the stores: a complete answer passes
whatever state it reports, a locked password store or an unavailable seal
store included. An RPC error, an unknown method, a required field that is
missing or null, a null element in `secret_names`, or a field of the wrong
type fails the step.

### USB device access

No xkey command opens a phone over USB yet. The release files with the desktop
app are built with the `usb` tag, but nothing in them uses the transport. The
repository already ships the udev rule that USB access will need,
`deploy/udev/70-xkey-aoa.rules`.
xkey does not install it, and no package contains it.

The rule matches a phone in Android Open Accessory mode, `18d1:2d00` to
`18d1:2d05`, and adds the `uaccess` tag. systemd then gives the user of the
active local seat access to the device. The rule sets no mode, group or
owner. To install it, from a checkout of this repository:

```bash
sudo cp deploy/udev/70-xkey-aoa.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
```

Then unplug the phone and plug it in again. Keep the file's number below 73:
systemd applies the tag in `73-seat-late.rules`, and a rule that sorts after
that file grants nothing.

The file also holds rules as comments, to edit in the installed copy:

- **The phone's normal ID.** Before accessory mode a phone has its maker's
  IDs, which the rule does not match. Most distributions ship Android device
  rules that cover it. Where they do not, put the phone's IDs from `lsusb`
  in the template line and remove its leading `#`.
- **A host without a seat**, such as a server or a login over SSH only.
  `uaccess` grants nothing there, in this file or in a distribution's rules.
  The variant gives one group access with `GROUP` and
  `MODE="0660"`, in two lines: one for the accessory IDs, and one for the
  phone's normal ID, because xkey must open the phone under that ID to switch
  it to accessory mode. Enable both. Create a system group, put its name in
  both lines and the phone's exact vendor and product IDs from `lsusb` in the
  second, remove each leading `#`, and add the users who need the phone:

  ```bash
  sudo groupadd --system <group>
  sudo usermod -aG <group> <user>   # takes effect at the next login
  ```

Reload the rules after each edit. Do not make the device world-writable, and
do not run xkey as root to get around a refused open.

### Attestation continuity

```go
// pkg/phone/fingerprint.go
const DeviceFingerprintSize = pairingproto.IdentityAckKnownSize - 1 // 32

func DecodeDeviceFingerprint(encoded string) ([]byte, error)

var ErrInvalidDeviceFingerprint = errors.New(...)
type InvalidDeviceFingerprintError struct {
	Value    string // bounded to 32 chars
	ValueLen int
	Err      error
}
```

`""` decodes to `(nil, nil)` — "no fingerprint policy configured" — and is
the only input that does. Every other invalid input returns
`*InvalidDeviceFingerprintError`, never `(nil, nil)`
(`fingerprint.go:168-196`; the error type at `:47-63`).

### Errors — `pkg/phone/errors.go`

Most sentinels are re-exported from `go-xkms/pkg/pairingproto` (and the Noise ones
from `go-xkms/pkg/trust/bootstrap`) so `errors.Is` matches across packages
(`ErrNotConnected`, `ErrConnectionFailed`, `ErrDeviceNotFound`,
`ErrPairingFailed`, `ErrNoiseHandshakeFailed`, `ErrBackendClosed`,
`ErrUnsupportedAlgorithm`, `ErrExportNotSupported`, `ErrImportNotSupported`,
and ~65 more — see `errors.go:54-125` for the full list). The USB transport's
`pairingproto.ErrUSBUnavailable` (built without `-tags usb`) lives with the
transport. Phone-only sentinels:

| Error | Meaning |
|---|---|
| `ErrBLEUnavailable` | Bluetooth unavailable, or built without `-tags ble` |
| `ErrBLEPeripheralStopped` | Peripheral stopped; no further connections accepted |
| `ErrAdapterDisabled` | Bluetooth adapter disabled |
| `ErrServiceNotFound` / `ErrCharacteristicNotFound` | The xKey BLE GATT service/characteristic was not found — see [../ble/](../ble/architecture.md) |
| `ErrUntrustedDevice` | A phone failed the identity check. A BLE connect returns it when phones were found and none is the paired one; the error also matches the failure of each phone, such as `ErrStaticKeyMismatch`. When no phone was found it is `ErrDeviceNotFound` |
| `ErrDBusStaleObject` | BlueZ D-Bus stale object; caller should re-scan |
| `ErrShutdownIncomplete` | `Close`/`Stop` could not confirm every reader finished; the component IS shut down, but a caller that supplied a *borrowed* static key must not destroy it on this error — see the doc comment at `errors.go:151-169` |
| `ErrLiveAttestationUnavailable` | `RequireLiveAttestation` set with no `LiveAttest` verifier configured — a refusal, not a skip (`errors.go:35-44`) |

Typed wrappers `MessageError`, `SentinelCauseError`, `WrappedError`
(`errors.go:174-216`) replace inline `fmt.Errorf` construction throughout
the package.

## Invariants

- **Static-key custody is explicit, never implicit.** `OwnsStaticKey`
  decides who destroys `LocalStaticKey`. A caller that transfers ownership
  must not keep using the pointer afterward — `newPhoneKeyBackend` and
  `NewTCPPairingServer` both consume it out of the config on success rather
  than leaving a second owner for the same protected pages
  (`phone.go:339-345`, `:386`, `tcp_server.go:280`).
- **`Close`/`Stop` is idempotent and latched**, not "first caller wins."
  `sync.Once` ensures every caller — concurrent or repeated — observes the
  same outcome, including `ErrShutdownIncomplete`
  (`phone.go:259-261`, `:1275`, `tcp_server.go:342-352`).
- **A borrowed key is retained, never destroyed, on `ErrShutdownIncomplete`.**
  The error means "a reader might still be using those pages," and it is
  reported precisely so the key's actual owner — not this package — decides
  whether to free them (`phone.go:1260-1376`, `errors.go:151-169`).
- **`directMu` serializes the whole encrypt→send→receive→decrypt sequence**
  on the direct (non-router) send path, because a Noise `CipherState`
  advances a monotonic nonce per message and is not concurrency-safe
  (`phone.go:224-236`, `:921-922`).
- **`RequireLiveAttestation` fails closed on a missing verifier.** Treating
  a nil `LiveAttest` as "no policy configured" would make the control
  vanish on exactly the caller mistake it exists to catch
  (`phone.go:155-166`, `:734-737`).

## Configuration

### `xkey fido2 --backend phone`

| Source | Key | Meaning |
|---|---|---|
| flag | `--phone-device` | Device name or address; falls back to the config's default device, then the first paired device (`fido2_device.go:40-73`); bound to `fido2.phone_device` (`fido2.go`), which only the flag sets: a config file's `fido2.phone_device` has no effect |
| `devices.yaml` | shared with the CLI's `device` group | Paired-device records: name, address, static keys, stored fingerprint, attestation policy |

### Bidirectional xkmsd bridge

`loadXKMSdBridgeConfig` (`cmd/xkey/cmd/dial_xkmsd.go`) builds the bridge's
settings from the configuration the command has loaded: the `xkmsd` section of
the config file, with the `XKEY_XKMSD_*` environment variables over it. No flag
sets any of them. `applyDefaults` fills in the defaults below for settings that
neither names. A config file that cannot be read or decoded stops the command.

`xkey fido2 --backend phone`, `xkey device listen` and `xkey device relay`
serve the bridge only when `xkmsd.enabled` is true. `xkey device share` dials
xkmsd whether or not it is, with the same connection settings, timeouts and
sharing lists. `xkmsd.address` also names the server for the `--xkmsd-url`
chain (`xkmsd_client.go`), which has no default for it; the bridge accepts a
socket path with or without `unix://`, and no other address.

```yaml
xkmsd:
  enabled: true
  address: /run/xkms/xkms.sock
  request_timeout: 45s
  sharing:
    allowed_backends: [software, tpm2]
```

The variable of a key is its name in upper case with `_` for `.`:
`XKEY_XKMSD_ENABLED=true`,
`XKEY_XKMSD_SHARING_ALLOWED_BACKENDS=software,tpm2`.

| Key | Default | Meaning |
|---|---|---|
| `xkmsd.enabled` | `false` | Turns the bridge on |
| `xkmsd.protocol` | `unix` | `unix` only |
| `xkmsd.address` | `xkms-data/xkms.sock` | Path of xkmsd's Unix socket |
| `xkmsd.connect_timeout` | `10s` | Bound on connecting to xkmsd |
| `xkmsd.request_timeout` | `30s` | Bound on each `remote.*` request, and on reading a key for `device share` |
| `xkmsd.tls_ca_file` | system trust store | CA that verifies xkmsd's socket certificate |
| `xkmsd.tls_cert_file` / `xkmsd.tls_key_file` | — | Client certificate and key that admit xkey on xkmsd's TLS socket |
| `xkmsd.sharing.allowed_backends` / `xkmsd.sharing.denied_backends` | — | Restricts which xkmsd backends the phone's `remote.*` requests can reach and `device share` can send from. A denied backend is refused even when it is also allowed |
| `xkmsd.tpm.enrollment` | `false` | Offer this host's TPM to the phone acting as enterprise CA; separate from `phone.tpm_enrollment`. The `xkmsd.tpm.*` keys apply to `xkey fido2`; `device listen` and `device relay` have `--tpm-enrollment` |
| `xkmsd.tpm.device` / `xkmsd.tpm.pcr_bank` | `/dev/tpmrm0` / stack default | TPM device and PCR bank used for enrollment |

## Exported surface — GUI `PhoneService`

`pkg/gui/services/phone_service.go`. Grouped by concern (all are
Wails-bound; see [api.md](api.md)):

| Group | Methods |
|---|---|
| Setup | `SetPolicy`, `SetEnterpriseSealed`, `SetContext`, `SetEventEmitter`, `SetStatusChangeFunc`, `SetTrustStore`, `SetBarrierService` |
| Discovery / inventory | `ListDevices`, `GetDeviceStatus`, `Scan` |
| Pairing | `Pair`, `Unpair`, `SetDeviceAsBackend`, `GetBackendDevices` |
| Connection | `Connect`, `Disconnect`, `IsConnected`, `ConnectedDeviceName`, `RetainedKeyCount` |
| Attestation | `AttestDevice`, `SetAttestationPolicy`, `ClearAttestationPolicy`, `GetAttestationPolicy`, `ResolvedApplicationPolicy` |

(line numbers: `phone_service.go:392-2331`, exact per-method lines listed in
[api.md](api.md)).

### The local Noise private key is barrier-sealed, not written in plaintext by default policy

`resolveNoiseKeyBarrier`/`sealOrWarnLocalNoiseKey`
(`phone_service.go:506-549`) mirror the CLI's `device_barrier_shared.go`
behavior documented in phone-hsm's engineering.md: if a barrier is
initialized on this host but not currently open, `Pair`/`Connect` refuse
with `ErrPhoneBarrierRequired` rather than falling back to plaintext. A host
with **no barrier at all** is not refused — the key is written unsealed with
a logged warning, as on the CLI path.

### `GetDeviceStatus` — current behavior, verified in code

`GetDeviceStatus(name)` returns `ErrPhoneDeviceNotFound` for an empty name
and `ErrPhoneNotConnected` for every non-empty name today — it does not
look up per-device live status yet (`phone_service.go:587-592`). Documented
here rather than assumed, per this folder's citation requirement.

## Tests

Representative files (not exhaustive): `phone_happy_path_test.go`,
`phone_error_paths_test.go`, `phone_directpath_test.go`,
`phone_boundeddrain_test.go`/`phone_boundeddrain_noble_test.go`,
`phone_connect_ble_test.go`, `phone_proveliveness_test.go`,
`phone_keyownership_test.go`, `retention_test.go`, `fingerprint_test.go`,
`ble_transport_seams_test.go`, `ble_peripheral_shutdown_test.go`,
`ble_peripheral_acceptconnection_test.go`,
`ble_peripheral_advertising_test.go`, `ble_peripheral_handlewrite_test.go`,
`ble_peripheral_live_attest_test.go`, `live_attestation_test.go`,
`phone_verify_user_test.go`, `tcp_server_test.go`, `tcp_server_optin_test.go`,
`tcp_server_live_attest_test.go`, `tcp_e2e_test.go`, `errors_test.go` (all under
`pkg/phone/`); the USB transport's `usb_transport_test.go`,
`usb_framing_test.go` and `usb_transport_stub_test.go` are in
`go-xkms/pkg/pairingproto`; plus `phone_service_test.go`,
`phone_service_coverage_test.go`, `phone_service_drain_test.go`,
`phone_service_teardown_test.go`, `phone_pair_attestation_test.go`,
`phone_pair_naming_test.go`,
`phone_liveness_test.go`, `phone_record_roundtrip_test.go`,
`phone_barrier_test_helper_test.go`,
`phone_storage_trust_coverage_test.go` (under `pkg/gui/services/`); and
`rule_test.go` (under `deploy/udev/`), which checks the shipped udev rule.
