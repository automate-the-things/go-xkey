# Device Pairing and Enrollment — Engineering

> **Status: NORMATIVE** · Feature: `device` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

For the phone-pairing verbs (`pair`, `scan`, `listen`, `relay`, `attest*`,
`device-info`, `enroll-phone`, `sync*`, `share*`, `import`) see [phone-hsm/engineering.md](../phone-hsm/engineering.md);
this page covers only the client-side agent-enrollment flow, the
devices.yaml config surface, and the `pkg/qrgen`/`pkg/qrscan`
library surface. `pkg/qrgen` has no CLI caller — see
[architecture.md](architecture.md#device-relay-serves-a-paired-device-only);
`xkey oath scan` uses `pkg/qrscan`.

## Exported surface — `cmd/xkey/cmd` (device group)

Types (`cmd/xkey/cmd/device.go`):

- `PairedDevice = pairing.PairedDevice` — alias to the one owned type
  (`pkg/pairing/device.go`); the CLI never defines its own pairing
  record.
- `Duration = pairing.Duration` — YAML-marshalable `time.Duration` alias,
  likewise owned by `pkg/pairing`.
- `AttestationPolicy` — `default_grace_period`, `require_device_attestation`,
  `min_security_level`, `verify_boot_state`, `auto_attest_on_connect`,
  `allow_unattestable_devices` (see
  [phone-hsm/architecture.md](../phone-hsm/architecture.md) for what that
  field means), plus the inlined `pairing.ApplicationPolicy` keys
  `allowed_applications` and `allow_unpinned_signatures` — the
  attested-application allow-list pairing and every re-attestation enforce
  (see [phone-hsm/engineering.md](../phone-hsm/engineering.md)).
  `(*DevicesConfig).applicationPolicy()` returns it, nil-safe
  (`cmd/xkey/cmd/device.go`).
- `DevicesConfig` — `Devices []PairedDevice`, `DefaultDevice string`,
  `AttestationPolicy *AttestationPolicy`; this is the root of `devices.yaml`.
- `deviceConfig() xkeyconfig.DeviceConfig` — the `device` group's
  configuration-layer accessor: `GetConfig().Device` when a configuration was
  loaded, else `xkeyconfig.DefaultConfig().Device`
  (`cmd/xkey/cmd/device.go`); the `device`-group counterpart to
  `listenerConfig` (`cmd/xkey/cmd/listen_config.go:26`).
- `GetTrustNewDevices(cmd *cobra.Command) (bool, error)` — resolves whether
  device commands accept an unpaired device's empty Noise prologue:
  `--trust-new-devices` when explicitly set, else `device.trust_new_devices`
  from the unified config, else `false` (`cmd/xkey/cmd/device.go`);
  exported so other command files under `cmd/xkey/cmd` that build a phone
  key-backend config resolve the setting the same way. The error is
  `ErrCommandFlagInvalid` from a flag declared with the wrong pflag type; it
  is not a config-validation error (`xkeyconfig.Config.Validate` rejects a
  malformed `device.trust_new_devices` before `GetConfig()` ever returns it).
- `resolveDeviceScanTimeout(cmd *cobra.Command) (time.Duration, error)` —
  resolves the BLE scan timeout `device pair` (auto-discovery) and `device
  scan` share: `--timeout` when explicitly set, else `device.scan_timeout`
  from the unified config, else `30s` (`cmd/xkey/cmd/device.go`).

Sentinel errors (`cmd/xkey/cmd/device.go`): `ErrDeviceBLEUnavailable`,
`ErrDeviceNoDevicesFound`, `ErrDevicePairingCancelled`, `ErrDeviceNotPaired`,
`ErrDeviceConfigSaveFailed`, `ErrDeviceConfigLoadFailed`,
`ErrDeviceNotFound`, `ErrDeviceNotConnected`, `ErrDeviceAlreadyPaired`,
`ErrDeviceAttestationRequired`, `ErrBootHashMismatch`,
`ErrSecurityLevelInsufficient`, `ErrDeviceNameAmbiguous`. Errors returned with additional context wrap
one of these through `SentinelCauseError` or `DetailError` rather than being
constructed inline.

Agent-enrollment surface (`cmd/xkey/cmd/device_enroll.go`):

- `deviceEnrollCA` — the CA contract `device enroll` needs: `SignCSR([]byte)
  ([]byte, error)`, `GetCACertificate() ([]byte, error)`, `Close() error`.
  `*agent.XKMSdCA` (`pkg/agent/xkmsd_ca.go`) is the production implementation,
  shared with `agent code`/`agent approve`.
- `deviceEnrollCAFactory` — package-level `var`, swappable in tests, that
  builds the production CA client.
- `deviceEnrollMasterProbe` — package-level `var` wrapping
  `probeMasterWithClientCert`, the mTLS confirmation dial against `--server`.
- `deviceEnrollWriteFile` — package-level `var` over `fsutil.WriteFileAtomic`,
  swappable in tests, that writes each file of an enrollment.
- Errors: `ErrDeviceEnrollServerRequired`, `ErrDeviceEnrollServerInvalid`,
  `ErrDeviceEnrollCodeUnsupported`, `ErrDeviceEnrollMasterUnreachable`,
  `ErrDeviceEnrollTrustAnchorInvalid`, `ErrDeviceEnrollInUse` (another
  enrollment is writing to the same certificate directory),
  `ErrDeviceEnrollNotRegularFile` (the path of an enrollment file holds something
  else, such as a directory or a symlink). With each of the last two, no
  enrollment file is replaced.
- File constants: `deviceEnrollKeyFile` (`agent-key.pem`, mode 0600),
  `deviceEnrollCSRFile` (`agent-csr.pem`), `deviceEnrollCertFile`
  (`agent-cert.pem`), `deviceEnrollCAFile` (`ca-cert.pem`) — all written under
  `agentCertDir()` (shared with `agent/`).

Relay surface (`cmd/xkey/cmd/device_relay.go`): `ErrDeviceRelayStartFailed`,
`ErrDeviceRelayStopFailed`, and two package-level `var`s that tests replace:
`newTCPPairingServer`, over `phone.NewTCPPairingServer`, and
`startTCPPairingServer`, over `(*phone.TCPPairingServer).Start`, to observe binds.
The TCP opt-in (`cmd/xkey/cmd/device_tcp_optin.go`): `addEnableTCPFlag`
registers `--enable-tcp` (`enableTCPFlag`), and `phoneTCPTransportOptIn`
reads the flag and `phone.tcp_transport_enabled`. With neither,
`runDeviceRelay` refuses through `pairing.CheckTCPTransportEnabled` before it
reads the SO PIN, the barrier or `devices.yaml`, or binds anything. Otherwise
`config.ResolveTCPTransport` applies the enterprise policy (a sealed policy
that the SO PIN does not verify refuses the start), and once the
listener is bound `auditTCPTransportEnabled` records the start. The listen
address resolves through `relayListenAddress` (`cmd/xkey/cmd/listen_config.go`): `--listen`,
then `phone.relay_listen_address`, then `127.0.0.1:8444`. `device relay` itself -- its pinning to a
specific paired device, its `LiveAttest` gate, and its loopback-default
bind -- is documented in [phone-hsm/engineering.md](../phone-hsm/engineering.md#live-attestation-on-a-phone-initiated-connection),
alongside `device listen`, since the two share their request handler and
bridge wiring.

## Exported surface — `pkg/qrgen`

No CLI verb uses this package — see
[architecture.md](architecture.md#device-relay-serves-a-paired-device-only).

- `PairingPayload` — `Version int` (must be `1`), `Type string` (must be
  `"xkey-pair"`), `NoisePub string` (base64url, 32 raw bytes), `Addr string`
  (`host:port` when `Transport` is `"tcp"`), `Transport string` (`"tcp"`,
  `"ble"` or `"usb"`), `Name string` (≤64 bytes), `Code string` (optional).
- `EncodePairingPayload(*PairingPayload) (string, error)` /
  `DecodePairingPayload(string) (*PairingPayload, error)` — JSON +
  base64url round trip, with `validate()` enforced on both directions.
- `ToURI(*PairingPayload) (string, error)` / `FromURI(string)
  (*PairingPayload, error)` — the `xkey-pair://<base64url-json>` scheme.
- `GenerateTerminalQR` — ASCII-terminal QR rendering (`pkg/qrgen/qrgen.go`).
- `GenerateQR(*PairingPayload) (image.Image, error)` and
  `GenerateQRFromString(content string, size int) (image.Image, error)` — QR
  code as an image (`pkg/qrgen/qrgen.go`).
- Errors: `ErrInvalidPayload`, `ErrUnsupportedVersion`, `ErrInvalidURI`,
  `ErrInvalidTransport`, `ErrInvalidNoisePub`, `ErrInvalidAddr`,
  `ErrNameTooLong`, `ErrQRGenerationFailed`.

## Exported surface — `pkg/qrscan`

`Scanner` with a `Mode` of `ScanModeOTP`, `ScanModePairing` or `ScanModeAny`
(`pkg/qrscan/scanner.go`); see [engineering.md](../oath/engineering.md)
for the only mode with a shipped CLI verb today (`xkey oath scan`).

## Invariants

- **`devices.yaml` is written with mode 0600** (`saveDevicesConfig`,
  `cmd/xkey/cmd/device.go`) — it holds `LocalNoisePrivateKey`.
- **Under `sudo`, the CLI resolves the invoking user's home, not root's.**
  `resolveInvokingUserHome` reads `SUDO_USER` and calls
  `xhome.ResolveForUser` against that account's home directory so `sudo xkey
  device pair` and the same user's own unprivileged session (GUI or a plain
  CLI invocation) read the same `devices.yaml`. When the account lookup
  gives no home directory, the process's own resolution (`xhome.Resolve`)
  applies.
- **The barrier custody of the Noise static private key** applies to
  every phone-backed device command, including `device relay` (TCP, no
  `ble` tag required). `openDeviceBarrier`/`openDeviceBarrierWithPassword`
  live in `cmd/xkey/cmd/device_barrier_shared.go` (no build tag) so `device relay` reaches the same barrier `device listen`
  (`ble`-gated) does without depending on Bluetooth support being compiled
  in. See [phone-hsm/cli.md](../phone-hsm/cli.md#the-barrier-when-one-exists)
  for the full rule; it is not re-derived here.
- **`device enroll` persists credentials before probing the master.** A
  rejected probe still leaves an operator with material to inspect
  (`runDeviceEnroll`, `cmd/xkey/cmd/device_enroll.go`).

## Configuration

Two `device.*` settings have config-file/environment meaning and resolve
through the real, layered config system (`pkg/config`, env prefix
`XKEY_`), the same three-tier precedence as `device relay --listen`
(`relayListenAddress` through `configuredAddress`,
`cmd/xkey/cmd/listen_config.go`): an explicitly-set
flag, then the unified config (environment beats the config file inside
`xkeyconfig.Load`), then a built-in default. `xkeyconfig.DeviceConfig`
(`pkg/config/config.go`) is the typed home for both:

| Setting | Flag | Config key | Env | Default | Resolver |
|---|---|---|---|---|---|
| Trust an unpaired device (empty Noise prologue) | `--trust-new-devices` (persistent, on `deviceCmd`) | `device.trust_new_devices` | `XKEY_DEVICE_TRUST_NEW_DEVICES` | `false` | `GetTrustNewDevices` |
| BLE scan timeout, shared by `device pair` (auto-discovery) and `device scan` | `--timeout` (on `device pair` and `device scan`) | `device.scan_timeout` | `XKEY_DEVICE_SCAN_TIMEOUT` | `30s` | `resolveDeviceScanTimeout` |

Both resolvers detect "explicitly set" with `commandFlagChanged`
(`cmd/xkey/cmd/xkmsd_client.go`), which checks `pflag.Flag.Changed` on
whichever of `cmd.Flags()`/`cmd.PersistentFlags()` declared the flag — not
whether the flag's value is non-default — so `--trust-new-devices=false`
still overrides a config file that turned the setting on
(`TestGetTrustNewDevices_FlagBeatsConfiguration`,
`cmd/xkey/cmd/device_config_test.go`). `xkeyconfig.Config.Validate` rejects a
`device.scan_timeout` of zero or less, from any source, before `GetConfig()`
can ever return it (`pkg/config/config.go`).

Four other `device.*` settings are per-invocation choices with no
config-file meaning and are read directly off the flag, with no viper
binding of any kind: `device pair --device`/`--force`
(`cmd/xkey/cmd/device_pair.go:runDevicePair`), `device unpair --force`
(`cmd/xkey/cmd/device.go:runDeviceUnpair`), and `device status --device`
(`cmd/xkey/cmd/device.go:runDeviceStatus`). A config file or
`XKEY_DEVICE_PAIR_*`/`XKEY_DEVICE_UNPAIR_*`/`XKEY_DEVICE_STATUS_*` variable
naming one of these four settings is not read by anything and has no effect.

`devicesConfigFileName = "devices.yaml"` is the on-disk file name, resolved
under the xkey home directory (`pkg/xhome`); see
[architecture/xhome.md](../architecture/xhome.md). It is unrelated to
`xkeyconfig.DeviceConfig` above: `devices.yaml` holds paired-device records
(`DevicesConfig`), not settings.

`runDeviceListen`, `runDeviceSyncMode` and `runDeviceSyncStatus` read their
flags directly; `listen` and `sync` settings are CLI flags only and have no
configuration key. `sync`'s `--trust-store`/`--oath`/`--passwords`/`--all`/
`--dry-run` select what one invocation does.

## Tests

- `cmd/xkey/cmd/device_test.go`, `device_record_roundtrip_test.go` — the
  device-agnostic `list`/`unpair`/`status` verbs and `DevicesConfig`
  round-tripping.
- `cmd/xkey/cmd/device_config_test.go` — the config-file/environment
  precedence table above: `deviceConfig`, `GetTrustNewDevices`,
  `resolveDeviceScanTimeout`, and that three of the per-invocation flags
  (`device pair --device`/`--force`, `device status --device`) do not mirror
  into the package-level `viper` singleton. Companion generic
  tests for `commandFlagBool`/`commandFlagDuration`/`commandFlagChanged` live
  in `cmd/xkey/cmd/xkmsd_client_test.go`, beside `commandFlagString`.
- `pkg/config/config_test.go`, `load_test.go` — `DeviceConfig`'s
  defaults, `Validate` rejecting a non-positive `scan_timeout`, and that
  `XKEY_DEVICE_TRUST_NEW_DEVICES`/`XKEY_DEVICE_SCAN_TIMEOUT` win over the
  config file the same way every other leaf does.
- `cmd/xkey/cmd/device_enroll_test.go` — the CSR/CA/probe flow with a fake
  `deviceEnrollCAFactory` and a fake `deviceEnrollMasterProbe`.
  `TestDeviceEnroll_HoldsLockWhileItWrites` replaces `deviceEnrollWriteFile`
  to pause a first enrollment between its key and its certificate, and proves
  that a second one is refused with `ErrDeviceEnrollInUse` and changes no file.
- `cmd/xkey/cmd/device_enroll_phone_test.go`,
  `device_enroll_phone_ca_test.go` — `ble`-tagged; `device enroll-phone`,
  documented in [phone-hsm](../phone-hsm/).
- `cmd/xkey/cmd/device_relay_test.go` — no build tag: flag/structure
  coverage, the listen address default from configuration, and the
  barrier-password, empty-pinned-key, attestation-mode and ambiguous-name
  refusals shared with `device listen` (`resolveListenTargetDevice`,
  `cmd/xkey/cmd/device_listen_handler.go`).
- `cmd/xkey/cmd/device_tcp_optin_test.go` — the TCP opt-in (`--enable-tcp`,
  `phone.tcp_transport_enabled`) that `device relay` checks first. The wire-level `LiveAttest`/pin tests live
  with `phone.TCPPairingServer` in `pkg/phone` (see phone-hsm's
  engineering.md), since that is where the gate is actually enforced.
- `cmd/xkey/cmd/device_pair_flow_test.go`,
  `device_pair_reconnect_interop_test.go`, `device_pair_policy_test.go`
  (`ble`-tagged), and `device_barrier_test.go`,
  `device_listen_bridge_test.go`, `device_listen_enrollment_test.go` (no
  build tag) — exercise the phone flow this folder points at
  [phone-hsm](../phone-hsm/) for.
- `pkg/qrgen/payload_test.go`, `qrgen_test.go` — payload validation,
  encode/decode, and URI round-tripping.
- `pkg/qrscan/scanner_test.go` — scanner mode behavior.
