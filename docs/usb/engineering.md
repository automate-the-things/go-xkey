# USB — Engineering

> **Status: NORMATIVE** · Feature: `usb` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — virtual CCID device

### `pkg/ccid`

| Symbol | Kind | Notes |
|---|---|---|
| `ccid.APDUHandler` | interface | `HandleAPDU(*CommandAPDU) *ResponseAPDU`, `GetATR() []byte` |
| `ccid.CCIDDevice` | type | the event loop / CCID message framing |
| `ccid.NewCCIDDevice(handler, transport gadget.Transport, logger)` | func | — |
| `(*CCIDDevice).Start(ctx)` / `Stop()` / `IsRunning()` | methods | `Start` runs the event loop until `ctx` is cancelled or `Stop` is called |
| `ccid.PKCS11Transport` | interface | `GenerateKey`/`Sign`/`Verify`/`Encrypt`/`Decrypt`, each `(ctx, *transport.<Op>Request) (*transport.<Op>Response, error)` (for example `Sign(ctx, *transport.SignRequest) (*transport.SignResponse, error)`) — the subset of `go-xkms/sdk/go/transport` the bridge needs |
| `ccid.PKCS11Bridge` | type | implements `APDUHandler` |
| `ccid.NewPKCS11Bridge(t PKCS11Transport, logger)` | func | — |
| `(*PKCS11Bridge).SetDefaultBackend(backend)` / `SessionCount()` / `CloseAllSessions()` | methods | backend selection and card-session bookkeeping |
| `ccid.SessionState` | type | per-session login, key and backend state |
| `ccid.CommandAPDU` / `ccid.ResponseAPDU` | type | ISO 7816 command and response (`apdu.go`) |
| `ccid.ParseCommandAPDU`, `NewSuccessResponse`, `NewErrorResponse` | func | parse a command, build a response (`apdu.go`) |
| `ccid.AppletID` | type | `AppletNone`, `AppletPIV`, `AppletOpenPGP` |
| `ccid.VendorIDCCID`, `ProductIDCCID`, `CCIDDeviceName`, `CCIDDeviceSerial`, `CCIDMaxIFSD` | const | `0xF1D0`, `0x0004`, `"xKey CCID Smartcard Reader"`, `"XKEYCCID001"`, `254` (`descriptor.go`) |
| `ccid.AIDPIV`, `ccid.AIDOpenPGP` | var | applet AID byte slices |
| `ccid.DefaultATR`, `CCIDDescriptor`, `CCIDHIDReportDescriptor` | func/func/var | ATR and descriptor bytes (`descriptor.go`) |

Supported APDU instructions (`bridge.go:164-169`, dispatched by a
`map[byte]apduHandlerFunc` built by `apduHandlers()`, matching this project's map-dispatch convention):
`INS_SELECT` (`0xA4`), `INS_VERIFY` (`0x20`), `INS_PSO` (`0x2A`),
`INS_READ_BINARY` (`0xB0`), `INS_GENERATE_ASYMMETRIC` (`0x47`),
`INS_GET_DATA` (`0xCA`). PSO sub-operations dispatch further on P1/P2 for
compute/verify signature and encipher/decipher (`bridge.go:240-261` and
surrounding).

### `pkg/gadget`

| Symbol | Kind | Notes |
|---|---|---|
| `gadget.Transport` | interface | `Read(ctx) ([]byte, error)`, `Write(data) error`, `Close() error` (`transport.go:21-33`) — deliberately small "to accommodate future transports such as NFC" |
| `gadget.TransportType` | type | `TransportUHID` (`"uhid"`), `TransportGadget` (`"gadget"`) |
| `gadget.UHIDTransport` / `NewUHIDTransport(dev *uhid.Device, logger)` | type/func | wraps `go-xkms/sdk/go/fido2/uhid`; `Device()` returns the wrapped device |
| `gadget.FunctionFSTransport` / `NewFunctionFSTransport(mountDir, fs, logger)` | type/func | ConfigFS/FunctionFS gadget I/O; `Initialize(ctx)` writes the descriptors, `MountDir()` |
| `gadget.HIDGadgetTransport` / `NewHIDGadgetTransport(devPath, logger)` | type/func | the HID function's `/dev/hidgN` I/O; `DevicePath()` |
| `gadget.ConfigFS` / `NewConfigFS(config, fs, logger)` | type/func | `Create`, `Bind`, `Unbind`, `Destroy`, `GadgetDir`, `IsBound` — manages the kernel gadget's ConfigFS tree |
| `gadget.GadgetConfig` / `DefaultGadgetConfig()` | type/func | vendor/product IDs, functions to enable (`FunctionConfig`, `FunctionType`) |
| `gadget.Gadget` / `gadget.New(config, logger, opts...)` | type/func | top-level orchestrator; `Start`, `Stop`, `CCIDTransport()`, `HIDTransport()`, `IsBound()` |
| `gadget.WithFileSystem(fs)`, `gadget.WithHIDDevicePath(path)` | `Option` funcs | functional options on `New` |
| `gadget.BuildCCIDDescriptors()`, `BuildFunctionFSStrings()` | func | USB descriptor bytes for the CCID class and FunctionFS |
| `gadget.FileSystem` / `OSFileSystem` | interface/type | the file and mount calls the gadget code makes, faked in tests |

## Errors — CCID (`pkg/ccid/errors.go`)

| Sentinel | Meaning |
|---|---|
| `ccid.ErrDeviceAlreadyRunning` / `ErrDeviceNotRunning` | device lifecycle |
| `ccid.ErrAPDUTooLong` / `ErrAPDUMalformed` | APDU parsing |
| `ccid.ErrNilHandler` / `ErrNilLogger` / `ErrNilService` | construction-time nil checks |
| `ccid.ErrDeviceNotAvailable` / `ErrUnsupportedInstruction` / `ErrSessionNotFound` / `ErrAppletNotSelected` / `ErrCCIDMessageTooShort` / `ErrCCIDUnsupportedMessage` / `ErrLoginFailed` / `ErrSignFailed` / `ErrVerifyFailed` / `ErrEncryptFailed` / `ErrDecryptFailed` / `ErrKeyGenerationFailed` / `ErrCertificateReadFailed` | declared, but not returned by the package |

`ccid.CCIDError` (built with `NewCCIDError`) wraps an operation and its cause;
the package itself does not return it. The bridge reports a failed command to the client as an ISO 7816 status word, not
as one of these errors.

`gadget` has its own error types (`GadgetError` with `NewGadgetError`, `DetailError`,
`SentinelCauseError`, `WrappedError`, `pkg/gadget/errors.go`) used to
wrap ConfigFS/FunctionFS filesystem failures with the operation and cause.

## Exported surface — portable USB disk images (`pkg/usb`)

| Symbol | Kind | Notes |
|---|---|---|
| `usb.ImageConfig` | type | `Path string`, `SizeBytes int64`, `Passphrase *secure.Secret`, `Binaries []string` |
| `usb.ImageStatus` | type | `Path`, `IsBlockDevice`, `TotalSize`, `FAT32Size`, `LUKSSize`, `LUKSMounted`, `Binaries` |
| `usb.CreateImage(ctx context.Context, cfg ImageConfig) error` | func | refuses `SizeBytes < MinImageSize` for a file target; ignored for a block device |
| `usb.Status(ctx context.Context, path string) (*ImageStatus, error)` | func | — |
| `usb.UpdateBinaries(ctx context.Context, path string, binaries []string) error` | func | — |
| `usb.DetectUSBDevices() ([]USBDevice, error)` | func | scans for removable block devices |
| `usb.USBDevice` | type | — |
| `usb.IsBlockDevice(path) bool` / `usb.ValidateBlockDevice(path) error` | func | `ValidateBlockDevice` checks `/proc/mounts` to refuse a device that looks like a system disk |
| `usb.BlockDeviceSize(path) (int64, error)` | func | — |
| `usb.ParseSize(s) (int64, error)` / `usb.FormatSize(bytes) string` | func | units `K`/`M`/`G`/`T`, case-insensitive |
| `usb.GenerateLauncher() string` / `usb.GenerateReadme() string` | func | text written onto the FAT32 partition |
| `usb.MinImageSize`, `usb.FAT32PartitionSize` | const | `1 GB`, `512 MB` |
| `usb.KB`, `MB`, `GB`, `TB` | const | binary units (1024) used by `ParseSize` and `FormatSize` |

`ImageConfig.Passphrase` is `*secure.Secret`
(`github.com/jeremyhahn/go-xkms/sdk/go/secure`) — held in protected memory,
**not** a plain `string`; `CreateImage` rejects a `nil` passphrase. It takes
the caller's `context.Context` first and opens the passphrase under it.

## Errors — disk images (`pkg/usb/errors.go`)

| Sentinel | Meaning |
|---|---|
| `usb.ErrDeviceNotFound` / `ErrImageNotFound` / `ErrImageExists` | path resolution |
| `usb.ErrInvalidSize` | below `MinImageSize`, an unparseable `--size`, or a `nil` passphrase |
| `usb.ErrPartitionFailed` / `ErrFormatFailed` / `ErrMountFailed` / `ErrUnmountFailed` | `sgdisk`/`mkfs`/mount pipeline failures |
| `usb.ErrPermissionDenied` | not root |
| `usb.ErrSystemDisk` | `ValidateBlockDevice` refused the target |
| `usb.ErrCopyFailed` / `ErrBinaryNotFound` | binary staging onto the FAT32 partition |
| `usb.ErrLoopSetupFailed` / `ErrDeviceBusy` | declared, but not returned by the package |

The sentinels are wrapped in `usb.USBError` (operation, path, cause),
`usb.DetailError` (cause plus detail text) and `usb.SentinelCauseError`
(a sentinel and its cause, both matchable with `errors.Is`); a failed
external command is a `usb.CommandError` (`hooks.go`).

## Configuration

The CCID device's three `xkey usb device start` flags are bound to the keys
`usb.device.backend`, `usb.device.transport` and `usb.device.udc` of the
CLI's global viper (`cmd/xkey/cmd/usb_device.go:197-199`), which the command
reads (`:210`, `:215`, `:317`). Only the flags set them: the config file and
the `XKEY_*` variables load into a separate viper instance
(`pkg/config/load.go:220-230`), so a config file or environment variable
with these keys has no effect; whether the keys come from local app access is
set separately (`cli.md`). The disk-image tools take all parameters as CLI
flags or `ImageConfig` fields, with no config keys.

## Tests

| Layer | File | What it proves |
|---|---|---|
| `pkg/ccid` | `ccid_test.go` | CCID message framing, event loop, `handleIccPowerOn`/`handleXfrBlock`/etc. |
| `pkg/ccid` | `bridge_test.go` | APDU dispatch, applet selection, PSO sub-operations, PKCS#11 delegation and error mapping |
| `pkg/ccid` | `apdu_test.go` | `CommandAPDU`/`ResponseAPDU` wire encode/decode |
| `pkg/ccid` | `descriptor_test.go`, `errors_test.go` | CCID and HID report descriptor bytes, ATR, device constants, error sentinels |
| `pkg/ccid` | `coverage_boost_test.go` | more APDU parsing, bridge and device cases |
| `pkg/gadget` | `*_test.go` (per file: `configfs`, `functionfs`, `gadget`, `hid_gadget`, `uhid_transport`, `descriptor`, `filesystem`, plus `functionfs_coverage` and `coverage_boost`) | ConfigFS tree construction against a fake `FileSystem`, descriptor byte layout, transport `Read`/`Write`/`Close` |
| `pkg/usb` | `image_test.go`, `image_failure_test.go` | partition/format/populate pipeline against fake command execution; `Status`/`UpdateBinaries`; mount, unmount and write failures |
| `pkg/usb` | `image_budget_test.go` | the passphrase copy and its memory budget |
| `pkg/usb` | `device_test.go`, `device_sysfs_test.go`, `size_test.go`, `launcher_test.go`, `hooks_test.go`, `hooks_wrappers_test.go`, `errors_test.go` | block-device detection/validation, size parsing/formatting, launcher/README generation, command-hook error wrapping |
| `test/integration/gadget` | `gadget_integration_test.go` | real ConfigFS/FunctionFS gadget bring-up in a privileged container |

`make test-ccid` and `make test-gadget` run the `pkg/ccid` and
`pkg/gadget` unit tests; `make integration-test-gadget` runs the
privileged-Docker gadget integration suite (all three in the `Makefile`).
There is no `pkg/usb` target of its own: its tests run with the ordinary
unit-test targets.

## Non-goals

- No REST/gRPC/GUI IPC surface for either sub-feature; the CLI ([cli.md](cli.md)) is the only entry point.
- No support for USB gadget mode on non-Linux hosts (ConfigFS/FunctionFS
  are Linux kernel interfaces).
- The FAT32 partition is deliberately unencrypted — only the LUKS2
  data partition protects data at rest ([`docs/luks/`](../luks/)).
