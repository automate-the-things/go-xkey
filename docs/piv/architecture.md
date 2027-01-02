# PIV Certificate Management — Architecture

> **Status: NORMATIVE** · Feature: `piv` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope: the xkey CLI/GUI surface, not the PIV storage implementation

This folder documents `cmd/xkey/cmd/piv*.go` and
`pkg/gui/services/piv_service.go` — the CLI and GUI surface that lets an
operator store, generate, show, export, delete and CSR a certificate in a
PIV slot, across three key/storage backends.

The slot semantics, the certificate storage backends themselves (file,
TPM2 NV, PKCS#11), and their wire-level detail are owned by the go-xkms SDK
and documented in the root module: **[go-xkms/docs/piv-smartcard](https://github.com/automate-the-things/go-xkms/tree/main/docs/piv-smartcard/)**
is the normative feature folder for that layer, including the TPM2 NV and
PKCS#11 storage detail. This folder links there rather than re-describing slot
NV offsets, file layout, or PKCS#11 object attributes.

## Shape chosen: a thin cobra layer over the SDK's PIV manager

`cmd/xkey/cmd/piv.go` defines a `PIVConfig` (backend, storage type, storage
path, TPM device, PKCS#11 library/token/PIN/SO-PIN) that
`createPIVStorage` turns into an `xkms.PIVCertificateStorage`
(`go-xkms/sdk/go/pivcert.go`, re-exporting `go-xkms/pkg/pivcert`). `store`,
`show`, `list`, `export`, `delete`, `status` and `import` call that storage
directly. `csr` and `generate` go through the SDK's process-wide PIV
manager: they register the storage with it (`xkms.InitializePIV`,
`xkms.RegisterPIVStore`; `ensurePIVInitialized` in `piv_generate.go`, also
called from `piv_csr.go`). To verify a certificate, `import` also initializes
the manager and opens the backend's key store (`openPIVSlotSigner` in
`piv_import.go`). Every subcommand uses the SDK types
(`xkms.PIVSlot`, `xkms.PIVSlotName`, `xkms.PIVPrimarySlots`,
`xkms.PIVCertFormat`, `xkms.ValidatePIVSlot`). xkey owns none of the slot or
storage logic itself; it owns flag parsing and output formatting. The
exception is the key a certificate request is signed with: `piv csr`,
`cert request`, the desktop app and the embedded transport
(`pkg/pkcs11/service.go`) find it, and build the request, with
`pkg/pivslot` (see [engineering.md](engineering.md)). `piv import` finds the
key it verifies against in the same way. `piv generate` calls
`xkms.GeneratePIVKey` (`piv_generate.go`), which also builds the self-signed
certificate.

**`cmd/xkey/cmd/piv.go`'s own `PIVSlot`/`CertFormat` types are a second,
local set of constants** (`PIVSlotAuthentication = "9a"`, etc.,
`CertFormatPEM`/`CertFormatDER`) used only for the CLI's own validation and
output; the SDK's `xkms.PIVSlot`/`xkms.PIVCertFormat` are the types the
storage layer actually operates on. `validatePIVSlot` converts a plain
string (lower-cased) to an `xkms.PIVSlot` and checks it with
`xkms.ValidatePIVSlot`; it does not use the local `PIVSlot` type. Do not confuse the two `PIVSlot` types when reading the code.

## Build-tag-gated backends

`--backend tpm2` and `--piv-storage pkcs11`/`tpm2` only work in a binary
built with the matching tag:

| Backend | Build tag | Production file | Stub file (opposite tag) |
|---|---|---|---|
| PKCS#11 | `pkcs11` | `cmd/xkey/cmd/piv_pkcs11.go` | `piv_pkcs11_stub.go` → `ErrPIVPKCS11BuildTagRequired` |
| TPM2 | `tpm2` | `cmd/xkey/cmd/piv_tpm2.go` | `piv_tpm2_stub.go` → `ErrPIVTPM2BuildTagRequired` |

The `software`/file backend has no build tag and is always available. Its
keys live in xKey's barrier-protected key store (`keys/`), the same store the
vault key factors use. It is opened with the software backend alone
(`openKeyDatastore`, `startSoftwareKeyBackend`) and handed to the PIV
manager by `InitPIVBackendResolver`, exactly as the PKCS#11 backend hands
over its token (`ensureSoftwarePIVKeyStore`, `piv_software.go`). This
mirrors the pattern [device](../device/) uses for its `ble` tag and
[phone-hsm](../phone-hsm/) documents in more depth — a compile-time
capability split with an identical `--help` surface, not a runtime flag.

## GUI: a local/remote split mirroring the CLI's backend/storage split

`pkg/gui/services/piv_service.go`'s `PIVService` is the Wails-bound
counterpart to the CLI. It picks between two code paths per call:

- **Local** — direct SDK calls, used when no transport client is set and
  `SetLocalEnabled(true)` was called (`getLocalSlots`,
  `getLocalCertificate`, `generateLocalKey`). `ExportPublicKey` and
  `SelfSignExistingKey` are always local. When a PKCS#11 token is chosen
  and another one is connected, the call is refused.
- **Remote** — a `transport.Client` call to xkmsd (`getRemoteSlots`,
  `getRemoteCertificate`, `generateRemoteKey`), used whenever a transport
  client is set. `GenerateKeyAdvanced` uses it only when `CASource` is also
  `remote`; otherwise it is local.

`GetCAAvailability()` reports, for each of the two paths (`local` and
`remote`), whether a CA can sign PIV keys: `local` when local storage is
enabled and `SetLocalCAAvailable(true)` was called, `remote` when a transport
client is set — the GUI surfaces this so `GenerateKeyAdvanced`
can offer a CA-signed output format only where one exists. The CLI makes
no such distinction: its `piv generate --output-format ca-signed` fails with
`ErrPIVCASignFuncNotSet`, because nothing in xkey sets the CA signing
function (see [cli.md](cli.md) and [api.md](api.md)).

## What this feature deliberately does not do

- **It does not implement PIV slot or card semantics.** That is
  [go-xkms/docs/piv-smartcard](https://github.com/automate-the-things/go-xkms/tree/main/docs/piv-smartcard/), consumed through the SDK.
- **It does not maintain its own certificate store.** `createPIVStorage`
  only selects and configures one of the SDK's existing storage
  implementations; there is no xkey-specific persistence format.
- **Phone-held PIV slots are a different feature's verbs.** `piv
  phone-list`/`phone-generate`/`phone-push-cert`/`phone-pull-cert`
  (`device_piv_sync.go`, registered on `PIVCmd`) operate on a paired phone's PIV material over the pairing protocol; they
  are documented in [phone-hsm/cli.md](../phone-hsm/cli.md#piv-on-the-phone),
  not here.
