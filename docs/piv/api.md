# PIV Certificate Management — API

> **Status: NORMATIVE** · Feature: `piv` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST/gRPC/MCP transport surface of its own — the CLI and the GUI both
call into the same go-xkms SDK types. The `piv` CLI works on local storage
only and has no xkmsd path; only the GUI has a remote path, through the
xkmsd transport documented in
[go-xkms/docs/piv-smartcard/api.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/piv-smartcard/api.md). This page
only maps the two xkey-side façades to each other.

| Capability | CLI (`xkey piv ...`) | GUI (`services.PIVService`, Wails binding) |
|---|---|---|
| List slots and their certificates | `piv list` | `GetSlots()` |
| Show one certificate | `piv show <slot>` | `GetCertificate(slot)` |
| Store an existing certificate | `piv store <slot> <cert-file>` | `ImportCertificate(slot, certPEM)` |
| Generate a key + self-signed cert | `piv generate <slot>` (default `--output-format self-signed`) | `GenerateKey(slot, algorithm)` |
| Generate with full options (pin/touch policy, CA-signed, CSR-only, public-key-only) | `piv generate <slot> --pin-policy ... --output-format ...` | `GenerateKeyAdvanced(opts)`; `opts` has no PIN or touch policy |
| Generate a CSR for an existing key | `piv csr <slot>` | `GenerateCSR(slot, subject)` |
| Export a certificate | `piv export <slot>` | `ExportCertificate(slot)` |
| Export the public key | none: `piv generate --output-format public-key` generates a new key in the slot and prints its public key; it does not export the existing one | `ExportPublicKey(slot)`, on local storage only; refused when the slot does not single out one key |
| Delete a certificate | `piv delete <slot>` | `DeleteCertificate(slot)`; it also deletes the slot's private key. When the slot does not single out one key, it deletes nothing |
| Import an external certificate with verification | `piv import <slot> <cert-file>` | `ImportCertificate(slot, certPEM)` (verification is a CLI-side option, not exposed as a GUI parameter) |
| Self-sign an existing key without regenerating it | (no direct CLI equivalent) | `SelfSignExistingKey(slot, commonName, validityDays)`, on local storage only |
| Report whether a CA is available | none: `piv generate --output-format ca-signed` always fails with `ErrPIVCASignFuncNotSet`, because xkey sets no CA signing function | `GetCAAvailability() map[string]bool`, keyed `local` (local storage enabled and a local CA set by `SetLocalCAAvailable`) and `remote` (a transport client is set) |
| Choose the backend | `--backend` (persistent flag) | `SetBackend(backend)`, read back with `GetBackend()` |
| Report whether PIV operations can run | `piv status` | `IsConnected()` (a transport client is set or local storage is enabled) |

Both façades call through the same `xkms.PIVCertificateStorage` for local
storage; the GUI alone also has a `transport.Client` (remote, xkmsd-backed)
path — see
[architecture.md](architecture.md#gui-a-localremote-split-mirroring-the-clis-backendstorage-split).
There is one capability list, not two independently maintained ones; the
table above exists to translate between the CLI verb and the GUI method a
reader coming from either side is looking for.

## SDK

`go-xkms/sdk/go` re-exports the PIV manager and storage types xkey depends on
(`PIVCertificateStorage`, `PIVManagerConfig`, `InitializePIV`,
`RegisterPIVStore`, `PIVSlot`, `PIVSlotName`, `PIVPrimarySlots`,
`PIVCertFormat`, `ValidatePIVSlot`, `NewFileStorageBackend`,
`PIVFileStorageConfig`, `NewPIVFileBackend`) — see
[engineering.md](engineering.md#exported-surface--sdk-types-this-feature-consumes)
for the full list and
[go-xkms/docs/piv-smartcard/engineering.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/piv-smartcard/engineering.md)
for their contract.
