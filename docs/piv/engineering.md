# PIV Certificate Management — Engineering

> **Status: NORMATIVE** · Feature: `piv` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `cmd/xkey/cmd` (piv group)

Types (`cmd/xkey/cmd/piv.go`): `PIVStorageType` (`PIVStorageTypeFile`,
`PIVStorageTypeTPM2`, `PIVStorageTypePKCS11`); `PIVBackendType`
(`PIVBackendSoftware`, `PIVBackendTPM2`, `PIVBackendPKCS11`); `PIVSlot`
(local CLI type — `PIVSlotAuthentication` = `"9a"`, `PIVSlotDigitalSignature`
= `"9c"`, `PIVSlotKeyManagement` = `"9d"`, `PIVSlotCardAuthentication` =
`"9e"`); `CertFormat` (`CertFormatPEM`, `CertFormatDER`); `PIVConfig`
(`Backend`, `StorageType`, `StoragePath`, `TPMDevice`, `PKCS11Library`,
`PKCS11Token`, `PKCS11PIN`, `PKCS11SOPIN`) with `Validate() error`;
`PIVSlotInfo` (`Slot`, `Subject`, `Issuer`, `NotBefore`, `NotAfter`,
`Algorithm`, `Fingerprint`). Exported command: `PIVCmd` (the `piv` parent
cobra command).

Sentinel errors (`cmd/xkey/cmd/piv.go`): `ErrPIVInvalidBackend`,
`ErrPIVInvalidStorageType`, `ErrPIVStoragePathRequired`,
`ErrPIVInvalidSlot`, `ErrPIVSlotRequired`, `ErrPIVCertFileRequired`,
`ErrPIVCertificateNotFound`, `ErrPIVInvalidFormat`,
`ErrPIVStorageCreationFailed`, `ErrPIVCertificateReadFailed`,
`ErrPIVCertificateParseFailed`, `ErrPIVStoreFailed`, `ErrPIVDeleteFailed`,
`ErrPIVExportFailed`, `ErrPIVListFailed`, `ErrPIVOutputFileRequired`,
`ErrPIVTPMDeviceRequired`, `ErrPIVPKCS11LibraryRequired`,
`ErrPIVPKCS11TokenRequired`, `ErrPIVPKCS11PINStdinEmpty`,
`ErrPIVPKCS11SOPINStdinEmpty`. Build-tag stub errors:
`ErrPIVTPM2BuildTagRequired` (`piv_tpm2_stub.go`),
`ErrPIVPKCS11BuildTagRequired` (`piv_pkcs11_stub.go`). Software backend:
`ErrPIVSoftwareKeyStoreRequiresBarrier` (`piv_software.go`).

Functions: `validatePIVSlot(slot string) (xkms.PIVSlot, error)`,
`defaultPIVStorageTypeForBackend(backend PIVBackendType) PIVStorageType`
(software→file, tpm2→tpm2, pkcs11→pkcs11), `buildPIVConfig(cmd
*cobra.Command) (*PIVConfig, error)` (flag, then the unified xkey config,
then the backend-matched default -- see Configuration below; `cmd` may be
nil), `createPIVStorage(cfg *PIVConfig, logger
*slog.Logger) (xkms.PIVCertificateStorage, error)`,
`ensurePIVInitialized(cmd *cobra.Command, pivCfg *PIVConfig, logger
*slog.Logger) error` (`piv_generate.go`: storage creation, idempotent SDK
manager init and store registration; also wires the PKCS#11 key backend
when `Backend == PIVBackendPKCS11` and xKey's key store through
`ensureSoftwarePIVKeyStore` when `Backend == PIVBackendSoftware`).

`piv_csr.go`: `pivCSRCmd` (`csr <slot>`) — builds a CSR for a slot's
existing key from `--cn` (required), `--organization`,
`--organizational-unit`, `--country`, `--province`, `--locality`,
`--san`/`--san-dns`/`--san-ip`/`--san-uri` (put in the CSR; `pivCSRSANs`
refuses an invalid value before a key store is opened), `--output`/`-o`;
errors `ErrPIVCSRCommonNameRequired`, `ErrPIVCSROutputFailed`,
`ErrPIVCSRInvalidSAN`.

`piv_generate.go`: `pivGenerateCmd` (`generate <slot>`) — generates a new
key pair with `--algorithm`/`-a` (`ECCP256`, `ECCP384`, `Ed25519`,
`RSA2048`, `RSA4096`; default `ECCP256`), `--pin-policy` (`never`, `once`,
`always`; default `once`), `--touch-policy` (`never`, `cached`, `always`;
default `never`), `--force`/`-f`, `--output-format` (`self-signed`,
`public-key`, `csr`, `ca-signed`; default `self-signed`), `--subject`,
`--organization`, `--country`, `--validity-days`, `--output`/`-o`. Types
`PIVAlgorithm`, `PIVPINPolicy`, `PIVTouchPolicy` (each with `String` and
`IsValid`) and `PIVKeyGenerateConfig` (with `Validate`); errors
`ErrPIVInvalidAlgorithm`, `ErrPIVInvalidPINPolicy`,
`ErrPIVInvalidTouchPolicy`, `ErrPIVPublicKeyEncodeFailed`.

`piv_import.go`: `pivImportCmd` (`import <slot> <cert-file>`) — `--verify`
(default `true`, compares the public key with that of the slot's key, or of
the certificate in the slot when xKey can reach no key there; a slot with
neither fails with `ErrPIVSlotKeyNotFound`),
`--force`/`-f` (import even if verification fails); errors
`ErrPIVCertImportFailed`, `ErrPIVCertReadFailed`, `ErrPIVCertParseFailed`,
`ErrPIVCertKeyMismatch`, `ErrPIVNoCertificateInFile`,
`ErrPIVSlotKeyNotFound`, `ErrPIVVerificationFailed`.

`piv_pkcs11.go` (build tag `pkcs11`) / `piv_pkcs11_stub.go` (`!pkcs11`):
`createPKCS11PIVStorage`, `ensurePKCS11Backend` (both files),
`ensurePKCS11BackendResolver`, `pivPINSecret` (`piv_pkcs11.go` only).

`piv_software.go` (no build tag): `ensureSoftwarePIVKeyStore(cmd, logger)`
opens xKey's barrier-protected key store under `resolveDataDir` through
`openKeyDatastore`, starts the software backend alone on it
(`startSoftwareKeyBackend`; no TPM, no token), and hands it to the PIV manager
with `InitPIVBackendResolver`. `probeSoftwarePIVKeyStore` tells an absent store
from one that holds keys and has no root key, which is an error.

`piv_tpm2.go` (build tag `tpm2`) / `piv_tpm2_stub.go` (`!tpm2`):
`createTPM2PIVStorage`.

`auth_piv.go`: `buildAuthPIVConfig(cmd *cobra.Command) (*PIVConfig, error)` —
builds a `PIVConfig` for `xkey auth login --piv` from that command's own
`--backend` flag plus the same unified-config-resolved storage settings the
`piv` group uses (see Configuration below); errors
`ErrAuthPIVSignerCreationFailed`, `ErrAuthPIVLoginFailed`,
`ErrAuthPIVClientCreationFailed`. The server is identified before the slot
certificate is used; when that fails the error is `ErrAuthConnectFailed`.

## Exported surface — SDK types this feature consumes

Re-exported from `go-xkms/sdk/go` (`github.com/jeremyhahn/go-xkms/sdk/go`, package
alias `xkms`): `PIVSlot`, `ValidatePIVSlot`, `PIVSlotName`,
`PIVPrimarySlots`, `PIVCertFormat` (`PIVFormatPEM`, `PIVFormatDER`),
`PIVCertificateStorage` (`go-xkms/sdk/go/pivcert.go`, aliasing `go-xkms/pkg/pivcert`),
`PIVFileStorageConfig`, `NewFileStorageBackend`, `NewBackendDAOFactory`,
`NewPIVFileBackend`,
`PIVManagerConfig` (`go-xkms/sdk/go/xkms_service.go`, aliasing `go-xkms/pkg/xkms`),
`InitializePIV`, `RegisterPIVStore`, the
`InitPIVBackendResolver` method of the SDK service (`xkms.Get`),
`GeneratePIVKey`, `SelfSignExistingPIVKey`, `GetPIVCertificate`,
`StorePIVCertificate`, `ExportPIVCertificate`, `DeletePIVCertificate`,
`ListPIVSlots`, `PIVSlotInfo`, `PIVSlotModel`, `PIVSlotOccupancyInfo`,
`PIVPKCS11StorageConfig`, `NewPIVPKCS11Backend`, `PIVTPM2Config`,
`NewPIVTPM2Backend`, `OpenDeviceTransport`, `PIVCryptoSigner`,
`NewPIVCryptoSigner`, `LoginClientConfig`, `NewLoginClient`,
`TrustedCASubject`, `TrustedCASubjectAlternativeNames`,
`TrustedCACertificateRequest`, `CreateCSRWithKey`, `ErrPIVInvalidSlot`,
`ErrPIVInvalidFormat`, `ErrPIVCertificateNotFound`. The key lookup and the
key stores also use the SDK's general key backend types (`ServiceBackend`,
`KeyAttributes`, `GetBackend`, `ListKeys`, `DeleteKey`). See
[go-xkms/docs/piv-smartcard](https://github.com/automate-the-things/go-xkms/blob/main/docs/piv-smartcard/engineering.md) for these
types' own contract; this page only records that xkey depends on them,
not their internals.

## Exported surface — `pkg/gui/services/piv_service.go`

`NewPIVService(client transport.Client, backend string, opts
...PIVServiceOption) *PIVService` creates the service. The option
`WithPKCS11Tokens(tokens *PKCS11Service, certificates
func(xkms.ServiceBackend) xkms.PIVCertificateStorage)` gives it the
connections to the tokens; without it a slot of a token cannot be used over
IPC.

`PIVService` with `SetContext`, `SetClient` (SDK `transport.Client`),
`SetLocalEnabled`, `SetLocalBackend`, `SetCCIDNotifier`, `SetRegistry`
(`backendregistry.Registry`), `SetBackendTypeFn`, `SetLocalCAAvailable`,
`SetBackend`, `GetBackend`, `IsConnected`, `GetCAAvailability() map[string]bool`,
`GetSlots() ([]PIVSlot, error)`, `GetCertificate(slot string)
(*PIVCertificate, error)`, `GenerateKey(slot, algorithm string)
(*PIVGenerateKeyResult, error)`, `GenerateKeyAdvanced(opts
PIVGenerateOptions) (*PIVGenerateAdvancedResult, error)`,
`ImportCertificate(slot string, certPEM []byte) error`,
`ExportCertificate(slot string) (string, error)`, `ExportPublicKey(slot
string) (string, error)`, `GenerateCSR(slot string, subject *CSRSubject)
(string, error)`, `DeleteCertificate(slot string) error`,
`SelfSignExistingKey(slot, commonName string, validityDays int) (string,
error)`.

Types: `PIVSlot`, `PIVCertificate`, `PIVGenerateKeyResult`, `CSRSubject`,
`PIVGenerateOptions`, `PIVGenerateAdvancedResult`, `CCIDBackendNotifier`,
`PIVServiceOption`, `PKCS11Token`. Errors: `ErrPIVInvalidSlot`,
`ErrPIVInvalidAlgorithm`, `ErrPIVNoCertificate`, `ErrPIVInvalidPEM`,
`ErrPIVInvalidSubject`, `ErrPIVClientNotSet`, `ErrPIVLocalUnavailable`,
`ErrPIVTokenNotConnected`, `ErrPIVOtherToken`.

These are functions and not methods, because the window binds the methods:
`SetPIVTokenLookup(svc, libraryOf)`, `SetPIVRegisteredToken(svc, token
*PKCS11Token)` and `PIVRegisteredToken(svc) (PKCS11Token, bool)`. `PKCS11Token`
names a slot of a PKCS#11 module (`LibraryPath`, `SlotID`). `App` records in it
the token that is connected. A local operation is refused when the token chosen
for PIV is not that one: with `ErrPIVTokenNotConnected` when no token is
connected, with `ErrPIVOtherToken` when another one is. `GetSlots` is
refused in the same way and never shows such slots as empty. The ID of a module accepts each of its slots,
and the bare name `pkcs11`, when it is not configured as a backend, accepts any
token.

## Invariants

- `PIVConfig.Validate()` refuses an unknown `Backend` or `StorageType`, and
  refuses a storage-type-specific requirement that is missing (`StoragePath`
  for file, `TPMDevice` for tpm2, `PKCS11Library`+`PKCS11Token` for pkcs11)
  before any storage backend is constructed.
- `createPIVStorage` calls `Validate()` itself, after resolving an empty
  file `StoragePath` through `resolvePIVStoragePath`, and constructs no
  storage when it fails.
- `ensurePIVInitialized` creates a new storage on every call; the SDK
  manager init is `sync.Once`-guarded, and `RegisterPIVStore` replaces the
  store already registered under the same backend name rather than
  returning an error.
- `piv import --verify` (default on) compares the imported certificate's
  public key with that of the slot's key (`verifyCertMatchesSlotKey`). The
  certificate in the slot stands in only when the slot is known to have no
  key xKey can reach (`ErrPIVSlotKeyNotFound` from `openPIVSlotSigner`).
  Any other lookup or read failure refuses the import with
  `ErrPIVVerificationFailed` and its cause.
- `pivslot.Signer` (`pkg/pivslot`) is the one slot lookup of `piv import`,
  `piv csr`, `cert request` and the desktop app's local request
  (`PIVService.GenerateCSR`), of `PIVService.ExportPublicKey`, and of
  `EmbeddedTransport.GeneratePIVCSR` (`pkg/pkcs11/service.go`). It finds the
  backend by its name and calls `pivslot.BackendSigner`, which has the rules
  below. The desktop app calls
  `BackendSigner` itself for a sign request over the socket that names no
  backend, and to check the certificate of a token for such a request, so that
  the key comes from the backend it checked. To sign, the backend must also list
  the key (`listedSlotKeyID`); see
  [../xkeysigner/architecture.md](../xkeysigner/architecture.md#which-backend-and-key-answer).
  The CLI calls `Signer` through `pivSlotSigner`, and
  `pivslot.CreateCSR` builds the request. The SDK's `xkms.GeneratePIVCSR` is
  not used there, because it looks the key up by its name first. An empty or
  unknown slot is refused before any key is read. The lookup
  - picks the listed key whose `PIVSlot` is the slot. If there is none, it asks
    a PKCS#11 token for the slot, and the token must also confirm the key it
    answers with, as described below. A listed key named `piv-<slot>` that
    states no slot comes last. The lookup never picks a listed key that states
    another slot;
  - takes that named key on a token only after a "key not found" for the slot
    and a positive statement of the token's slot model (`SlotModel`): it has
    no slots, or, after a refresh, the slot holds no private key. "Key not
    found" alone stays an error, because the SDK reports other failures that
    way too;
  - uses the key that the token returns for `piv-<slot>` only when the token,
    after a refresh, states that the slot holds a private key and states no
    other algorithm for it. When the token states that the slot is empty or
    that it has no slots, the answer must be the listed key named
    `piv-<slot>` that states no slot. Any other answer is refused with
    `pivslot.ErrKeyAmbiguous`;
  - refuses with `pivslot.ErrKeyAmbiguous` when the label of the key is not
    unique, when two keys state the slot, when the token states another
    algorithm for the slot than the listed key has, or when a key of another tenant on
    the token states it. In the last case the token is not asked for the slot,
    because it could answer with that key. It also refuses when a listed key
    is named `piv-<slot>` but states another slot or belongs to another
    tenant, and the token's answer is not known to be a different key from it
    (that key cannot be read, or the public keys do not differ).
- `pivslot.KeyToDelete` chooses the key that `PIVService.DeleteCertificate`
  deletes on this computer, by the same rules. With `pivslot.ErrKeyAmbiguous`
  nothing is deleted, not even the certificate. With `pivslot.ErrKeyNotFound`,
  also when the token answers with a key that it does not list, only the
  certificate is deleted.
- The software PIV key store and the vault's key factors
  (`openLocalKeyBackends`) take their data directory from `resolveDataDir`, so
  `XKEY_DATA_DIR` moves both.

## Configuration

`buildPIVConfig` (`cmd/xkey/cmd/piv.go:596-631`) resolves six of the
eight settings through `xkeyconfig.PIVConfig` (`pkg/config/config.go:99-113`):
an explicit flag wins, then the loaded config's `piv.<field>` value -- which
itself already merges the matching `XKEY_PIV_*` environment variable and the
config file's `piv:` section via `pkg/config/load.go`'s
`registerConfigKeys` -- then the backend-matched default. `pivConfigString`
and `pivStorageOverride` (`piv.go:531-588`) implement the precedence, mirroring
`resolveXKMSdURL` (`xkmsd_client.go:325-336`).

| Flag | Default | Also settable via |
|---|---|---|
| `--backend` | `software` | `piv.backend` / `XKEY_PIV_BACKEND` |
| `--piv-storage` | (matches backend) | `piv.storage` / `XKEY_PIV_STORAGE` |
| `--storage-path` | empty: resolved by `resolvePIVStoragePath` (`cmd/xkey/cmd/piv.go`) to `<data dir>/piv`; the data directory is `XKEY_DATA_DIR`, else `<xkey-home>/data` | `piv.storage_path` / `XKEY_PIV_STORAGE_PATH` |
| `--tpm-device` | `/dev/tpmrm0` | `piv.tpm_device` / `XKEY_PIV_TPM_DEVICE` |
| `--pkcs11-library` | `/usr/lib/softhsm/libsofthsm2.so` | `piv.pkcs11_library` / `XKEY_PIV_PKCS11_LIBRARY` |
| `--pkcs11-token` | (none) | `piv.pkcs11_token` / `XKEY_PIV_PKCS11_TOKEN` |
| `--pkcs11-pin-stdin` | `false` | `XKEY_PIV_PKCS11_PIN` only (never a config key) |
| `--pkcs11-so-pin-stdin` | `false` | `XKEY_PIV_PKCS11_SO_PIN` only (never a config key) |

The PKCS#11 PIN and Security Officer PIN deliberately have no config-file or
generic-environment surface: they resolve exclusively through
`resolvePIVPKCS11Secret` (`piv.go:557-574`), given `pivPKCS11PINSource` or
`pivPKCS11SOPINSource` (`piv.go:58-71`). It does not call
`pinSource.resolve` (`pin_input.go`); it reads the source's stdin flag and
environment variable itself, the same way: standard input, its trailing
newline removed, when
the command's `--pkcs11-pin-stdin` (or `--pkcs11-so-pin-stdin`) is set, the
bare environment variable otherwise. There is no `--pkcs11-pin` value flag, for
the same reason `pin_input.go` gives for having no `--pin` value flag:
a value on the command line is visible to every other process
on the host via `ps`. `PIVCmd` and its descendants (`list`, `show`, `store`,
`delete`, `export`, `status`, `import`, `generate`, `csr`) declare the stdin
flags as persistent flags; `cert request`/`show`/`export`, `device listen`,
`provision` and `auth login --piv` are sibling command trees that call
`buildPIVConfig`/`buildAuthPIVConfig` too but do not inherit `piv`'s
persistent flags, so on those commands the settings resolve from the
config/environment, and the PKCS#11 PIN resolves from its environment
variable only. `pivConfigString` reads any changed flag of the setting's name
on the command (`commandFlagChanged`), so the root's persistent `--backend`
(`root.go`) still sets the PIV backend on the `cert` verbs, `device listen`
and `provision`, and `device listen`'s own `--tpm-device`
(`device_listen_flags.go`) sets the PIV TPM device. Another exception is the backend of `auth login --piv`: that command declares its
own `--backend` flag (default `software`), which `buildAuthPIVConfig`
always uses, so `XKEY_PIV_BACKEND` has no effect there.

## Tests

`cmd/xkey/cmd/piv_test.go` and the other `piv_*_test.go` files (among them
`piv_pkcs11_commands_test.go`, build tag `pkcs11`: a key generated on a token
is used by a new process), `piv_tpm2_test.go`,
`piv_tpm2_simulator_test.go` (build tags `tpm2 && tpm_simulator`); GUI-side
`pkg/gui/services/piv_service_test.go`, `piv_service_backend_test.go`,
`piv_cert_absent_test.go`, `piv_slot_key_test.go` (export, delete and generate
work on the key of the slot), `piv_slot_choice_test.go` (which key export and
delete choose for a slot); integration coverage under
`test/integration/piv/`. `make integration-test-piv-pkcs11` runs the
`TestPKCS11CertStorage_*` tests there and
`TestPKCS11PIV_KeyOutlivesTheProcess` in `cmd/xkey/cmd`; it needs SoftHSM.
