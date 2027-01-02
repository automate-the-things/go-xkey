# OATH TOTP/HOTP — API

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No network transport serves OATH: codes are generated in-process. The API
is the GUI's Wails binding `OATHService` and the Go package `pkg/oath`,
which the CLI (`cmd/xkey/cmd/oath.go`), the GUI and the phone bridge
(`pkg/pairing`) use. Design: [architecture.md](architecture.md). Exported
surface, invariants and tests: [engineering.md](engineering.md).

## GUI binding: `OATHService` (`oath_service.go`)

| Capability | Method |
|---|---|
| List accounts | `ListAccounts() ([]OATHAccount, error)` |
| Add from an `otpauth://` URI | `AddAccount(uri string) (*OATHAccount, error)`, `AddAccountFromURI(uri string) (*OATHAccount, error)` |
| Add a scanned `otpauth://` URI to a chosen backend | `AddScannedAccount(uri, backendID string) (*OATHAccount, error)`; an empty `backendID` is the default backend |
| Add a TOTP account by hand (algorithm SHA1) | `AddAccountManual(accountName, issuer, secret string, digits, period int, backendID string) (*OATHAccount, error)`; an empty `backendID` is the default backend |
| Scan a QR code on a display | `ScanQR(displayIndex int) (*QRScanResult, error)` |
| Delete an account | `DeleteAccount(id string) error` |
| Generate a code | `GenerateTOTP(id string) (*TOTPCode, error)`, `GenerateHOTP(id string) (*HOTPCode, error)`; the OATH view calls it for **Next code** |
| Wiring (Go-side) | `SetContext`, `SetStore`, `SetAuditLogger` |

`App` builds the store with `oath.OpenStores` (one partition per
OATH-capable backend) and hands it to `SetStore`.

## Package API: `pkg/oath`

| Area | Exported names |
|---|---|
| Credential | `NewCredential(name, issuer, otpType string) (*Credential, error)`, `NewCredentialFromManualEntry(accountName, issuer, secret string) (*Credential, error)`, `ParseURI(uri string) (*Credential, error)`, `(*Credential).ToURI`, `Validate`, `SetSecret`, `Secret`, `HasSecret`, `Destroy`, `MarshalJSON`, `UnmarshalJSON`, `GenerateSecret(length int) (string, error)`, `GenerateCredentialID(issuer, accountName string) string` |
| Credential constants | `TypeTOTP`, `TypeHOTP`, `AlgorithmSHA1`, `AlgorithmSHA256`, `AlgorithmSHA512`, `DefaultDigits`, `DefaultPeriod`, `DefaultAlgorithm` |
| Codes | `NewGenerator(cred *Credential) (*Generator, error)`; `(*Generator).Generate`, `GenerateAt`, `GenerateCounter`, `Validate`, `ValidateWithSkew`, `TimeRemaining`, `Counter`, `IncrementCounter` |
| Stores | the `Store` interface (`Add`, `Get`, `List`, `Update`, `UseCounter`, `Delete`, `Close`), implemented by `NewFileStore(path string) (*FileStore, error)`, `NewMemoryStore() *MemoryStore`, `NewBackendStore(backend xkms.StorageBackend, prefix string) (*BackendStore, error)` and `NewCompositeStore(defaultStore string) *CompositeStore` (`Register`, `Unregister`, `SetDefault`, `AddContext`) |
| Partitions | `OpenStores(storage xkms.StorageBackend, path string, ids []string, defaultID string) (*CompositeStore, error)`, `FilePartitionPath(path, id string) (string, error)`, the constant `DefaultBackendID` (`software`) |

A store shares no credential with its caller:

- `Get` and `List` return copies. The caller calls `Destroy` on each one.
- `Add` and `Update` keep a copy. The caller calls `Destroy` on its own.
- A changed copy reaches the store only through `Update` or `UseCounter`.

Before a HOTP code is shown, `UseCounter` saves that its counter is used.
When it returns an error, do not show the code. `ErrCounterChanged` means
that another program used the counter or replaced the account: call `Get`
again and make a new code. `Update` does not set the counter of a secret
back.

`UseCounter` takes only a HOTP account. For any other type it returns an
error and changes nothing.

Open a barrier store with `OpenStores` and a path. The path names the lock
file that all programs share (`oath.json.lock`). A store without a path, or
one from `NewBackendStore`, returns an error from `UseCounter`. When its
backend also has no conditional write (`CompareAndSwapper`), `Update` and
`Delete` return an error too.

`CompositeStore.Add` locks and reads every registered store before it adds.
When one of them cannot be locked or read, it adds nothing.

## Errors

`pkg/oath` sentinels, for `errors.Is`:

- Credential: `ErrInvalidCredential`, `ErrInvalidSecret`, `ErrInvalidType`,
  `ErrInvalidAlgorithm`, `ErrAlgorithmNotFIPSApproved`,
  `ErrSecretTooShortForFIPS`, `ErrInvalidDigits`, `ErrInvalidPeriod`,
  `ErrInvalidURI`, `ErrCredentialExists`, `ErrCredentialNotFound`,
  `ErrProtectedMemory`
- Codes: `ErrInvalidCode`, `ErrCodeExpired`
- Stores: `ErrStoreNotInitialized`, `ErrStoreClosed`, `ErrStoreNotFound`,
  `ErrNilBackend`, `ErrBackendStoreClosed`, `ErrDuplicateCredential`,
  `ErrCounterChanged`
- Partitions (`backends.go`): `ErrInvalidBackendID` (a backend id that is
  empty or holds anything but letters, digits, `-`, `_`, `.`),
  `ErrBackendStoreOpen` (one backend's store cannot be opened),
  `ErrInvalidStorePath` (a file store path that is empty or whose file name
  holds `@`, the partition separator)

The typed errors `DetailError`, `SentinelCauseError`, `WrappedError` and
`BackendError` carry context and unwrap to their cause; `MessageError`
carries a message only and does not unwrap.

`OATHService` sentinels: `ErrOATHStoreNotSet`, `ErrOATHInvalidURI`,
`ErrOATHInvalidID`, `ErrOATHAccountNotFound`, `ErrOATHGenerateFailed`,
`ErrOATHQRNotFound`, `ErrOATHQRInvalidURI`, `ErrOATHQRScanFailed`,
`ErrOATHMissingSecret`.

## See also

- [cli.md](cli.md) — every `xkey oath` verb and flag
- [../gui/api.md](../gui/api.md) — every other bound GUI service
