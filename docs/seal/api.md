# Seal & Auto-Unseal — API

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No network transport serves sealing from xkey. The API is the GUI's Wails
bindings below; the sealers themselves (TPM 2.0 and the other providers)
and the barrier come from the go-xkms SDK, and xkey has no `pkg/seal` of
its own. The barrier's own binding, `BarrierService`, and
`BarrierAutoUnsealService` are listed in [../gui/api.md](../gui/api.md).
Design: [architecture.md](architecture.md). Exported surface, invariants
and tests: [engineering.md](engineering.md).

## GUI binding: `SealService` (`seal_service.go`) — the sealed-blob store

| Capability | Method |
|---|---|
| Sealers available here | `AvailableSealers() []SealerInfo`; a backend whose check failed, panicked or gave no answer is an entry with `available: false` and the reason in `error`, beside the backends that can seal; no client, or a backend that is not registered or cannot seal, is left out. `BestSealer() *SealerInfo` chooses among the available entries |
| Whether sealing works now | `CanSeal() (bool, error)`, for the default backend; a check that failed, panicked or gave no answer is returned as the error; no client, or a backend that is not registered, is `false` without an error |
| List sealed blobs | `ListBlobs() (entries []SealedBlobEntry, retErr error)`; no stored blobs is an empty list, storage that cannot be listed is `ErrSealStorageFailed`; a record that cannot be loaded or has no `backend_id` is logged and left out; the sealed passphrase of an encrypted volume is kept apart and is not listed; until the data directory is open, `ErrSealStorageNotReady` |
| Seal data | `SealData(req *SealRequest) (*SealedBlobEntry, error)` |
| Unseal a blob | `UnsealData(id string, password string) (string, error)` |
| Delete a blob | `DeleteBlob(id string) error`; removes the record first, then the TPM object of a blob sealed on this machine's TPM. If the record cannot be removed, the object stays too. If only the object cannot be removed, the error names it and matches `ErrSealObjectLeft`; a retry in the same run removes it. A record that cannot be read is kept (`ErrSealStorageFailed`), one that can be read but not decoded is deleted |
| Default sealing backend | `DefaultBackend() string`, `SetDefaultBackend(backend string)` |
| Blob directory | `StorageDir() string`; `App` moves the blobs to the data directory with `OpenSealStorage`, a function and not a method, so the window cannot call it |
| Storage backend in use | `Backend() xkms.StorageBackend` |
| Go-side (wiring) | `SetContext`, `SetLocalClient`, `SetClientFunc`, `SetTPMAccessor`, `SetTPMPolicyService`, `SetBackend`, `SetAuditLogger`, `SetPolicy`, `AutoSelectDefault()` |

The Seal view calls `AvailableSealers`, `CanSeal`, `ListBlobs`,
`SealData`, `UnsealData` and `DeleteBlob`. `AdminService`,
`SetupWizardService`, `AutoUnsealService`, `PasswordProtectionService` and
`App` call the default-backend and `CanSeal` methods;
`AutoSelectDefault` is called only by `App` and `SetupWizardService`.

## Other seal bindings

| Service | Methods |
|---|---|
| `SealProtectionService` (`seal_protection_service.go`) | `GetStatus() (*SealProtectionStatus, error)` — whether the UI may reach seal operations; wiring `SetContext`, `SetAuditLogger` |
| `AutoUnsealService` (`auto_unseal_service.go`) | `GetStatus() *AutoUnsealStatus`, `Enable(passphrase, tpmPolicy, backend string) (*AutoUnsealResult, error)`, `Disable() error`, `TryAutoUnseal() *AutoUnsealResult`, `Reseal() error` — the encrypted volume's passphrase sealed to the TPM; wiring `SetContext`, `SetConfigFunc`, `SetConfigSaveFunc`. `Enable`, `Disable` and `Reseal` refuse while another of them runs. When sealing fails, `Enable` returns `ErrAutoUnsealSealFailed` together with the cause. `Disable` deletes the blob, then the settings: if the blob cannot be deleted, the settings stay and `Disable` can be tried again; once the blob is gone, the settings are removed even if `Disable` returns an error. An error that matches `ErrAppConfigEventFailed` means that the configuration was saved and the change is in effect, and only the audit event was not written |

`SealStoreServiceGUI` (`seal_store_service.go`: `Put`, `Get`, `Delete`,
`List`, `Reseal`, `ResealAll`, `GetStatus`) is defined but `App` never
constructs it, so it is not bound.

## Errors

`SealService` sentinels: `ErrSealTPMNotAvailable`, `ErrSealNotSupported`,
`ErrSealCheckFailed`, `ErrSealInvalidLabel`, `ErrSealInvalidData`, `ErrSealBlobNotFound`,
`ErrSealStorageFailed`, `ErrSealDecodeFailed`, `ErrSealMarshalFailed`,
`ErrSealUnmarshalFailed`, `ErrSealPasswordRequired`,
`ErrSealPolicyMismatch`, `ErrSealStorageDirNotSet`,
`ErrSealStorageDirRelative`, `ErrSealBackendNotFound`,
`ErrSealPolicyRequiresTPM`, `ErrSealNoClient`,
`ErrSealBlobBackendIDMissing`, `ErrSealInvalidBlobID`,
`ErrSealStorageNotReady`, `ErrSealObjectLeft`.

`AutoUnsealService` sentinels: `ErrAutoUnsealTPMNotAvailable`,
`ErrAutoUnsealNotConfigured`, `ErrAutoUnsealSealFailed`,
`ErrAutoUnsealUnsealFailed`, `ErrAutoUnsealInvalidPassphrase`,
`ErrAutoUnsealMountFailed`, `ErrAutoUnsealAlreadyMounted`,
`ErrAutoUnsealConfigFuncNil`, `ErrAutoUnsealConfigSaveFuncNil`,
`ErrAutoUnsealResealFailed`.

## See also

- [cli.md](cli.md) — every `xkey barrier` verb and flag
- [user.md](user.md) — task-oriented usage
