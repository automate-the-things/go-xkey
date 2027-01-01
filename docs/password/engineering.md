# Static Passwords — Engineering

> **Status: NORMATIVE** · Feature: `password` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

See [architecture.md](architecture.md) for the store hierarchy and the
"store location vs. session state" split before reading this document.

## Exported surface: store (root module, reached via `go-xkms/sdk/go`/`pkg/staticpw`)

`pkg/staticpw/lib.go` re-exports the go-xkms root module's `pkg/staticpw`
through `go-xkms/sdk/go/staticpw.go` under a flat `xkms.StaticPassword*`
namespace (xkey imports go-xkms only through its `go-xkms/sdk/go` module):

```go
// pkg/staticpw (all type aliases / re-exported vars)
type StaticPassword = xkms.StaticPassword
type Store = xkms.StaticPasswordStore
type DAOStore = xkms.StaticPasswordDAOStore
type ExpiryChecker = xkms.StaticPasswordExpiryChecker
type TeamStore = xkms.StaticPasswordTeamStore       // used by the GUI's team list; no CLI
type TeamEntity = xkms.StaticPasswordTeamEntity
type DAOTeamStore = xkms.StaticPasswordDAOTeamStore

var NewStore = xkms.NewStaticPasswordStore             // (*qrdbsdk.DAOFactory) (*DAOStore, error)
var NewTenantStore = xkms.NewStaticPasswordTenantStore // (*qrdbsdk.DAOFactory, tenantID)
var NewExpiryChecker = xkms.NewStaticPasswordExpiryChecker
var GeneratePassword = xkms.GenerateStaticPassword
var GenerateID = xkms.GenerateStaticPasswordID
var NewDAOTeamStore = xkms.NewStaticPasswordDAOTeamStore // (*qrdbsdk.DAOFactory)

// NewBackendStore opens a DAOStore over the barrier or file backend xkey
// keeps its data in, through xkms.NewBackendDAOFactory.
func NewBackendStore(backend xkms.StorageBackend) (*DAOStore, error)
```

It also re-exports the constants `CharsetAlphanumeric`, `CharsetAll`,
`DefaultLength`, `MinLength` and `MaxLength`, and these errors:
`ErrStoreClosed`, `ErrPasswordNotFound`, `ErrPasswordExists`,
`ErrInvalidPassword`, `ErrInvalidName`, `ErrEmptyPassword`,
`ErrGenerateFailed`, `ErrInvalidLength`, `ErrInvalidCharset`,
`ErrMarshalFailed`, `ErrUnmarshalFailed`, `ErrFolderEmpty`,
`ErrMoveToSameFolder`, `ErrPasswordReadOnly`.

xkey has no go-qrdb node, so every store persists as go-qrdb DAO records
served from its own storage backend: `xkms.NewBackendDAOFactory` adapts the
backend to a KVStore (`xkms.NewKVStoreAdapter`) and serves every database from
it. Creates are atomic conditional writes, so the backend must offer
`CompareAndSwap`/`CompareAndDelete`; the file backend and the barrier backend
(`seal.BarrierBackend`) both do.

`StaticPassword` fields (`go-xkms/pkg/staticpw/types.go`): `ID`, `Name`,
`Title`, `Username`, `Password`, `URL`, `MatchPatterns []string`, `Notes`,
`FolderPath`, `ExpiresAt time.Time`, `CreatedAt`/`UpdatedAt`, `ReadOnly
bool`, `OwnerID`, `Shared bool`, `Attributes map[string]string`.

`Store` interface (`go-xkms/pkg/staticpw/store.go`): `Add`, `Get`,
`List`, `Update`, `Delete`, `ForceDelete`, `ListByFolder`,
`ListByFolderDirect`, `ListFolders`, `CreateFolder`, `RemoveFolder`,
`MoveToFolder`, `Close`. `DAOStore` (`store.go`) is the concrete type
every constructor above returns.

Constants: `xkms.StaticPasswordCharsetAll`,
`StaticPasswordCharsetAlphanumeric`, `StaticPasswordDefaultLength` (32),
`StaticPasswordMinLength`/`MaxLength` (8/128) — `go-xkms/sdk/go/staticpw.go`.

## Exported surface: CLI (`cmd/xkey/cmd/password.go`, `password_vault*.go`, `touch.go`)

```go
// password.go
type PasswordStoreClientService interface {
	Connect(ctx context.Context) error
	Close() error
	PasswordStoreUnlock(ctx context.Context, req *transport.PasswordStoreUnlockRequest) error
	PasswordStoreLock(ctx context.Context) error
	PasswordStoreStatus(ctx context.Context) (*transport.PasswordStoreStatusResponse, error)
	PasswordStoreSetAccessMode(ctx context.Context, req *transport.PasswordStoreSetAccessModeRequest) error
	PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error)
	PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error)
	PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error)
	PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error
	PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error)
}
// localPasswordStore embeds *xkms.StaticPasswordDAOStore and owns the file
// backend it opened; its Close closes the store, then the backend.
func openPasswordStore(storePath string) (*localPasswordStore, error)
func connectPasswordStore() (PasswordStoreClientService, error)
type PasswordStoreError struct{ Operation, Message string; Err error }
```

`transport.PasswordService`, `PasswordStoreUnlockRequest`,
`PasswordStoreStatusResponse`, `PasswordStoreSetAccessModeRequest`
(`go-xkms/sdk/go/transport/client.go`, `go-xkms/sdk/go/transport/types.go`), with
the `PasswordVault*` request and response types, are the wire types the
CLI's session and vault verbs and `StaticPasswordService` both use
to talk to an `xkmsd` server.

## Exported surface: GUI (`pkg/gui/services/staticpw_service.go`)

```go
func NewStaticPasswordService(store staticpw.Store) *StaticPasswordService
func (s *StaticPasswordService) SetContext(ctx context.Context)
func (s *StaticPasswordService) SetStore(store staticpw.Store)
func (s *StaticPasswordService) SetClient(c transport.Client)
func (s *StaticPasswordService) SetAuditLogger(l audit.Logger)

// CRUD
//
// loadedAt is the updated_at of the entry as the caller loaded it (RFC 3339
// with nanoseconds). When no entry has the ID, the call fails with
// errStaticPWEntryChanged, which wraps staticpw.ErrPasswordNotFound; when the
// entry has another version, with errStaticPWEntryEdited. Nothing is written
// then. In a delete, loadedAt may be empty only with a name; an argument in the
// form of an ID (16 hex digits) is never taken for a name.
func (s *StaticPasswordService) ListPasswords() ([]StaticPasswordEntry, error)
func (s *StaticPasswordService) GetPassword(idOrName string) (*StaticPasswordEntry, error)
func (s *StaticPasswordService) AddPassword(params AddPasswordParams) (*StaticPasswordEntry, error)
func (s *StaticPasswordService) UpdatePassword(params UpdatePasswordParams, loadedAt string) error
func (s *StaticPasswordService) DeletePassword(idOrName, loadedAt string) error
func (s *StaticPasswordService) DeletePasswordForce(idOrName, loadedAt string) error
func (s *StaticPasswordService) GeneratePassword(length int, charset string) (string, error)
func (s *StaticPasswordService) Generate(length int, upper, lower, digits, symbols bool) (string, error)
func (s *StaticPasswordService) SearchPasswords(query string) ([]StaticPasswordEntry, error)

// Folders
func (s *StaticPasswordService) ListFolders() ([]string, error)
func (s *StaticPasswordService) CreateFolder(path string) error
func (s *StaticPasswordService) ListPasswordsByFolder(folderPath string) ([]StaticPasswordEntry, error)
func (s *StaticPasswordService) MovePassword(id, folderPath, loadedAt string) error
// RenameFolder moves every entry and subfolder, empty ones included. It changes
// nothing when an entry in the folder or a subfolder is read-only
// (ErrStaticPWReadOnly), when a moved entry would get the name and folder of
// another entry, upper and lower case being equal
// (staticpw.ErrPasswordExists), or when a path is empty
// (ErrStaticPWInvalidFolderPath). It also refuses when an entry may come from
// an interrupted rename that this process cannot account for
// (errStaticPWRenameInterrupted). Entries move one at a time; when a step
// fails, the finished steps are taken back, and those that cannot be taken back
// are tried again before the next rename. No other change made through the
// service overlaps a rename.
func (s *StaticPasswordService) RenameFolder(oldPath, newPath string) error
// DeleteFolder deletes the entries of the folder and its subfolders, then
// removes the folder and every subfolder, empty ones included. It deletes
// nothing when one of the entries is read-only (ErrStaticPWReadOnly), or when
// the entries or folders cannot be listed. When a
// subfolder cannot be removed, the others are still removed and the error is
// returned.
func (s *StaticPasswordService) DeleteFolder(folderPath string) error

// Backup / restore (encrypted file, GUI-only)
func (s *StaticPasswordService) BackupPasswords(filePath string, encrypt bool, algorithm, password string) error
func (s *StaticPasswordService) RestorePasswords(filePath string, encrypted bool, algorithm, password string) (int, error)
func (s *StaticPasswordService) SaveBackupFileAs() (string, error)
func (s *StaticPasswordService) OpenBackupFileDialog() (string, error)

// Import (KeePass KDBX / CSV / XML, GUI-only; pkg/pwimport). The
// package's Parser.Parse, Importer.Import, Importer.Preview and
// ParsedEntry.ToStaticPassword take a context.Context as their first
// argument, because each password is sealed into protected memory under it.
//
// With ImportOptions.ImportTOTP on, the importer creates the OATH account of an
// entry with an otpauth URL in the store given to Importer.SetAccountStore
// (every oath.Store fits), and counts it in TOTPImported only when it was
// created. When it cannot be created, the password stays imported and the
// result has an error line for that entry. The error never quotes the URL or
// its secret. An account that was created but not recorded in the audit log
// counts in TOTPImported and has an error line with ErrAccountNotRecorded.
//
// The app gives the service its open OATH store with SetImportAccountStore, a
// function and not a method, so that the window does not bind it. Without a
// store, the result reports 0 accounts and ErrNoAccountStore for each such
// entry whose password was imported. There is no CLI import command.
//
// When the context of Importer.Import ends, the import stops. The entry it is
// at and each later one count as failed, with ErrImportStopped. An entry whose
// password was saved by then counts as imported, and its account is reported as
// not created. An import stopped before the file is read returns
// ErrImportStopped and no result.
func (s *StaticPasswordService) OpenImportFileDialog() (string, error)
func (s *StaticPasswordService) PreviewImport(params ImportParams) (*ImportPreviewResult, error)
// ImportPasswords with OverwriteDuplicates replaces an existing entry in place;
// when the write fails, the old entry stays. A read-only entry is not replaced:
// the new one counts as failed, with pwimport.ErrReadOnlyEntry.
// SkipDuplicates comes before OverwriteDuplicates.
//
// It returns ErrStaticPWImportsShutDown when the app is closing, and
// ErrStaticPWImportsLocked when the data directory is not the one the stores
// were opened on: the volume is locked or being locked, or it was created,
// replaced or wiped. Each write of an import holds the data directory open under
// the shared lock of internal/datadir. A write that cannot take the lock, or that
// finds another directory or volume, is refused, and the import stops.
func (s *StaticPasswordService) ImportPasswords(params ImportParams) (*ImportResult, error)
func (s *StaticPasswordService) GetSupportedImportFormats() []string
func SetImportAccountStore(svc *StaticPasswordService, accounts pwimport.AccountStore)
// StopPasswordImports refuses each new import and each further write, for good.
// ShutdownPasswordImports does the same and waits, at most timeout, for a write
// in progress.
func StopPasswordImports(svc *StaticPasswordService)
func ShutdownPasswordImports(svc *StaticPasswordService, timeout time.Duration) error

// Session (talks to an xkmsd server via transport.Client, same as the CLI)
func (s *StaticPasswordService) Unlock(passphrase string) error
func (s *StaticPasswordService) Lock() error
func (s *StaticPasswordService) GetStoreStatus() (*PasswordStoreStatus, error)
func (s *StaticPasswordService) SetAccessMode(mode string) error

// Personal vault (staticpw_vault.go)
func (s *StaticPasswordService) VaultStatus() (*PasswordVaultStatus, error)
func (s *StaticPasswordService) EnrollPassphrase(passphrase, label string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) RotatePassphrase(factorID, passphrase, label string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) RemoveVaultFactor(factorID string) error
func (s *StaticPasswordService) RecoverWithPassphrase(recoveryCode, passphrase, label string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) EnrollPasskey(label, pin string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) UnlockWithPasskey(pin string) error
func (s *StaticPasswordService) RecoverWithPasskey(recoveryCode, label, pin string) (*PasswordVaultEnrollResult, error)

// Key factors (staticpw_vault_keyfactor.go)
func (s *StaticPasswordService) EnrollKeyFactor(factor, backend, keyID, tpmPolicy, label string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) RecoverWithKeyFactor(recoveryCode, factor, backend, keyID, tpmPolicy, label string) (*PasswordVaultEnrollResult, error)
func (s *StaticPasswordService) UnlockWithKeyFactor() error

// Browser unlock requests from the web console (staticpw_vault_bridge.go)
func (s *StaticPasswordService) SetEventEmitter(fn func(events.Event))
func (s *StaticPasswordService) BrowserUnlockWithKeyFactor(ctx context.Context, origin string, fingerprints []string) error
func (s *StaticPasswordService) ApproveBrowserVaultRequest(id string) error
func (s *StaticPasswordService) DenyBrowserVaultRequest(id string) error
func ConsoleOriginAllowed(origin, rpID string) bool
```

### Encrypted backup format

`BackupPasswords(..., encrypt=true, ...)` writes a JSON envelope, not raw
ciphertext (`pkg/gui/services/staticpw_backup.go`):

```json
{"magic": "XKPW", "version": 2, "algorithm": "aes-256",
 "kdf": {"version": 1, "algorithm": "Argon2id", "salt": "<32 bytes>",
         "time": 3, "memory_kib": 65536, "threads": 4, "key_length": 32},
 "ciphertext": "<12-byte nonce, AES-GCM ciphertext, tag>"}
```

- There is no separate nonce field. `cipher.NewGCMWithRandomNonce` makes the
  nonce and puts it at the start of `ciphertext`.
- The key comes from `backup.NewPasswordKey` (`pkg/backup/key.go`), the
  one password KDF every xkey backup uses: the canonical
  `xkms.NewFIPSAwareHasher` (`go-xkms/sdk/go/kdf.go`, backed by
  `go-xkms/pkg/crypto/kdf/hasher.go`) — Argon2id t=3, m=64 MiB, p=4 over a
  fresh 32-byte random salt, or PBKDF2-SHA256 (600 000 iterations) when the
  Go FIPS 140 module is enabled. `aes-128`/`aes-192` use the leading 16/24
  bytes of the 32-byte output (`staticpw_backup.go`).
- The header (magic, version, algorithm, KDF record) is the AES-GCM
  additional data (`staticpw_backup.go`), so any header edit fails
  authentication. A KDF record whose costs differ from the ones its version
  pins is refused before derivation (`go-xkms/pkg/crypto/kdf/hasher.go`), so
  a tampered file can neither weaken the KDF nor demand unbounded memory.
- `RestorePasswords` requires the selected algorithm to match the header
  (`staticpw_backup.go`).
- The Wails binding receives the password as a JSON-decoded `string`; the
  service copies it to a `[]byte` for the derivation and wipes that copy
  with `enclave.Wipe`, as it does the plaintext entry JSON
  (`staticpw_service.go`).
- **No backward compatibility.** Encrypted backups in the older
  unsalted format (raw `nonce||ciphertext` under an unsalted SHA-256 of the
  password) are refused with `ErrRestoreLegacyFormat`, never migrated.
  Version 1 envelopes are refused with `ErrRestoreUnsupportedVersion`.
  Re-export them from a store that holds the passwords.
- A restore skips an entry when the store has one with the same name and
  folder. An entry that the store refuses does not stop the others: the error
  then says how many were restored and how many were not, and names each
  refused entry with its cause.

`StaticPasswordEntry` mirrors `StaticPassword` without `OwnerID`, `Shared` and
`Attributes`, plus computed fields
(`IsExpired`, `DaysUntilExpiry`) for the frontend
(`staticpw_service.go`).

## Exported surface: virtual keyboard (`pkg/keyboard`)

USB Boot Protocol keyboard over Linux UHID: `VendorIDKeyboard = 0xF1D0`,
`ProductIDKeyboard = 0x0004` (`pkg/keyboard/keyboard.go`). Types keystrokes
with a 5ms inter-keystroke delay (`KeystrokeDelay`); supports the printable-ASCII US layout.
Driven by `xkey touch` and `xkey password type` through the daemon's IPC
`touch`/`type_password` messages — see
[autofill/engineering.md](../autofill/engineering.md) for the IPC message
type constants shared with the extension protocol.

## Invariants

- **The store's location and its session state are answered by different
  authorities.** `list`/`status`/`add`/`get`/`remove` never require an
  `xkmsd` server; `unlock`/`lock`/`access-mode`, the `vault` verbs, and
  `status --source xkmsd` always do (`cmd/xkey/cmd/password.go`, doc comment on
  `PasswordCmd`).
- **Password values never cross the daemon IPC socket.**
  `resolvePasswordList` asks the daemon first and, when `--show-passwords`
  is set and a daemon answered, returns `ErrPasswordValuesNotOverIPC`
  instead of its list (`password.go`, `resolvePasswordList`). With no
  daemon, or one that does not serve live state, `--source auto` reads the
  values from disk; only the on-disk path can reveal a value.
- **`pkg/staticpw` has no field-level encryption or store-level session
  type.** See architecture.md. Do not assume a
  field-level `ENC:` prefix appears in an `xkey`-written entry; a written
  entry's `Password` field is plaintext JSON unless the underlying
  `storage.Backend` itself encrypts (the barrier).
- **A read of a listed password's plaintext is defused after display.**
  The CLI wraps each on-disk value in a `*secure.Secret` and calls
  `entry.Password.Destroy()` immediately after writing it
  (`password.go`, `runPasswordList`) — it is never held as a bare Go string
  longer than the write.

## Errors

`cmd/xkey/cmd/password.go`:

| Sentinel | Meaning |
|---|---|
| `ErrPasswordMissingName`, `ErrPasswordMissingSource`, `ErrPasswordMutuallyExclusive` | `add` argument validation |
| `ErrPasswordMissingRemoveArg`, `ErrPasswordMissingGetArg`, `ErrPasswordMissingTypeArg` | Missing positional argument |
| `ErrPasswordStoreOpenFailed`, `ErrPasswordAddFailed`, `ErrPasswordListFailed`, `ErrPasswordGetFailed`, `ErrPasswordDeleteFailed`, `ErrPasswordGenerateFailed` | Store operation failures |
| `ErrPasswordNotFound` | Declared, but no verb returns it. A lookup miss is `ErrPasswordGetFailed` or `ErrPasswordDeleteFailed`, which wraps the store's `ErrStaticPasswordNotFound` |
| `ErrPasswordTypeFailed` | `type` IPC failure |
| `ErrTouchFailed` | `touch` IPC failure (`touch.go`) |
| `ErrTouchDaemonNotRunning` | `type` or `touch` with no daemon running (`touch.go`) |
| `ErrPasswordUnlockFailed`, `ErrPasswordLockFailed`, `ErrPasswordStatusFailed`, `ErrPasswordAccessModeFailed` | Session verb failures against `xkmsd` |
| `ErrPasswordInvalidMode`, `ErrPasswordMissingMode` | `access-mode` argument validation |
| `ErrPasswordStdinEmpty`, `ErrPasswordStdinRead` | `add --password-stdin` read nothing or failed |
| `ErrPasswordMissingPassphrase`, `ErrPasswordPassphraseStdinEmpty` | `unlock` or a `vault` verb with no passphrase (`password_vault.go`) |
| `ErrPasswordMissingFactorID`, `ErrPasswordMissingRecoveryCode`, `ErrPasswordRecoveryCodeStdinEmpty`, `ErrPasswordVaultSingleStdin`, `ErrPasswordVaultStdinRead` | `vault` verb argument validation (`password_vault.go`) |
| `ErrPasswordVaultStatusFailed`, `ErrPasswordVaultEnrollFailed`, `ErrPasswordVaultRotateFailed`, `ErrPasswordVaultRemoveFailed`, `ErrPasswordVaultRecoverFailed` | `vault` verb failures against `xkmsd` (`password_vault.go`) |
| `ErrPasswordPINWithoutPasskey`, `ErrPasswordPasskeyPINRequired`, `ErrPasswordPasskeySingleStdin`, `ErrPasswordPasskeyWithPassphrase`, `ErrPasswordVaultRotatePasskey` | `--passkey` validation (`password_vault_passkey.go`) |
| `ErrPasswordKeyBackendRequired`, `ErrPasswordKeyFactorConflict`, `ErrPasswordKeyStoreUnavailable` | `--key-factor`/`--key` validation and key store access (`password_vault_keyfactor.go`) |
| `ErrPasswordConnectFailed` | Could not connect to the `xkmsd` session server |
| `ErrPasswordValuesNotOverIPC` | `--show-passwords` requested against the daemon; re-run with `--source disk` |

`go-xkms/pkg/staticpw` (`go-xkms/sdk/go/staticpw.go`, re-exported as
`xkms.StaticPassword*`): `ErrStaticPasswordEmpty`,
`ErrStaticPasswordFolderEmpty`, `ErrStaticPasswordAliasNameEmpty`,
`ErrStaticPasswordTeamNotFound`, `ErrStaticPasswordTeamExists`,
`ErrStaticPasswordInvalidTenantID`, `ErrStaticPasswordInvalidUserID`,
`ErrStaticPasswordGenerateFailed`,
`ErrStaticPasswordInvalidCharset`, `ErrStaticPasswordInvalidLength`,
`ErrStaticPasswordInvalidName`, `ErrStaticPasswordInvalid`,
`ErrStaticPasswordMarshalFailed`, `ErrStaticPasswordMoveToSameFolder`,
`ErrStaticPasswordExists`, `ErrStaticPasswordNotFound`,
`ErrStaticPasswordReadOnly`, `ErrStaticPasswordStoreClosed`,
`ErrStaticPasswordUnmarshalFailed`.

`pkg/gui/services/staticpw_service.go`: `ErrStaticPWStoreNotSet`,
`ErrStaticPWInvalidID`, `ErrStaticPWInvalidName`,
`ErrStaticPWInvalidFolderPath`, `ErrStaticPWInvalidExpiresAt`,
`ErrStaticPWReadOnly`, `ErrStaticPWNoClient`,
`ErrStaticPWInvalidAccessMode`, `ErrStaticPWInvalidGenerateLength`,
`ErrStaticPWBarrierSealed`, `ErrStaticPWImportsShutDown`,
`ErrStaticPWImportsLocked`; unexported `errStaticPWEntryChanged`,
`errStaticPWEntryEdited`, `errStaticPWRenameInterrupted`.
`pkg/gui/services/staticpw_vault.go`:
`ErrStaticPWFactorIDRequired`, `ErrStaticPWPassphraseRequired`,
`ErrStaticPWRecoveryCodeRequired`, `ErrStaticPWSecurityKeyPINRequired`,
`ErrStaticPWSecurityKeyPINSealFailed`, `ErrStaticPWSecurityKeyUnavailable`.
`pkg/gui/services/staticpw_vault_bridge.go`:
`ErrBrowserVaultOriginRefused`, `ErrBrowserVaultNoKeyFactor`,
`ErrBrowserVaultUserMismatch`, `ErrBrowserVaultDenied`,
`ErrBrowserVaultApprovalTimeout`, `ErrBrowserVaultRequestNotFound`.

`pkg/gui/services/staticpw_backup.go` (encrypted backup):
`ErrRestoreLegacyFormat` (not a salted `XKPW` envelope, including every
file in the older unsalted format), `ErrRestoreUnsupportedVersion`,
`ErrRestoreAlgorithmMismatch` (selected algorithm differs from the header),
`ErrRestoreKeyDerivationFailed` (KDF record missing, invalid or altered;
wraps `xkms.ErrPasswordHashParamsMismatch`). A wrong password or a
tampered header/ciphertext is `ErrRestoreDecryptFailed`
(`pkg/gui/services/errors.go`). That file also has `ErrBackupInvalidPath`,
`ErrBackupPasswordRequired`, `ErrBackupInvalidAlgorithm`, `ErrBackupFailed`,
`ErrRestoreInvalidPath`, `ErrRestoreParseFailed` and `ErrRestoreFailed`.

## Configuration

| Setting | Resolution | Notes |
|---|---|---|
| Store path | `--store` flag (unset default resolves to `~/.xkey/data/staticpw` via `featureDataDir`, `datadir.go`) | Same flag name across `add`/`list`/`get`/`remove`/`status` |
| `--source` (`list`) | `auto`→ daemon, then disk | `daemon`/`disk` force one |
| `--source` (`status`) | `auto`→ daemon, then disk; `xkmsd` reads the session server | The only verb that accepts `xkmsd` |
| `xkmsd` endpoint | `--xkmsd-url` / `XKMSD_URL` or `XKEY_XKMSD_URL` / config, resolved by `newXKMSdClient` (shared helper, `xkmsd_client.go`) | Required for `unlock`/`lock`/`access-mode`, the `vault` verbs, and `status --source xkmsd` |
| `fido2` daemon's password store | `--password-store` flag only (unset default resolves to the same `~/.xkey/data/staticpw`) | `xkey fido2` opens this store for `touch`/`password type` requests. `viper.BindPFlag("fido2.password_store", ...)` (`fido2.go`) is on the global Viper singleton, which is never wired to `AutomaticEnv`/`SetEnvPrefix`, so `XKEY_FIDO2_PASSWORD_STORE` does nothing |

## Tests

The unit test files carry no build tags of their own; the Makefile runs them
under `TEST_TAGS` (`production codec_json tpm_simulator`, plus the PKCS#11,
WebKit and object-store tags it detects).

| File | Covers |
|---|---|
| `go-xkms/pkg/staticpw/*_test.go` (root module) | `StaticPassword` validation, `DAOStore`/scoped/team/tenant behavior, `TenantPasswordStoreManager` session-lock state |
| `pkg/staticpw/lib_test.go` | `NewBackendStore` |
| `cmd/xkey/cmd/password_test.go`, `password_ssh_cert_test.go`, `password_render_test.go`, `password_failures_test.go` | CLI verbs, `--source` resolution, IPC-vs-disk list/status behavior, failures of the verbs |
| `cmd/xkey/cmd/password_vault_test.go`, `password_vault_passkey_test.go`, `password_vault_keyfactor_test.go`, `password_vault_failures_test.go` | `vault` verbs, passkey and key-factor flags, failures of the verbs |
| `cmd/xkey/cmd/touch_test.go`, `touch_cov_test.go` | `xkey touch` IPC round-trip |
| `pkg/gui/services/staticpw_service_test.go`, `staticpw_service_coverage_test.go` | GUI CRUD, folders, backup/restore, import, session verbs |
| `pkg/gui/services/staticpw_service_audit_test.go` | The audit records of the GUI's password verbs |
| `pkg/gui/services/staticpw_import_test.go`, `staticpw_import_accounts_test.go` | GUI import: formats, preview, duplicates, the OATH accounts, the stop when the app closes |
| `pkg/gui/services/barrier_staticpw_test.go` | The password store over the barrier |
| `pkg/gui/services/staticpw_vault*_test.go` | GUI vault, passkey, key-factor and browser-unlock bridge |
| `pkg/gui/services/staticpw_backup_test.go` | Encrypted backup: round trip per algorithm, salt and KDF parameters in the header, fresh salt/key/ciphertext per backup, wrong password, legacy unsalted file and version 1 envelope refused, tampering (salt, costs, version, algorithm, ciphertext, AAD) |
| `pkg/pwimport/*_test.go` | KDBX/CSV/XML parsers |
| `pkg/pwimport/importer_test.go` | The importer: format detection, duplicates, overwrite, preview, target folder |
| `pkg/pwimport/importer_test.go` | The OATH accounts of an import: created and counted, invalid URL, existing account kept, store error not quoted, no account store |
| `test/integration/password/` | The CLI end to end (`integration` tag); the `vault_*_test.go` files also need the `passwordvault` tag |

Run them through the Makefile:

```
make test-staticpw                                    # ./pkg/staticpw/...
make test GO_TEST_PKGS="./cmd/xkey/cmd/... ./pkg/gui/services/..."
make integration-test-password                        # ./test/integration/password/...
```
