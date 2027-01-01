# OATH TOTP/HOTP — Engineering

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

See [architecture.md](architecture.md) for the component map before reading
this document.

## Exported surface: `pkg/oath`

```go
// credential.go
const TypeTOTP, TypeHOTP = "totp", "hotp"
const AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512 = "SHA1", "SHA256", "SHA512"
const DefaultDigits, DefaultPeriod, DefaultAlgorithm = 6, 30, AlgorithmSHA1
type Credential struct {
	ID, Name, Issuer, AccountName string
	Type, Algorithm                string // "totp"|"hotp"; "SHA1"|"SHA256"|"SHA512"
	Digits, Period                 int
	Counter                        uint64
	CreatedAt                      time.Time
	BackendID                      string // empty == default store
	// secret is unexported; see SetSecret/Secret.
}
func NewCredential(name, issuer, otpType string) (*Credential, error)
func NewCredentialFromManualEntry(accountName, issuer, secret string) (*Credential, error)
func ParseURI(uri string) (*Credential, error)
func GenerateSecret(length int) (string, error)
func GenerateCredentialID(issuer, accountName string) string
func (c *Credential) SetSecret(secret []byte) error // copies; the caller wipes secret
func (c *Credential) Secret() ([]byte, error)       // caller-owned copy, nil when unset
func (c *Credential) HasSecret() bool
func (c *Credential) Destroy() // releases the secret; safe on nil and twice
func (c *Credential) ToURI() (string, error) // embeds the secret
func (c *Credential) Validate() error
func (c *Credential) MarshalJSON() ([]byte, error)
func (c *Credential) UnmarshalJSON(data []byte) error

// generator.go
type Generator struct{ /* wraps a *Credential */ }
func NewGenerator(cred *Credential) (*Generator, error)
func (g *Generator) Generate() (string, error)
func (g *Generator) GenerateAt(t time.Time) (string, error)
func (g *Generator) GenerateCounter(counter uint64) (string, error)
func (g *Generator) Validate(code string) error
func (g *Generator) ValidateWithSkew(code string, skew int) error
func (g *Generator) TimeRemaining() int
func (g *Generator) Counter() uint64
func (g *Generator) IncrementCounter()

// store.go
type Store interface {
	Add(cred *Credential) error               // stores a copy
	Get(idOrName string) (*Credential, error) // a copy; the caller destroys it
	List() ([]*Credential, error)             // copies; the caller destroys each
	Update(cred *Credential) error            // stores a copy, never lowers the counter of a secret
	UseCounter(cred *Credential) error        // call before a HOTP code is shown
	Delete(idOrName string) error
	Close() error
}
type FileStore struct{ /* JSON file */ }
func NewFileStore(path string) (*FileStore, error)
type MemoryStore struct{ /* in-memory, for tests */ }
func NewMemoryStore() *MemoryStore

// backend_store.go
type BackendStore struct{ /* wraps xkms.StorageBackend */ }
func NewBackendStore(backend xkms.StorageBackend, prefix string) (*BackendStore, error) // no lock file: UseCounter fails, and Update and Delete need a CompareAndSwapper

// composite_store.go
type CompositeStore struct{ /* routes by Credential.BackendID */ }
func NewCompositeStore(defaultStore string) *CompositeStore
func (c *CompositeStore) Register(backendID string, store Store)
func (c *CompositeStore) Unregister(backendID string)
func (c *CompositeStore) SetDefault(backendID string)
func (c *CompositeStore) AddContext(ctx context.Context, cred *Credential) error // Add that writes nothing once ctx has ended

// backends.go -- one partition per OATH-capable backend (architecture.md)
const DefaultBackendID = "software"
func OpenStores(storage xkms.StorageBackend, path string, ids []string, defaultID string) (*CompositeStore, error)
func FilePartitionPath(path, id string) (string, error)

// errors.go -- typed wrappers; all but MessageError (which wraps nothing)
// unwrap to the error they wrap
type BackendError struct{ Err error; BackendID string }
type DetailError, MessageError, SentinelCauseError, WrappedError
```

The backend IDs come from `backendregistry.ConfiguredFor(cfg, CapOATH)`
(`pkg/backendregistry/capabilities.go:32`), which both the CLI and the
GUI call.

## Exported surface: GUI service

`pkg/gui/services.OATHService` (`oath_service.go`):

```go
func NewOATHService(store oath.Store) *OATHService
func (s *OATHService) SetContext(ctx context.Context)
func (s *OATHService) SetStore(store oath.Store)
func (s *OATHService) SetAuditLogger(l audit.Logger)
func (s *OATHService) ListAccounts() ([]OATHAccount, error)
func (s *OATHService) AddAccount(uri string) (*OATHAccount, error)
func (s *OATHService) AddAccountManual(accountName, issuer, secret string, digits, period int, backendID string) (*OATHAccount, error)
func (s *OATHService) AddAccountFromURI(uri string) (*OATHAccount, error)
func (s *OATHService) AddScannedAccount(uri, backendID string) (*OATHAccount, error)
func (s *OATHService) DeleteAccount(id string) error
func (s *OATHService) GenerateTOTP(id string) (*TOTPCode, error)
func (s *OATHService) GenerateHOTP(id string) (*HOTPCode, error)
func (s *OATHService) ScanQR(displayIndex int) (*QRScanResult, error)
```

`GenerateTOTP` is the same method `pkg/gui/services.AutoFillService`
calls for browser-extension TOTP autofill (`autofill/engineering.md`).

## Exported surface: `pkg/qrscan`

```go
type Scanner struct {
	AllowMultiple bool     // true: every code of each display; false: one per display, and codes on several displays return ErrMultipleQRCodesFound
	Mode          ScanMode // ScanModeOTP (default), ScanModePairing, ScanModeAny
}
type ScanMode int
type ScanResult struct {
	URI          string
	DisplayIndex int
	RawContent   string // before validation
}
func NewScanner() *Scanner
func NumDisplays() int
func (s *Scanner) ScanScreen(displayIndex int) ([]*ScanResult, error)
func (s *Scanner) ScanAllScreens() ([]*ScanResult, error)
func (s *Scanner) ScanImage(img image.Image) ([]*ScanResult, error)
func ScanScreenForOTP() (string, error)
func ScanScreenForPairing() (string, error)
```

## Invariants

- **The shared secret is never a plain Go string in `Credential`.** It lives
  in an unexported `*secure.Buffer` (mlocked, guard-paged memory);
  `SetSecret`/`Secret` are the only crossing points, and JSON
  marshaling round-trips through the same protection.
- **`crypto/hmac`'s internal ipad/opad copy during HMAC computation is the
  one accepted residue outside protected memory** — `crypto/hmac` exposes no
  way to wipe it, and hand-rolling HMAC to avoid that would forfeit FIPS
  validation on the exact path this package makes FIPS-safe. Documented at
  the call site in `Generator.GenerateCounter`
  (`pkg/oath/generator.go:73`).
- **Under `GODEBUG=fips140=only`, SHA-1 and secrets shorter than 112 bits
  (14 bytes) are refused with a typed error, not a stdlib panic.**
  `fipsMode` (`pkg/oath/fips.go:23`) is `crypto/fips140.Enforced`, the
  flag `crypto/hmac` itself checks, so the package refuses exactly what the
  stdlib refuses. Under `fips140=on` the stdlib still
  computes both, so they are accepted there. See `ErrAlgorithmNotFIPSApproved` and
  `ErrSecretTooShortForFIPS` below. SHA-1 stays the non-FIPS default: RFC
  6238 and every mainstream authenticator (Google Authenticator, Authy,
  1Password, the `otpauth://` default) assume it.
- **Whoever holds a credential destroys it.** `Get` and `List` return
  copies, and `Add` and `Update` store one. The caller calls `Destroy` on
  each copy it got and on each credential it made.
- **A HOTP code is shown only after its counter is saved.** `UseCounter`
  stores the next counter when the account still has the counter, secret,
  type, algorithm and digits of the code. Otherwise it changes nothing and
  returns `ErrCounterChanged`, or `ErrCredentialNotFound` when the account
  was deleted. It also fails at the largest counter, and for
  an account that is not HOTP. Two secrets are the same when their decoded
  keys are, however the Base32 text is written.
- **A change starts from what is stored now.** `FileStore` takes
  `<store file>.lock`, reads the file again, applies the one change and
  saves. The barrier stores of `OpenStores` take the same lock file, so all
  programs must pass the same path. Without a path, `UseCounter` returns an
  error, and `Update` and `Delete` do so when the backend has no conditional
  write.
- **A credential ID or name is unique across every backend.**
  `CompositeStore.Get`/`Delete` search all partitions, so `Add` refuses a
  duplicate held by any backend with `ErrCredentialExists`
  (`checkDuplicate`, `pkg/oath/composite_store.go:345`). `Add`
  (`composite_store.go:96`) takes the lock files of all partitions in the
  order of their paths (`lockPartitions`, `composite_store.go:305`), reads
  the partitions again, then checks and adds. Concurrent adds of one name to
  two backends cannot both succeed, also from two programs. When a partition
  cannot be locked or read, `Add` fails.
- **A partition file is named after its store file** (`<stem>@<id><ext>`,
  `pkg/oath/backends.go:87`), and a store path containing `@` in its
  file name is refused (`ErrInvalidStorePath`), so two stores never share or
  alias a partition.
- **The `software` partition holds credentials with no `BackendID`**
  (`oath/` keys, `oath.json`), so they stay reachable
  (`DefaultBackendID`, `pkg/oath/backends.go:29`).

## Errors

`pkg/oath` (`credential.go`, `store.go`, `composite_store.go`,
`backends.go`, `generator.go`):

| Sentinel | Meaning |
|---|---|
| `ErrInvalidCredential`, `ErrInvalidSecret`, `ErrInvalidType`, `ErrInvalidAlgorithm`, `ErrInvalidDigits`, `ErrInvalidPeriod`, `ErrInvalidURI` | `Credential.Validate`/`ParseURI` field validation |
| `ErrAlgorithmNotFIPSApproved` | Credential's algorithm (SHA-1) is refused under `GODEBUG=fips140=only` |
| `ErrSecretTooShortForFIPS` | Credential's secret is under 112 bits under `GODEBUG=fips140=only` |
| `ErrCredentialExists`, `ErrCredentialNotFound` | Store add/lookup |
| `ErrCounterChanged` | `UseCounter`: the counter was used, or the account was replaced, after the code was made. Show no code; `Get` the account again |
| `ErrProtectedMemory` | mlocked secret allocation failed (never falls back to the heap) |
| `ErrStoreClosed` | `FileStore`/`MemoryStore` used after `Close` |
| `ErrNilBackend`, `ErrBackendStoreClosed`, `ErrDuplicateCredential` | `BackendStore`: no storage backend given, used after `Close`, an ID or name it already holds |
| `ErrStoreNotFound` | `CompositeStore`: no store registered for the credential's `BackendID`, wrapped in `*BackendError` naming it |
| `ErrInvalidBackendID` | `OpenStores`: a backend ID that cannot name a key prefix or file, wrapped in `*BackendError` |
| `ErrBackendStoreOpen` | `OpenStores`: one backend's partition failed to open, wrapped in `*BackendError` |
| `ErrInvalidStorePath` | `OpenStores`/`FilePartitionPath`: an empty store path, or one whose file name contains `@` |
| `ErrInvalidCode` | `Generator.Validate`/`ValidateWithSkew` |
| `ErrStoreNotInitialized`, `ErrCodeExpired` | Declared; no function returns them |

`pkg/gui/services` (`oath_service.go`): `ErrOATHStoreNotSet`,
`ErrOATHInvalidURI`, `ErrOATHInvalidID`, `ErrOATHAccountNotFound`,
`ErrOATHGenerateFailed`, `ErrOATHQRNotFound`, `ErrOATHQRInvalidURI`,
`ErrOATHQRScanFailed`, `ErrOATHMissingSecret`.

`cmd/xkey/cmd` (`oath.go`): `ErrOATHMissingName`, `ErrOATHMissingSecret`,
`ErrOATHMissingCredential`, `ErrOATHMissingRemoveArg`,
`ErrOATHStoreOpenFailed`, `ErrOATHInvalidURI`, `ErrOATHInvalidCredential`,
`ErrOATHAddFailed`, `ErrOATHListFailed`, `ErrOATHGenerateFailed`,
`ErrOATHDeleteFailed`, `ErrOATHCredentialNotFound`, `ErrOATHScanFailed`,
`ErrOATHNoQRFound`, `ErrOATHMultipleQRFound`, `ErrOATHSecretStdinEmpty`,
`ErrOATHSecretStdinRead`. Unexported: `errOATHCounterNotSaved` (the HOTP
counter was not saved, so no code is shown) and `errOATHIndexOutOfRange`
(`--index`).

`pkg/qrscan` (`errors.go`): `ErrNoQRCodeFound`, `ErrInvalidQRContent`,
`ErrScreenCaptureUnavailable`, `ErrNoDisplaysFound`,
`ErrMultipleQRCodesFound`, `ErrScanCancelled`, `ErrDisplayIndexOutOfRange`,
`ErrScreenCaptureFailed`, `ErrBitmapCreationFailed`.

## Configuration

| Setting | Resolution | Notes |
|---|---|---|
| Store location | `--store` flag (unset default resolves to `~/.xkey/data/oath.json` via `resolveDataDir`, `datadir.go`) → barrier-or-file decision via `resolveSecretStoreBackend` when `--store` is left at default | See architecture.md's "At-rest encryption" |
| OATH backends | `backends.local` entries whose category offers `oath` (`software`, `pkcs11`), plus `software` | `backendregistry.ConfiguredFor` |
| Default OATH backend | `--backend` of `xkey oath add` and `xkey oath scan` → `backends.defaults.oath` → `software` | An unknown `--backend` is refused with `*oath.BackendError` |
| Barrier password | `--barrier-password-stdin` → `--barrier-password-file` (first line) → `XKEY_BARRIER_PASSWORD` → interactive prompt on a terminal (`resolveBarrierPassword`) | Only consulted when the default store resolves to the barrier |

## Tests

| File | Tags | Covers |
|---|---|---|
| `pkg/oath/credential_test.go`, `errors_test.go` | (none) | `Credential` construction, validation, URI round-trip, secret protection |
| `pkg/oath/secret_protected_test.go`, `secret_first_assignment_test.go`, `secret_helper_test.go`, `secret_bytes_wire_test.go` | (none) | mlocked-buffer invariants |
| `pkg/oath/generator_test.go` | (none) | RFC 4226/6238 vectors, skew validation |
| `pkg/oath/fips_gate_test.go` | (none) | FIPS-mode algorithm/secret-length refusal |
| `pkg/oath/store_test.go` | (none) | `FileStore`/`MemoryStore` CRUD |
| `pkg/oath/store_change_test.go` | (none) | several stores on one file, and the lock file |
| `pkg/oath/store_copy_test.go` | (none) | stores share no credential with their callers |
| `pkg/oath/store_counter_test.go` | (none) | `UseCounter` |
| `pkg/oath/store_undo_test.go` | (none) | a change that could not be saved is undone |
| `pkg/oath/backend_store_test.go` | (none) | `BackendStore` over a fake `xkms.StorageBackend` |
| `pkg/oath/composite_store_test.go` | (none) | `CompositeStore` routing/merge, unregistered-backend error |
| `pkg/oath/composite_add_test.go` | (none) | `CompositeStore.Add` from several store sets on the same files or barrier entries |
| `pkg/oath/backends_test.go` | (none) | partition prefixes/files, legacy credentials on `software`, invalid IDs, cross-backend duplicates (concurrent, under `-race`), partition files named after the store file, two stores in one directory isolated |
| `pkg/backendregistry/capabilities_test.go` | (none) | `ConfiguredFor` backend selection and default |
| `cmd/xkey/cmd/oath_test.go`, `oath_barrier_test.go`, `oath_run_test.go`, `oath_cov_test.go`, `oath_secret_helper_test.go` | (none) | CLI verbs, barrier-vs-file store resolution, generate/list/remove flows |
| `cmd/xkey/cmd/oath_code_save_test.go` | (none) | no HOTP code is shown when its counter was not saved |
| `cmd/xkey/cmd/oath_release_test.go` | (none) | the commands release their protected memory |
| `pkg/gui/services/oath_service_test.go`, `oath_release_test.go` | (none) | `OATHService` methods, release of protected memory, one HOTP counter value used once |
| `pkg/qrscan/scanner_test.go`, `scanner_display_test.go` | (none) | QR decoding, scan modes, display selection, several codes |
| `test/integration/oath/oath_test.go`, `testutil.go` | `integration` | the `xkey` binary end to end; `TestOATHCLI_MultiBackend` drives `--backend` across two backends via `--config` |
| `cmd/xkey/cmd/oath_multibackend_864_test.go` | (none) | `--backend` add/scan/list/generate/remove over two backends (file and barrier), unknown-backend refusal, existing default-backend credentials, a `token1` credential through `xkey backup` create/restore and listed by the extension server |

`device_oath_sync_*_test.go` (phone sync) build only with the `ble` tag, and
`device_oath_sync_stub_test.go` only without it.

Run the package tests, the integration tests, and the whole unit suite
(which includes `cmd/xkey/cmd`), from the repository root:

```
make test-oath
make integration-test-oath
make test
```
