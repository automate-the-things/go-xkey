# OATH TOTP/HOTP — Architecture

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

RFC 4226 (HOTP) and RFC 6238 (TOTP) credential management for `xkey`: the
credential model and in-memory secret protection (`pkg/oath`), the CLI
(`xkey oath`), the screen-based QR enrollment path (`pkg/qrscan`), and
the GUI's `OATHService` (`pkg/gui/services/oath_service.go`). At-rest
storage location and encryption (the barrier vs. the plain JSON file) is a
`seal`-feature decision this document only summarizes; see
[seal/architecture.md](../seal/architecture.md) for the full mechanism.

Out of scope: `xkey oath sync`/`push`/`pull` (phone-backed
OATH sync, owned by [phone-hsm/](../phone-hsm/cli.md#oath-sharing-and-sync)), and
`AutoFillService.GetTOTPForDomain`/`GetTOTPByID` (browser-extension TOTP
autofill, documented in [autofill/](../autofill/) — that service calls
`OATHService.GenerateTOTP` but the fill decision and policy belong there).

## Components

### Credential model (`pkg/oath/credential.go`)

`Credential` holds a TOTP or HOTP definition: `ID`, `Name`, `Issuer`,
`AccountName`, `Type` (`totp`/`hotp`), `Algorithm` (`SHA1`/`SHA256`/`SHA512`),
`Digits` (6/7/8), `Period` (TOTP step, seconds), `Counter` (HOTP), `CreatedAt`,
and `BackendID` (which store manages the credential; empty means the default
store). The shared secret is never a plain Go field: it lives in an unexported
`*secure.Buffer` (mlocked, guard-paged memory), set through `SetSecret` and
read back only through `Secret`, which returns a caller-owned `[]byte` copy
the caller wipes. Whoever holds a credential calls `Destroy` to release its
secret. `MarshalJSON`/`UnmarshalJSON` round-trip the secret through the
`"secret"` JSON key without ever materializing it as a
long-lived string.

Under FIPS 140 enforcement (`fipsMode`, `pkg/oath/fips.go`) `NewCredential`
defaults to `SHA256`; the other two construction paths below keep the `SHA1`
default. `Validate`, `NewGenerator` and code generation refuse
`SHA1` (`ErrAlgorithmNotFIPSApproved`) and a secret shorter than 14 bytes
(`ErrSecretTooShortForFIPS`).

Three construction paths build a `Credential`. They check their own input;
`Credential.Validate` runs later, in `NewGenerator` and when a store adds or
updates the credential. The paths are
`ParseURI` (an `otpauth://` URI, from a QR code or manual paste),
`NewCredentialFromManualEntry` (name/issuer/secret typed by hand), and
`NewCredential` (programmatic; it generates a random 160-bit secret). `GenerateSecret`
produces a random Base32 secret for a new enrollment.

### Generator (`pkg/oath/generator.go`)

`Generator` wraps a `Credential` and implements the RFC 4226/6238 HMAC
computation: `Generate`/`GenerateAt` (TOTP, current or given time),
`GenerateCounter` (HOTP, explicit counter), `Validate`/`ValidateWithSkew`
(TOTP with an allowed clock-skew window, HOTP with a counter look-ahead),
`TimeRemaining`, `Counter`, and
`IncrementCounter`.

### Stores (`pkg/oath/store.go`, `backend_store.go`, `composite_store.go`)

Three implementations of the `Store` interface (`Add`, `Get`, `List`,
`Update`, `UseCounter`, `Delete`, `Close`):

- `FileStore` — plain JSON file, used when no barrier protects the resolved
  store path (or an explicit `--store` path was given).
- `BackendStore` — wraps any `xkms.StorageBackend` (the barrier, when one is
  unsealed) with the `oath/` key prefix; every credential is opaque
  ciphertext on disk once the barrier wraps it.
- `CompositeStore` — routes `Add`/`Get`/`Update`/`Delete` to one of several
  registered per-backend `Store`s by `Credential.BackendID`, and merges
  `List` across all of them. `Add` refuses an unregistered backend with a
  `*BackendError` naming it (`ErrStoreNotFound`) and refuses an ID or name
  another backend already holds (`checkDuplicate`,
  `pkg/oath/composite_store.go:345`), because `Get`/`Delete` look a
  credential up across every backend.

`Get` and `List` return copies, and `Add` and `Update` keep a copy, so a store
and its callers never share a credential. Each change of a `FileStore` takes
the lock file `<store file>.lock` and reads the store file again first.
`UseCounter` saves that an HOTP code was made from the current counter; callers
show the code only when it succeeds.

### Multi-backend partitions (`pkg/oath/backends.go`)

Both surfaces open OATH as a `CompositeStore` with one partition per
OATH-capable backend. `backendregistry.ConfiguredFor`
(`pkg/backendregistry/capabilities.go:32`) lists them from the unified
config: `software`, then every `backends.local` entry whose category offers
`oath` (`software`, `pkcs11`; `DefaultCapabilities`). The default backend,
used by an `Add` that names none, is `backends.defaults.oath`, else
`software`.

`OpenStores` (`pkg/oath/backends.go:56`) is the one constructor; the CLI,
the GUI, `xkey extension serve` and `xkey backup` all call it:

- with the unsealed barrier — one `BackendStore` per backend: `software`
  under `oath/`, any other backend under `oath@<id>/`. When the caller names a
  store path, each partition takes the lock file `<partition file path>.lock`;
- without one — one `FileStore` per backend: `software` at the store path,
  any other backend beside it as `<stem>@<id><ext>`
  (`FilePartitionPath`, `pkg/oath/backends.go:87`). `oath.json` gets
  `oath@token1.json`; `--store /tmp/a.json` gets `/tmp/a@token1.json`, so two
  stores in one directory never share a partition. A store path whose file
  name contains `@` is refused with `ErrInvalidStorePath`, so a store file
  can never be another store's partition.

The `software` partition holds credentials with no `BackendID`, so they
are listed, generated and removed like any other. A backend ID that cannot name a key prefix or file is refused
with `ErrInvalidBackendID`; a partition that fails to open is
`ErrBackendStoreOpen`, both wrapped in a `*BackendError` naming the backend
(`newPartitionedStore`, `pkg/oath/backends.go:110`). Partitions share the
one store (barrier or files): a backend partition records where a
credential belongs; the secret is protected by the barrier, not by the
named backend's hardware. `CompositeStore.Add`
(`pkg/oath/composite_store.go:96`) holds the write lock across the
duplicate check and the insertion, so two concurrent adds of one name to
different backends cannot both succeed: one gets `ErrCredentialExists`. It
also takes the lock files of the partitions in the order of their paths and
reads the partitions again, so this holds for two programs that use the lock
files too. If a partition cannot be locked or read, `Add` fails.
`AddContext` is `Add` with a context: once the context has ended, no store
is changed. A password import in the app uses it, so a stopped import also ends
its lookups in a `BackendStore`.

`openOATHStore` (`cmd/xkey/cmd/oath.go:269`) is the CLI's own decision: an
explicit `--store` always wins and selects file partitions at that path;
otherwise it defers to `resolveSecretStoreBackend` (shared with
`xkey backup` and `xkey oath sync`, see
[seal/architecture.md](../seal/architecture.md)) to decide barrier vs. plain
file; both paths go through `openOATHStores` (`cmd/xkey/cmd/oath.go:300`),
which supplies the configured backend list. `--backend <id>` of
`xkey oath add` (`cmd/xkey/cmd/oath.go:826`) and `xkey oath scan`
(`cmd/xkey/cmd/oath.go:852`) sets `Credential.BackendID`.
`pkg/gui/services/oath_service.go`'s `OATHService` takes an
already-constructed `oath.Store` (via `NewOATHService`/`SetStore`); the GUI
builds the same composite at startup (`initializeDataDir`, `pkg/gui/app.go:1243`), and
`xkey extension serve` does too (`initPlainStores`/`initBarrierStores`,
`cmd/xkey/cmd/extension_serve.go:796`), so the browser extension sees every
partition.

`xkey backup` reads every partition (`resolveOATHBackupStore`,
`cmd/xkey/cmd/backup.go:902`; the default source counts as missing only
when no partition file exists, `oathPartitionsMissing`, `backup.go:946`).
The archive records each credential's `backend_id`, and restore adds it back
to that backend; a backend not configured on the restoring host fails that
credential with `ErrStoreNotFound` in the restore errors.

### QR scanning (`pkg/qrscan`)

`Scanner.ScanScreen`/`ScanAllScreens` capture the desktop display(s) and
decode QR codes with `gozxing`. `xkey oath scan` builds a `NewScanner` with
`AllowMultiple` set and calls `ScanScreen`: it then finds every distinct code
of each display, and `--index` picks one of several. Without `AllowMultiple`
the scanner reads one code at most from each display.
`ScanScreenForOTP` is a one-result convenience `xkey oath scan` does
not use. Scanning is local desktop capture (`github.com/kbinani/screenshot`),
not a camera or file-based QR reader.

## Data flow: `xkey oath scan`

1. `Scanner.ScanScreen`/`ScanAllScreens` capture the requested display(s).
2. Of the QR payloads found, the one `--index` picks, or without `--index`
   the only one, is handed to `oath.ParseURI`, which validates and builds a
   `Credential`.
3. The user confirms (or `--yes` skips confirmation).
4. `openOATHStore` resolves the destination store (barrier-backed or plain
   file) and `Store.Add` persists the credential in the backend `--backend`
   names, else the default one.

## At-rest encryption

Summarized from [seal/architecture.md](../seal/architecture.md), which is
normative: `xkey oath`'s default store location (no explicit `--store`) goes
through the unsealed barrier when one is initialized (`oath.OpenStores`
over the barrier backend), falls back to the plain `FileStore` with a logged
warning when no barrier exists, and refuses outright (never falling back to
plaintext) when a barrier exists but cannot be opened. An explicit `--store`
path always selects the plain file, bypassing the barrier decision.

## Transport surface

No network-transport surface. OATH credential management is reachable
through the CLI ([cli.md](cli.md)) and, for the desktop GUI, through direct
Go method calls on `pkg/gui/services.OATHService` over Wails bindings (see
[engineering.md](engineering.md#exported-surface-gui-service) for the method list). Neither is served
over REST, gRPC, or any other transport, and neither requires an `xkmsd`
server.

One consumer crosses a feature boundary: browser autofill.
`pkg/gui/services.AutoFillService.GetTOTPForDomain`/`GetTOTPByID` call
`OATHService.GenerateTOTP` in the same process, and
`HandleAutofillTOTP`/`HandleAutofillTOTPByID` serve the resulting code over
the local autofill IPC (`pkg/ipc`, actions `totp` and `totp_by_id`) to the
browser extension's native-messaging host. The IPC server runs in the GUI
(`pkg/gui/app.go`) or headless in `xkey extension serve`, which opens the same
OATH store partitions as the CLI. Only a generated code crosses that
boundary, never a secret. The IPC surface is owned by the autofill feature —
see [autofill/api.md](../autofill/api.md#ipc-host--gui-or-headless-server).

Phone-backed OATH sync (`xkey oath sync`/`push`/`pull`,
`cmd/xkey/cmd/device_oath_sync.go`) does cross a transport, to a paired
phone, but it is owned by the `phone-hsm` feature folder, not this one — see
[phone-hsm/cli.md](../phone-hsm/cli.md#oath-sharing-and-sync).

## See also

- [engineering.md](engineering.md) — exported surface, invariants, errors, tests
- [cli.md](cli.md) — every `xkey oath` verb and flag
- [Transport surface](#transport-surface) — GUI/SDK surface (no network transport)
- [user.md](user.md) — task-oriented usage
- [seal/architecture.md](../seal/architecture.md) — the barrier decision `xkey oath` defers to
