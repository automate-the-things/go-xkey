# Seal & Auto-Unseal — Engineering

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

See [architecture.md](architecture.md) for the two-layer shape (Barrier vs.
the GUI's sealed-blob store) and the auto-unseal decision order before
reading this document.

## Exported surface: Barrier

`xkms.Barrier` (`go-xkms/sdk/go`, wrapping `go-xkms/pkg/seal` in the root module) and
`xkms.BarrierConfig{RootKeyPath, PreferenceOrder}` are the root-module
primitives; xkey never imports `go-xkms/pkg` directly (the SDK-boundary
rule).

`pkg/gui/services.BarrierService` (used directly by both the GUI and the
CLI — see architecture.md's "Rejected alternatives") wraps it:

```go
func NewBarrierService(configDir string, log *slog.Logger, resolveDataDir ...func() (string, error)) *BarrierService
func (s *BarrierService) SetDataDir(dir string)
func (s *BarrierService) SetTPMSealerFunc(fn func() xkms.Sealer)
func (s *BarrierService) SetExternalStrategyFunc(fn func(strategyID string) (xkms.SealingStrategy, error))
func (s *BarrierService) Initialize(password, strategyID string) error
func (s *BarrierService) Unseal(password, strategyID string) error
func (s *BarrierService) Seal() error
func (s *BarrierService) IsUnsealed() bool
func (s *BarrierService) GetSealInfo() *BarrierSealInfo
func (s *BarrierService) GetBackend() xkms.StorageBackend
func (s *BarrierService) GetBarrier() *xkms.Barrier
```

It also exports `IsInitialized`, `IsSealed`, `Status`, `ChangePassword`,
`ProbeStrategies`, `BestStrategy`, `SetLastStrategy`, `SetContext`,
`SetAuditLogger`, `SetBaseBackendFactory`, `SetLoginStoreGuard`,
`SetPostUnsealHook` and `SetSealStateHook`.

`SetTPMSealerFunc` must be called before `Initialize`/`Unseal` with
`strategyID == "tpm2"` — `assembleStrategy` returns
an `*ErrBarrierStrategyUnavailable` otherwise. Likewise `SetExternalStrategyFunc`
must be called before `Initialize`/`Unseal` with `strategyID` one of
`"pkcs11"`/`"awskms"`/`"gcpkms"`/`"azurekv"`/`"vault"` (`go-xkms/sdk/go.StrategyPKCS11`,
`go-xkms/sdk/go.StrategyAWSKMS` etc.);
the injected function's own error return is propagated unchanged (e.g. a
`*BarrierError` from `cmd/xkey/cmd/barrier_cloudkms_<provider>.go` naming
what failed building the backend).

The barrier records whether its password is the user PIN:

```go
type BarrierPINBinding int // BarrierPINBindingAbsent, BarrierPINBindingUserPIN, BarrierPINBindingOwnPassword
func ReadBarrierPINBinding(ctx context.Context, store xkms.StorageBackend) (BarrierPINBinding, error)
func WriteBarrierPINBinding(ctx context.Context, store xkms.StorageBackend, binding BarrierPINBinding) error
```

The record is the key `barrier/pin_binding` in the barrier's own store
(`GetBackend()` of an unsealed barrier), so it is encrypted and cannot be read
while the barrier is sealed. Its value is exactly
`{"version":1,"binding":"user-pin"}` or `{"version":1,"binding":"own-password"}`
and holds no credential. A missing key, or a service that holds no barrier, is
`BarrierPINBindingAbsent`. Every other value or read error, and a sealed
barrier, is `ErrBarrierBindingUnreadable`, never absent. Both are functions,
not `BarrierService` methods, because Wails binds every exported service method
to the frontend. Setup, the PIN change and the barrier password change do not
use the record yet.

## Exported surface: cloud KMS barrier strategies

`pkg/config` (`barrier_cloud.go`):

```go
type BarrierCloudKMSConfig struct {
	AWSKMS  *BarrierAWSKMSConfig
	GCPKMS  *BarrierGCPKMSConfig
	AzureKV *BarrierAzureKVConfig
	Vault   *BarrierVaultConfig
}
type BarrierAWSKMSConfig struct {
	Region, AccessKeyID, Endpoint, KeyID string
	SecretAccessKey, SessionToken        *xkms.SecretValue
}
type BarrierGCPKMSConfig struct {
	ProjectID, LocationID, KeyRingID, CredentialsFile string
}
type BarrierAzureKVConfig struct {
	VaultURL, TenantID, ClientID string
	ClientSecret                 *xkms.SecretValue
	AllowLocalVaultURL           bool
}
type BarrierVaultConfig struct {
	Address, Namespace, MountPath string
	Token                         *xkms.SecretValue
}

func (c *BarrierAWSKMSConfig) Validate() error
func (c *BarrierGCPKMSConfig) Validate() error
func (c *BarrierAzureKVConfig) Validate() error
func (c *BarrierVaultConfig) Validate() error
```

`Validate` checks only the non-secret connection fields (region required,
project/location/key-ring required, vault URL required, address required)
plus credential-field pairing (`access_key_id`/`secret_access_key` and
`tenant_id`/`client_id`/`client_secret` must each be all-or-nothing); it
never inspects whether a `*SecretValue` resolves. Every error is
`*config.DetailError` wrapping the sentinel
`config.ErrBarrierCloudKMSConfigInvalid` (`errors.go`), naming the specific
field. `Config.Barrier.CloudKMS` (`BarrierSection`, `config.go`) is the
section `xkey barrier init` writes with `saveBarrierConfig`
(`barrier_init.go`) to the file the CLI reads: `--config`, else
`<home>/config.yaml`. `xkey barrier unseal`/`extension serve` read it from the
config the CLI loaded: `--config`, else `<home>/config.yaml`, else
`/etc/xkey/xkey.yaml` (`initConfig`, `root.go`). `saveBarrierConfig` loads the
file without the environment (`config.LoadFromPathForEdit`,
`config.LoadFromHomeForEdit`), so no `XKEY_*` value is written, and it changes
only the barrier settings. A file that cannot be loaded is an error and stays
as it is.

`BarrierAWSKMSConfig.KeyID` is the one field `Validate` does
NOT format-check: an existing CMK's key ID, key ARN, alias, or alias ARN to
seal under instead of letting the barrier provision one. Deliberately so —
`awskms.Config.Validate` (`go-xkms/pkg/backend/awskms`, the root module) is the one
place that check lives, reached when `buildAWSKMSBarrierStrategy` constructs
the backend via `go-xkms/sdk/go.NewAWSKMSBackend`; duplicating the AWS ID/ARN/alias
regex here would be a second copy that drifts. Left empty (the default), the
barrier creates and persists a new CMK under `go-xkms/sdk/go.SealKeyCN`.

`cmd/xkey/cmd` (production code, gated as noted):

```go
// barrier_cloudkms.go (no build tag)
type cloudKMSStrategyBuilder func(ctx context.Context, dataDir string) (xkms.SealingStrategy, io.Closer, error)
func registerCloudKMSStrategyBuilder(id xkms.StrategyID, fn cloudKMSStrategyBuilder)
func buildCloudKMSBarrierStrategy(ctx context.Context, id xkms.StrategyID, dataDir string) (xkms.SealingStrategy, io.Closer, error)
func resolveBarrierCloudSecrets(ctx context.Context, cfg any) error

// barrier_cloudkms_awskms.go (//go:build awskms), and one file per provider
// (barrier_cloudkms_gcpkms.go, barrier_cloudkms_azurekv.go,
// barrier_cloudkms_vault.go) with the matching tag:
func init() { registerCloudKMSStrategyBuilder(xkms.StrategyAWSKMS, buildAWSKMSBarrierStrategy) }
func buildAWSKMSBarrierStrategy(ctx context.Context, dataDir string) (xkms.SealingStrategy, io.Closer, error)
```

Each `build<Provider>BarrierStrategy` reads `GetConfig().Barrier.CloudKMS.<Provider>`,
calls `.Validate()`, resolves any `*SecretValue` fields via
`resolveBarrierCloudSecrets`, constructs the backend (`go-xkms/sdk/go.NewAWSKMSBackend`
et al.) with local file storage for the backend's own key metadata under
`<data dir>/barrier/cloudkms/<provider>/`, and calls
`go-xkms/sdk/go.BuildCloudKMSStrategy` — see architecture.md for why that one call is
shared with `xkmsd`. A provider whose build tag is absent has no entry in
`cloudKMSStrategyBuilders`, and `buildCloudKMSBarrierStrategy` returns a
`*BarrierError` naming the tag.

`go-xkms/sdk/go` re-exports: `BuildCloudKMSStrategy`,
`IsCloudSealStrategy`, `SealKeyAttributes`, `SealKeyCN`,
`ErrSealBackendUnavailable`, `ErrNotCloudSealStrategy` (from `go-xkms/pkg/seal`);
`SecretValueBytes`, `NewSecretResolverRegistry`, `NewSecretConfigProcessor`,
`ErrUnresolvedSecretURI` (from go-qrdb's secret-reference SPI, `secret_config.go`).

### `*SecretValue` config fields need `pkg/config/load.go`'s own decode hook

This is the first `*xkms.SecretValue` field anywhere in xkey's `Config`, and
it exposed two properties of xkey's existing config loader
(`registerConfigKeys`/`walkConfigKeys`/`unmarshalAndValidate`, all in
`load.go`) that matter to every `*SecretValue` field added after this one:

1. **Every direct struct-pointer field is walked and materialized on
   `Load()`, whether or not anything under it was ever configured.**
   `walkConfigKeys` descends through a nil struct pointer (via
   `reflect.New`) purely to register its leaf keys for `XKEY_`-prefixed
   env-var binding; `v.Unmarshal` then allocates the same pointer as a side
   effect of decoding those registered keys, so the pointer is never nil
   after a real `Load()`/`LoadFromPath()`/`LoadFromHome()` call regardless
   of what `DefaultConfig()` returns. `DefaultConfig()`'s `Barrier.CloudKMS`
   literal (`config.go`) matches that shape on purpose — every provider
   pointer, and every `*SecretValue` field nested inside one, is
   initialized empty rather than left nil — so it is an honest picture of
   what a load actually produces (see `TestLoad_PartialPolicyKeepsDefaults`,
   which compares the two directly). A provider or credential being
   *present-but-empty* is not "configured": `Validate()` rejects an empty
   required field the same way it would reject a nil pointer, and
   `build<Provider>BarrierStrategy` normalizes an empty-`Raw` `*SecretValue`
   to nil (`normalizeAmbientSecret`, `barrier_cloudkms.go`) before deciding
   ambient vs. explicit credentials, so this materialization costs nothing
   functionally.
2. **viper's mapstructure decode never sees `SecretValue`'s own
   `UnmarshalYAML`/`UnmarshalJSON`.** Those exist for a plain `yaml.v3`/
   `encoding/json` decode; viper instead parses YAML into a generic
   `map[string]any` tree first and hands that tree to `mapstructure`
   second, which knows nothing about either interface. Without a decode
   hook, `Unmarshal` fails outright — `"expected a map or struct, got
   string"` — for a `Config` with ANY `*SecretValue` field, whether or not
   it is ever set, the moment `DefaultConfig()` puts one in the tree
   `mapstructure` walks. `secretValueDecodeHookFunc` (`load.go`) fixes
   this: composed into `unmarshalAndValidate`'s `viper.DecodeHook`, it
   converts a decoded string into `xkms.SecretValue{Raw: <string>}` — the
   same transform `SecretValue.setReference` performs — whenever the
   target type is `SecretValue`. Passing `viper.DecodeHook` at all
   *replaces* viper's own default hook chain rather than extending it, so
   `unmarshalAndValidate` also reproduces viper's unexported
   `stringToWeakSliceHookFunc` locally (`stringToWeakSliceHookFunc` in
   `load.go`) alongside `mapstructure.StringToTimeDurationHookFunc()` —
   dropping it in favour of the general-purpose
   `mapstructure.StringToSliceHookFunc` would break any non-`[]string` slice
   env-var override, because that hook only fires when the target type is
   exactly `[]string`.

A future `*SecretValue` (or any other direct struct-pointer) field added to
`Config` gets both of these for free; nothing further to wire.

## Exported surface: barrier auto-unseal

`pkg/gui/services.BarrierAutoUnsealService`
(`pkg/gui/services/barrier_auto_unseal.go`):

```go
const BarrierAutoUnsealObject = "xkey-barrier-auto-unseal"

func NewBarrierAutoUnsealService(opts ...BarrierAutoUnsealOption) *BarrierAutoUnsealService
func WithBarrierAutoUnsealLocal(l *localtpm.Policies) BarrierAutoUnsealOption
func WithBarrierAutoUnsealBarrier(b *BarrierService) BarrierAutoUnsealOption
func WithBarrierAutoUnsealLogger(l *slog.Logger) BarrierAutoUnsealOption

func (s *BarrierAutoUnsealService) SetLocal(l *localtpm.Policies)
func (s *BarrierAutoUnsealService) SetBarrier(b *BarrierService)
func (s *BarrierAutoUnsealService) TryAutoUnseal(ctx context.Context, strategyID string) (bool, error)
func (s *BarrierAutoUnsealService) GetAutoUnsealStatus() (*BarrierAutoUnsealStatus, error) // GUI-bound
func (s *BarrierAutoUnsealService) EnableAutoUnseal(policyName, credential string) error   // GUI-bound
func (s *BarrierAutoUnsealService) DisableAutoUnseal() error                               // GUI-bound
```

`EnableAutoUnseal` seals `credential` (the barrier password) in the TPM as
`BarrierAutoUnsealObject`, bound to the named policy and nothing else, then
gives the policy the auto-unseal mark (clearing it from any other).
`TryAutoUnseal` returns `(true, nil)` on success, `(false, nil)` when no
policy carries the mark, and `(false, err)` for every other failure — the
TPM refusing the policy session, a mark with nothing sealed under it, or the
barrier's own `Unseal` rejecting the password.

The local TPM policy service it runs on is
`localtpm.Policies` (go-xkms `go-xkms/pkg/localtpm`, re-exported as
`go-xkms/sdk/go/localtpm`, shared with xkmsctl), opened with
`localtpm.Open(localtpm.Params{TPM, Keys, DataDir, OpenStore, Lock,
ReferenceSigner, Logger})` -- the GUI passes its `TPMAccessor.Lock` -- or, by the CLI,
`localtpm.OpenHost`, both over go-xkms's `compose.BuildTPMPolicyService`; see
[go-xkms/docs/tpm-policies/](https://github.com/automate-the-things/go-xkms/tree/main/docs/tpm-policies/) for the policy model and
the GUI's `TPMPolicyService`.

The headless CLI counterpart lives in `cmd/xkey/cmd`, never
imported by anything outside the CLI:

```go
// barrier_auto_unseal.go
func openLocalTPMPolicies(logger *slog.Logger, dataDir, device string) (*localtpm.Host, error)
func tryBarrierPolicyAutoUnseal(ctx context.Context, logger *slog.Logger, barrierSvc *services.BarrierService, dataDir string, strategy xkms.StrategyID, tpmDevice string) (bool, io.Closer, error)

// extension_serve.go
func probeTPMModule(logger *slog.Logger, dataDir, device string) (xkms.TrustedPlatformModule, io.Closer)
func probeTPMSealer(logger *slog.Logger, dataDir, device string) (xkms.Sealer, io.Closer) // narrows probeTPMModule to Sealer

// barrier_store.go
func openBarrierBackend(password, dataDir, tpmDevice string) (xkms.StorageBackend, error)
func unsealTPM2BarrierService(barrierSvc *services.BarrierService, dataDir, tpmDevice string) error
```

`tryBarrierPolicyAutoUnseal` is the one function every headless caller
composes: open the local TPM policy service over this host's TPM (registry
at `<data dir>/tpm-policies`), and drive
`BarrierAutoUnsealService.TryAutoUnseal`. It returns the `io.Closer` of the
TPM it opened on success so the caller decides the connection's lifetime
(see the one-shot-command invariant below).

## Invariants

- **The TPM decides.** Auto-unseal never compares PCRs itself: the barrier
  password is released only by a TPM policy session over the auto-unseal
  policy's NV index. A PCR change or a revoke makes the TPM refuse
  (`ErrBarrierAutoUnsealRefused`), and every caller logs it at `Warn`
  before trying anything else.
- **The auto-unseal password object is assigned to its policy**, so the
  policy cannot be deleted while auto-unseal uses it; `DisableAutoUnseal`
  removes the object and its assignment without unsealing it, so it works
  after the PCRs changed.
- **The mark and the sealed password move together.** A mark set without
  sealing (on the server API, or moved to another policy) fails closed with
  `ErrBarrierAutoUnsealNotEnrolled`/`ErrBarrierAutoUnsealPolicyMoved`.
- **No policy carrying the mark is logged only at `Debug`.**
- **`SetTPMSealerFunc` is always called before `Unseal`/`Initialize` for a
  tpm2-strategy barrier.** Every auto-unseal and direct-unseal call site
  sets it from the same TPM handle it just opened.
- **A one-shot CLI command's TPM connection is intentionally never
  explicitly closed**; `xkey extension serve` (long-running) threads its
  closer to a shutdown-time `defer` instead. See architecture.md's
  "Rejected alternatives" for why the closer is not threaded through the
  one-shot command chains.
- **No flag or setting of xkey selects the in-memory TPM simulator.** Only
  test files built with `-tags tpm_simulator` reach it: the `cmd` tests call
  `useTPMSimulator` (`tpm_simulator_seam_simulator_test.go`), which replaces
  `newTPM2`, `openLocalTPMDevice` and `openLocalTPMHost` with openers that set
  `UseSimulator`, and the `pkg/gui/services` tests set `UseSimulator` on the
  TPM configuration they open. The CLI binary the integration tests build has
  no `tpm_simulator` tag and reaches a software TPM (swtpm) by its socket path,
  its `tcp://host:port` address or its device path.
- **The in-process TPM simulator allows only one
  simulator instance open per process at a time** (`simulator.Get`'s
  package-wide lock in `go-tpm-tools`) and starts every fresh instance
  unprovisioned, so a test keeps one provisioned instance open for the
  whole test. This is a simulator limitation
  (`test/integration/swtpm_test_helpers.go` documents the same thing
  for cross-process CLI integration tests, which use `swtpm` instead), not
  a behaviour a caller should route around.

## Errors

| Sentinel | Meaning |
|---|---|
| `services.ErrBarrierAutoUnsealRefused` | The TPM refused to release the password under the policy: the PCRs changed, or the policy was revoked |
| `services.ErrBarrierAutoUnsealNotEnrolled` | A policy carries the mark but no password is sealed under it |
| `services.ErrBarrierAutoUnsealPolicyMoved` | The password is sealed under another policy than the one carrying the mark |
| `services.ErrBarrierAutoUnsealNoPolicyService` | No local TPM policy service (no TPM, or no data directory yet) |
| `services.ErrBarrierAutoUnsealNoBarrier` | `TryAutoUnseal` called with no barrier wired |
| `services.ErrBarrierAutoUnsealFailed` | The TPM released the password but the barrier's own `Unseal` rejected it |
| `services.ErrBarrierAutoUnsealEmptyPolicyName`, `ErrBarrierAutoUnsealBuiltinPolicy`, `ErrBarrierAutoUnsealCredentialRequired` | `EnableAutoUnseal` validation: a named (not the built-in) policy and a non-empty password are required |
| `cmd.ErrLocalTPMPoliciesOpenFailed` | The CLI could not open the local TPM policy service (no TPM, an unprovisioned one, or its registry) |
| `cmd.ErrBarrierStoreTPMUnavailable` | `openBarrierBackend`'s direct-unseal fallback found no TPM |
| `*services.ErrBarrierStrategyUnavailable` (error type, carries `Strategy`) | `SetTPMSealerFunc`/`SetExternalStrategyFunc` was not called (or, for TPM2, returned nil/`!CanSeal()`) before an `Unseal`/`Initialize` needing it |
| `services.ErrBarrierBindingUnreadable` | The barrier's `barrier/pin_binding` record cannot be read (the barrier is sealed, or its store failed) or holds an unknown value |
| `services.ErrBarrierCredentialNotVerified` | For a credential change on a barrier bound to the user PIN whose current credential does not open it; nothing returns it yet |
| `config.ErrBarrierCloudKMSConfigInvalid` | A cloud KMS barrier strategy's persisted config is missing a required field or pairs a credential field partially |
| `cmd.ErrBarrierConfigNotLoaded` | `xkey barrier init --strategy aws_kms\|gcp_kms\|azure_kv\|vault` or `pkcs11` ran, or a cloud KMS or `pkcs11` strategy was built at unseal, before the unified config was loaded (defensive; not reachable through normal CLI startup) |
| `go-xkms/sdk/go.ErrUnresolvedSecretURI` | A cloud KMS strategy's explicit `*SecretValue` credential field names a reference xkey has no resolver for |
| `go-xkms/pkg/seal.ErrSealBackendUnavailable`, `ErrNotCloudSealStrategy` (`go-xkms/sdk/go`) | The backend handed to `BuildCloudKMSStrategy` doesn't implement `types.Sealer`/`types.SymmetricKeyProvider`, or `id` isn't one of the four cloud strategies |

Sealed-blob store (`SealService`/`AutoUnsealService`, GUI-only):

| Sentinel | Meaning |
|---|---|
| `ErrSealTPMNotAvailable`, `ErrSealBackendNotFound`, `ErrSealPolicyRequiresTPM` | Sealer/backend resolution failures; a TPM policy on a non-TPM backend |
| `ErrSealBlobNotFound`, `ErrSealBlobBackendIDMissing` | A sealed blob record is missing, or lacks the required `backend_id` (rejected, never defaulted) |
| `ErrSealObjectLeft` | A sealed object stays, or may stay, on the TPM after a failed seal or after its record was deleted; the error names the object |
| `ErrAppConfigEventFailed` | The configuration was saved and the change is in effect, but its audit event was not written |
| `ErrSealStorageFailed`, `ErrSealUnmarshalFailed` | The blob storage cannot be read, listed or written; a sealed blob record cannot be decoded |
| `ErrSealPasswordRequired`, `ErrSealPolicyMismatch` | A non-TPM blob's password is missing or wrong (the TPM checks a tpm2 blob's password itself) |
| `ErrAutoUnsealNotConfigured`, `ErrAutoUnsealUnsealFailed`, `ErrAutoUnsealMountFailed`, `ErrAutoUnsealResealFailed` | LUKS-volume auto-unseal (`AutoUnsealService`) |

## Configuration

| Setting | Resolution | Notes |
|---|---|---|
| Data directory | `--data-dir` flag (where the command has one) → `XKEY_DATA_DIR` → `data_dir` in the config file → `~/.xkey/data` (`resolveDataDir`, `datadir.go`) | Roots the barrier, the TPM policy registry and tenant object blobs (`tpm-policies`), the TPM key store (`tpm`), and PIN state |
| TPM policy registry | `<data dir>/tpm-policies`, opened with `state.storage_engine` (default `file`) | Outside the barrier, so boot-time auto-unseal can read it; the GUI and CLI open the same stores |
| TPM device | `--tpm-device` flag → `TPM_DEVICE_PATH` env → `/dev/tpmrm0` (`resolveTPMDevice`, `extension_serve.go`) | A software TPM (swtpm) is named by its socket path, for example `/run/swtpm/swtpm.sock`, its address `tcp://host:port`, or its device path; no flag or setting selects the in-memory simulator |
| Barrier password | `--barrier-password-stdin` flag → `--barrier-password-file` → `XKEY_BARRIER_PASSWORD` env → interactive prompt (terminal only) (`resolveBarrierPassword`) | Not consulted when auto-unseal succeeds in `xkey extension serve` or `xkey barrier unseal --auto`, or by `xkey extension serve` for a cloud-KMS-strategy or `pkcs11` barrier (`xkey barrier unseal` still asks). The other barrier-aware commands resolve it before they open the barrier, also for a `tpm2` barrier, which does not use it |
| Cloud KMS connection settings | `xkey barrier init --strategy <id> --<provider>-...` flags, saved to `Config.Barrier.CloudKMS.<Provider>` in the `--config` file, else `<home>/config.yaml` | Read by `unseal`/`extension serve` from the config the CLI loaded; never re-specified as flags |

## Tests

| File | Tags | Covers |
|---|---|---|
| `pkg/gui/services/barrier_auto_unseal_test.go` | (none) | `BarrierAutoUnsealService` without a TPM: unavailable service, argument validation, missing barrier |
| `pkg/gui/services/barrier_service_test.go` (`TestBarrierService_PINBinding_*`) | (none) | The `barrier/pin_binding` record over a real barrier: absent on a new barrier and with no barrier, both flags after a seal and through a second service, unknown values and a sealed barrier unreadable, only the fixed bytes stored |
| `pkg/gui/services/tpm_policy_simulator_test.go` | `tpm_simulator` | Against a real simulator TPM: the TPM releases the barrier password under the policy, refuses it after a PCR change (`ErrBarrierAutoUnsealRefused`), an `UpdatePolicy` by name alone is refused and auto-unseal stays refused; a moved mark fails closed; a wrong password surfaces as `ErrBarrierAutoUnsealFailed`; the local policy lifecycle with keys (see `go-xkms/docs/tpm-policies`) |
| `cmd/xkey/cmd/tpm_policy_test.go`, `tpm_policy_simulator_test.go` | (none) / `tpm_simulator` | `xkey tpm policy` in server mode over a fake server and in local mode over the simulator (through `useTPMSimulator`), including `auto-unseal` sealing the barrier password; `tryBarrierPolicyAutoUnseal` failing with `ErrLocalTPMPoliciesOpenFailed` without a (provisioned) TPM |
| `cmd/xkey/cmd/barrier_cli_test.go`, `extension_serve_test.go`, `fido2_*_test.go` (except `fido2_tpm2_backend_simulator_test.go` and `fido2_sigpipe_exit_test.go`, which need `tpm_simulator`) | (none); `ble` for `fido2_device_*` and `fido2_phone_bridge*`; `linux` for `fido2_event_loop_cov2629_test.go`; `unix` for `fido2_store_lock_test.go` | CLI flag parsing, non-TPM barrier flows, extension-serve/fido2 wiring |
| `pkg/config/barrier_cloud_test.go` | (none) | `BarrierAWSKMSConfig`/`BarrierGCPKMSConfig`/`BarrierAzureKVConfig`/`BarrierVaultConfig.Validate()` — required fields, credential-field pairing; `TestBarrierCloudKMSConfig_SecretValueRoundTrip` — a `*SecretValue` reference survives `Save`→`Load` intact |
| `pkg/config/load_test.go`, `load_partial_test.go`, `save_test.go` | (none) | Pre-existing config-loader suite, re-run by this feature: `secretValueDecodeHookFunc`/`stringToWeakSliceHookFunc` (`load.go`) must not regress a `*SecretValue`-free `Load()`/`Save()` round trip or an env-var override (`TestLoadFromPath_EnvOverride`) |
| `cmd/xkey/cmd/barrier_cloudkms_test.go` | (none) | `resolveBarrierCloudSecrets` (nil field skipped, unclaimed reference fails), `buildCloudKMSBarrierStrategy`'s "not compiled in" error, `persistBarrierCloudKMSConfig` (no-op for non-cloud strategies, missing-config error, a full init→save→reload round trip including `KeyID`), `--aws-key-id` flag registration |
| `cmd/xkey/cmd/barrier_init_test.go` | (none) | `barrier init` and the config file: a second process builds the cloud strategy from the saved settings (`TestBarrierInit_SecondProcessBuildsTheCloudStrategy`), a required setting from the environment (`TestBarrierInit_RequiredSettingFromTheEnvironment`), only the given settings change (`TestBarrierInit_KeepsCloudKMSConfig`) |
| `pkg/config/barrier_cloud_test.go` | (none) | (also) `TestBarrierAWSKMSConfig_KeyIDRoundTrip` — `KeyID` survives `Save`→`Load` intact; `TestBarrierAWSKMSConfig_Validate_KeyIDNotCheckedHere` — `Validate` accepts any `KeyID` value, format checking is `awskms.Config.Validate`'s job |
| `pkg/gui/services/barrier_cloudkms_test.go` | (none) | `assembleStrategy`'s cloud KMS branch: unavailable without `SetExternalStrategyFunc`, a full Initialize→Seal→Unseal round trip via `go-xkms/sdk/go.NewCloudKMSStrategy` over a mock sealer, injected-function error propagation |
| `go-xkms/pkg/seal/cloud_provision_test.go` (root module) | (none) | `EnsureSealKey`/`BuildCloudKMSStrategy` against a generic mock `types.KeyProvider`, all four strategy IDs; `TestEnsureSealKey_AWSKMSOperatorKeyNotFoundFailsClosed` — an operator-configured key that resolves not-found fails closed with `ErrOperatorSealKeyNotFound` instead of falling through to `GenerateSymmetricKey` |
| `go-xkms/pkg/seal/cloud_provision_awskms_test.go` (root module) | `awskms` | `BuildCloudKMSStrategy` against the real `*awskms.Backend` and its own `MockKMSClient`: init→seal→unseal round trip, a missing-credentials failure surfacing from `SealRootKey`, an operator-configured `Config.KeyID` reused without ever calling `CreateKey` (see that file's doc comment for why `EnsureSealKey`'s AWS KMS branch never reaches a real `CreateKey` call on this path — a property of the shared provisioning recipe), and `TestBuildCloudKMSStrategy_AWSKMSBackend_OperatorConfiguredKeyNotFound` — a configured `KeyID` `DescribeKey` reports as not found fails closed with `ErrOperatorSealKeyNotFound`, `CreateKey` never called |

Run the auto-unseal-specific tests:

```
GOWORK=off go test -tags 'production codec_json tpm_simulator' \
  -run 'TestBarrierAutoUnseal|TestTryBarrierPolicyAutoUnseal|TestTPMPolicyAutoUnseal' \
  ./pkg/gui/services/ ./cmd/xkey/cmd/
```

The tags are in the Makefile's `TEST_TAGS`, which also adds the PKCS#11,
WebKit and object-store tags when they apply; `make test` runs the unit suite,
the simulator tests included, with them. Run the CLI suite without the
simulator tests:

```
GOWORK=off go test -tags 'production codec_json' ./cmd/xkey/cmd/...
```
