# Setup Wizard — Engineering

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Package: `pkg/gui/services`, file `setup_wizard_service.go`. Errors in
`errors.go`. Frontend contract in `frontend/src/lib/types/setup.ts`.

## Exported surface

| Method | Purpose |
|---|---|
| `NewSetupWizardService(pinSvc *PINService) (*SetupWizardService, error)` | Constructor; `pinSvc` is required, everything else arrives through `Set*` setters |
| `ProbeEnvironment()` | `EnvironmentProbe`: TPM, LUKS, platform, existing storage, barrier strategies, sealers, backends |
| `GenerateSetupPINs()` | Random SO PIN (16 chars) and User PIN (12 chars), full character-class complexity |
| `ApplySetup(*SetupChoices)` | Personal setup, nine steps; returns `*SetupResult` |
| `ApplySOProvisioning(*SetupChoices)` | Enterprise phase one, seven steps; leaves setup incomplete |
| `ApplyUserOnboarding(*UserOnboardingChoices)` | Enterprise phase two, four steps; completes setup |
| `GetStartupState()` | Which view the frontend shows first |
| `SkipSetup()` | Plain data directory, `setup_complete = true`, and `storage_type = barrier` when it is empty |
| `IsSetupComplete()` | Reads the flag from config |
| `GetPolicy()` | The written enterprise policy as a map |
| `FactoryReset(soPin)` | Full wipe, SO-PIN-authorized |

Setters: `SetContext`, `SetStorageService`, `SetTPMService`, `SetPINService`
(re-wires the collaborator the constructor already required, e.g. to swap in
a test double), `SetSealService`, `SetTPMPolicyService`,
`SetBarrierAutoUnsealService`, `SetAutoUnsealService`, `SetBarrierService`, `SetStaticPasswordService`,
`SetAdminService`, `SetTPMStatusFunc`, `SetConfigFunc`, `SetConfigSaveFunc`,
`SetEventEmitter`, `SetInitDataDirFunc`, `SetConfigDir`.

`SetOnboardingPreparer(svc *SetupWizardService, fn func() error)` is a function,
not a method, because Wails binds every exported method to the window. `fn`
runs in user onboarding before the SO PIN is verified; an error stops the
onboarding.

### Required vs. optional collaborators

`pinSvc` is the only constructor argument. It is the SO/User PIN credential
gate that every wizard phase authorizes against: `ApplySetup` and
`ApplySOProvisioning` configure the SO and User PINs, `ApplyUserOnboarding`
and `FactoryReset` verify the SO PIN before a destructive operation proceeds.
`NewSetupWizardService` refuses a nil `pinSvc` with
`ErrSetupWizardPINServiceRequired`, so no wizard can run with its credential
checks absent.

Every other collaborator stays a setter because each may legitimately be
absent on a given build or host — e.g. a device with no TPM — and the
step that needs it already degrades to a warning (`barrier service
unavailable`, `barrier auto-unseal: ... (manual unlock on restart)`, ...) or a soft `SetupResult`
failure rather than fabricating success.

## Types that carry the credential contract

```go
type GeneratedPINs struct {
    SOPin   string `json:"so_pin"`
    UserPin string `json:"user_pin"`
}

// SetupChoices, the fields that matter here (the full struct is in the source):
SOPin           string `json:"so_pin"`
UserPin         string `json:"user_pin"`
QuickSetup      bool   `json:"quick_setup"`        // PINs came from GenerateSetupPINs
DeploymentMode  string `json:"deployment_mode"`    // "personal" | "enterprise"
SavePinsToStore bool   `json:"save_pins_to_store"` // manual setup: save the User PIN; never the SO PIN
SOPINRecorded   bool   `json:"so_pin_recorded"`    // quick setup: operator recorded the SO PIN out of band
```

## Invariants

1. **The SO PIN value is never written to the device.** `ApplySetup`
   persists it only through `PINService` (the backend's verifier), and with
   `SetHierarchyAuth` gives it to the TPM as the hierarchy password.
   No `StaticPasswordService` entry, no config field, no event payload
   carries the value. `SetupCompletedPayload.SOPINSet` is a boolean.
2. **Quick setup requires the acknowledgement.** `ApplySetup` returns
   `ErrSetupSOPINNotRecorded` when `QuickSetup` is true and `SOPINRecorded`
   is false, before any step runs: no progress event, no PIN call, no
   config write. Manual setup (`QuickSetup` false) is not gated, because the
   operator typed and confirmed the SO PIN themselves.
3. **The acknowledgement is not persisted.** It is a property of one
   `ApplySetup` call. A regenerated PIN needs a fresh acknowledgement; the
   frontend clears `so_pin_recorded` whenever `GenerateSetupPINs` returns new
   PINs. It then also drops the storage choice and the passwords of an earlier
   manual setup. When the call fails, the wizard shows the error and stays on
   the Welcome step.
4. **The User PIN copy is a convenience, not recovery.** Quick-setup personal
   mode, and manual setup with `SavePinsToStore`, write the User PIN to the
   `xKey` folder of the password store. That store is unlocked by the same
   User PIN.
5. **Validation order** is mode, SO PIN present, User PIN present, then the
   acknowledgement gate. A missing SO PIN reports `ErrSetupSOPINRequired`,
   never `ErrSetupSOPINNotRecorded`.
6. Steps 5 → 6 → 7 are ordered: barrier (built-in encryption), then data
   directory, then password store. PIN calls that fail at step 4 because the
   PIN manager does not exist yet are retried at step 6, after the data
   directory is initialized. When the barrier of an earlier run exists, step 4
   sets no PIN; they are set at step 6. Steps 6 and 7 run only when the
   barrier is open.
7. **A failed barrier attempt never persists `barrier_strategy: tpm2` on a
   build/host with no usable TPM sealer.** When `ApplySetup`'s barrier step
   fails, the config-commit switch persists `choices.SealerBackend` so the
   operator can retry -- except that `refuseUnavailableStrategyPersist`
   refuses the write specifically for `tpm2` when
   `BarrierService.ProbeStrategies` reports it unavailable
   (`tpmSealerFn == nil`, or the sealer's `CanSeal()` is false). The prior
   config value, if any, is left untouched; `ErrSetupSealStrategyUnavailable`
   is reported instead. Every other strategy, a barrier service that is not
   wired at all (test-only path), and a hardware/credential failure against
   an *available* tpm2 strategy (`CanSeal()` true but `Unseal` still fails)
   are unaffected and still persist the requested strategy for retry. At
   runtime, re-unsealing in place is guarded by `BarrierService.Unseal`
   through `assembleStrategy`.
8. **The wizard does not manage the app lock's unlock-attempt budget.**
   That budget (`AppLockPINMaxAttempts`,
   `pkg/gui/services/app_lock_attempts.go`) is a property of
   `AppLockService`, not of the PIN the wizard establishes, and starts at
   its full value for a fresh data directory with no wizard involvement
   needed. `ApplySetup` does not read it. `PINService.ResetLockout` and
   `PINService.SetUserPIN` reset it as a side effect when an
   `AppLockService` is wired, so it is also reset when the wizard sets the
   User PIN. After setup, only a Security Officer clears an exhausted one with
   `PINService.ResetLockout` (see
   [`../agent-automation/engineering.md`](../agent-automation/engineering.md)).

## Errors

Declared in `errors.go` and prefixed `setup_wizard:`, except
`*xhome.ForeignEntriesError` (`pkg/xhome/login_store.go`) and the config load
error.

| Error | When |
|---|---|
| `ErrSetupWizardPINServiceRequired` | `NewSetupWizardService` called with a nil `pinSvc` |
| `ErrSetupAlreadyComplete` | `setup_complete` already true, in `ApplySetup` and in user onboarding |
| `ErrSetupInvalidMode` | mode not `standalone`, `server`, `both` |
| `ErrSetupStorageFailed` | config functions missing, or config nil; also `SkipSetup` when the data directory cannot be initialized or the config cannot be saved |
| `ErrSetupSOPINRequired` | empty SO PIN |
| `ErrSetupUserPINRequired` | empty User PIN |
| `ErrSetupSOPINNotRecorded` | quick setup without `so_pin_recorded` |
| `*xhome.ForeignEntriesError` | the data directory holds entries that are neither the storage of the go-qrdb file engine nor the login store `auth`; the message names them. `ApplySetup` and `ApplySOProvisioning` stop with it in `Errors` before the TPM is used; with an encrypted volume `ApplySetup` stops at step 4. A directory with only `auth` is accepted: `xhome.MakeStorage` renames `auth` to `<data directory>.login-store`, has the engine make its storage, and renames it back. `xhome.RestoreLoginStore` repairs a stop in between when the data directory is next resolved |
| `ErrSetupPINGenerationFailed` | the PIN generator of the go-xkms SDK failed in `GenerateSetupPINs` |
| `ErrSetupInvalidDeploymentMode` | enterprise flow with an unknown mode |
| `ErrSetupSOPINVerifyFailed` | user onboarding or `FactoryReset` presented the wrong SO PIN |
| `ErrSetupPINServiceUnavailable` | `FactoryReset` reached without a PIN service; refused, never assumed |
| `ErrSetupNotSOProvisioned` | user onboarding before SO provisioning |
| a config load error | the unified config exists but cannot be loaded. SO provisioning stops with it in `Errors`; user onboarding is not marked complete. Repair the file and run the step again |
| `ErrSetupPasswordFailed` | declared, but no code path returns it |
| `ErrSetupSealStrategyUnavailable` | a failed barrier attempt requested `tpm2` and no usable TPM sealer is wired in on this build/host; the config write for `barrier_strategy` is skipped |
| `ErrSetupTPMProvisioningFailed` / `*SetupTPMProvisionError` | `ApplySetup` or `ApplySOProvisioning` on a host with a TPM, and `TPMService.Install` (step `TPM key provisioning`) or `InitializePlatformKeyStore` (step `platform key store initialization`) failed; also no TPM on the host when `tpm2` or `RequireTPM` was asked for (cause `ErrTPMNotAvailable`). Returned as `(nil, err)` before any xkey state is written, except after an explicit Passphrase choice without `RequireTPM`, which goes on with a warning |

Unexported errors cover the state of an earlier run:

| Error | When |
|---|---|
| `errSetupStoragePassword` | the encrypted volume exists and the storage passphrase does not open it |
| `errSetupStorageOtherMount` | another file system is mounted at the xKey home, and a volume exists or was chosen |
| `errSetupStorageNotOpen` | the volume exists but is not mounted after it was opened or created |
| `errSetupStorageLocked` | user onboarding while the volume is locked |
| `errSetupStorageInUse` | a new volume was chosen after a run in the same process created the barrier without one |
| `errSetupUserPINDiffers`, `errSetupSOPINDiffers` | another User PIN, or in SO provisioning another SO PIN, is already set |

Step failures inside `ApplySetup` after TPM provisioning land in
`SetupResult.Warnings`, or in `SetupResult.Errors` with `Success` false, and
the method still returns the result. A User PIN that differs from the one that
is set ends the run at once. The pre-flight checks above, storage of an
earlier run that cannot be opened, a TPM provisioning failure
(`*SetupTPMProvisionError`, steps 1 and 2), and at step 3 `errSetupStorageInUse`
or a new volume that is not open after it was created return an error. So does
a failed creation at step 3 when a volume exists after it, or when it is not
known whether one exists.

## Configuration

`setup_complete` in the GUI config file, `gui.json` in the `xkey` folder of
the user configuration directory (`~/.config/xkey/gui.json` on Linux). `false` shows
the wizard; `true` bypasses it. Nothing about PINs is written there.

## Shared governing PIN strategy

The wizard sets `SOPin`/`UserPin` through whichever `qrdbsdk.PINBackend`
`App.initPINService` wires into the `PINService` setter — software, or TPM2
when a Platform SRK is enrolled and its PIN was confirmed in the same session.
On a first run that happens inside
`ApplySetup`, at step 6 (below); for a returning user it happens at
startup. That backend
choice is what governs, and it must be the *same* choice `xkey pin` and the
headless daemon see, or a PIN the wizard just set fails to verify through
the other entry point.

The choice is stored at `<dataDir>/pin/strategy`, beside the PIN state
itself, written and read by `go-xkms/pkg/pinselect` (reached through `xkmssdk.ResolvePINBackend`) — a plain package with
no cgo or Wails dependency, so the GUI, `xkey pin` and `xkey extension
serve` all resolve it the same way (`pinselect.Resolve`,
`services.ResolvePINBackend` on the GUI side, called by
`App.initPINService`). The GUI config has no PIN strategy field.

On a first run, the TPM is provisioned at steps 1 and 2, before a strategy is
recorded. `initPINService` runs inside
`App.initializeDataDir`, which `ApplySetup` reaches at step 6 (data
directory); a returning user's startup calls it earlier
(`startupReturningUser`), and so does the startup of an installation whose user
onboarding is not finished (`startupUnfinishedOnboarding`). The PIN calls of step 4 therefore run before the
PIN manager exists on a first run and fail; `ApplySetup` retries them after
step 6, against the PIN manager `initializeDataDir` has just created and
the strategy it has resolved (see item 6 above).

## Events

| Event | Payload | When |
|---|---|---|
| `setup:progress` | `{step, total_steps, label}` | before each step; totals are 9 / 7 / 4 for `ApplySetup`, `ApplySOProvisioning`, `ApplyUserOnboarding` |
| `setup:completed` | `{mode, storage_created, master_password_set, tpm_sealed_passwords, user_pin_set, so_pin_set, barrier_initialized, barrier_strategy}` | after an `ApplySetup` that succeeded, with the configuration saved |
| `setup:so_provisioned` | `{organization_name, policy_version}` | after an `ApplySOProvisioning` that succeeded, with the policy HMAC written |
| `setup:user_onboarded` | `{barrier_initialized, barrier_strategy}` | after an `ApplyUserOnboarding` that succeeded, with the configuration saved |
| `setup:skipped` | `{reason}` | `SkipSetup`, and `FactoryReset` with reason `factory reset performed` |

## Tests

Suite: `make test-gui` from the repository root (runs `./pkg/gui/...` with `-race`;
allow several minutes). The SO PIN contract lives in
`setup_wizard_so_pin_test.go`, built on a real in-memory
`StaticPasswordService`, a software mock PIN backend and a real
`BarrierService`, so `ApplySetup` reaches step 7 (password store) for real:

| Test | Proves |
|---|---|
| `TestApplySetup_QuickSetupPersonal_NeverStoresSOPIN` | no entry named `SO PIN`, no entry holding the value, name lookup fails, value search is empty; the User PIN entry is the positive control that step 7 ran; the PIN backend holds the verifier |
| `TestApplySetup_ManualSaveToStore_NeverStoresSOPIN` | the manual opt-in saves the User PIN only |
| `TestApplySetup_QuickSetup_RefusesUnacknowledgedSOPIN` | `ErrSetupSOPINNotRecorded`; zero PIN calls, no events, empty store, setup not complete |
| `TestApplySetup_QuickSetup_AcknowledgedSOPINApplies` | the same choices with the flag set run the flow |
| `TestApplySetup_ManualSetup_NeedsNoSOPINAcknowledgement` | manual setup is not gated |
| `TestApplySetup_SOPINRequiredBeforeAcknowledgementGate` | validation order |
| `TestApplySetup_TPM2Unavailable_RefusesToPersistStrategy` | a failed `tpm2` attempt with no TPM sealer wired writes no `barrier_strategy` and reports `ErrSetupSealStrategyUnavailable` |
| `TestApplySetup_TPM2Unavailable_PreservesPriorBarrierStrategy` | the refused write leaves a pre-existing config value untouched |
| `TestApplySetup_TPM2Available_PersistsStrategyOnSealedShutFailure` | a hardware failure against an *available* `tpm2` strategy still persists it for retry |
| `TestApplySetup_PassphraseStrategy_UnaffectedByTPM2Guard` | the guard is scoped to `tpm2`; passphrase failures persist as before |
| `TestRefuseUnavailableStrategyPersist_*` (`setup_wizard_tpm2_guard_test.go`) | the guard function in isolation: no sealer, `CanSeal()` false, a working sealer, passphrase never blocked, no barrier service wired |
| `TestNewSetupWizardService_NilPINService_ReturnsError` | the constructor refuses a nil `pinSvc` with `ErrSetupWizardPINServiceRequired` |
| `TestNewSetupWizardService_WithPINService_Succeeds` | the constructor wires a non-nil `pinSvc` through |
| `TestFactoryReset_RefusesWhenPINServiceUnwired` (`setup_wizard_factory_reset_test.go`) | `FactoryReset`'s own guard still fails closed on a struct-literal-constructed service (the only way to reach a nil `pinSvc`), independent of the constructor check |
| `TestSetupTPMProvisioning_FailureStopsSetup` (`setup_wizard_tpm_provisioning_test.go`) | a TPM that is present and fails to provision, in both flows: setup stops with the typed error, writes nothing, and completes once the TPM is repaired |
| `TestSetupTPMProvisioning_NoTPM` | a host without a TPM: setup goes on with one warning, unless `tpm2` or `RequireTPM` was asked for |
| `TestSetupTPMProvisioning_ExplicitPassphrase` | a failing TPM after the user chose the passphrase barrier: setup completes with one warning; an empty choice, or `RequireTPM`, still stops |
| `TestSetupTPMProvisioning_Success` | the arguments each flow passes, and that provisioning runs before the PINs and the barrier |
| `TestSetupCompletion_*` (`setup_wizard_completion_test.go`) | setup is reported complete only when it succeeded, and a run after a failed one uses the volume, barrier and PINs that exist |
| `TestBarrierStrategyForSealer` | the seal feature's `software` sealer maps to the barrier's `passphrase` strategy; every other ID is unchanged |

Mutation checks: reinstating the `SO PIN` store
write fails the first two tests at the name, value and lookup assertions;
deleting the gate fails the third.

The frontend type-checks with `npm run check` in `frontend/`.
