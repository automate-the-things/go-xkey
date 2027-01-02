# Setup Wizard — API

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

One transport: Wails bindings, called from the frontend as
`window.go.services.SetupWizardService.<Method>(...)` through
`callBackend` / `callBackendWithError` in `frontend/src/lib/api/backend.ts`. Not exposed
over the IPC socket, REST, gRPC or the CLI. Requests and responses are the
JSON forms of the Go types in `setup_wizard_service.go`.

## Methods

| Method | Request | Response |
|---|---|---|
| `ProbeEnvironment()` | — | `EnvironmentProbe` |
| `GenerateSetupPINs()` | — | `{so_pin, user_pin}` |
| `ApplySetup(choices)` | `SetupChoices` | `SetupResult` |
| `ApplySOProvisioning(choices)` | `SetupChoices` (enterprise fields) | `SetupResult` |
| `ApplyUserOnboarding(choices)` | `{so_pin, user_pin, barrier_password}` | `SetupResult` |
| `GetStartupState()` | — | `{setup_complete, enterprise_mode, enterprise_wizard_mode, so_pin_set, user_pin_set, policy_verified}` |
| `SkipSetup()` | — | — |
| `IsSetupComplete()` | — | `bool` |
| `GetPolicy()` | — | policy object |
| `FactoryReset(soPin)` | `string` | — |

`enterprise_wizard_mode` is `""`, `"so_provisioning"` or `"user_onboarding"`.

`SetupResult` is `{success, errors[], warnings[], setup_complete}`. A
rejected pre-flight check, encrypted storage of an earlier run that cannot be
opened, encrypted storage that was created but does not open, a new volume
chosen after a run in the same process created the barrier without one, a PIN
store that cannot be opened for onboarding, an onboarding SO PIN that does not
verify, and a TPM provisioning failure (see errors in
[engineering.md](engineering.md#errors)) arrive as the binding's error, not
as a result. Any other failure that stops setup is an entry in `errors`, with
`success` false; then `setup_complete` is false too. A step that setup can go
on without, such as auto-unseal, adds only an entry to `warnings` when it
fails, and `success` stays true. `ApplySOProvisioning` always returns
`setup_complete` false, because onboarding completes setup.

`ApplySetup` and `ApplySOProvisioning` provision the TPM keys and the
platform key store before they write any xkey state. When the host has a TPM
and provisioning fails, both return `(nil, *SetupTPMProvisionError)`; the
error matches `ErrSetupTPMProvisioningFailed`, names the failed step
(`TPM key provisioning` or `platform key store initialization`) and says
what to do next. The exception is an explicit Passphrase choice under Data
Sealing without `RequireTPM`: setup goes on and adds a warning that the TPM
is not in use. With no TPM on the host, setup goes on with the warning
`no TPM found on this host: TPM provisioning skipped`, unless the `tpm2`
barrier or `RequireTPM` was asked for; then it returns
`(nil, *SetupTPMProvisionError)` with `ErrTPMNotAvailable` as the cause.

## The generated-credential contract

`GenerateSetupPINs` is the **only** time the SO PIN value crosses the
boundary. The frontend shows it once on the Generated Credentials step and
must send back, in `ApplySetup`:

| Field | Type | Meaning |
|---|---|---|
| `so_pin` | string | the value shown, unchanged |
| `user_pin` | string | the value shown, unchanged |
| `quick_setup` | bool | `true` when the PINs came from `GenerateSetupPINs` |
| `deployment_mode` | string | `"personal"` |
| `so_pin_recorded` | bool | the operator's acknowledgement that the SO PIN is recorded outside this device |

`ApplySetup` also needs `mode`, in quick setup too: `standalone`, `server` or
`both`. Any other value is refused.

With `quick_setup: true` and `so_pin_recorded: false` the binding returns
the error `setup_wizard: generated SO PIN must be acknowledged as recorded
out of band before setup can apply` and nothing has happened on the device.

`save_pins_to_store` (manual setup) saves the **User PIN** to the `xKey`
folder of the password store. It has no way to save the SO PIN;
sending it with quick setup is harmless and redundant,
because quick-setup personal mode saves the User PIN regardless.

No method returns the SO PIN after `GenerateSetupPINs`. `GetStartupState`
and the `setup:completed` event carry `so_pin_set` booleans only.

## Events (frontend subscribes)

| Event | Payload |
|---|---|
| `setup:progress` | `{step, total_steps, label}` |
| `setup:completed` | `{mode, storage_created, master_password_set, tpm_sealed_passwords, user_pin_set, so_pin_set, barrier_initialized, barrier_strategy}` |
| `setup:so_provisioned` | `{organization_name, policy_version}` |
| `setup:user_onboarded` | `{barrier_initialized, barrier_strategy}` |
| `setup:skipped` | `{reason}`; also sent by `FactoryReset` |

`setup:completed`, `setup:so_provisioned` and `setup:user_onboarded` are sent
only when the run succeeded.

## Frontend elements the contract depends on

In `frontend/src/views/SetupWizard.svelte`, quick-setup step 4:

| Element | `data-testid` | Role |
|---|---|---|
| SO PIN display | `wizard-generated-so-pin` | masked by default; reveal and copy buttons; copy clears the clipboard after 30 s |
| User PIN display | `wizard-generated-user-pin` | same shape |
| Acknowledgement checkbox | `wizard-so-pin-recorded` | bound to `choices.so_pin_recorded`; Continue is disabled until it is checked |

Calling `GenerateSetupPINs` again (re-entering Quick Setup) resets
`so_pin_recorded` to `false` and re-masks both values. Entering Quick Setup also
clears the storage choice, the storage passphrase and the master and barrier
passwords of the manual setup, with their confirmations, and resets
`enable_auto_unseal`, `use_user_pin_as_master` and `save_pins_to_store`. It
resets `server_address` and `server_protocol` in standalone mode, and
`set_hierarchy_auth` when no TPM was found: the summary does not show them
then. Choices that the summary shows are kept. When
`GenerateSetupPINs` or `SkipSetup` fails, the Welcome step shows the error, the
wizard stays open and the action can be tried again.
