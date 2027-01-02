# Setup Wizard — Architecture

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem

A fresh xKey install has no PINs, no barrier, no data directory and no
policy. Every one of those is owned by an existing service, and each has
ordering constraints on the others: the barrier must exist before the
password store can use it, the PIN manager does not exist until the data
directory does, TPM sealing needs a provisioned SRK. A first-run flow has to
sequence all of that, survive partial failure, and hand the operator the
credentials the device will demand from them later.

## Shape

`SetupWizardService` (`pkg/gui/services/setup_wizard_service.go`) is an
orchestrator in the GUI services layer. It owns no state of its own beyond
the `setup_complete` flag in the GUI config; every step delegates to the
service that owns the capability (`PINService`, `BarrierService`,
`TPMService`, `StaticPasswordService`, `TPMPolicyService`,
`BarrierAutoUnsealService`, `AutoUnsealService`, `StorageService`). `PINService` is the
constructor's one required argument; every other dependency is injected by
setters during Wails startup (`pkg/gui/app.go`), which is what lets the tests
wire an in-memory password store and a mock PIN backend around the real
orchestration.

The frontend (`frontend/src/views/SetupWizard.svelte`, state in
`frontend/src/lib/stores/wizard.ts`) collects choices and calls the service over Wails
bindings. It holds no business logic: validation that matters is repeated in
Go, and the Go side is the one that refuses.

## Flows

| Flow | Entry method | What it establishes |
|---|---|---|
| Personal, quick | `GenerateSetupPINs` then `ApplySetup` with `quick_setup: true` | Generated SO PIN and User PIN, barrier, data directory, password store |
| Personal, manual | `ApplySetup` | Operator-chosen PINs, plus storage, sealing, policy and auto-unseal choices |
| Enterprise, SO provisioning | `ApplySOProvisioning` | SO PIN, barrier, TPM keys, signed security policy; setup left incomplete |
| Enterprise, user onboarding | `ApplyUserOnboarding` | Verifies the SO PIN, sets the User PIN, completes setup |
| Skip | `SkipSetup` | Marks setup complete with a plain data directory; sets `storage_type` to `barrier` when it is empty |

`GetStartupState` tells the frontend which of these to show.

### `ApplySetup` step order

| Step | Label | Delegate |
|---|---|---|
| 1 | Provisioning TPM keys | `TPMService.Install` |
| 2 | Initializing platform key store | `TPMService.InitializePlatformKeyStore` |
| 3 | Creating encrypted storage | `StorageService` (LUKS only, and only when no volume exists) |
| 4 | Configuring PINs | `PINService` (may fail here, and is left out when built-in encryption of an earlier run exists; done at 6) |
| 5 | Initializing built-in encryption | `BarrierService` |
| 6 | Initializing data directory | `initDataDirFunc`, then PIN retry; only when the barrier is open |
| 7 | Configuring password protection | `StaticPasswordService` (saves the User PIN copy) |
| 8 | Configuring auto-unseal | `AutoUnsealService` (LUKS), `TPMPolicyService` + `BarrierAutoUnsealService` (barrier) |
| 9 | Saving configuration | config save; `setup:completed` only when no step failed |

Step 5 must precede step 6 so the password store can sit on the barrier.
Step 6 must precede step 7 because the store does not exist before it.

### `ApplySOProvisioning` step order

| Step | Label | Delegate |
|---|---|---|
| 1 | Provisioning TPM keys | `TPMService.Install` |
| 2 | Initializing platform key store | `TPMService.InitializePlatformKeyStore` |
| 3 | Configuring SO PIN | `PINService` |
| 4 | Initializing built-in encryption | `BarrierService` |
| 5 | Initializing data directory | `initDataDirFunc`, only when the barrier is open; then the SO PIN if the PIN backend did not exist at step 3 |
| 6 | Writing security policy | `ApplySOProvisioning` |
| 7 | Computing policy integrity HMAC | `ApplySOProvisioning` |

Steps 6 and 7 run only when every step before them succeeded, because the
policy and its HMAC state that provisioning is done.

### Running setup again

A run that fails leaves setup incomplete, and the next run uses what is
already there:

- **Encrypted volume.** `openExistingStorage` opens the volume of an earlier
  run with the storage passphrase before step 1. It never creates, formats or
  overwrites one. If the volume does not open, setup stops with an error. It
  also stops when another file system is mounted at the home and a volume
  exists or was chosen. Onboarding has no storage
  passphrase, so it stops while the volume is locked.
- **Barrier.** An existing barrier is unsealed with the strategy it was made
  with. The exception is a passphrase barrier when the run asks for another
  strategy: it is opened with the passphrase only when setup itself fell back to
  it, or when this process already holds it. One that does not open is kept, and steps 6 and 7 are left out. The
  fallback from a hardware strategy to the passphrase applies only to a new
  barrier.
- **PINs.** A User PIN equal to the one that is set is accepted; another one
  stops the run. `ApplySOProvisioning` treats the SO PIN the same way.

### TPM provisioning stops setup

Both flows run steps 1 and 2 (`runSetupTPMProvisioning`) before they write
any xkey state. If step 1 or 2 fails on a host that has a TPM, setup stops,
saves nothing, and returns `*SetupTPMProvisionError`, which names the failed
step and matches `ErrSetupTPMProvisioningFailed`. The exception is an explicit
Passphrase choice under Data Sealing without RequireTPM: setup goes on with a
warning that the TPM is not in use. With no TPM on the host, steps 1 and 2 are
skipped with a warning, unless the tpm2 barrier or RequireTPM was asked for;
then setup stops with `ErrTPMNotAvailable` as the cause. TPM state is not
rolled back, so a rerun uses the same SO PIN. See
[api.md](api.md) and [engineering.md](engineering.md).

There is no platform-policy step: the built-in `platform` TPM policy always
exists. When the operator asks for auto-unseal, step 8 creates the named TPM
policy `auto-unseal` over the live values of PCRs 0, 7 and 9 (SHA-256) on
xKey's own TPM — or reuses it on a re-run — and seals the barrier password
under it (`BarrierAutoUnsealService.EnableAutoUnseal`); the LUKS passphrase
is sealed under the built-in `platform` policy. When the TPM owner hierarchy
was given the SO PIN as its password, the SO PIN authorizes the policy's NV
index. A failure is a warning: setup completes and the barrier needs its
password on restart. See [../seal/](../seal/architecture.md) and
[go-xkms/docs/tpm-policies](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/architecture.md).

## Credential placement

The wizard establishes two credentials with different jobs:

- The **User PIN** unlocks the app, the FIDO2 authenticator, PKCS#11 and the
  password store. It is the everyday credential.
- The **SO PIN** is the administrative and recovery credential. It authorizes
  the first User PIN, clears the lockout after too many wrong attempts, and
  authorizes destructive operations such as factory reset. It does not replace
  a User PIN the user has lost.

The password store is unlocked by the User PIN. That fixes where the SO PIN
may live:

> **A recovery credential must not live inside the thing it recovers.**

So the wizard saves no copy of the SO PIN. The PIN service keeps **only a
verifier** of it, the same form the User PIN takes. In SO provisioning, and in
personal setup with `set_hierarchy_auth`, the TPM also gets it as its hierarchy
password. The value is returned once from
`GenerateSetupPINs`, shown once on the Generated Credentials step, and never
written to the device. Quick setup refuses to apply until the operator
acknowledges recording it out of band (`so_pin_recorded`), because a device
initialized with a recovery credential nobody holds is a device with no
recovery.

The User PIN, by contrast, is still saved to the `xKey` folder of the
password store in quick setup (and in manual setup when the operator opts
in). It is not a recovery credential, and the store it lands in is the store
it unlocks: the copy is a convenience for the first lock, not a recovery
path.

### Rejected alternatives

| Alternative | Why not |
|---|---|
| Store the SO PIN in the device's own password store | Unreachable in every situation the SO role exists for: a lockout after too many wrong User PINs, a sealed barrier, a wiped or corrupt store. And readable by anything that can drive the IPC socket once the store is open, including the auto-unlock and open-access-mode paths. Unavailable when needed, or reachable by everything. |
| Keep the store copy and document the loop | Implies a recovery story that does not exist. Strictly worse than not storing it. |
| Escrow the SO PIN somewhere the User PIN does not gate (platform keychain, printed recovery sheet, separate sealed blob) | Not built. |

## Boundaries

- The wizard never talks to the FIDO2 authenticator's own SO PIN
  (`AuthenticatorState.SOPINManager`). That credential is established over
  CTAP and is a different subject from the qrdb PIN
  service SO PIN this wizard configures.
- The wizard does not implement PIN storage, sealing or policy. It calls the
  owners. A behaviour change in one of those belongs in that feature's
  folder, not here.
