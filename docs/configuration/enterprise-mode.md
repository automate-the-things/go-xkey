# xKey Enterprise Mode

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `policy:` section, its HMAC seal and the SO/User login gate; the provisioning and onboarding wizards are in [setup-wizard](../setup-wizard/).

Enterprise mode adds an organization-managed security policy with tamper detection, an SO/User login gate, and SO/User separation. It is designed for deployments where a Security Officer (SO) provisions devices before handing them to end users.

## Mode Detection

Enterprise mode is detected by the existence of the HMAC file
(`IsEnterpriseMode`, `pkg/config/policy_integrity.go:73`):

```
~/.config/xkey/xkey_policy.hmac
```

No config flag is needed. The application infers the mode from filesystem state:

| HMAC File Exists | Mode | Auth Gate |
|------------------|------|-----------|
| No | Personal | None (barrier unseal is sufficient) |
| Yes | Enterprise | SO PIN or User PIN required at login |

## Policy Section

The `policy:` section of the unified config (`PolicySection`,
`pkg/config/policy.go:32-148`) holds 43 SO-controlled fields. Every field
is covered by the HMAC integrity tag. Defaults are `DefaultPolicy()`
(`policy.go:180`).

Where a field is gated in a GUI service, a denied call returns a typed
`*PolicyDeniedError` (`pkg/gui/services/errors.go:796`) and the precondition check
returns `*PolicyPreconditionError` (`pkg/gui/enterprise_policy.go:143`).
Fields marked *provisioning only* are written by SO provisioning
(`ApplySOProvisioning`,
`pkg/gui/services/setup_wizard_service.go`) and shown in the
GUI, but no runtime enforcement point reads them. User onboarding reads
`storage_type` once, to check the storage the SO chose. The wizard has no
input for `allowed_backends`, `default_backend` and `attestation_mode`:
provisioning writes their defaults.

### Security Requirements

`require_so_pin`, `require_user_pin`, `require_encrypted_storage` and
`require_tpm` are checked once, right after the SO PIN verifies the sealed
policy (`checkStartupPreconditions`, `enterprise_policy.go:158`). If the host
does not meet a requirement, the verified section is **not** applied: the
`DefaultPolicy()` values already in effect stay in effect, and
`LoginResult.Error` carries the unmet field list. The SO login itself still
succeeds (`pkg/gui/services/auth_service.go:206-221`), since refusing it
would lock out the one person who could fix the deployment.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `min_pin_length` | int | 6 | Minimum PIN length (provisioning only) |
| `pin_max_attempts` | int | 5 | PIN retry limit; when > 0 the GUI locks the user's own retry setting |
| `require_so_pin` | bool | true | SO PIN must be configured on this host |
| `require_user_pin` | bool | true | User PIN must be configured on this host |
| `require_encrypted_storage` | bool | true | GUI `storage_type` must be `barrier` (`enterprise_policy.go:174`) |
| `storage_type` | string | "barrier" | Storage type chosen at provisioning (provisioning only) |
| `require_tpm` | bool | false | TPM must be available on this host |

### Backend Control

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `allowed_backends` | []string | nil | Permitted backends (provisioning only) |
| `default_backend` | string | "" | Default backend for new keys (provisioning only) |

### FIDO2 Policy

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `fido2_always_uv` | bool | false | Force user verification on all FIDO2 ops (`enterprise_policy.go:69`) |
| `fido2_require_user_presence` | bool | true | Require user presence even when PIN auth succeeds |
| `fido2_user_intent_check` | bool | true | Show a presence dialog before `StatusPINRequired` |
| `attestation_mode` | string | "" | Attestation mode (provisioning only) |

### Auto-Unseal Policy

Both fields gate `AppService.ToggleBarrierAutoUnseal`
(`pkg/gui/services/app_service.go:685`):
`user_can_configure_auto_unseal` false refuses any change, and
`allow_auto_unseal` false refuses enabling it.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `allow_auto_unseal` | bool | false | Organization permits TPM-based auto-unseal at all |
| `user_can_configure_auto_unseal` | bool | true | User can toggle auto-unseal in Settings |

### User Permissions

Each `user_can_*` field is a deny switch enforced in the service, not only
by hiding the control in the GUI:

| Field | Type | Default | Enforced in |
|-------|------|---------|-------------|
| `user_can_configure_theme` | bool | true | `AppService.SetTheme` (`app_service.go:662`) |
| `user_can_manage_trust_store` | bool | true | `TrustService` (`trust_service.go:163`) |
| `user_can_view_audit_log` | bool | true | `AuditService` (`audit_service.go:136`) |
| `user_can_manage_sealed_data` | bool | true | `SealService` (`seal_service.go:568`) |
| `user_can_change_own_pin` | bool | true | `PINService` (`pin_service.go:367`) |
| `user_can_toggle_dev_tools` | bool | true | `AppService` dev-tools toggle (`app_service.go:712`) |
| `user_can_configure_extension` | bool | true | Browser-extension settings, `AutoFillService` (`autofill_service.go:176`) |

### Developer Surface

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api_explorer_enabled` | bool | true | API Explorer is enabled at all (`api_explorer_service.go:212`) |
| `api_explorer_sandbox_policy` | string | "" | API Explorer sandbox policy; validated on load (`config.go:751`) |
| `developer_tools_enabled` | bool | true | Developer Tools can be turned on at all (`app_service.go:717`) |

### Browser Extension

`policy.go:59-66`; applied to the extension gates by `enterprise_policy.go` in
the GUI and by `extension_serve.go` in `xkey extension serve`.
`extension_require_pairing` is read by `xkey extension serve` only, where it
overrides `--no-pairing`.

| Field | Type | Default |
|-------|------|---------|
| `extension_enabled` | bool | true |
| `extension_require_authentication` | bool | true |
| `extension_require_pairing` | bool | true |
| `extension_force_audit` | bool | true |
| `extension_allowed_domains` | []string | nil |
| `extension_blocked_domains` | []string | nil |
| `extension_max_fills_per_minute` | int | 0 |

### Phone Pairing and Sync

Each pair is an answer plus a lock: while the `lock_*` field is false the
user's own setting governs (`devices.yaml`, `--allow-sync` for sync, or the
TCP opt-in for the transport); while it is true the sealed policy does. The
allow-list is empty by default and every other field is false, the safe values
(`policy.go:85-139`).

| Field | Answer to |
|-------|-----------|
| `pairing_allow_unattestable_devices` / `lock_pairing_attestation_policy` | May `xkey device pair` accept a phone whose hardware attestation cannot be verified? |
| `pairing_allowed_applications`, `pairing_allow_unpinned_signatures` / `lock_pairing_application_policy` | Which xkey-android builds attested pairing accepts; when locked, the policy list is used in full, never merged with `devices.yaml` |
| `phone_sync_allow_secret_export` / `lock_phone_sync_policy` | May `xkey device listen`/`relay` export password-vault or OATH secrets to the phone? |
| `phone_allow_tcp_transport` / `lock_phone_transport_policy` | May the TCP phone transport be enabled? The policy can refuse it, never turn it on |

The transport pair is resolved by `ResolveTCPTransport`
(`pkg/config/tcp_transport.go`) for `xkey device relay` and `cmd/e2eprobe`,
together with the config key `phone.tcp_transport_enabled` and the flag
`--enable-tcp`:

| Verified policy | Result |
|-----------------|--------|
| locked, not allowed | Refused, even with the key or the flag; the error names `lock_phone_transport_policy` |
| locked, allowed | The key or the flag decides |
| not locked, not allowed | The key or the flag decides; one warning is logged when TCP is enabled |
| not locked, allowed | The key or the flag decides |

**The policy pair on a sealed host.** Only a verified policy is consulted.
Where the policy section is sealed and the run cannot verify it (no SO PIN, or
a PIN that does not match), TCP is refused, also with the config key or the
flag: the run cannot know whether the Security Officer locked it off. The error
is typed (`*config.TCPTransportPolicyUnverifiedError`), matches
`pairing.ErrTCPTransportDisabled`, and names the sealed policy and the ways to
supply the SO PIN (`XKEY_SO_PIN`, or `--so-pin-stdin` for the relay). An
unsealed section is the user's own file and decides nothing here: the key or
the flag does. A run that nobody opted in to reads no policy. A policy sealed
before the two fields existed is sealed again by the Security Officer; there is
no second canonical form. A policy imported as a signed file (row
`signed-policy-file`, planned) is verified at every start without a PIN, and
the refusal for want of a PIN does not arise there.

The answers of the pairing and sync fields (not the locks, and not the
transport pair) form one `DeviceSharePolicy`
(`pkg/config/device_share_policy.go:29`), read only from a sealed,
verified section. No production code reads that value or merges it with a
backend's policy (`DeviceSharePolicy.Stricter` has no caller outside its
tests). Each decision is resolved on its own, between the user's setting and
the policy: when the policy locks the decision, the policy's answer governs;
otherwise the user's setting does (`devices.yaml` for pairing, the
`--allow-sync` flag for secret export). See
`attestation.AllowUnattestablePairing`, `attestation.ResolveApplicationPolicy`
and `allowPhoneSyncExport` (`cmd/xkey/cmd/device_pairing_policy_shared.go`).

### Organization

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `organization_name` | string | "" | Organization name for display (provisioning only) |
| `policy_version` | int | 1 | Policy schema version |

## Policy Integrity (HMAC Tamper Detection)

### Key Derivation

The HMAC key is derived from the SO PIN in two stages
(`deriveHMACKey`, `policy_integrity.go:390-415`):

```
SO_PIN + salt
    |
    v
Argon2id(time=3, memory=64MB, threads=4, keyLen=32)
    |
    v
HKDF-SHA256(intermediate, salt, "xkey-policy-integrity")
    |
    v
32-byte HMAC key
```

HKDF provides domain separation, so the policy integrity key is independent of other keys derived from the same SO PIN.

### Canonical JSON

The section is serialized with `encoding/json`, which marshals struct fields
in declaration order (`PolicyCanonicalJSON`, `policy.go:222`):

```
HMAC-SHA256(key, canonical_json(PolicySection)) -> tag
```

Adding, removing or reordering a field changes this encoding, so an
enterprise deployment must re-seal its policy after upgrading to a build with
a different field set; until then it reads as tampered (`policy.go:213-217`).

### HMAC File Format

The HMAC file is JSON at `~/.config/xkey/xkey_policy.hmac`
(`PolicyHMAC`, `policy_integrity.go:61-67`):

```json
{
  "version": 1,
  "algorithm": "HMAC-SHA256",
  "salt": "<base64-encoded 16-byte random salt>",
  "hmac": "<base64-encoded 32-byte HMAC tag>"
}
```

`tpm_nv_index` is also part of the format, omitted when zero.
`WritePolicyHMAC` generates a fresh random salt on each write and writes the
file with 0600 permissions through the atomic writer (`policy_integrity.go:316-355`).

### Tamper Response

When the SO logs in and HMAC verification fails, the SO is still logged in
as `so_admin`, the session's `tamperDetected` flag is set, and the
`LoginResult` reports `tamper_detected: true` with `policy_verified: false`
(`auth_service.go:185-202`). The verified section is not applied, so the
`DefaultPolicy()` values stay in effect.

Tamper detection in the GUI is deferred until SO login, because the SO PIN is required to derive the verification key.

### Verification on the CLI path

A CLI command never reads the `policy:` section straight from the loaded config. It goes through `config.LoadVerifiedPolicy(cfg, configDir, soPIN)` (`pkg/config/policy_verified.go:80`), which returns the section together with its verification state and fails closed whenever the section is sealed but cannot be authenticated:

| Config directory | SO PIN | Result |
|---|---|---|
| No HMAC file (personal mode) | ignored | `PolicyUnsealed`: the section is the user's own file |
| HMAC file present, section verifies | supplied | `PolicySealedVerified`: authenticated enterprise policy, honoured in both directions |
| HMAC file present, anything else | empty, wrong, file unreadable, HMAC mismatch | `ErrPolicyUnverifiable` joined with the cause; **no policy is returned** |
| The lookup of the HMAC file fails for a reason other than a missing file | ignored | `ErrPolicyUnverifiable` joined with the cause; **no policy is returned** |

The last two cases are errors rather than states, so an unverified sealed section cannot be consumed by accident. Commands that consult the policy accept the SO PIN through `--so-pin-stdin` or `XKEY_SO_PIN` (`cmd/xkey/cmd/pin_input.go:95-96`), and never demand it:

| Command | No SO PIN supplied | SO PIN supplied, verifies | SO PIN supplied, does not verify |
|---|---|---|---|
| `xkey device pair` | sealed policy not consulted for the unattestable-device decision, so such a device is refused; the attested-application allow-list cannot be resolved, so attested pairing refuses (`device_pairing_policy_shared.go:91-104`) | policy honoured in both directions | pairing refused (`ErrPairingPolicyRefused`, `device_pairing_policy_shared.go:158`) |
| `xkey extension serve` | `DefaultPolicy()` applied for the extension gates (`extension_serve.go`) | policy honoured in both directions | server does not start (`ErrServePolicyRefused`, `extension_serve.go:68`) |

`xkey extension serve` also does not start, with or without an SO PIN, when looking for the HMAC file fails.

`xkey device listen` and `xkey device relay` accept the SO PIN in the same way. With an SO PIN that verifies, the policy is honoured. With one that does not verify, neither starts: `listen` returns `ErrPairingPolicyRefused` and a `relay` opted in to TCP returns `*config.TCPTransportPolicyUnverifiedError`, which it also returns on a sealed host without an SO PIN (see [Phone Pairing and Sync](#phone-pairing-and-sync)).

The application allow-list is resolved on unattended reconnects too, so every command, `xkey device pair` included, takes the SO PIN for it from `XKEY_SO_PIN` only, never from `--so-pin-stdin` (`device_pairing_policy_shared.go:53-54`).

The GUI follows the same rule. Before any SO login, an enterprise-mode GUI runs on `DefaultPolicy()`. When the SO logs in and the HMAC verifies, the verified section replaces those defaults for the rest of the session (`auth_service.go:206-207`). A section that fails verification leaves the defaults in place.

The authenticator core enforces its own lock independently of the GUI: when the stored HMAC fails to verify, user-mode CTAP commands are refused with `ErrPolicyTamperLocked` (`CTAP2_ERR_INTEGRITY_FAILURE`) while `getInfo` still answers (`go-xkms/pkg/fido2/authenticator/authenticator.go`). See [Tamper Lock](../fido2/engineering.md#tamper-lock).

## Authentication Gate

### AuthMode States

`locked`, `user` and `so_admin` (`auth_service.go:25-35`):

```
locked -> user      (User PIN verified, LoginUser)
locked -> so_admin  (SO PIN verified, LoginSO)
so_admin -> locked  (Logout)
user -> locked      (Logout)
```

### Personal Mode (No HMAC File)

1. User starts application
2. Barrier unseal prompt (if barrier storage is configured)
3. After unseal, the mode is set to `user` (`SetModeUser`, `auth_service.go:246-248`)
4. No login gate is shown

### Enterprise Mode (HMAC File Exists)

1. User starts application
2. Login gate is shown (SO PIN or User PIN)
3. **User login**: verifies User PIN, sets mode to `user`
4. **SO login**: verifies SO PIN, triggers HMAC verification, sets mode to `so_admin`
5. The verification result is held for the session (`policyVerified`, an `atomic.Bool`, `auth_service.go:68`)

### LoginResult

Both `LoginUser()` and `LoginSO()` return a `LoginResult` (`auth_service.go:39-45`):

```go
type LoginResult struct {
    Success        bool   `json:"success"`
    Mode           string `json:"mode"`            // "locked", "user", "so_admin"
    PolicyVerified bool   `json:"policy_verified"`
    TamperDetected bool   `json:"tamper_detected"`
    Error          string `json:"error,omitempty"`
}
```

## Admin vs User UI

The SO's policy view is read-only: it loads the section through
`SetupWizardService.GetPolicy` (`frontend/src/views/PolicyEditor.svelte:66`).
The policy and its HMAC are written by SO provisioning
(`ApplySOProvisioning`, `setup_wizard_service.go`).

As a `user`, a control whose `user_can_*` field is false is refused by the
service layer even if reached directly (see [User Permissions](#user-permissions)).

## SO Provisioning Flow

`ApplySOProvisioning` (`setup_wizard_service.go`) first opens an encrypted
volume left by an earlier run, and an error there stops it. It then runs seven
steps:

| Step | Action |
|------|--------|
| 1 | Provision TPM keys (when a TPM service is available) |
| 2 | Initialize the platform key store (when a TPM service is available) |
| 3 | Configure SO PIN (after step 5 when the PIN backend does not exist yet); a PIN that differs from the one already set stops the run |
| 4 | Initialize barrier storage (after TPM provisioning, which the TPM2 sealer needs) |
| 5 | Initialize the data directory |
| 6 | Write the security policy to the unified config |
| 7 | Compute and write the policy HMAC |

On a host with a TPM, a failure in step 1 or 2 stops the run with
`*SetupTPMProvisionError`; it is only a warning when the passphrase barrier was
chosen explicitly and the policy does not require a TPM. With no TPM, both
steps are skipped with a warning, unless the `tpm2` barrier was chosen or the
policy requires a TPM: then the run stops.

If any of steps 3 to 5 fails, neither the policy nor the HMAC is written.
Provisioning can be run again with the same SO PIN and storage password.

After SO provisioning, `setup_complete` stays `false`. The HMAC file puts the device in enterprise mode, and user onboarding must complete before it is operational.

## User Onboarding Flow

`ApplyUserOnboarding` (`setup_wizard_service.go`) is refused when the device is
not provisioned (`ErrSetupNotSOProvisioned`), when setup is already complete
(`ErrSetupAlreadyComplete`), and while LUKS storage is locked. It runs four
steps:

| Step | Action |
|------|--------|
| 1 | Verify the SO PIN the SO provided |
| 2 | Set the User PIN; the same PIN from an earlier run is accepted, a different one stops the run |
| 3 | Initialize or unseal barrier storage, then open the data directory |
| 4 | Save the GUI and the unified config, with `setup_complete=true` only when no step failed |

If the barrier or the data directory cannot be opened, step 4 does not run and
`setup_complete` stays `false`. Onboarding can then be run again.

## Startup State Detection

`GetStartupState()` (`setup_wizard_service.go`) reports
`setup_complete`, whether the HMAC file exists, and whether the SO and User
PINs are set, plus an `enterprise_wizard_mode`:

| setup_complete | HMAC exists | User PIN set | `enterprise_wizard_mode` |
|---------------|-------------|--------------|--------------------------|
| false | true | - | `user_onboarding` |
| false | false | - | `so_provisioning` (when a config directory is configured) |
| any other combination | | | `""` |

## Programmatic Usage

```go
import (
	"crypto/rand"
	"io"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

func policyIntegrity(policy *config.PolicySection, soPIN, hmacPath string) (bool, []byte, bool, error) {
	// Check enterprise mode
	isEnterprise := config.IsEnterpriseMode(config.ConfigDir())

	// Compute HMAC for a policy
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return isEnterprise, nil, false, err
	}
	tag, err := config.ComputePolicyHMAC(policy, soPIN, salt)
	if err != nil {
		return isEnterprise, nil, false, err
	}

	// Write HMAC file
	if err := config.WritePolicyHMAC(policy, soPIN, hmacPath); err != nil {
		return isEnterprise, tag, false, err
	}

	// Verify policy integrity
	ok, err := config.VerifyPolicyHMAC(policy, hmacPath, soPIN)
	return isEnterprise, tag, ok, err
}
```
