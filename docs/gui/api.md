# xKey Desktop GUI — API

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-23

The GUI's API is the set of Go types Wails binds to the frontend — there is
no separate network protocol for it (the Unix-socket IPC server is a
different, non-Wails surface; see [architecture.md](architecture.md)). Every
method listed below is generated into
`frontend/wailsjs/go/services/<Service>` and callable as
`await window.go.services.<Service>.<Method>(...)` from Svelte. `App` itself is
bound too (`frontend/wailsjs/go/gui/App`): `GetStatus`, `GetConfig`,
`UpdateConfig`, `GetTheme`, `SetTheme`, `ToggleFIDO2Authenticator`,
`ShowWindow`, `HideWindow`, `Quit`, `InitializeDataDir`,
`PostUnlockInitialize`, `PostBarrierUnseal`, `EmitEvent`, `BackendRegistry`.

`BrowserService`, `SecureBrowserService` and `APIExplorerService` are bound
only when they initialized (non-nil); every other service below is always
bound.

Method lists are the exported (capitalized) methods on each service type as
of this revision, grouped by what they do; `SetXxx`/wiring methods (called
by `App` during startup, not by the frontend in normal use) are grouped
separately from the operations a view actually calls. Where a service
already has its own five-file feature folder, this table points there for
full method-by-method detail instead of repeating it.

## Services with their own feature folder

| Service | Folder |
|---|---|
| `PhoneService` | [../phone/api.md](../phone/api.md) |
| `SSHService`, `SSHProfileService`, `SSHConnectService`, `SSHConsoleService`, `SSHLocalService` | [../ssh/api.md](../ssh/api.md) |
| `OATHService` | [../oath/engineering.md](../oath/engineering.md#exported-surface-gui-service) |
| `StaticPasswordService` | [../password/api.md](../password/api.md) |
| `PKCS11Service` | [../pkcs11/api.md](../pkcs11/api.md) |
| `AgentService` | [../agent/api.md](../agent/api.md) |
| `AutoFillService` | [../autofill/api.md](../autofill/api.md) |
| `SealService` | [../seal/architecture.md](../seal/architecture.md#the-sealed-blob-store-gui-only) |
| `SetupWizardService` | [../setup-wizard/](../setup-wizard/) |

## Remaining services, by method group

`pkg/gui/services/<file>.go`, each type's exported methods:

| Service | Method groups | File |
|---|---|---|
| `AppService` | Status/config/theme (`GetStatus`, `GetConfig`, `UpdateConfig`, `GetTheme`, `SetTheme`; `GUIConfigData.local_app_access_enabled` is the local app access setting, and saving it opens or closes the IPC socket at once); identity (`GetIdentity`, `UpdateIdentity`); window and toggles (`MinimizeToTray`, `ToggleFIDO2Authenticator`, `ToggleBarrierAutoUnseal`); developer tools (`GetDeveloperTools`, `SetDeveloperTools`); file save (`SaveTextFile`, `SavePEMFile`); 15 `SetXxxFunc` wiring hooks other services report status through | `app_service.go` |
| `TPMService` | Device/EK/IAK/IDevID/SRK info and cert import/export; PCR read/quote/event-log; key provisioning, listing, certify; NV index define/read/write/extend/delete; lockout; factory/force clear — the largest single service | `tpm_service.go` |
| `TPMPolicyService` | Named TPM policies ([docs/tpm-policies](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/api.md)): `GetStatus`, `CreatePolicy`, `ListPolicies` (with object counts, built-in `platform` first), `GetPolicy`, `UpdatePolicy`, `SetDescription`, `UpdateBranch`, `RevokePolicy`, `VerifyPolicy`, `DeletePolicy` (refused while objects are bound), `PolicyObjects`, `KeyPolicy`, `SetAutoUnseal`, `RotateAuthority`, `Local` — on the connected server, else on xKey's own TPM | `tpm_policy_service.go` |
| `AuditService` | `GetEntries`, `ExportEntries` | `audit_service.go` |
| `AdminService` | Server status; backend list/rename/info/default/configure/test-connection; audit-log export | `admin_service.go` |
| `ConnectionService` | `GetConnectionInfo`, `IsConnected`, `GetClient`, `SSHClient`, `Connect`, `Disconnect`, `HealthCheck` | `connection_service.go` |
| `KeyService` | Backend/provider listing; key CRUD, sign/verify, encrypt/decrypt, import/export, rotate, attest; file-based sign/verify/encrypt/decrypt helpers | `key_service.go` |
| `StorageService` | `GetStatus`, `CreateVolume`, `UnlockVolume`, `LockVolume`, `MigrateToEncrypted`, `WipeVolume`, `RequireUnlocked` | `storage_service.go` |
| `NotificationService` | `SendNotification`, `NotifyTouchRequired`, `IsEnabled`, `SetEnabled`, `IsAvailable`, `Close` | `notification_service.go` |
| `SealProtectionService` | `GetStatus` (UI access gating for seal operations) | `seal_protection_service.go` |
| `AutoUnsealService` | `GetStatus`, `Enable`, `Disable`, `TryAutoUnseal`, `Reseal` | `auto_unseal_service.go` |
| `BarrierAutoUnsealService` | `GetAutoUnsealStatus`, `EnableAutoUnseal` (seals the barrier password under a named TPM policy), `DisableAutoUnseal`, `TryAutoUnseal` | `barrier_auto_unseal.go` |
| `OIDCService` | Provider CRUD/discovery; login/logout, token info/refresh/auto-refresh; script-based token post-processing (execute/save/list/delete) | `oidc_service.go` |
| `OIDCServerService` | The connected xkmsd's server-side OIDC credentials ([../oidc/user.md](../oidc/user.md#server-credentials-in-the-gui)): `Connected`, `ServerTemplates` (every built-in template but the region-bound AWS ones), `ListServerCredentials(tenantID)`, `CreateServerCredential(ref, config)`, `ImportServerTokens(ref, tokens, template, create)`, `ImportCodexAuth(ref, authJSON, create)`, `StartServerDeviceLogin`, `PollServerDeviceLogin` (one poll; the frontend repeats it at `interval_seconds`), `RefreshServerCredential`, `DeleteServerCredential`, `CopyServerAccessToken` (puts a current access token on the self-clearing clipboard; no token is returned to the frontend). `ref` is `{tenant_id, scope: "tenant"\|"user", owner, name}`; an empty scope is `user`. Every method fails with `ErrOIDCServerNotConnected` while no server is connected | `oidc_server_service.go` |
| `ClipboardService` | `Copy`, `CopyWithClear`, `ClearClipboard`, timeout get/set | `clipboard_service.go` |
| `TrustService` | Certificate list (all, by purpose, count)/add/remove/import/export (PEM/DER); TrustStrap import (`ImportFromTrustStrap`); embedded roots (`SeedEmbeddedRoots`); browser trust bundle export and status; system install/remove | `trust_service.go` |
| `PINService` | PIN status (`GetPINStatus`, `IsPINSet`, `SOPINSupported`, `Strategy`), change/verify SO and user PIN, lockout status/reset, FIDO2 hash verify | `pin_service.go` |
| `BarrierService` | Strategy probing/selection (`ProbeStrategies`, `BestStrategy`), initialize, unseal, seal, change password, status and seal info | `barrier_service.go` |
| `AuthService` | `LoginUser`, `LoginSO`, `Logout`, `SetModeUser`, mode/policy/tamper queries (`GetMode`, `IsEnterpriseMode`, `IsPolicyVerified`, `IsTamperDetected`) | `auth_service.go` |
| `BrowserService` | `GetTrustBundlePath`, `DetectBrowsers`, `GetConfig`, `OpenURL` | `browser_service.go` |
| `SecureBrowserService` | `LaunchBrowser`, `LaunchBrowserWithOptions`, `DetectBrowsers`, `Rebuild` | `secure_browser_service.go` |
| `APIExplorerService` | `Execute` (authenticated HTTP call), `ListAvailableTokens`, `GetHistory`, `DeleteHistoryEntry`, `ClearHistory`, `Close` | `api_explorer_service.go` |
| `TenantService` | `CreateTenant`, `GetTenant`, `ListTenants`, `DeleteTenant` | `tenant_service.go` |
| `PairingService` | Browser-extension pairing: request/verify/unpair, paired-extension listing and status, manifest install/uninstall — distinct from phone pairing | `pairing_service.go` |
| `AppLockService` | Lock/unlock/auto-unlock, failed-attempt reset, activity recording, status — for installations with no barrier at all | `app_lock_service.go` |
| `PasswordProtectionService` | `GetStatus`, `ExportPasswordsDecrypted` | `password_protection_service.go` |
| `TeamService` | Team CRUD, member add/remove | `team_service.go` |
| `CertificateService` | `ListCertificates`, `ListAllCertificates` | `certificate_service.go` |
| `SecurityFactorService` | Factor list/add/remove/rotate/relabel; MFA policy; mTLS/FIDO2/PIV login flows; PIV card enumeration — proxies a connected platform server's REST API | `security_factor_service.go` |
| `FIDO2Service` | Credential list/get/delete; key backend listing (`ListKeyBackends`, `DefaultBackend`); relying-party listing; relying-party policy CRUD; phone-bridge start/stop/status/request handling; stored auth-response retrieval | `fido2_service.go` |
| `FIDO2DeviceService` | Daemon start/stop/status; touch approve/deny/pending; user-presence/intent policy get/set; authenticator PIN check (`IsAuthenticatorPINSet`); `FixUHIDPermissions` | `fido2_device_service.go` |
| `PIVService` | Slot listing and certificate get/import/export/delete; key generation (`GenerateKey`, `GenerateKeyAdvanced`), CSR, self-sign of an existing key, public-key export; CA availability; backend get/set | `piv_service.go` |
| `ACMEService` | Device enrollment and endorsement (`EnrollDevice`, `EndorseDevice`); account register/update/deactivate; certificate renew/revoke | `acme_service.go` |

## What is not part of this API

- The Unix-domain-socket IPC server (`guiIPCHandler`) — a separate,
  non-Wails transport for the CLI, the browser extension and the PKCS#11 IPC
  transport. It runs only while local app access is on and xKey is unlocked;
  see [architecture.md](architecture.md).
- `go-xkms/pkg/backend/phone` and other `go-xkms` SDK-level backend
  implementations — the GUI reaches them through the services above, not
  directly.
