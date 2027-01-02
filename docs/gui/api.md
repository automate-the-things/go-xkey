# xKey Desktop GUI — API

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The GUI's API is the set of Go types Wails binds to the frontend — there is
no separate network protocol for it (the Unix-socket IPC server is a
different, non-Wails surface; see [architecture.md](architecture.md)). Every
method listed below is generated into
`frontend/wailsjs/go/services/<Service>` and callable as
`await window.go.services.<Service>.<Method>(...)` from Svelte. `App` itself is
bound too (`frontend/wailsjs/go/gui/App`): `GetStatus`, `GetConfig`,
`UpdateConfig`, `GetTheme`, `SetTheme`, `ToggleFIDO2Authenticator`,
`ShowWindow`, `HideWindow`, `Quit`, `InitializeDataDir`,
`PostUnlockInitialize`, `PostBarrierUnseal`, `EmitEvent`, `BackendRegistry`,
and `Run`, which starts the app and returns `ErrAlreadyRunning` while it runs.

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
| `OATHService` | [../oath/api.md](../oath/api.md) |
| `StaticPasswordService` | [../password/api.md](../password/api.md) |
| `PKCS11Service` | [../pkcs11/api.md](../pkcs11/api.md) |
| `AgentService` | [../agent/api.md](../agent/api.md) |
| `AutoFillService` | [../autofill/api.md](../autofill/api.md) |
| `SealService` | [../seal/api.md](../seal/api.md) |
| `OIDCService` | [../oidc/api.md](../oidc/api.md) |
| `ACMEService` | [../acme/api.md](../acme/api.md) |
| `SetupWizardService` | [../setup-wizard/](../setup-wizard/) |

## Remaining services, by method group

`pkg/gui/services/<file>.go`, each type's exported methods:

| Service | Method groups | File |
|---|---|---|
| `AppService` | Status/config/theme (`GetStatus`, `GetConfig`, `UpdateConfig`, `GetTheme`, `SetTheme`; `GUIConfigData.local_app_access_enabled` is the local app access setting, and saving it opens or closes the IPC socket at once); identity (`GetIdentity`, `UpdateIdentity`); window and toggles (`MinimizeToTray`, `ToggleFIDO2Authenticator`, `ToggleBarrierAutoUnseal`); developer tools (`GetDeveloperTools`, `SetDeveloperTools`); file save (`SaveTextFile`, `SavePEMFile`); 15 `SetXxxFunc` wiring hooks other services report status through | `app_service.go` |
| `TPMService` | Device/EK/IAK/IDevID/SRK info and cert import/export; PCR read/quote/event-log; key provisioning, listing, certify; NV index define/read/write/extend/delete; lockout; factory/force clear — the largest single service — [methods](#tpmservice) | `tpm_service.go` |
| `TPMPolicyService` | Named TPM policies ([go-xkms/docs/tpm-policies](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/api.md)): `GetStatus`, `CreatePolicy`, `ListPolicies` (with object counts, built-in `platform` first), `GetPolicy`, `UpdatePolicy`, `SetDescription`, `UpdateBranch`, `RevokePolicy`, `VerifyPolicy`, `DeletePolicy` (refused while objects are bound), `PolicyObjects`, `KeyPolicy`, `SetAutoUnseal`, `RotateAuthority`, `Local` — on the connected server, else on xKey's own TPM | `tpm_policy_service.go` |
| `AuditService` | `GetEntries`, `ExportEntries` | `audit_service.go` |
| `AdminService` | Server status; backend list/rename/info/default/configure/test-connection; audit-log export — [methods](#adminservice) | `admin_service.go` |
| `ConnectionService` | `GetConnectionInfo`, `IsConnected`, `GetClient`, `SSHClient`, `Connect`, `Disconnect`, `HealthCheck` | `connection_service.go` |
| `KeyService` | Backend/provider listing; key CRUD, sign/verify, encrypt/decrypt, import/export, rotate, attest; file-based sign/verify/encrypt/decrypt helpers — [methods](#keyservice) | `key_service.go` |
| `StorageService` | `GetStatus`, `CreateVolume`, `UnlockVolume`, `LockVolume`, `MigrateToEncrypted`, `WipeVolume`, `RequireUnlocked` | `storage_service.go` |
| `NotificationService` | `SendNotification`, `NotifyTouchRequired`, `IsEnabled`, `SetEnabled`, `IsAvailable`, `Close` | `notification_service.go` |
| `SealProtectionService` | `GetStatus` (sealed data status) | `seal_protection_service.go` |
| `AutoUnsealService` | `GetStatus`, `Enable`, `Disable`, `TryAutoUnseal`, `Reseal` | `auto_unseal_service.go` |
| `BarrierAutoUnsealService` | `GetAutoUnsealStatus`, `EnableAutoUnseal` (seals the barrier password under a named TPM policy), `DisableAutoUnseal`, `TryAutoUnseal` | `barrier_auto_unseal.go` |
| `OIDCServerService` | The connected xkmsd's server-side OIDC credentials ([../oidc/user.md](../oidc/user.md#server-credentials-in-the-gui)): `Connected`, `ServerTemplates` (every built-in template but the region-bound AWS ones), `ListServerCredentials(tenantID)`, `CreateServerCredential(ref, config)`, `ImportServerTokens(ref, tokens, template, create)`, `ImportCodexAuth(ref, authJSON, create)`, `StartServerDeviceLogin`, `PollServerDeviceLogin` (one poll; the frontend repeats it at `interval_seconds`), `RefreshServerCredential`, `DeleteServerCredential`, `CopyServerAccessToken` (puts a current access token on the self-clearing clipboard; no token is returned to the frontend). `ref` is `{tenant_id, scope: "tenant"\|"user", owner, name}`; an empty scope is `user`. Every method fails with `ErrOIDCServerNotConnected` while no server is connected | `oidc_server_service.go` |
| `ClipboardService` | `Copy`, `CopyWithClear`, `ClearClipboard`, timeout get/set — [methods](#clipboardservice) | `clipboard_service.go` |
| `TrustService` | Certificate list (all, by purpose, count)/add/remove/import/export (PEM/DER); TrustStrap import (`ImportFromTrustStrap`); embedded roots (`SeedEmbeddedRoots`); browser trust bundle export and status; system install/remove — [methods](#trustservice) | `trust_service.go` |
| `PINService` | PIN status (`GetPINStatus`, `IsPINSet`, `SOPINSupported`, `Strategy`), change/verify SO and user PIN, lockout status/reset, FIDO2 hash verify — [methods](#pinservice) | `pin_service.go` |
| `BarrierService` | Strategy probing/selection (`ProbeStrategies`, `BestStrategy`), initialize, unseal, seal, change password, status and seal info — [methods](#barrierservice) | `barrier_service.go` |
| `AuthService` | `LoginUser`, `LoginSO`, `Logout`, `SetModeUser`, mode/policy/tamper queries (`GetMode`, `IsEnterpriseMode`, `IsPolicyVerified`, `IsTamperDetected`) | `auth_service.go` |
| `BrowserService` | `GetTrustBundlePath`, `SetTrustBundlePath`, `DetectBrowsers`, `GetConfig`, `SetConfig`, `OpenURL` | `browser_service.go` |
| `SecureBrowserService` | `LaunchBrowser`, `LaunchBrowserWithOptions`, `DetectBrowsers`, `Rebuild` | `secure_browser_service.go` |
| `APIExplorerService` | `Execute` (authenticated HTTP call), `ListAvailableTokens`, `GetHistory`, `DeleteHistoryEntry`, `ClearHistory`, `Close` | `api_explorer_service.go` |
| `TenantService` | `CreateTenant`, `GetTenant`, `ListTenants`, `DeleteTenant` | `tenant_service.go` |
| `PairingService` | Browser-extension pairing: request/verify/unpair, paired-extension listing and status, manifest install/uninstall — distinct from phone pairing | `pairing_service.go` |
| `AppLockService` | Lock/unlock/auto-unlock, failed-attempt reset, activity recording, status. Locking seals the barrier and unlocking unseals it; the PIN path is for installations with no barrier — [methods](#applockservice) | `app_lock_service.go` |
| `PasswordProtectionService` | `GetStatus`, `ExportPasswordsDecrypted` | `password_protection_service.go` |
| `TeamService` | Team CRUD, member add/remove — [methods](#teamservice) | `team_service.go` |
| `CertificateService` | `ListCertificates`, `ListAllCertificates` | `certificate_service.go` |
| `SecurityFactorService` | Factor list/add/remove/rotate/relabel; MFA policy; mTLS/FIDO2/PIV login flows; PIV card enumeration — proxies a connected platform server's REST API — [methods](#securityfactorservice) | `security_factor_service.go` |
| `FIDO2Service` | Credential list/get/delete; key backend listing and default (`ListKeyBackends`, `DefaultBackend`, `SetDefaultBackend`); relying-party listing; relying-party policy CRUD; phone-bridge start/stop/status/request handling; stored auth-response retrieval | `fido2_service.go` |
| `FIDO2DeviceService` | Daemon start/stop/status; touch approve/deny/pending; user-presence/intent policy get/set; authenticator PIN check (`IsAuthenticatorPINSet`); `FixUHIDPermissions` | `fido2_device_service.go` |
| `PIVService` | Slot listing and certificate get/import/export/delete; key generation (`GenerateKey`, `GenerateKeyAdvanced`), CSR, self-sign of an existing key, public-key export; CA availability; backend get/set | `piv_service.go` |

## Method signatures

The frontend-facing methods of the services above whose table cell names groups, one per line. The Go-side line names the wiring setters and other methods only Go code calls; Wails binds them too, but no view calls them. Not every listed method has a caller in a view today: for example, no view calls `ReadPCRs`, and `App` calls `AutoUnlock`.

### `TPMService`

- `SetDevicePath(path string)`
- `DevicePath() string`
- `GetStatus() (status *TPMStatus, retErr error)`
- `GetInfo() (info *TPMInfo, retErr error)`
- `GetEKInfo() (info *EKInfo, retErr error)`
- `GetEKECCInfo() (info *EKECCInfo, retErr error)`
- `GetIAKInfo() (info *IAKInfo, retErr error)`
- `GetIDevIDInfo() (info *IDevIDInfo, retErr error)`
- `GetSharedSRKInfo() (info *SharedSRKInfo, retErr error)`
- `GetPlatformSRKInfo() (info *PlatformSRKInfo, retErr error)`
- `GetPCRs(bank string) (retVal []PCRValue, retErr error)`
- `ReadPCRs(bank string) ([]PCRValue, error)`
- `ListKeys() (retVal []TPMKey, retErr error)`
- `Provision(opts *ProvisionOptions) (retErr error)`
- `Install(ownerAuth string) (retErr error)`
- `InitializePlatformKeyStore(soPIN, userPIN string) (retErr error)`
- `InitializePlatformKeyStoreWithDefaults() (retErr error)`
- `FactoryReset(ownerAuth string) (retErr error)`
- `ProvisionIAK(ownerAuth string) (retErr error)`
- `ProvisionIDevID(ownerAuth string) (retErr error)`
- `GenerateQuote(nonce string, pcrs []int, bank string) (retVal *Quote, retErr error)`
- `GetEventLog() (retVal []EventLogEntry, retErr error)`
- `GetRandomBytes(length int) (retVal string, retErr error)`
- `GetPlatformPolicy() (retVal string, retErr error)`
- `ExportEKCert(format string) (retVal string, retErr error)`
- `ImportEKCert(certPEM string) (retErr error)`
- `ExportEKECCCert(format string) (retVal string, retErr error)`
- `ImportEKECCCert(certPEM string) (retErr error)`
- `ExportIAKCert(format string) (retVal string, retErr error)`
- `ImportIAKCert(certPEM string) (retErr error)`
- `ExportIDevIDCert(format string) (retVal string, retErr error)`
- `ImportIDevIDCert(certPEM string) (retErr error)`
- `ListPersistentHandles() (retVal []HandleInfo, retErr error)`
- `ListTransientHandles() (retVal []HandleInfo, retErr error)`
- `SetHandleDescription(handle string, description string) error`
- `GetLockoutInfo() (retVal *LockoutInfo, retErr error)`
- `ResetLockout(lockoutAuth string) (retErr error)`
- `ForceResetLockout(lockoutAuth string) (retErr error)`
- `CertifyKey(keyHandleHex string) (retVal *CertifyKeyResult, retErr error)`
- `ViewKey(keyName string) (retVal *KeyViewData, retErr error)`
- `GenerateIDevIDCSR() (retVal string, retErr error)`
- `ChangeOwnerAuth(oldAuth, newAuth string) (retErr error)`
- `ChangeEndorsementAuth(oldAuth, newAuth string) (retErr error)`
- `ChangeLockoutAuth(oldAuth, newAuth string) (retErr error)`
- `GetNVSummary() (retVal *NVSummary, retErr error)`
- `DefineNVOrdinary(handle uint32, size int, ownerAuth string) (retErr error)`
- `DefineNVCounter(handle uint32, ownerAuth string) (retErr error)`
- `DefineNVExtend(handle uint32, ownerAuth string) (retErr error)`
- `ReadNVData(handle uint32, size int, ownerAuth string) (retVal string, retErr error)`
- `WriteNVData(handle uint32, hexData string, ownerAuth string) (retErr error)`
- `IncrementNVCounter(handle uint32, ownerAuth string) (retVal uint64, retErr error)`
- `ReadNVCounter(handle uint32, ownerAuth string) (retVal uint64, retErr error)`
- `ExtendNV(handle uint32, hexData string, ownerAuth string) (retErr error)`
- `ReadNVExtend(handle uint32, ownerAuth string) (retVal string, retErr error)`
- `DeleteNVIndex(handle uint32, ownerAuth string) (retErr error)`
- `ImportManufacturerCA(certPEM string) (retErr error)`
- `VerifyTPM() (retVal *VerificationStatus, retErr error)`
- `GetVerificationStatus() (retVal *VerificationStatus, retErr error)`
- `ParseCertificate(certPEM string) (retVal *CertificateDetails, retErr error)`
- `ReplayEventLog() (retVal *EventLogReplayResult, retErr error)`
- `ClearTPM(req *TPMClearRequest) (*TPMClearResult, error)`
- `ForceClearTPM(req *TPMClearRequest) (*TPMClearResult, error)`

Go-side, not called by the frontend: `SetContext`, `SetAuditLogger`, `SetTPMAccessor`, `SetDataDir`, `SetElevator`, `SetElevatorFunc`, `SetTrustStore`.

### `AdminService`

- `GetServerStatus() (*ServerStatus, error)`
- `ListBackends() ([]BackendInfo, error)`
- `RenameBackend(backendID string, newName string) error`
- `GetBackendInfo(id string) (*BackendInfo, error)`
- `GetAuditLogs(filter *AuditFilter) ([]AuditEntry, error)`
- `GetDefaultBackend() string`
- `SetDefaultBackend(backendID string) error`
- `GetSystemDefaultBackend() string`
- `ExportAuditLogs(format string) ([]byte, error)`
- `TestBackendConnection(backendType string, config map[string]string) *ConnectionTestResult`
- `ConfigureBackend(backendType string, params map[string]string) error`
- `GetAvailableBackendTypes() []AvailableBackendType`

Go-side, not called by the frontend: `SetAuditStore`, `SetKeyCounters`, `SetConnectionInfoFunc`, `SetRemoteBackendsFunc`, `SetBackendRegistry`, `SetPIVRegisterFunc`, `SetBackendKeyLister`, `SetTPMStatusProvider`, `SetPhoneStatusProvider`, `SetContext`, `SetAuthorizer`, `SetPKCS11Tester`, `SetCloudTester`, `SetSealService`, `SetConfigUpdateFunc`.

### `KeyService`

- `ListRegisteredBackends() ([]RemoteBackendInfo, error)`
- `ListBackends(source string) ([]RemoteBackendInfo, error)`
- `ListKeyProviders(source string) ([]RemoteBackendInfo, error)`
- `GetSupportedKeyTypes(source, backendID string) (*SupportedKeyTypes, error)`
- `GetBackend(source, id string) (*RemoteBackendInfo, error)`
- `ListKeys(source, backend string) ([]RemoteKeyInfo, error)`
- `ListAllKeys(source string) ([]RemoteKeyInfo, error)`
- `KeyCountForBackend(backendID string) int`
- `GetKey(source, backend, keyID string) (*RemoteKeyInfo, error)`
- `GenerateKey(source string, req *GenerateKeyParams) (*GenerateKeyResult, error)`
- `DeleteKey(source, backend, keyID string) error`
- `SignData(source, backend, keyID, algorithm, data string) (string, error)`
- `VerifySignature(source, backend, keyID, algorithm, data, signature string) (bool, error)`
- `EncryptData(source, backend, keyID, algorithm, plaintext string) (string, error)`
- `DecryptData(source, backend, keyID, algorithm, ciphertext string) (string, error)`
- `ImportKey(source string, req *ImportKeyParams) (*RemoteKeyInfo, error)`
- `ExportKey(source, backend, keyID, format string) (string, error)`
- `RotateKey(source, backend, keyID string) (*RemoteKeyInfo, error)`
- `AttestKey(source, backend, keyID, nonce string) (*AttestKeyResult, error)`
- `BrowseFile() (string, error)`
- `SaveFileAs(defaultName string) (string, error)`
- `EncryptFile(source, backend, keyID, inputPath, outputPath, encoding string) error`
- `DecryptFile(source, backend, keyID, inputPath, outputPath, inputEncoding string) error`
- `SignFile(source, backend, keyID, algorithm, inputPath, outputPath, encoding string) error`
- `VerifyFileSignature(source, backend, keyID, algorithm, dataPath, sigPath, sigEncoding string) (bool, error)`
- `GetKeyCount(source string) int`

`GetSupportedKeyTypes` takes the post-quantum algorithms (`ML-DSA-*`, `ML-KEM-*`) from the server's `GetSupportedAlgorithms` and returns their names unchanged. When the server does not answer or names none, it returns only the classical algorithms and logs the cause. `GenerateKey` takes the same names in `algorithm`.

Go-side, not called by the frontend: `SetContext`, `SetClientFunc`, `SetAuditLogger`, `SetLocalClient`, `SetTPMPolicyService`, `SetRegistry`.

### `ClipboardService`

- `SetTimeout(seconds int)`
- `GetTimeout() int`
- `CopyWithClear(text string) error`
- `Copy(text string) error`
- `ClearClipboard() error`

Go-side, not called by the frontend: `SetContext`.

### `TrustService`

- `ListCertificates() ([]TrustCertInfo, error)`
- `ListCertificatesByPurpose(purpose string) ([]TrustCertInfo, error)`
- `AddCertificatesPEM(pemData string) (int, error)`
- `RemoveCertificate(fingerprint string) error`
- `CertificateCount() (int, error)`
- `GetCertificatePEM(fingerprint string) (string, error)`
- `ImportCertificateFile() (int, error)`
- `ImportFromTrustStrap(req TrustStrapImportRequest) (int, error)`
- `ExportCertificatePEM(fingerprint string) (string, error)`
- `ExportCertificateDER(fingerprint string) ([]byte, error)`
- `SetBrowserExport(fingerprint string, enabled bool) error`
- `ExportBrowserTrustBundle(bundlePath string) (int, error)`
- `GetBrowserBundleStatus(bundlePath string) BrowserBundleStatus`
- `SeedEmbeddedRoots(purpose string) (int, error)`
- `InstallToSystem(fingerprint string, password string) error`
- `RemoveFromSystem(fingerprint string, password string) error`
- `IsSystemInstalled(fingerprint string) (bool, error)`

Go-side, not called by the frontend: `SetContext`, `SetStore`, `SetAuditLogger`, `SetPolicy`, `SetOnMutate`, `SetElevator`, `AllCertificates`.
`AllCertificates` is called by `SecureBrowserService`, not by the frontend.

### `PINService`

- `Strategy() string`
- `SOPINSupported() bool`
- `GetPINStatus() (result *PINStatusInfo, retErr error)`
- `SetSOPIN(currentSOPIN, newSOPIN string) (retErr error)`
- `SetUserPIN(soPIN, newUserPIN string) (retErr error)`
- `ChangeSOPIN(currentSOPIN, newSOPIN string) (retErr error)`
- `ChangeUserPIN(currentUserPIN, newUserPIN string) (retErr error)`
- `VerifyUserPIN(userPIN string) (retErr error)`
- `VerifySOPIN(soPIN string) (retErr error)`
- `GetLockoutStatus() (result *qrdbsdk.PINLockoutStatus, retErr error)`
- `ResetLockout(soPIN string) (retErr error)`
- `IsPINSet() bool`
- `VerifyFIDO2Hash(hash []byte) bool`

Go-side, not called by the frontend: `SetContext`, `SetAuditLogger`, `SetPolicy`, `SetPINService`, `SetBarrierService`, `SetAppLockService`.

### `BarrierService`

- `IsInitialized() bool`
- `ProbeStrategies() []BarrierStrategyInfo`
- `BestStrategy() (*BarrierStrategyInfo, error)`
- `Initialize(password, strategyID string) (err error)`
- `Unseal(password, strategyID string) (err error)`
- `Seal() error`
- `ChangePassword(currentPassword, newPassword string) error`
- `Status() *xkms.BarrierStatus`
- `IsUnsealed() bool`
- `IsSealed() bool`
- `GetSealInfo() *BarrierSealInfo`

Go-side, not called by the frontend: `SetContext`, `SetDataDir`, `SetTPMSealerFunc`, `SetExternalStrategyFunc`, `SetBaseBackendFactory`, `SetPostUnsealHook`, `SetSealStateHook`, `SetLastStrategy`, `SetLoginStoreGuard`, `SetAuditLogger`, `GetBarrier`, `GetBackend`.
`GetBarrier` and `GetBackend` hand `App` the barrier and its storage backend; the frontend calls neither.

### `AppLockService`

- `ResetAttempts() error`
- `SetAutoLockMinutes(minutes int)`
- `SetLockOnScreenLock(enabled bool)`
- `Lock() error`
- `Unlock(pin string) error`
- `UnlockVerified(pin string) (*UnlockOutcome, error)`
- `AutoUnlock()`
- `IsLocked() bool`
- `RecordActivity()`
- `GetStatus() *AppLockStatus`

Go-side, not called by the frontend: `SetContext`, `SetEmitFunc`, `SetLockStateHook`, `SetBarrierStrategy`, `SetDataDir`, `LockForStartup`, `HandleUnlock`.
`LockForStartup` is called by `App` at startup and `HandleUnlock` by the IPC server's unlock request; the frontend calls neither.

### `TeamService`

- `CreateTeam(name string) (*TeamInfo, error)`
- `ListTeams() ([]*TeamInfo, error)`
- `GetTeam(name string) (*TeamInfo, error)`
- `DeleteTeam(name string) error`
- `AddMember(teamName, memberID string) error`
- `RemoveMember(teamName, memberID string) error`

Go-side, not called by the frontend: `SetStore`.

### `SecurityFactorService`

- `ListFactors(userID string) (*ListFactorsResponse, error)`
- `AddFactor(userID string, req AddFactorRequest) (*AddFactorResponse, error)`
- `RemoveFactor(userID, factorID string) error`
- `RotateFactor(userID string, req RotateFactorRequest) (*AddFactorResponse, error)`
- `RelabelFactor(userID, factorID, label string) error`
- `SetMFAPolicy(req MFAPolicyRequest) error`
- `ProbeAdminCert() map[string]bool`
- `LoginMTLS() (*FactorLoginResult, error)`
- `LoginFIDO2(username string) (*FactorLoginResult, error)`
- `LoginPIV() (*FactorLoginResult, error)`
- `LoginFIDO2CrossDevice(username string) (*FactorLoginResult, error)`
- `EnumeratePIVCards() ([]PIVCardInfo, error)`
- `ReadPIVCertPEM(slot string) (string, error)`

Go-side, not called by the frontend: `SetContext`, `SetClientCert`.

## What is not part of this API

- The Unix-domain-socket IPC server (`guiIPCHandler`) — a separate,
  non-Wails transport for the CLI, the browser extension and the PKCS#11 IPC
  transport. It runs only while local app access is on and xKey is unlocked;
  see [architecture.md](architecture.md).
- `go-xkms/pkg/backend/phone` and other `go-xkms` SDK-level backend
  implementations — the GUI reaches them through the services above, not
  directly.
