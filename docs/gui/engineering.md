# xKey Desktop GUI — Engineering Contract

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-23

## Exported surface — `*App` itself

`App` is the first entry of `Run()`'s `bindings` slice (`pkg/gui/app.go`), so these
top-level methods are also frontend-callable:

| Method | Purpose |
|---|---|
| `InitializeDataDir() error` | Initializes the data directory |
| `PostUnlockInitialize() error` | Runs after the app-lock / barrier unlocks |
| `PostBarrierUnseal() error` | Runs after the barrier unseals |
| `ToggleFIDO2Authenticator(enabled bool) error` | Starts or stops the FIDO2 authenticator |
| `EmitEvent(event events.Event)` | Pushes an event to the frontend |
| `GetStatus() *services.AppStatus` | Application status |
| `GetConfig() *services.GUIConfigData` / `UpdateConfig(cfg) error` | GUI settings |
| `GetTheme() string` / `SetTheme(theme string) error` | Theme |
| `Quit()` / `ShowWindow()` / `HideWindow()` | Window and process control |
| `BackendRegistry() backendregistry.Registry` | The backend registry |

All are in `app.go`. `Run() error` is the process entry point, not a frontend
call — it blocks until the application exits.

## Exported surface — backend services

46 `*services.XxxService` types, each a struct field on `App` and bound in
`Run()`'s `bindings` slice (`app.go`). The service inventory with one-line descriptions:

| Service | Struct field | Description (from its doc comment) |
|---|---|---|
| `AppService` | `appService` | Application-level state & config, `services/app_service.go` |
| `PhoneService` | `phoneService` | Phone backend operations — see [../phone/engineering.md](../phone/engineering.md) |
| `FIDO2Service` | `fido2Service` | FIDO2/WebAuthn operations |
| `FIDO2DeviceService` | `fido2DeviceService` | FIDO2 device/service host (concurrency-safe) |
| `OATHService` | `oathService` | TOTP/HOTP operations |
| `StaticPasswordService` | `staticPWService` | Static password store, access modes, locking |
| `PIVService` | `pivService` | PIV certificate/key operations; delegates to a remote transport client when one is set, else a local file-backed manager |
| `TPMService` | `tpmService` | TPM2 device operations |
| `ACMEService` | `acmeService` | Wails-bound ACME client: a thin caller of the sdk/go ACME client, sharing `NewACMEClient` with the `xkey acme` CLI |
| `TPMPolicyService` | `tpmPolicyService` | Named TPM policies: the connected server's, else in-process over xKey's own TPM (`LocalTPMPolicies`, opened by `ensureLocalTPMPolicies`); follows the server connection through `applyConnectionEvent` |
| `AuditService` | `auditService` | Audit log operations |
| `AdminService` | `adminService` | Server administration; hidden by default, privilege-gated |
| `ConnectionService` | `connectionService` | — |
| `KeyService` | `keyService` | — |
| `SSHService` | `sshService` | SSH key/backend operations across software/tpm2/pkcs11/cloud/remote backends |
| `SSHProfileService` | `sshProfileService` | Folder-organized SSH connection profiles referencing xkey-managed keys |
| `SSHConnectService` | `sshConnectService` | Launches `ssh` in the system terminal over an in-process agent |
| `SSHConsoleService` | `sshConsoleService` | Loopback WebSocket bridge for an xterm.js console to SSH |
| `SSHLocalService` | `sshLocalService` | Read-only discovery of local `ssh_config`/agent identities |
| `StorageService` | `storageService` | — |
| `NotificationService` | `notificationService` | — |
| `SealService` | `sealService` | Barrier-backed encrypted storage, auto-selected backend |
| `SealProtectionService` | `sealProtectionSvc` | UI-level access gating for seal operations |
| `AutoUnsealService` | `autoUnsealService` | Orchestrates sealed auto-unseal, coordinating `SealService` + `StorageService` |
| `BarrierAutoUnsealService` | `barrierAutoUnsealService` | Barrier auto-unseal through a named TPM policy the TPM enforces |
| `OIDCService` | `oidcService` | xKey's local OIDC providers, browser logins and refresh loops; unaffected by a server connection |
| `OIDCServerService` | `oidcServerService` | The connected xkmsd's server-side OIDC credentials; follows the server connection through `applyConnectionEvent` and copies access tokens through `ClipboardService` |
| `ClipboardService` | `clipboardService` | — |
| `TrustService` | `trustService` | Trust store operations |
| `SetupWizardService` | `setupWizardService` | First-run setup, composing `StorageService`/`TPMService`/`PINService`/etc. |
| `PINService` | `pinService` | — |
| `BarrierService` | `barrierService` | Cross-platform encrypted storage, automatic strategy selection |
| `AuthService` | `authService` | App-lock / SO-PIN gate |
| `BrowserService` | `browserService` | Optional; appended only if non-nil |
| `SecureBrowserService` | `secureBrowserService` | Optional; browser profile configuration |
| `APIExplorerService` | `apiExplorerService` | Optional; authenticated HTTP client via ServerRegistry/TrustStore |
| `TenantService` | `tenantService` | Tenant operations + events |
| `AgentService` | `agentService` | Concurrent-safe agent operations |
| `AutoFillService` | `autofillService` | AutoFill extension policy |
| `PairingService` | `pairingService` | Browser-extension pairing (distinct from phone pairing) |
| `AppLockService` | `appLockService` | App-lock for installations with no barrier at all |
| `PKCS11Service` | `pkcs11Service` | — |
| `PasswordProtectionService` | `passwordProtectionSvc` | UI-level access gating (same pattern as `SealProtectionService`) |
| `TeamService` | `teamService` | Team management |
| `CertificateService` | `certificateService` | — |
| `SecurityFactorService` | `securityFactorService` | Proxies to the connected platform server's REST API |

(Descriptions are each service's own doc comment, condensed; see the cited
file for the full comment. "—" means the doc comment did not add detail
beyond the type name.)

## Invariants

- **Every service in the `Bind` slice must be non-nil**, or Wails panics at
  startup — which is why `browserService`, `secureBrowserService`, and
  `apiExplorerService` are only appended when non-nil rather than always
  included (`Run()` in `app.go`): those three can fail to initialize on some
  platforms.
- **Local and server OIDC never mix.** `OIDCService` keeps xKey's local
  providers exactly as without a server; `OIDCServerService` reaches only the
  connected xkmsd (`SetClient` on `server:connected`, `SetClient(nil)` on
  disconnect or error) and holds no token: `CopyServerAccessToken` fetches a
  current access token and writes it straight to the clipboard, and
  `ImportCodexAuth` parses the pasted auth.json with `xkms.ParseCodexAuth`
  and never logs it. Its sentinels are `ErrOIDCServerNotConnected`,
  `ErrOIDCServerNameRequired`, `ErrOIDCServerScopeInvalid`,
  `ErrOIDCServerAccessTokenRequired`, `ErrOIDCServerExpiryInvalid`,
  `ErrOIDCServerCodexAuthRequired` and `ErrOIDCServerClipboardUnavailable`.
- **`App` is a composition root, not a place for business logic.** Its job
  is wiring (`SetXxx` calls during startup) and the thin top-level methods
  above; feature behavior lives in the service the method delegates to.
- **The Wails IPC and the Unix-socket IPC (`ipc.Server`) are separate
  authorization surfaces.** A method reachable over one is not automatically
  reachable over the other — `guiIPCHandler`'s state methods
  (`ipc_state.go`) are deliberately read-only and return no secret material,
  because that socket's only access control is filesystem permission (see
  [architecture.md](architecture.md)).
- **The IPC socket exists only while `ipcServerWanted` holds** (`app.go`):
  local app access in effect, data directory open, app unlocked, barrier
  unsealed. "In effect" is `AutoFillService.IsEnabled`, the one source of
  truth: the setting as `SetEnabled` accepted it, and off whenever the
  verified enterprise policy disables the extension. Every input change,
  including `applyVerifiedEnterprisePolicy`, calls `syncIPCServer`
  (`app.go`), which is idempotent and serialized by `ipcMu`. Lock, seal
  and disable use `stopIPCServer` (`app.go`), which removes the socket at
  once and drains the stopped server on a goroutine counted by `ipcDrains`,
  because a lock transition can run underneath an in-flight handler. Only
  shutdown uses `closeIPCServer` (`app.go`), before the barrier seals: it
  sets `ipcShutdown` so no later event restarts the server, cancels the
  handlers' context, then waits on `ipcDrains` for every stopped server's
  handlers. Shutdown runs it outside the per-step timeouts: a handler that
  ignores cancellation, such as a hardware key generation, holds the barrier
  seal and every store close until it returns. `dataReady` is an
  `atomic.Bool` because the lock and seal hooks fire on other goroutines.
  Tests: `TestLocalAppAccess_VerifiedPolicyClosesSocket`,
  `TestLocalAppAccess_SettingRefusedByPolicyKeepsSocketClosed`,
  `TestCloseIPCServer_WaitsForHandlerOfStoppedServer`,
  `TestShutdown_WaitsForSlowHandlerBeforeSealing` (`ipc_server_test.go`).
- **A GUI settings save can never silently wipe a `GUIConfig` field the
  frontend does not edit.** `services.GUIConfigData` (`services/app_service.go`)
  is a DTO carrying only the GUI-editable subset of `GUIConfig`
  (`config.go`); `configToData` (`app.go`) builds it from the loaded
  config at startup, and the `AppService.ConfigUpdater` callback wired in
  `NewApp` (`appSvc.SetConfigUpdater` in `app.go`) persists edits by calling
  `applyDataToConfig` (`app.go`), which merges the DTO onto a **copy of the existing**
  `GUIConfig` rather than rebuilding one from scratch. Any `GUIConfig` field
  the DTO does not carry — currently `ServerSPKIPin` and
  `FIDO2FirmwareVersion`, neither of which has a Settings UI control — is
  therefore always preserved from the pre-existing config instead of being
  zeroed. `TestConfigDataRoundTrip` (`config_data_roundtrip_test.go`) walks
  every exported `GUIConfig` field via reflection and fails if a new field
  is added without either an entry in `configToData`/`applyDataToConfig` or
  a documented reason in `unmappedGUIConfigDataFields`. This is the fix for
  go-xkms#1122, where the predecessor `dataToConfig` rebuilt `GUIConfig`
  from the DTO alone and silently zeroed both fields on every save.

## Errors — `pkg/gui/errors.go`

GUI-lifecycle sentinels: `ErrWindowCreate`, `ErrWindowShow`, `ErrWindowHide`,
`ErrConfigLoad`, `ErrConfigSave`, `ErrServiceStart`, `ErrServiceStop`,
`ErrTraySetup`, `ErrTrayIconLoad`, `ErrEventEmit`, `ErrNotInitialized`,
`ErrInvalidTheme`, `ErrAlreadyRunning`, `ErrShutdown`, `ErrInvalidProtocol`,
`ErrFIDO2StorageUnavailable`, `ErrDataDirInit`, `ErrDataDirAlreadyInit`,
`ErrAuditSinkUnavailable`, `ErrBarrierStillSealed` (`errors.go`). Each backend service
additionally defines its own error sentinels in its own file (for example
`PhoneService`'s, documented in [../phone/engineering.md](../phone/engineering.md));
there is no shared error type across services beyond Go's `error` interface.

## Configuration

`pkg/gui/config.go` — theme (`ThemeLight`/`ThemeDark`/`ThemeSystem`),
window geometry, start-minimized, and other GUI-local settings.
`LoadGUIConfig` starts from `DefaultGUIConfig`, reads the settings file, then
overlays each `gui.*` viper key that is set (flags and environment override
the file).
`pkg/gui/enterprise_policy.go`'s `startupEnterprisePolicy` resolves an
enterprise policy that can apply before the Security Officer has logged in —
see [../setup-wizard/](../setup-wizard/engineering.md).

The settings file is `gui.json` in `os.UserConfigDir()`'s `xkey` directory
(`$XDG_CONFIG_HOME/xkey/gui.json` on Linux; `~/.config/xkey` if
`os.UserConfigDir()` fails).
Its `local_app_access_enabled` key (`GUIConfig.LocalAppAccessEnabled`,
`config.go`, default `false`; an enterprise policy with
`extension_enabled` false overrides it) gates the IPC socket, `xkey extension
serve`, and the PKCS#11 transport `xkey usb device start` picks. The GUI
writes it from Settings → Browser and the CLI from `xkey app-access`, both
through `SaveGUIConfig`.

| IPC socket path | Resolution |
|---|---|
| `XKEY_IPC_SOCKET` | Overrides the path, for the GUI and every client |
| default | `ipc.DefaultSocketPath()`: the `XKEY_HOME`-derived instance socket, then the XDG runtime default |

## Tests

`pkg/gui` and `pkg/gui/services` are two of the largest test
surfaces in the module — each backend service file above has a matching
`_test.go`, and `services/` additionally carries dozens of
`coverage_*_test.go`/`final_*_test.go`/`surgical_*_test.go` files targeting
specific branches (barrier strategies, TPM reunseal paths, setup-wizard
factory reset, PKCS#11 slot registries, and more). Run a single package's
tests rather than the whole module during development:

```
make test-gui TEST_FLAGS="-race -run TestPhoneService"
```

The socket lifecycle is covered by `ipc_server_test.go`
(`TestLocalAppAccess_*`: off never opens a socket; the socket follows the app
lock, the barrier seal and the setting; shutdown closes it for good) and
`app_headless_test.go`. They use real sockets in a private `t.TempDir()`
directory through `XKEY_IPC_SOCKET`, and isolate the settings file with
`XDG_CONFIG_HOME`:

```
make test-gui TEST_FLAGS="-race -run 'TestLocalAppAccess'"
```
