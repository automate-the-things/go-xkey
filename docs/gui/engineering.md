# xKey Desktop GUI — Engineering Contract

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `*App` itself

`App` is the first entry of `Run()`'s `bindings` slice (`pkg/gui/app.go`), so these
top-level methods are also frontend-callable:

| Method | Purpose |
|---|---|
| `InitializeDataDir() error` | Initializes the data directory |
| `PostUnlockInitialize() error` | Opens the data directory after the LUKS volume is unlocked and completes the startup |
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
| `AppService` | `appService` | Application-level state & config, `pkg/gui/services/app_service.go` |
| `PhoneService` | `phoneService` | Phone backend operations — see [../phone/engineering.md](../phone/engineering.md) |
| `FIDO2Service` | `fido2Service` | FIDO2/WebAuthn operations |
| `FIDO2DeviceService` | `fido2DeviceService` | FIDO2 device/service host (concurrency-safe) |
| `OATHService` | `oathService` | TOTP/HOTP operations |
| `StaticPasswordService` | `staticPWService` | Static password store, access modes, locking |
| `PIVService` | `pivService` | PIV certificate/key operations; delegates to a remote transport client when one is set, else a local file-backed manager |
| `TPMService` | `tpmService` | TPM2 device operations |
| `ACMEService` | `acmeService` | Wails-bound ACME client: a thin caller of the go-xkms/sdk/go ACME client, sharing `NewACMEClient` with the `xkey acme` CLI |
| `TPMPolicyService` | `tpmPolicyService` | Named TPM policies: the connected server's, else in-process over xKey's own TPM (`LocalTPMPolicies`, opened by `ensureLocalTPMPolicies`); follows the server connection through `applyConnectionEvent` |
| `AuditService` | `auditService` | Audit log operations |
| `AdminService` | `adminService` | Server administration; its view is shown in personal mode and always hidden in enterprise mode (`frontend/src/App.svelte`) |
| `ConnectionService` | `connectionService` | SDK client lifecycle |
| `KeyService` | `keyService` | Remote key management |
| `SSHService` | `sshService` | SSH key/backend operations across software/tpm2/pkcs11/cloud/remote backends |
| `SSHProfileService` | `sshProfileService` | Folder-organized SSH connection profiles referencing xkey-managed keys |
| `SSHConnectService` | `sshConnectService` | Launches `ssh` in the system terminal over an in-process agent |
| `SSHConsoleService` | `sshConsoleService` | Loopback WebSocket bridge for an xterm.js console to SSH |
| `SSHLocalService` | `sshLocalService` | Read-only discovery of local `ssh_config`/agent identities |
| `StorageService` | `storageService` | LUKS encrypted volume operations |
| `NotificationService` | `notificationService` | Desktop notification delivery, wraps `notify.Notifier` |
| `SealService` | `sealService` | Barrier-backed encrypted storage, auto-selected backend |
| `SealProtectionService` | `sealProtectionSvc` | Sealed data status |
| `AutoUnsealService` | `autoUnsealService` | Orchestrates sealed auto-unseal, coordinating `SealService` + `StorageService` |
| `BarrierAutoUnsealService` | `barrierAutoUnsealService` | Barrier auto-unseal through a named TPM policy the TPM enforces |
| `OIDCService` | `oidcService` | xKey's local OIDC providers, browser logins and refresh loops; unaffected by a server connection |
| `OIDCServerService` | `oidcServerService` | The connected xkmsd's server-side OIDC credentials; follows the server connection through `applyConnectionEvent` and copies access tokens through `ClipboardService` |
| `ClipboardService` | `clipboardService` | Clipboard with automatic clearing of sensitive data |
| `TrustService` | `trustService` | Trust store operations |
| `SetupWizardService` | `setupWizardService` | First-run setup, composing `StorageService`/`TPMService`/`PINService`/etc. |
| `PINService` | `pinService` | Thin wrapper over the unified `qrdbsdk.PINService`, adding the Wails context and audit logging |
| `BarrierService` | `barrierService` | Cross-platform encrypted storage, automatic strategy selection |
| `AuthService` | `authService` | Authentication state: a User PIN or SO PIN gate in enterprise mode, no gate in personal mode |
| `BrowserService` | `browserService` | Optional; appended only if non-nil |
| `SecureBrowserService` | `secureBrowserService` | Optional; browser profile configuration |
| `APIExplorerService` | `apiExplorerService` | Optional; authenticated HTTP client via ServerRegistry/TrustStore |
| `TenantService` | `tenantService` | Tenant operations + events |
| `AgentService` | `agentService` | Concurrent-safe agent operations |
| `AutoFillService` | `autofillService` | AutoFill extension policy |
| `PairingService` | `pairingService` | Browser-extension pairing (distinct from phone pairing) |
| `AppLockService` | `appLockService` | Global app lock: locking seals the barrier, unlocking unseals it; the PIN path is for installations with no barrier |
| `PKCS11Service` | `pkcs11Service` | — |
| `PasswordProtectionService` | `passwordProtectionSvc` | Password store status and export |
| `TeamService` | `teamService` | Team management |
| `CertificateService` | `certificateService` | Certificate listing |
| `SecurityFactorService` | `securityFactorService` | Proxies to the connected platform server's REST API |

(Descriptions are each service's own doc comment, condensed; see the cited
file for the full comment. "—" means the type has no doc comment.)

## Invariants

- **Every service in the `Bind` slice must be non-nil**, or Wails panics at
  startup — which is why `browserService`, `secureBrowserService`, and
  `apiExplorerService` are only appended when non-nil rather than always
  included (`Run()` in `app.go`): `NewApp` leaves `apiExplorerService` nil,
  with a logged warning, when `NewAPIExplorerService` fails.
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
  seal and every store close until it returns. Password imports end first:
  `services.StopPasswordImports` refuses new imports and further writes before
  `closeIPCServer` runs, and `services.ShutdownPasswordImports` then waits up to
  `importShutdownTimeout` (one second) for a write in progress, before the
  barrier seals. While a write goes on past that limit, the volume is not
  locked. `dataReady` is an
  `atomic.Bool` because the lock and seal hooks fire on other goroutines.
  Tests: `TestLocalAppAccess_VerifiedPolicyClosesSocket`,
  `TestLocalAppAccess_SettingRefusedByPolicyKeepsSocketClosed`,
  `TestCloseIPCServer_WaitsForHandlerOfStoppedServer`,
  `TestShutdown_WaitsForSlowHandlerBeforeSealing` (`ipc_server_test.go`).
- **A GUI settings save can never silently wipe a `GUIConfig` field the
  frontend does not edit.** `services.GUIConfigData` (`pkg/gui/services/app_service.go`)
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
  a documented reason in `unmappedGUIConfigDataFields`. Rebuilding `GUIConfig` from the DTO alone would
  silently zero both fields on every save.

## Parts of the window and the content policy

Every script, style, font and picture of the window is in the program. Three
things keep it so.

**The content policy.** `ContentSecurityPolicy` (`pkg/gui/csp.go`) is set by
`cspMiddleware` on every answer of the Wails asset server, and
`frontend/index.html` carries the same text for the Vite dev server.
`TestContentSecurityPolicy_PartsFromTheProgramOnly` (`csp_test.go`) fails when
the two differ or when a directive allows more than this:

| Directive | Allows | Why |
|---|---|---|
| `default-src` | `'self'` | The rule for each kind of part with no directive of its own, such as workers and media |
| `script-src` | `'self'` | The bundle is a file, and Wails adds `/wails/runtime.js` and `/wails/ipc.js` as files. Nothing needs `'unsafe-inline'` or `'unsafe-eval'` |
| `style-src` | `'self' 'unsafe-inline'` | Svelte components set style attributes, and xterm.js writes style elements for the SSH console |
| `img-src` | `'self' data:` | A page in the API Explorer preview can hold its pictures in itself |
| `font-src` | `'self'` | The fonts are files of the bundle |
| `connect-src` | `'self' ws://127.0.0.1:*` | The SSH console connects to the WebSocket server that `SSHConsoleService` opens on the loopback address, on a port the system picks |
| `frame-src` | `'self' about: data:` | The API Explorer shows an answer in an `<iframe srcdoc>` |
| `object-src` | `'none'` | The window has no plugin content |
| `base-uri` | `'self'` | Injected markup cannot move the relative addresses of the page |

A `srcdoc` document inherits the policy of the page, so a previewed answer
loads none of the parts that it names on a server. The `sandbox` attribute of
that frame (`frontend/src/lib/utils/sandboxPolicy.ts`) is the first guard, and
the policy is the second one. The policy does not govern a link that
opens a new window when the user clicks it. Requests that the Go services make are not under this policy either.

**The build check.** `noOutsideParts` (`frontend/vite.config.ts`) fails
`vite build` when a stylesheet, a script or a page names an outside address as
a part to load, and the error has the file and the address. An address in text
or in a link for the user is not a part.

**The fonts.** `frontend/src/main.ts` imports Inter and JetBrains Mono from
`@fontsource/*`, each in the weights 400, 500, 600 and 700. To use another
weight, add its import there; without it the browser draws the nearest one.
Font files always stay files: `assetsInlineLimit` in `vite.config.ts` keeps
them from becoming `data:` addresses, which `font-src` refuses. The build
writes the license text of both packages into the third-party notices.

`frontend/tests/e2e/no-outside-request.spec.ts` opens each screen and the
preview of an answer with every outside address refused, and fails on a
request to one.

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
overlays each `gui.*` viper key that is set. No flag, environment variable
or config file sets these keys today, so `gui.json` and the defaults decide
the GUI's settings.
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

## Design system

The tokens below are defined in `frontend/src/app.css` (light theme `:root` at
`:45` onwards, dark theme `[data-theme="dark"]` at `:255`) and
`frontend/tailwind.config.js`; those files win where this page differs.

This design system ensures visual parity between the xKey Desktop GUI and the Android app. All colors, typography, spacing, and component styles are derived from the Android implementation.

### Design Philosophy

> A security-focused, premium palette designed to convey trust, authority, and institutional-grade security.

#### Three Pillars

1. **Primary: Deep Navy (#1A237E)** - Vault-like trust and authority
2. **Secondary: Warm Gold (#FFB300)** - Premium distinction and achievement
3. **Tertiary: Rich Teal (#00897B)** - Digital security and verification

#### Principles

- Surfaces carry warm ivory undertones for refined legibility
- Security indicators use intentional, curated status colors
- Dark theme uses navy-charcoal, never pure black
- Color pairs are checked against WCAG AA; see [Color Contrast](#color-contrast)

---

### Color Palette

#### CSS Variables (Light Theme)

```css
:root {
  /* ================================================================== */
  /* PRIMARY: Deep Navy (#1A237E family)                                */
  /* Evokes security vaults, authority, and institutional trust.        */
  /* ================================================================== */
  --color-primary: #1A237E;
  --color-primary-variant: #0D1442;
  --color-on-primary: #FFFFFF;
  --color-primary-container: #DEE0FF;
  --color-on-primary-container: #00006E;

  /* Primary tonal palette */
  --color-primary-10: #00006E;
  --color-primary-20: #0D1442;
  --color-primary-30: #1A237E;
  --color-primary-40: #303F9F;
  --color-primary-50: #3949AB;
  --color-primary-60: #5C6BC0;
  --color-primary-70: #7986CB;
  --color-primary-80: #9FA8DA;
  --color-primary-90: #C5CAE9;
  --color-primary-95: #DEE0FF;
  --color-primary-99: #FEFBFF;

  /* ================================================================== */
  /* SECONDARY: Warm Gold (#FFB300 family)                              */
  /* Premium accent that signals quality, achievement, and distinction. */
  /* ================================================================== */
  --color-secondary: #FFB300;
  --color-secondary-variant: #C68400;
  --color-on-secondary: #3E2800;
  --color-secondary-container: #FFDEA6;
  --color-on-secondary-container: #271900;

  /* Secondary tonal palette */
  --color-secondary-10: #271900;
  --color-secondary-20: #3E2800;
  --color-secondary-30: #5C3D00;
  --color-secondary-40: #7C5500;
  --color-secondary-50: #9E6D00;
  --color-secondary-60: #C68400;
  --color-secondary-70: #FFB300;
  --color-secondary-80: #FFCA47;
  --color-secondary-90: #FFDEA6;
  --color-secondary-95: #FFEFD4;
  --color-secondary-99: #FFFBFF;

  /* ================================================================== */
  /* TERTIARY: Rich Teal (#00897B family)                               */
  /* Security verification accent. Used for authenticated states,       */
  /* crypto indicators, biometric confirmations, and trust badges.      */
  /* ================================================================== */
  --color-tertiary: #00897B;
  --color-tertiary-variant: #00695C;
  --color-on-tertiary: #FFFFFF;
  --color-tertiary-container: #A7F3EC;
  --color-on-tertiary-container: #002020;

  /* Tertiary tonal palette */
  --color-tertiary-10: #002020;
  --color-tertiary-20: #003D3A;
  --color-tertiary-30: #00695C;
  --color-tertiary-40: #00897B;
  --color-tertiary-50: #00A99B;
  --color-tertiary-60: #26BFAC;
  --color-tertiary-70: #4DD0C5;
  --color-tertiary-80: #7DE0D8;
  --color-tertiary-90: #A7F3EC;
  --color-tertiary-95: #C8FFF8;
  --color-tertiary-99: #F2FFFC;

  /* ================================================================== */
  /* SURFACE AND BACKGROUND: Warm Ivory                                 */
  /* ================================================================== */
  --color-background: #FFFBFE;
  --color-on-background: #1C1B1F;
  --color-surface: #FFFBFE;
  --color-on-surface: #1C1B1F;
  --color-surface-variant: #E7E0EC;
  --color-on-surface-variant: #49454F;

  /* Material 3 Surface Container hierarchy */
  --color-surface-container-lowest: #FFFFFF;
  --color-surface-container-low: #F7F2FA;
  --color-surface-container: #F3EDF7;
  --color-surface-container-high: #ECE6F0;
  --color-surface-container-highest: #E6E0E9;

  --color-surface-dim: #DED8E1;
  --color-surface-bright: #FFFBFE;

  /* ================================================================== */
  /* ERROR: Deep Crimson                                                */
  /* ================================================================== */
  --color-error: #BA1A1A;
  --color-on-error: #FFFFFF;
  --color-error-container: #FFDAD6;
  --color-on-error-container: #410002;

  /* ================================================================== */
  /* SECURITY INDICATOR COLORS                                          */
  /* ================================================================== */

  /* Verified / Success - Emerald Green */
  --color-security-verified: #1B8A50;
  --color-security-verified-variant: #0E6B3A;
  --color-on-security-verified: #FFFFFF;
  --color-security-verified-container: #C8F5D0;
  --color-on-security-verified-container: #002110;

  /* Warning / Caution - Amber Gold */
  --color-security-warning: #E6A700;
  --color-security-warning-variant: #C68400;
  --color-on-security-warning: #3E2800;
  --color-security-warning-container: #FFEFD4;
  --color-on-security-warning-container: #271900;

  /* Danger / Error - Deep Crimson */
  --color-security-danger: #C62828;
  --color-security-danger-variant: #9A0007;
  --color-on-security-danger: #FFFFFF;
  --color-security-danger-container: #FFDAD6;
  --color-on-security-danger-container: #410002;

  /* Neutral / Inactive - Warm Slate */
  --color-security-neutral: #6B7280;
  --color-security-neutral-variant: #4B5563;
  --color-on-security-neutral: #FFFFFF;
  --color-security-neutral-container: #E5E7EB;
  --color-on-security-neutral-container: #1F2937;

  /* ================================================================== */
  /* CONNECTION STATUS COLORS                                           */
  /* ================================================================== */
  --color-status-connected: #1B8A50;
  --color-status-disconnected: #6B7280;
  --color-status-advertising: #E6A700;
  --color-status-error: #C62828;
  --color-status-pairing: #5C6BC0;

  /* ================================================================== */
  /* GRADIENTS                                                          */
  /* ================================================================== */
  --gradient-primary: linear-gradient(135deg, #1A237E 0%, #303F9F 100%);
  --gradient-secondary: linear-gradient(135deg, #FFB300 0%, #FFCA28 100%);
  --gradient-tertiary: linear-gradient(135deg, #00897B 0%, #26A69A 100%);
  --gradient-premium: linear-gradient(135deg, #1A237E 0%, #303F9F 50%, #FFB300 100%);
  --gradient-security: linear-gradient(135deg, #00897B 0%, #1A237E 100%);

  /* ================================================================== */
  /* OUTLINE                                                            */
  /* ================================================================== */
  --color-outline: #79747E;
  --color-outline-variant: #CAC4D0;

  /* ================================================================== */
  /* INVERSE                                                            */
  /* ================================================================== */
  --color-inverse-surface: #313033;
  --color-inverse-on-surface: #F4EFF4;
  --color-inverse-primary: #C5CAE9;

  /* ================================================================== */
  /* SCRIM                                                              */
  /* ================================================================== */
  --color-scrim: #000000;
  --color-scrim-light: rgba(0, 0, 0, 0.1);
  --color-scrim-medium: rgba(0, 0, 0, 0.3);
  --color-scrim-heavy: rgba(0, 0, 0, 0.5);

  --color-surface-tint: #1A237E;
}
```

#### CSS Variables (Dark Theme)

```css
[data-theme="dark"] {
  /* Primary: Luminous Indigo */
  --color-primary: #C5CAE9;
  --color-primary-variant: #9FA8DA;
  --color-on-primary: #00006E;
  --color-primary-container: #0D1442;
  --color-on-primary-container: #DEE0FF;

  /* Secondary: Luminous Gold */
  --color-secondary: #FFCA47;
  --color-secondary-variant: #FFB300;
  --color-on-secondary: #3E2800;
  --color-secondary-container: #5C3D00;
  --color-on-secondary-container: #FFDEA6;

  /* Tertiary: Luminous Teal */
  --color-tertiary: #7DE0D8;
  --color-tertiary-variant: #4DD0C5;
  --color-on-tertiary: #003D3A;
  --color-tertiary-container: #00695C;
  --color-on-tertiary-container: #A7F3EC;

  /* Surfaces: Deep Navy-Charcoal (never pure black) */
  --color-background: #1C1B1F;
  --color-on-background: #E6E1E5;
  --color-surface: #1C1B1F;
  --color-on-surface: #E6E1E5;
  --color-surface-variant: #49454F;
  --color-on-surface-variant: #CAC4D0;

  /* Surface Container hierarchy */
  --color-surface-container-lowest: #0D0D11;
  --color-surface-container-low: #1C1B1F;
  --color-surface-container: #211F26;
  --color-surface-container-high: #2B2930;
  --color-surface-container-highest: #36343B;

  --color-surface-dim: #1C1B1F;
  --color-surface-bright: #3B383E;

  /* Error: Softened Crimson */
  --color-error: #FFB4AB;
  --color-on-error: #690005;
  --color-error-container: #93000A;
  --color-on-error-container: #FFDAD6;

  /* Security Status Colors */
  --color-security-verified: #6EE795;
  --color-on-security-verified: #00391C;
  --color-security-verified-container: #00522A;
  --color-on-security-verified-container: #8AFFAF;

  --color-security-warning: #FFCA47;
  --color-on-security-warning: #3E2800;
  --color-security-warning-container: #5C3D00;
  --color-on-security-warning-container: #FFEFD4;

  --color-security-danger: #FFB4AB;
  --color-on-security-danger: #690005;
  --color-security-danger-container: #93000A;
  --color-on-security-danger-container: #FFDAD6;

  --color-security-neutral: #9CA3AF;
  --color-on-security-neutral: #1F2937;
  --color-security-neutral-container: #374151;
  --color-on-security-neutral-container: #E5E7EB;

  /* Connection Status */
  --color-status-connected: #6EE795;
  --color-status-disconnected: #9CA3AF;
  --color-status-advertising: #FFCA47;
  --color-status-error: #FFB4AB;
  --color-status-pairing: #C5CAE9;

  /* Gradients */
  --gradient-primary: linear-gradient(135deg, #0D1442 0%, #1A237E 100%);
  --gradient-secondary: linear-gradient(135deg, #C68400 0%, #FFB300 100%);
  --gradient-tertiary: linear-gradient(135deg, #00695C 0%, #00897B 100%);
  --gradient-premium: linear-gradient(135deg, #0D1442 0%, #1A237E 50%, #C68400 100%);
  --gradient-security: linear-gradient(135deg, #00695C 0%, #0D1442 100%);

  /* Outline */
  --color-outline: #938F99;
  --color-outline-variant: #49454F;

  /* Inverse */
  --color-inverse-surface: #E6E1E5;
  --color-inverse-on-surface: #313033;
  --color-inverse-primary: #1A237E;

  --color-surface-tint: #C5CAE9;

  /* Scrim */
  --color-scrim-light: rgba(0, 0, 0, 0.2);
  --color-scrim-medium: rgba(0, 0, 0, 0.4);
  --color-scrim-heavy: rgba(0, 0, 0, 0.6);
}
```

---

### TailwindCSS Configuration

```javascript
// tailwind.config.js
export default {
  content: ['./src/**/*.{html,js,svelte,ts}'],
  darkMode: ['class', '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        // Primary: Deep Navy
        primary: {
          DEFAULT: '#1A237E',
          variant: '#0D1442',
          container: '#DEE0FF',
          10: '#00006E',
          20: '#0D1442',
          30: '#1A237E',
          40: '#303F9F',
          50: '#3949AB',
          60: '#5C6BC0',
          70: '#7986CB',
          80: '#9FA8DA',
          90: '#C5CAE9',
          95: '#DEE0FF',
          99: '#FEFBFF',
        },
        // Secondary: Warm Gold
        secondary: {
          DEFAULT: '#FFB300',
          variant: '#C68400',
          container: '#FFDEA6',
          10: '#271900',
          20: '#3E2800',
          30: '#5C3D00',
          40: '#7C5500',
          50: '#9E6D00',
          60: '#C68400',
          70: '#FFB300',
          80: '#FFCA47',
          90: '#FFDEA6',
          95: '#FFEFD4',
          99: '#FFFBFF',
        },
        // Tertiary: Rich Teal
        tertiary: {
          DEFAULT: '#00897B',
          variant: '#00695C',
          container: '#A7F3EC',
          10: '#002020',
          20: '#003D3A',
          30: '#00695C',
          40: '#00897B',
          50: '#00A99B',
          60: '#26BFAC',
          70: '#4DD0C5',
          80: '#7DE0D8',
          90: '#A7F3EC',
          95: '#C8FFF8',
          99: '#F2FFFC',
        },
        // Surface
        surface: {
          DEFAULT: '#FFFBFE',
          dim: '#DED8E1',
          bright: '#FFFBFE',
          'container-lowest': '#FFFFFF',
          'container-low': '#F7F2FA',
          container: '#F3EDF7',
          'container-high': '#ECE6F0',
          'container-highest': '#E6E0E9',
          variant: '#E7E0EC',
        },
        // Background
        background: '#FFFBFE',
        'on-background': '#1C1B1F',
        'on-surface': '#1C1B1F',
        'on-surface-variant': '#49454F',
        // Error
        error: {
          DEFAULT: '#BA1A1A',
          container: '#FFDAD6',
        },
        // Security Status
        security: {
          verified: '#1B8A50',
          'verified-container': '#C8F5D0',
          warning: '#E6A700',
          'warning-container': '#FFEFD4',
          danger: '#C62828',
          'danger-container': '#FFDAD6',
          neutral: '#6B7280',
          'neutral-container': '#E5E7EB',
        },
        // Connection Status
        status: {
          connected: '#1B8A50',
          disconnected: '#6B7280',
          advertising: '#E6A700',
          error: '#C62828',
          pairing: '#5C6BC0',
        },
        // Outline
        outline: {
          DEFAULT: '#79747E',
          variant: '#CAC4D0',
        },
      },
      borderRadius: {
        'xkey-sm': '8px',
        'xkey-md': '12px',
        'xkey-lg': '16px',
        'xkey-xl': '24px',
      },
      boxShadow: {
        'xkey-sm': '0 1px 2px 0 rgba(0, 0, 0, 0.05)',
        'xkey-md': '0 4px 6px -1px rgba(0, 0, 0, 0.1)',
        'xkey-lg': '0 10px 15px -3px rgba(0, 0, 0, 0.1)',
        'xkey-xl': '0 20px 25px -5px rgba(0, 0, 0, 0.1)',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
};
```

---

### Typography

#### Font Stack

```css
--font-sans: 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
--font-mono: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace;
```

#### Type Scale

| Style | Size | Weight | Line Height | Usage |
|-------|------|--------|-------------|-------|
| Display Large | 57px | 400 | 64px | Hero sections |
| Display Medium | 45px | 400 | 52px | Page titles |
| Display Small | 36px | 400 | 44px | Section headers |
| Headline Large | 32px | 400 | 40px | Card titles |
| Headline Medium | 28px | 400 | 36px | Dialog titles |
| Headline Small | 24px | 400 | 32px | Subsections |
| Title Large | 22px | 500 | 28px | List headers |
| Title Medium | 16px | 500 | 24px | Card headers |
| Title Small | 14px | 500 | 20px | Small headers |
| Body Large | 16px | 400 | 24px | Primary content |
| Body Medium | 14px | 400 | 20px | Secondary content |
| Body Small | 12px | 400 | 16px | Captions |
| Label Large | 14px | 500 | 20px | Buttons |
| Label Medium | 12px | 500 | 16px | Chips |
| Label Small | 11px | 500 | 16px | Badges |

---

### Spacing

| Token | Value | Usage |
|-------|-------|-------|
| `space-1` | 4px | Tight spacing |
| `space-2` | 8px | Related items |
| `space-3` | 12px | Default gap |
| `space-4` | 16px | Card padding |
| `space-5` | 20px | Section spacing |
| `space-6` | 24px | Large gaps |
| `space-8` | 32px | Section margins |
| `space-10` | 40px | Page margins |
| `space-12` | 48px | Hero spacing |

---

### Components

The components are in `frontend/src/lib/components`.

#### Card

```svelte
<!-- Card.svelte -->
<Card variant="outlined" padding="md" hoverable>...</Card>
```

- `variant`: `elevated` (default), `outlined`, `security` or `gradient`. `padding`: `sm`, `md` or `lg` (12, 16 or 24px). `hoverable`: off by default.
- Radius: `--radius-lg`.
- Elevated: `--color-surface-container-low` with `--shadow-sm`.
- Outlined: 1px `--color-outline-variant` border. Security: 2px `--color-tertiary` border.
- Gradient: `--gradient-primary` with `--color-on-primary` text.

#### Button

```svelte
<!-- Button.svelte -->
<Button variant="primary" size="md" loading={saving} on:click={save}>Save</Button>
```

- `variant`: `primary` (default), `secondary`, `tertiary`, `outline`, `text` or `danger`.
- `size`: `sm`, `md` (default) or `lg`: height 32, 40 or 48px, horizontal padding 16, 24 or 32px, font 12, 14 or 16px. The `text` variant always has 12px horizontal padding.
- `disabled`, `loading` (shows a spinner), `icon`, `type` and `fullWidth`.
- Radius: `--radius-xl`. Font weight: 500. Disabled opacity: 0.38.

#### Status Badge

```svelte
<!-- StatusBadge.svelte -->
<StatusBadge status="connected" label="Connected" />
```

- `status`: `connected`, `paired`, `disconnected` (default), `advertising`, `error`, `pairing`, `verified`, `unverified`, `warning`, `neutral`, `success` or `inactive`.
- `success` looks like `verified`, and `inactive` looks like `disconnected`.
- Radius: `--radius-full`. Padding: 4px 12px. The dot is 8px wide.
- The dot pulses for `connected` (2s), `advertising` (1.5s) and `pairing` (1s).

#### Header with Gradient

```svelte
<!-- GradientHeader.svelte -->
<GradientHeader title="Settings" subtitle="Configure xKey">...</GradientHeader>
```

- The slot is placed on the right.
- Background: `--gradient-primary`. Padding: 24px 32px. Bottom radius: `--radius-xl`.
- Title: `text-headline-medium`, weight 600, white. Subtitle: `text-body-large`, white at 80%.

---

### Icons

Use Material Design Icons for consistency with Android. Install via:

```bash
npm install @mdi/js
```

#### Common Icons

| Icon | MDI Name | Usage |
|------|----------|-------|
| 🔑 | `mdiKey` | Keys, credentials |
| 📱 | `mdiCellphone` | Phone backend |
| 🛡️ | `mdiShieldCheckOutline` | FIDO2, security |
| 🔢 | `mdiNumeric` | OATH TOTP |
| 💳 | `mdiCreditCardOutline` | PIV certificates |
| 🔲 | `mdiChip` | TPM |
| 🔒 | `mdiLock` | Locked |
| ⚙️ | `mdiCog` | Settings |
| 📋 | `mdiClipboardTextOutline` | Audit log |
| ✓ | `mdiCheck` | Success, verified |
| ⚠ | `mdiAlert` | Warning |
| ✕ | `mdiClose` | Error, close |
| + | `mdiPlus` | Add |
| ↻ | `mdiRefresh` | Refresh |

---

### Motion

#### Transitions

```css
/* Standard transitions */
--transition-fast: 150ms ease;
--transition-normal: 250ms ease;
--transition-slow: 400ms ease;

/* Spring-like for interactive elements */
--transition-spring: 300ms cubic-bezier(0.34, 1.56, 0.64, 1);
```

#### Animation Guidelines

- **Fast (150ms)**: Hover states, small changes
- **Normal (250ms)**: View transitions, modals
- **Slow (400ms)**: Page transitions, complex animations
- **Spring**: Buttons, toggles, checkboxes

---

### Responsive Breakpoints

`frontend/tailwind.config.js` sets no `screens` and `app.css` declares no
breakpoint variables, so the GUI uses Tailwind's default mobile-first
breakpoints (`sm:` … `2xl:` prefixes):

| Prefix | Min width | Typical target |
|---|---|---|
| `sm` | 640px | Small tablets |
| `md` | 768px | Tablets |
| `lg` | 1024px | Laptops |
| `xl` | 1280px | Desktops |
| `2xl` | 1536px | Large screens |

---

### Accessibility

#### Focus States

```css
:focus-visible {
  outline: 2px solid var(--color-primary);
  outline-offset: 2px;
  border-radius: 4px;
}

/* High contrast focus for dark theme */
[data-theme="dark"] :focus-visible {
  outline-color: var(--color-secondary);
}
```

#### Color Contrast

The light theme's color pairs against WCAG AA (4.5:1 for normal text, 3:1 for large text). on-tertiary (`#FFFFFF`) on tertiary (`#00897B`) passes AA only for large text:

| Foreground | Background | Ratio | Pass |
|------------|------------|-------|------|
| on-primary | primary | 13.2:1 | AAA |
| on-secondary | secondary | 7.8:1 | AAA |
| on-tertiary | tertiary | 4.3:1 | AA large text only |
| on-surface | surface | 16.7:1 | AAA |
| on-background | background | 16.7:1 | AAA |

---

### Dark Theme

The dark theme uses navy-charcoal surfaces (never pure black) for premium depth. The theme store is `frontend/src/lib/stores/theme.ts`:

- `ThemeMode` is `light`, `dark` or `system` (`theme.ts:3`); the choice is saved in `localStorage` under `xkey-theme` (`:5`).
- The effective theme is written to `data-theme` on the document element (`:32`); `system` follows `prefers-color-scheme` and tracks changes to it (`initTheme`, `:40`).
- `setTheme(mode)` (`:63`) and `toggleTheme()` (`:70`) change and persist the mode.
