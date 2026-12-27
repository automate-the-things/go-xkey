# xKey Desktop GUI — Architecture

> **Status: NORMATIVE** · Feature: `gui` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The visual
design system (tokens, typography, components) is in
[engineering.md](engineering.md#design-system).

## What it is

The desktop GUI is a [Wails v2](https://wails.io) application: a Go backend
(`pkg/gui`) driving native OS windowing, paired with a Svelte/TypeScript
frontend (`frontend`) rendered in a native WebView. `wails.json` at the
repository root configures the build (`build:dir: cmd/xkey`, `wailsjsdir:
frontend`, frontend build via `npm run build`, tags `ble,production,codec_json`).

```
Frontend (Svelte, frontend/src)
    views/*.svelte  --calls-->  frontend/wailsjs/go/services/<Service>  (generated)
                                        |
                                        v
Go backend (pkg/gui)
    App (app.go)  --binds-->  46 *Service structs (pkg/gui/services)
                                        |
                                        v
                    pkg/*  (phone, authenticator, ssh, pkcs11, ...)
                    go-xkms/sdk/go  (xkmsd, backends)
```

## Entry point and the App type

`App` (`pkg/gui/app.go`) is the central orchestrator: it owns every
backend service as a struct field, wires cross-service
dependencies during startup (for example
`a.phoneService.SetBarrierService(a.barrierService)`), and starts
the Wails runtime in `Run()`. `Run()` builds the `Bind` slice — every backend
type the Wails runtime exposes to the frontend — and passes it to
`wails.Run` via `options.App{Bind: bindings, ...}`.

`App` itself is the first entry of the `Bind` slice, so a handful of
top-level methods on `*App` are frontend-callable in addition to the 46
service types (43 always bound, three appended only when non-nil).

## The backend-service surface

Every struct in `pkg/gui/services` that `Run()` binds becomes a
frontend-callable object at `frontend/wailsjs/go/services/<TypeName>`. The set is
large — see [api.md](api.md) for the full inventory with citations — and
groups naturally by domain:

| Domain | Representative services |
|---|---|
| Credentials & backends | `FIDO2Service`, `FIDO2DeviceService`, `OATHService`, `PIVService`, `StaticPasswordService`, `SSHService`/`SSHProfileService`/`SSHConnectService`/`SSHConsoleService`/`SSHLocalService`, `PKCS11Service`, `TPMService`, `TPMPolicyService`, `KeyService`, `CertificateService`, `ACMEService` |
| Phone | `PhoneService` — see [../phone/](../phone/architecture.md) |
| Barrier / seal / lock | `SealService`, `SealProtectionService`, `BarrierService`, `BarrierAutoUnsealService`, `AutoUnsealService`, `AppLockService`, `PasswordProtectionService`, `PINService` |
| Identity & auth | `AuthService`, `SecurityFactorService`, `OIDCService` (local providers), `OIDCServerService` (the connected xkmsd's server-side OIDC credentials, shown beside the local providers only while connected), `PairingService` (extension pairing) |
| Admin & multi-tenant | `AdminService`, `TrustService`, `TenantService`, `TeamService`, `AgentService`, `ConnectionService` |
| Browser | `BrowserService`, `SecureBrowserService` (both appended only when non-nil), `AutoFillService` |
| Storage, audit, misc | `StorageService`, `AuditService`, `NotificationService`, `ClipboardService`, `SetupWizardService`, `APIExplorerService` (appended only when non-nil), `AppService` |

## Two IPC surfaces, not one

The GUI is reachable two ways, and they are architecturally distinct:

1. **Wails bindings** — in-process, generated at build time, the frontend's
   only channel to the Go backend. This is what [api.md](api.md) documents.
2. **A Unix-domain-socket IPC server** (`ipc.Server`, field
   `ipcServer *ipc.Server` on `App`) that lets *other processes*
   running as the same user reach the live GUI: the CLI's `xkey touch`,
   `xkey pin status`, `xkey barrier status`, the browser extension's
   native-messaging host, and the PKCS#11 IPC transport (`xkey usb device
   start` with local app access on). `guiIPCHandler` (`app.go`)
   implements `ipc.Handler` (touch/password/status), `ipc.AutofillHandler`,
   `ipc.PairingHandler`, `ipc.StateHandler` (`ipc_state.go`),
   `ipc.VaultHandler` (vault unlock for the browser extension),
   `ipc.UnlockHandler` (app unlock) and, through
   its embedded `services.PKCS11IPCHandler`, the PKCS#11 operations. The state
   queries exist specifically so `xkey pin status`/`xkey barrier status`
   report this process's live (possibly unsealed) state instead of a fresh
   process's false-negative read of the sealed on-disk data directory
   (comment in `ipc_state.go`). The state queries return no PIN,
   password value, or key material; the socket's only authentication is
   filesystem permission — a `0600` socket in a `0700` directory the server
   refuses to reuse if it is a symlink or another user's. A socket already
   held by a live listener is taken over only when `ipc.ReclaimSocket`
   confirms the directory and the socket are this user's
   (`App.startIPCServer`, `ReclaimSocket` in `pkg/ipc/socketdir.go`); see
   [agent-automation/engineering.md](../agent-automation/engineering.md).

### The socket is opt-in and follows the lock

The IPC server runs only while **local app access** is on and xKey is open
and unlocked. Local app access is one setting, `GUIConfig.LocalAppAccessEnabled`
(`config.go`, JSON `local_app_access_enabled`), shown in Settings →
Browser as "Let other apps use my keys while xKey is open". It is off by
default, so a fresh install runs no socket at all.

The setting is the user's request. An enterprise policy can refuse it: when
the verified policy section sets `extension_enabled` to false,
`AutoFillService` rejects the setting and `AutoFillService.IsEnabled`
reports off whatever the setting says (`pkg/gui/services/autofill_service.go`). That
one effective answer gates both the socket and the autofill operations, so
there is no second copy of the setting to drift from it.

`ipcServerWanted` (`app.go`) is the whole rule: local app access is in
effect (`AutoFillService.IsEnabled`), the data directory is open
(`dataReady`), the app lock is unlocked, and the barrier, if one exists, is
unsealed. `syncIPCServer` (`app.go`) reconciles the listener with that
rule and is called on every change to one of its inputs:

| Event | Caller |
|---|---|
| Settings save | `AppService` config updater (`appSvc.SetConfigUpdater` in `app.go`) |
| Verified enterprise policy applied | `applyVerifiedEnterprisePolicy` (`enterprise_policy.go`) |
| Data directory opened | `postDataDirStartup` (`app.go`) |
| Lock or unlock | `AppLockService.SetLockStateHook` (`app.go`) |
| Seal or unseal | `BarrierService.SetSealStateHook` (`app.go`) |

Once setup is complete, `startupReturningUser` (`app.go`) locks the app at
startup, so the socket first appears after the
unlock (auto-unlock or PIN), never during startup itself. A lock, seal or
disable calls `stopIPCServer` (`app.go`): it closes the listener and
removes the socket at once, but does not wait for in-flight handlers,
because a lock transition can run underneath one (an IPC unlock request).
The stopped server drains on a background goroutine counted by
`ipcDrains`. Shutdown first calls `services.StopPasswordImports`, so that no
password import begins another write. It then calls `closeIPCServer`
(`app.go`), before
the barrier is sealed: it stops the live server, stops any later event from
starting one, and waits on `ipcDrains`, so a handler from a server a lock or
seal already stopped also finishes before the stores it uses close. That
wait has no timeout, unlike the shutdown steps after it: key generation on
hardware can take minutes and need not honour cancellation, and sealing
under it would close its stores mid-operation. After it,
`services.ShutdownPasswordImports` waits up to one second for a write of a
password import that is still in progress. When the write does not end in time,
shutdown logs a warning and goes on with the steps that seal the barrier and lock
the volume.

Rejected alternative for the drain: keep the stopped server in a field for
shutdown to close. A lock, an unlock and a second lock stop two servers
before shutdown, and one field forgets the first; the wait group counts
every one.

The CLI changes the same setting with `xkey app-access` (see [cli.md](cli.md)).
A running GUI reads it only at startup and on its own settings saves, so a
change made from the CLI takes effect when xKey is next started.

The one setting gates the socket itself, so the socket cannot stay open
with the extension "off".

## Systray

`TrayManager` (`pkg/gui/systray.go`) is optional tray integration built
on `fyne.io/systray`; the app starts it only when `auto_tray` is on
(`App.startup`), so with `auto_tray` off there is no tray icon. Its menu is a live status/shortcut surface, not a
duplicate of the window: status line, a Phone submenu (connection status,
Connect/Disconnect, Attest Device), a managed-key counter, storage status, a
FIDO2 submenu (Start/Stop Bridge, Credentials), OATH/PIV/TPM entries,
Settings, Audit Log, and Quit (`TrayManager.onReady`). `TrayManager.handleClicks`
handles the Phone items, Start/Stop Bridge, the page entries and Quit. The page
entries (FIDO2 Credentials, OATH Accounts, PIV, TPM, Settings, Audit Log) call
`openView`, which shows the main window and emits one `tray:navigate` event
whose `view` is `fido2`, `oath`, `piv`, `tpm`, `settings` or `audit-log`. The
frontend does not listen for it yet, so the open page stays selected. Phone connection status
reaches the tray through the same `PhoneStatusChangeFunc` hook `PhoneService`
uses to notify the rest of the app (`PhoneService.SetStatusChangeFunc`).

## Events

`pkg/gui/events` defines the typed event vocabulary the Go backend
pushes to the frontend over the Wails runtime event system — phone
(`phone:connected`, `phone:disconnected`, `phone:scan_result`,
`phone:pairing_request`), key, OATH, FIDO2 (bridge lifecycle, touch
required/resolved, credential created), attestation, policy (violation,
tamper detected), TPM, settings, audit, server connection, setup, storage,
barrier, auth mode, app lock, tenant, autofill, agent, extension pairing and
vault browser-unlock events (`pkg/gui/events/events.go`). Each domain service emits
its own subset; there is no central event bus beyond the shared `EventType`
vocabulary and the Wails runtime's own dispatch. Some names in `events.go` are
defined but not sent yet, for example `key:created` and `tpm:provisioned`. Some
events are sent under names that are not in `events.go`: `app:unlocked`,
`app:shutting_down`, `password:expired`, `storage:auto_unseal_success`,
`storage:auto_unseal_failed` and `tray:navigate` are examples.

## Configuration

`pkg/gui/config.go` defines the GUI's local config (theme constants
`ThemeLight`/`ThemeDark`/`ThemeSystem`, window geometry, start-minimized,
remember-position, server connection, auto-unseal, local app access). `LoadGUIConfig`
starts from `DefaultGUIConfig`, reads `gui.json` in the xKey config directory,
then overlays each `gui.*` key that is set in the process-wide viper
(`gui.theme`, `gui.window_width`, `gui.start_minimized`, ...). No flag,
environment variable or config file sets those keys, so `gui.json` and the
defaults decide the GUI's settings. `pkg/gui/enterprise_policy.go`'s
`startupEnterprisePolicy` resolves an enterprise policy the GUI may need to
apply before the Security Officer has logged in — see
[setup-wizard](../setup-wizard/architecture.md) for what that policy governs.

## Frontend

`frontend` is Svelte 5 + Vite + TypeScript + Tailwind (`package.json`).
Structure: `frontend/src/views` (one `.svelte` per screen — Dashboard, ACME, Pairing,
PairingDetail, FIDO2, FIDO2Credential, OATH, PIV, PIVSlot, TPM, TPMInfo, SSH,
Passwords, Certificates, Keys, IdentityKeys, PlatformKeys, Seal,
SecurityFactors, OIDC, Browser, APIExplorer, TrustStore, AuditLog, Admin and
its sub-views, Settings and its sub-views, SetupWizard, FactoryReset,
PolicyEditor, UserPINManagement), `frontend/src/lib/stores` (Svelte stores per domain: `app`, `auth`, `auth-factors`, `backends`,
`connection`, `events`, `fido2`, `keys`, `notifications`, `oath`, `oidc`,
`pairing`, `ssh`, `theme`, `touch`, `wizard`), `frontend/src/lib/components`,
`frontend/src/lib/api`, `frontend/src/lib/actions`, `frontend/src/lib/types`,
`frontend/src/lib/utils`, `frontend/src/lib/vendor`, and the generated
`frontend/src/wailsjs` and `frontend/wailsjs` bindings directories.

## Security architecture, briefly

The GUI carries no separate custody model of its own: it drives the same
barrier, PIN, TPM, and backend-registry primitives the CLI uses, through the
service layer above rather than by re-implementing key handling. Where a
service must hold sensitive material at rest before a barrier exists (for
example `PhoneService`'s local Noise private key), it follows the same
fail-closed rule documented in [../phone-hsm/engineering.md](../phone-hsm/engineering.md):
sealed when a barrier is open, refused when one is initialized but
not open, and unsealed-with-a-warning only when no barrier exists.
