# Roadmap: Dual-Mode xkey GUI (Wails Desktop + Browser Web App)

> **Status: REFERENCE** · Last verified: 2026-12-27
> Scope: an unbuilt plan. Every phase below is open: no frontend transport layer, `pkg/gui/webserver/`, `WebApp`, `cmd/xkey-web/`, `FileDialogProvider` or `*-web` Make target exists. The `App`'s `windowRuntime` seam (Phase 3) and the `go-xkms/pkg/webauthn/` pieces it reuses do exist.

## Context

The xkey GUI is built with **Wails v2 + Svelte + TypeScript + Tailwind CSS**. The frontend is pure web technology, but it communicates with the Go backend through Wails-specific RPC (`window.go.services` and `window.go.gui.App`), events (`EventsOn`) and the runtime's `Quit`. This roadmap describes how to add a browser mode so the same Svelte frontend can run as a standalone web app served by a Go HTTP server, while preserving the existing Wails desktop mode unchanged.

Most services are business logic with callback-injected events. Wails file dialog calls, made through the `pkg/gui/wailsrt` wrapper, remain in `app_service.go`, `key_service.go`, `oidc_service.go`, `staticpw_service.go` and `trust_service.go` (see the inventory below).

Browser authentication uses **WebAuthn** — the app's own FIDO2 authenticator authenticates the user into the web UI. The complete WebAuthn relying party server already exists in `go-xkms/pkg/webauthn/` (service, HTTP handlers, stores, JWT generation), requiring zero new ceremony code.

---

## Phase 1: Frontend Transport Abstraction — Open

**Goal**: Replace direct `window.go.services` and `EventsOn` calls with a pluggable transport layer. Desktop mode continues working identically.

### New Files

1. **`frontend/src/lib/api/transport.ts`** — Transport interface
   ```typescript
   export interface ITransport {
     invoke<T>(service: string, method: string, ...args: unknown[]): Promise<T>;
     on(event: string, callback: (...data: unknown[]) => void): () => void;
     off(event: string): void;
     isAvailable(): boolean;
     connect(): Promise<void>;
     disconnect(): void;
   }
   ```

2. **`frontend/src/lib/api/wails-transport.ts`** — Wraps existing `window.go.services` and `window.runtime.EventsOn` calls behind `ITransport`

3. **`frontend/src/lib/api/runtime.ts`** — Singleton detection: if `window.go` exists, use `WailsTransport`; otherwise `HTTPTransport`

### Modified Files

4. **`frontend/src/lib/api/backend.ts`** — Replace `window.go.services[svc][method]()` with `getTransport().invoke()` inside `callBackend`, `callBackendWithError`, `callBackendVoid`, `callBackendVoidWithError`. Replace `isWailsAvailable()` with `getTransport().isAvailable()`. No changes to the function signatures — the views and stores that call these helpers stay as they are. `frontend/src/lib/stores/auth-factors.ts` (`window.go.services`), `frontend/src/lib/components/SSHConsole.svelte` (tests `window.go`), `frontend/src/App.svelte` (`window.runtime.EventsOn`), `frontend/src/views/Settings.svelte` (`Quit`) and `getStartupError()` in `backend.ts` itself (`window.go.gui.App.GetStatus`) use Wails without the helpers and need their own change.

5. **`frontend/src/lib/stores/events.ts`** — Replace the static `import * as wailsRuntimeModule from '../../wailsjs/runtime/runtime'` + `wailsRuntime.EventsOn()` pattern (inside the module's `on()` helper) with `getTransport().on()`. The `setupEventListeners()` function calls `transport.connect()` first (no-op for Wails, WebSocket connect for HTTP).

---

## Phase 2: Go HTTP Server + JSON-RPC Dispatch — Open

**Goal**: Expose every GUI service via a single `/api/rpc` endpoint using JSON-RPC style dispatch with reflection-based method invocation.

### New Package: `pkg/gui/webserver/`

1. **`server.go`** — HTTP server lifecycle
   - Serves Svelte `dist/` assets via `embed.FS` with SPA fallback (unmatched routes serve `index.html`)
   - Mounts `/api/rpc` (JSON-RPC handler), `/api/events` (WebSocket), `/api/webauthn/*` (auth)
   - `ServerConfig` struct with addr, assets FS, registry, hub, JWT public key

2. **`rpc.go`** — ServiceRegistry + reflection-based dispatch
   - `ServiceRegistry` with `map[string]interface{}` for O(1) service lookup
   - `Register(svc interface{})` derives name from type (e.g., `*services.KeyService` -> `"KeyService"`)
   - Reflection-based method invocation with JSON param coercion (marshal params to JSON, unmarshal into method's Go parameter types — same coercion Wails does)
   - Request: `{"service": "KeyService", "method": "ListKeys", "params": [...]}`
   - Response: `{"result": ..., "error": "..."}`

3. **`events.go`** — WebSocket event hub
   - `EventHub` manages connected WebSocket clients
   - `Broadcast(eventType string, data interface{})` sends to all clients
   - `EmitFunc()` returns a `func(string, any)` callback compatible with `SetEmitFunc()` and `EmitEvent()`
   - Clients reconnect automatically (handled by frontend `HTTPTransport`)

4. **`auth.go`** — Authentication middleware
   - `AuthMiddleware(publicKey, next)` validates Bearer JWT on `/api/rpc` and `/api/events`
   - JWT is issued by the existing `go-xkms/pkg/webauthn/jwt_generator.go` on successful WebAuthn login
   - JWT signing key: an RSA, ECDSA or Ed25519 private key (`DefaultJWTGenerator` cannot sign with a shared secret), generated on first web-mode launch, stored in `~/.config/xkey/web-session.key` (0600)
   - WebSocket auth via subprotocol `bearer.<token>` (browser WebSocket API doesn't support custom headers)
   - `/api/webauthn/*` routes are exempt from auth (they ARE the auth flow)
   - Configurable TTL (default 30 min)

5. **`errors.go`** — Typed errors

6. **Tests**: `server_test.go`, `rpc_test.go`, `events_test.go`, `auth_test.go`

---

## Phase 3: Emit Function Abstraction in app.go — Partly built

**Goal**: Make event emission injectable so WebApp can swap Wails emit for WebSocket broadcast.

### Built: the `windowRuntime` seam in `pkg/gui/app.go`

Every Wails event and window call the `App` makes already goes through its `ui` field, a `windowRuntime` interface (`EventsEmit`, `WindowShow`, `WindowHide`, `WindowUnminimise`, `WindowCenter`, `WindowSetAlwaysOnTop`). `NewApp` sets it to `wailsWindowRuntime{}`, the only type in `app.go` that calls `wailsruntime`. `EmitEvent()` and the injected emitter callbacks call `a.ui.EventsEmit`.

### Open: `pkg/gui/app.go`

- A `windowRuntime` for web mode whose `EventsEmit` broadcasts through the `EventHub` and whose window methods do nothing, set as the `App`'s `ui` by `WebApp`
- Add `StartServices(ctx context.Context)` that contains the service initialization logic from `startup()` (context propagation, emitter wiring, policy init, barrier setup, etc.) — callable from both Wails `OnStartup` and `WebApp.Run()`
- Add `StopServices()` wrapping `shutdown()` logic

The existing `startup()` method calls `StartServices(ctx)` so desktop mode is unchanged.

---

## Phase 4: WebApp Wrapper + Entry Point — Open

**Goal**: A `WebApp` struct that boots the same services but uses the HTTP server instead of Wails.

### New Files

1. **`pkg/gui/webapp.go`** — WebApp struct
   - `NewWebApp(cfg *GUIConfig) *WebApp`
   - `Run(addr string, assets fs.FS) error`:
     - Creates `App` with standard config
     - Registers every GUI service in `ServiceRegistry`
     - Sets the `App`'s `ui` to the web-mode `windowRuntime` (Phase 3), which emits through `EventHub.Broadcast`
     - Wires notifier, phone emitter, FIDO2 emitter through the hub
     - Calls `App.StartServices(ctx)` with `context.Background()`
     - Starts HTTP server (blocking)
     - On shutdown: `App.StopServices()`

2. **`cmd/xkey-web/main.go`** — CLI entry point
   - Flags: `--addr :8443`, `--dev` (skip embedded assets, proxy to Vite), `--tls-cert`, `--tls-key`
   - Loads `GUIConfig`, creates `WebApp`, calls `Run()`
   - In dev mode: serves API only (frontend from Vite HMR on :5173)

3. **`frontend/embed.go`** — Already exists; reused for web mode asset embedding

---

## Phase 5: HTTP Transport (Frontend) — Open

**Goal**: Browser can communicate with the Go HTTP server.

### New File

1. **`frontend/src/lib/api/http-transport.ts`** — HTTPTransport implementing ITransport
   - `invoke()`: `POST /api/rpc` with JSON body, Bearer token header
   - `on()`: Registers callback in local listeners map, dispatched from WebSocket
   - `connect()`: Opens WebSocket to `/api/events` with auth subprotocol
   - Auto-reconnect with exponential backoff on disconnect
   - `setToken(token)` for auth integration

### Modified File

2. **`frontend/vite.config.ts`** — Add dev server proxy:
   ```typescript
   server: {
     proxy: {
       '/api': { target: 'http://localhost:8080', ws: true }
     }
   }
   ```

---

## Phase 6: WebAuthn Browser Authentication — Open

**Goal**: Use the app's own FIDO2 authenticator to log into the browser UI via WebAuthn. The xkey app *is* a FIDO2 authenticator — using it to authenticate into its own web interface is a natural fit and dogfoods the core product.

### Existing Infrastructure to Reuse (zero new Go ceremony code needed)

- **`go-xkms/pkg/webauthn/service.go`** — WebAuthn service with `BeginRegistration`, `FinishRegistration`, `BeginLogin`, `FinishLogin` (`service.go:231`, `:392`, `:567`, `:708`)
- **`go-xkms/pkg/webauthn/http/handler.go`** — 5 HTTP handlers (`NewHandler`): begin/finish registration, begin add-credential, begin/finish login; `MountStdlib` mounts the four registration and login ones, not `BeginAddCredential`
- **`go-xkms/pkg/webauthn/http/routes.go`** — `MountStdlib(mux, prefix, handler)` for stdlib `http.ServeMux` (`routes.go:87`), under `<prefix>/registration/{begin,finish}` and `<prefix>/login/{begin,finish}`
- **`go-xkms/pkg/webauthn/qrdb_userstore.go`** — `NewQRDBUserStoreAdapter` (`qrdb_userstore.go:89`): go-qrdb users plus the DAO-entity `CredentialStore` on an injected DAO factory
- **`go-xkms/pkg/webauthn/session_store.go`** — In-memory `MemorySessionStore` implementing `SessionStore` (thread-safe, with TTL via `NewMemorySessionStoreWithTTL`; swept by `Service.SweepSessions`, `session_sweeper.go:57`)
- **`go-xkms/pkg/webauthn/config.go`** — Config with RPID, origins, timeouts, user verification preference
- **`go-xkms/pkg/webauthn/jwt_generator.go`** — `DefaultJWTGenerator` (`NewDefaultJWTGenerator`), JWT token generation on successful login

### Backend Integration (in `pkg/gui/webserver/`)

Add to **`server.go`**:
- Create `webauthn.Service` with config: `RPID = "localhost"` (or hostname), `RPDisplayName` (required), `RPOrigins = ["https://localhost:8443"]`. `AllowPublicRegistration` is off by default: registration then works only for a user that already exists
- Create `webauthn/http.Handler` with the service
- Mount via `webauthnhttp.MountStdlib(mux, "/api/webauthn", handler)`
- Start the session sweeper via `service.SweepSessions(ctx, time.Minute)`

Add to **`auth.go`**:
- `AuthMiddleware` validates JWT returned by WebAuthn `FinishLogin` (same JWT the existing `DefaultJWTGenerator` produces)
- Bearer token required on `/api/rpc` and `/api/events`
- WebSocket auth via subprotocol `bearer.<token>`
- Unauthenticated requests to `/api/webauthn/*` are allowed (registration/login endpoints)

### Frontend

1. **`frontend/src/lib/api/auth.ts`** — WebAuthn ceremony client
   - `register(email, displayName)` — Calls `/api/webauthn/registration/begin`, runs `navigator.credentials.create()`, calls `/api/webauthn/registration/finish`, stores JWT
   - `login(email?)` — Calls `/api/webauthn/login/begin`, runs `navigator.credentials.get()`, calls `/api/webauthn/login/finish`, stores JWT
   - `getToken(): string | null` — from `sessionStorage`
   - `isAuthenticated(): boolean`
   - `logout()` — clear token, disconnect transport

### Modified Files

2. **`frontend/src/App.svelte`** — In browser mode (`!isWailsAvailable()`, from `backend.ts`), show login gate before main app. Reuse existing auth gating pattern.

3. **`frontend/src/lib/api/http-transport.ts`** — Wire token from `auth.ts` into request headers

---

## Phase 7: File Dialog Abstraction — Open

**Goal**: TPM policy export/import and cert import work in browser mode.

### New File

1. **`pkg/gui/services/file_dialog.go`** — `FileDialogProvider` interface
   ```go
   type FileDialogProvider interface {
     SaveFileDialog(title, defaultFilename string, filters []FileFilter) (string, error)
     OpenFileDialog(title string, filters []FileFilter) (string, error)
   }
   ```

2. **`pkg/gui/services/file_dialog_wails.go`** — Implementation wrapping `wailsruntime.SaveFileDialog` / `OpenFileDialog`

### Modified Files

3. **`app_service.go`, `key_service.go`, `oidc_service.go`, `staticpw_service.go`, `trust_service.go`** (in `pkg/gui/services/`) — Use `FileDialogProvider` instead of the `pkg/gui/wailsrt` calls (call sites in the inventory below)

4. **TPM policy export/import** — needs the data-based alternatives below; `tpm_service.go` opens no Wails dialog

5. Add data-based alternatives for browser mode:
   - `ExportPolicyData(name string) ([]byte, error)` — returns policy bytes (frontend triggers download via Blob)
   - `ImportPolicyData(name string, data []byte) error` — accepts policy bytes (frontend uses `<input type="file">`)
   - `ImportCertificateData(data []byte) error` — accepts cert PEM bytes

---

## Phase 8: Build System + Documentation — Open

### Modified Files

1. **`Makefile`** — Add targets (none exists; the only `*-web` target today is `test-web`):
   - `build-web`: Build `xkey-web` binary (Go HTTP server + embedded frontend)
   - `dev-web`: Development mode (Go server on :8080, API only)
   - `run-web`: Build and run web server

2. **`docs/gui/web-mode.md`** — Usage documentation for browser mode

---

## Wails API Surface to Abstract (Complete Inventory)

| Location | Wails Call | Abstraction |
|----------|-----------|-------------|
| `wailsWindowRuntime` in `app.go` | The only `wailsruntime` calls in `app.go` | Web-mode `windowRuntime` |
| `App.EmitEvent` | `a.ui.EventsEmit` | Through `windowRuntime` |
| `app.go:3672`, `:3677`, `:3704` | `a.ui.EventsEmit` inside injected emitter callbacks | Already callback-injected |
| `app.go:3836`, `:3839` | `a.ui.EventsEmit` for auto-unseal events | Through `windowRuntime` |
| `app.go:4152` | `a.ui.EventsEmit` for `password:expired` | Through `windowRuntime` |
| `App.Quit` | `a.ui.EventsEmit` for `app:shutting_down` | Through `windowRuntime` |
| `systray.go:208` | `t.app.ui.EventsEmit` for tray navigation | Through `windowRuntime` |
| `app.go:3578` | `a.ui.WindowHide` | No-op in web mode |
| `App.ShowWindow` | `a.ui.WindowUnminimise/Show/Center/SetAlwaysOnTop` | No-op in web mode |
| `App.HideWindow` | `a.ui.WindowHide` | No-op in web mode |
| `app_service.go:767`, `:792` | `SaveFileDialog` | `FileDialogProvider` |
| `key_service.go:750` / `:763` | `OpenFileDialog` / `SaveFileDialog` | `FileDialogProvider` |
| `oidc_service.go:2744` | `OpenFileDialog` | `FileDialogProvider` |
| `staticpw_service.go:1392` / `:1406`, `:1689` | `SaveFileDialog` / `OpenFileDialog` | `FileDialogProvider` |
| `trust_service.go:376` | `OpenFileDialog` | `FileDialogProvider` |

`tpm_service.go` calls no Wails file dialog.

---

## Implementation Order & Dependencies

```
Phase 1 (Frontend transport) ──────────────────────┐
                                                    │
Phase 2 (Go HTTP server) ──── independent ──────────┤
                                                    │
Phase 3 (Emit abstraction in app.go) ──────────────┤
                                                    │
Phase 7 (File dialog abstraction) ── independent ───┤
                                                    │
Phase 4 (WebApp wrapper) ── depends on 2, 3 ────────┤
                                                    │
Phase 5 (HTTP transport) ── depends on 2, 4 ────────┤
                                                    │
Phase 6 (WebAuthn auth) ── depends on 5 ────────────┤
                                                    │
Phase 8 (Build + docs) ── depends on all ───────────┘
```

Phases 1, 2, 3, and 7 can be developed in parallel.

---

## Verification

1. **Desktop mode regression**: After Phase 1, run existing Wails dev mode — all views load, events fire, services respond identically
2. **HTTP server unit tests**: Phase 2 tests verify JSON-RPC dispatch with mock services, correct error handling, param coercion
3. **WebSocket event tests**: Phase 2's `events_test.go` verifies event broadcast to connected clients
4. **End-to-end browser test**: After Phase 5, run `make dev-web` + `cd frontend && npm run dev`, open `http://localhost:5173` — Dashboard loads with real data
5. **WebAuthn auth test**: Phase 6 — unauthenticated requests return 401, register xkey FIDO2 authenticator via WebAuthn, login returns JWT, subsequent API requests succeed with Bearer token
6. **File operations**: Phase 7 — TPM policy export downloads in browser, cert import via file picker works
7. **Production build**: `make build-web` produces a single binary that serves the full app on `https://localhost:8443`

---

## Critical Files

- `frontend/src/lib/api/backend.ts` — RPC wrapper (4 functions to refactor)
- `frontend/src/lib/stores/events.ts` — Event subscription (1 function to refactor)
- `frontend/vite.config.ts` — Add proxy for dev mode
- `pkg/gui/app.go` — `windowRuntime` seam (built); add `StartServices()`, `StopServices()`
- `pkg/gui/services/{app,key,oidc,staticpw,trust}_service.go` — file dialog calls to abstract
- `pkg/gui/events/events.go` — Event type definitions (reused by WebSocket hub)
- `go-xkms/pkg/webauthn/service.go` — WebAuthn ceremony service (reuse as-is for browser auth)
- `go-xkms/pkg/webauthn/http/handler.go` — WebAuthn HTTP handlers (mount via `MountStdlib`)
- `go-xkms/pkg/webauthn/http/routes.go` — `MountStdlib()` for stdlib mux integration
- `go-xkms/pkg/webauthn/qrdb_userstore.go` — `NewQRDBUserStoreAdapter()` user and credential stores (reuse as-is)
