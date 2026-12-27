# Browser Extension AutoFill — API

> **Status: NORMATIVE** · Feature: `autofill` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Three transports carry this feature's traffic, all local to the machine
running xKey — none of it crosses the network.

## Native messaging (browser ↔ host)

stdin/stdout, length-prefixed JSON (`pkg/nativemsg.ReadMessage`/
`WriteMessage`: 4-byte little-endian length + JSON payload, 1 MB max per
Chrome's limit). Message types (`MsgType*` constants in
`pkg/nativemsg/protocol.go`):
`handshake`/`handshake_ok` (X25519 key exchange), `handshake_pair` (host
requires pairing), `handshake_rejected` (identity check failed, or
pairing could not start),
`pairing_confirm`/`pairing_ok`/`pairing_failed` (pairing-code ceremony),
`encrypted` (every payload after handshake, AES-256-GCM with a monotonic
nonce), `error`. See [architecture.md](architecture.md) for the full
handshake/pairing sequence.

The browser launches the host process via the installed native messaging
manifest: it always starts `xkey extension host`, which connects to the app
or to `xkey extension serve` over the IPC socket below. `serve` opens only
that socket — see [cli.md](cli.md).

## IPC (host ↔ GUI or headless server)

Unix domain socket (mode `0600`, directory mode `0700`), JSON message
framing, map-based O(1) dispatch (`pkg/ipc`). It exists only while local
app access is on: in the GUI, only while xKey is also unlocked. With the
setting off, the native host finds no socket. Two message types this
feature owns:

- `autofill` — `AutofillPayload{Action, Domain, ID, Challenge, Username,
  Password, Title}`, actions `search`, `get`, `totp`, `totp_by_id`,
  `status`, `policy`, `save`, `ignore_domain`, `focus`. Every action
  answers with an `AutofillResult{Credentials, Fill, TOTP, Status, Policy,
  Saved, Exists}`. Dispatched to whichever process implements
  `ipc.AutofillHandler` — `AutoFillService` in both the GUI and
  `xkey extension serve`.
- `pairing` — `PairingPayload{Action, Code, IdentityKey, Origin}`, actions
  `notify_code` (host → server: display this code) and `completed` (host →
  server: pairing finished for this origin), answered with
  `PairingResult{Acknowledged}`. Dispatched to `ipc.PairingHandler`.

See [engineering.md](engineering.md) for the full payload/result type
definitions and the handler interfaces.

## GUI bindings (Wails)

`pkg/gui/services.AutoFillService` and `pkg/gui/services.PairingService`
are registered as Wails bindings, callable directly from the Svelte
frontend as Go methods (no serialization boundary beyond Wails' own
JSON marshaling of the same request/result types the IPC transport uses).
`PairingService` additionally emits Wails events
(`extension:pairing_request`, `extension:paired`, `extension:unpaired`) so
the frontend can react to a pairing ceremony started by an external native
host process (e.g. Firefox), not just one it initiated itself.

`AutoFillService`: `SetEnabled`, `IsEnabled`, `SetPolicy`, `GetPolicy`,
`GetRequireAuthentication`, `SetRequireAuthentication`, `SearchCredentials`,
`GetCredential`, `SaveCredential`, `IgnoreDomain`, `IsIgnoredDomain`,
`GetTOTPForDomain`, `GetTOTPByID`, `GetStatus`, `GetAutoFillPolicy`,
`GetEnterprisePolicy`, and the `HandleAutofill*` IPC handlers.

`PairingService`: `IsPaired`, `GetPairedExtensions`,
`RequestPairing(identityKeyBase64, origin) (string, error)`,
`VerifyPairingCode(identityKeyBase64, origin, code) error`, `Unpair(origin)`,
`GetExtensionFullStatus`, `ListPairedExtensions`, `InstallManifest(browser)`,
`UninstallManifest(browser)`.

## Inside the extension

These messages never leave the browser; the native-messaging host sees only
what the background worker sends over the transport above.

### Runtime messages (`chrome.runtime.sendMessage`)

The `ExtensionMessage` union in `extension/src/types.ts`. Requests, from the
content script or popup to the background worker: `search`, `fill`,
`totp`, `totp_by_id`, `status`, `pairing_submit`, `reconnect`,
`check_credential`, `save_credential`, `ignore_domain`. Answers, from the
background worker: `credentials`, `fill_result`, `totp_result`,
`status_result`, `pairing_status`, `reconnect_result`, `check_result`,
`save_result`, `error`.

Handled in `extension/src/background.ts` and `popup.ts` outside that union:

| Message | From → to | Answer |
|---|---|---|
| `unlock` | popup → background | `unlock_result` |
| `pairing_submit` (the request is in the union) | popup → background | `pairing_ok` or `pairing_failed` |
| `pairing_cancel` | popup → background | `pairing_cancelled` |
| `vault_unlock_key_factor` | content script → background | `vault_unlock_result` |
| `fill_from_popup` | popup → content script | none |

### Page bridge (`window.postMessage`)

The content script accepts messages only from its own window and origin that
carry `source: 'xkms-console'` and a string `requestId`. It tags each reply
with `source: 'xkey-extension'` and the same `requestId`:

| Message | From → to | Answer |
|---|---|---|
| `xkey-ping` | page → content script | `xkey-pong` |
| `xkey-vault-unlock` | page → content script | `xkey-vault-unlock-result`, after a `vault_unlock_key_factor` round trip to the background |

## Not present

No REST or gRPC surface, and no dependency on a remote `xkmsd` server: every
transport above terminates on the same machine as the browser.
