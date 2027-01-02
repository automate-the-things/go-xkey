# SSH — API

> **Status: NORMATIVE** · Feature: `ssh` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST/gRPC/QUIC/MCP transport surface belongs to xkey itself — the
network transports for keys, host keys and authorized keys are
served by xkmsd, which signs a login and opens no SSH connection (`Session.Dial`
runs in the calling process), and documented at
[`go-xkms/docs/ssh-keys/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-keys/api.md). This
document covers what is reachable only through xkey: the GUI's Wails
bindings, and the loopback WebSocket bridge the embedded console uses.

## GUI bindings

All types below are JSON-tagged for the Wails bridge; see each service's
source file for exact field lists.

### `SSHService` (`ssh_service.go`) — keys and backend selection

| Capability | Method |
|---|---|
| Generate a key | `GenerateKey(params SSHGenerateParams) (*SSHKeyInfo, error)` |
| List keys | `ListKeys() ([]*SSHKeyInfo, error)` |
| Get one key | `GetKey(name string) (*SSHKeyInfo, error)` |
| Export the public half | `ExportPublic(name string) (string, error)` |
| Delete a key | `DeleteKey(name string) error` |
| List SSH-capable backends | `ListBackends() ([]SSHBackendInfo, error)` |
| Get/set the default backend | `GetDefaultBackend() string` / `SetDefaultBackend(backendID string) error` |
| Algorithms a backend supports | `SupportedAlgorithms(backendID string) []string` |
| Whether keys live on a connected server | `Connected() bool` |
| Go-side, not called by the frontend (Wails binds them too) | `SetContext`, `SetEmbeddedClient`, `SetServerClient`, `SetServerUnavailable`, `SetRegistry`, `SetAuditLogger`, `SetLogger` |

Keys are always scoped `user`/`local` from the GUI (`sshDefaultScope`,
`sshDefaultOwner`) — the CLI exposes the full scope/owner surface for
multi-tenant use; the GUI operates a single local custodian.
While a server is connected (`SetServerClient` with a non-nil client),
every key operation runs on that xkmsd; `SetServerClient(nil)` returns the
service to the local store. `SetServerUnavailable` records a connected
server whose SSH API could not be dialed, and key operations then fail
closed rather than fall back to the local store.
`SupportedAlgorithms` derives its answer from the backend's registered
category (software/tpm2/pkcs11/phone) via the SDK's
`sshclient.SupportedAlgorithms`, so, for example, a `tpm2` backend never
offers `ed25519` (TPM 2.0 has no native Ed25519 key object type). The CLI
does not use this mapping: `--type` accepts the same five names for every
backend, and the backend refuses a type it cannot generate.

### `SSHProfileService` (`ssh_profile_service.go`) — connection profiles

| Capability | Method |
|---|---|
| List / list by folder | `ListProfiles() ([]SSHProfileEntry, error)` / `ListProfilesByFolder(folderPath string) ([]SSHProfileEntry, error)` |
| List folders | `ListFolders() ([]string, error)` |
| Get one | `GetProfile(idOrName string) (*SSHProfileEntry, error)` |
| Add / update | `AddProfile(params SSHProfileParams) (*SSHProfileEntry, error)` / `UpdateProfile(params SSHProfileParams) error` |
| Delete | `DeleteProfile(idOrName string) error` |
| Move to a folder | `MoveProfile(idOrName, folderPath string) error` |
| Folder management | `CreateFolder(path string) error`, `RenameFolder(oldPath, newPath string) error`, `DeleteFolder(path string) error` |
| Search | `SearchProfiles(query string) ([]SSHProfileEntry, error)` |
| Wiring | `SetContext`, `SetStore`, `Store()` |

### `SSHConnectService` (`ssh_connect_service.go`) — system-terminal launch

| Capability | Method |
|---|---|
| Connect a saved profile | `ConnectProfile(profileID string) error` |
| Connect a one-time target | `ConnectOneTime(params SSHConnectParams) error` |
| Connect via an `ssh_config` alias | `ConnectConfigHost(alias string) error` |
| Stop every live session | `StopAll()` |
| Policy setters | `SetKnownHostsPolicy(policy string)`, `SetStrictHostKeyChecking(policy string)`, `SetTerminalCommand(cmd string)` |
| Wiring | `SetContext`, `SetSSHClient`, `SetHostKeyStore`, `SetProfileService`, `SetLogger` |

`ConnectProfile`/`ConnectOneTime`/`ConnectConfigHost` all funnel through
`launch` (xkey-managed key, in-process agent) or `launchPassthrough`
(local/no-key) depending on the resolved `KeySource` — see
[architecture.md](architecture.md#shape-chosen-three-ways-to-reach-a-host-chosen-by-key-source).
A session launched with an xkey-managed key is tracked (`register`/`watch`)
so `StopAll` (called on app shutdown) can end every one: it syncs the host
keys a last time, stops the session's agent and removes the session. It does
not end the `ssh` process in the terminal.

### `SSHConsoleService` (`ssh_console_service.go`) — embedded console

| Capability | Method |
|---|---|
| Open a console (profile / one-time / config host) | `OpenProfileConsole(profileID string) (*SSHConsoleEndpoint, error)`, `OpenConsole(params SSHConnectParams) (*SSHConsoleEndpoint, error)`, `OpenConfigHostConsole(alias string) (*SSHConsoleEndpoint, error)` |
| Persistent sessions | `SaveSession(rec sshclient.ConsoleSessionRecord) (*sshclient.ConsoleSessionRecord, error)`, `ListSessions() ([]*sshclient.ConsoleSessionRecord, error)`, `DeleteSession(id string) error` |
| Policy setters | `SetHostKeyPolicy(policy string)`, `SetKnownHostsPolicy(policy string)` |
| Shutdown | `Shutdown()` |
| Wiring | `SetContext`, `SetSSHClient`, `SetHostKeyStore`, `SetProfileService`, `SetSessionStore`, `SetLogger` |

`Open*` returns an `SSHConsoleEndpoint{URL, Token}`: `URL` is a
`ws://127.0.0.1:<port>/console?token=<token>` address on a lazily-started
loopback server (`ensureServer`, which serves the root SDK's
`sshclient.NewConsoleWSHandler`), and `Token` is single-use — the
frontend's xterm.js client dials it to open the actual PTY stream. The signer(s) for the
connection are resolved *before* the endpoint is returned
(`open`/`resolveLocalParams`), so a bad key reference surfaces as a GUI
dialog error rather than a WebSocket handshake failure. An issued-but-
never-connected ticket is refused after 2 minutes (`consoleTicketTTL`), and
removed when the next ticket is issued. See [`go-xkms/docs/ssh-sessions/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-sessions/engineering.md#websocket-wire-protocol) for the WebSocket wire protocol
(binary terminal frames, JSON control frames, host-key confirmation
round trip).

### `SSHLocalService` (`ssh_local_service.go`) — read-only local discovery

| Capability | Method |
|---|---|
| List `ssh_config(5)` hosts | `ListConfigHosts() ([]SSHConfigHostEntry, error)` |
| List local agent/`~/.ssh` keys | `ListLocalKeys() ([]SSHLocalKeyInfo, error)` |
| Wiring | `SetLogger` |

A thin pass-through to `pkg/sshlocal` — see
[engineering.md](engineering.md#package-pkgsshlocal).

## `pkg/sshstore` and `pkg/sshlocal`

Not Wails-bound — plain Go packages called by both the CLI and the GUI's
service constructors. See
[engineering.md](engineering.md#exported-surface) for their exported
functions; there is no separate "API" for them beyond that Go surface.

## See also

- [Architecture](architecture.md) — the shared store, client selection and
  key-source paths these services build on
- [Engineering](engineering.md) — exported surface, invariants, tests
- [CLI](cli.md) — the CLI's equivalent surface
- go-xkms's SSH transports for keys (REST/gRPC/QUIC/MCP/unix), and the client
  side that runs in the calling process (`Session.Dial`, the console wire protocol): [`go-xkms/docs/ssh-keys/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-keys/api.md),
  [`go-xkms/docs/ssh-sessions/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-sessions/api.md)
