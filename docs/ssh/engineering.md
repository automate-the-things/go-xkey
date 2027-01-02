# SSH — Engineering Contract

> **Status: NORMATIVE** · Feature: `ssh` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### Package `pkg/sshstore`

Single construction point for the shared SSH storage backend (package doc
comment, `store.go`). Must not import `pkg/gui` — it sits below both
front ends.

- `ResolveBackend(dataDir string, engineKind xkmssdk.StorageEngineKind,
  barrierBackend xkmssdk.StorageBackend) (xkmssdk.StorageBackend, error)`
  — barrier-routed when `barrierBackend != nil` (prefix `"ssh/"`);
  otherwise a plain engine store at `<dataDir>/ssh` (`dataDir` required in
  this mode).
- `MissingDataDirError` — returned when `barrierBackend == nil` and
  `dataDir == ""`.

### Package `pkg/sshlocal`

Read-only local `ssh_config(5)`/agent/`~/.ssh` discovery, shared by the
CLI and GUI (package doc comment, `hosts.go`). Never imports `go-xkms/pkg`
directly — only the SDK.

- `ListConfigHosts() ([]ConfigHostEntry, error)` — every literal `Host`
  alias from `~/.ssh/config` + `/etc/ssh/ssh_config`, fully resolved. A
  missing config file is not an error.
- `ListLocalKeys() ([]LocalKeyInfo, error)` — every key visible via the
  system agent (`$SSH_AUTH_SOCK`) plus `~/.ssh` identity files not already
  represented by an agent entry, deduplicated by fingerprint. A missing
  agent or `~/.ssh` is not an error.
- `ConfigHostEntry{Alias, Hostname, User, Port, IdentityFiles}`,
  `LocalKeyInfo{Source, Path, KeyType, Fingerprint, Comment}` (`Source` is
  `SourceAgent` or `SourceFile`).
- `ConfigLoadError{Err}`, `IdentityDiscoveryError{Err}`.

### Package `pkg/gui/services` (SSH surface)

- `SSHService` — key generation/list/get/export/delete and backend
  selection. `NewSSHService(embedded sshclient.Client) *SSHService`.
  Types: `SSHKeyInfo`, `SSHGenerateParams`, `SSHBackendInfo`. Errors (in
  `pkg/gui/services/errors.go`): `ErrSSHUnavailable`,
  `ErrSSHMissingName`, `SSHRemoteUnavailableError`,
  `SSHServerUnavailableError`, `SSHLocalBackendConnectedError`. See [api.md](api.md) for the full method table.
- `SSHProfileService` — folder-organized connection profiles.
  `NewSSHProfileService(store sshclient.ProfileStore) *SSHProfileService`.
  Types: `SSHProfileEntry`, `SSHProfileParams`. Error:
  `ErrSSHProfileStoreNotSet`.
- `SSHConnectService` — launches `ssh` in the system terminal.
  `NewSSHConnectService() *SSHConnectService`. Types: `SSHConnectParams`.
  Errors: `ErrSSHConnectNotConfigured`, `ErrSSHConnectNoTerminal`,
  `ErrSSHConnectUnsupportedPlatform`, `ErrSSHConnectProfileNotFound`,
  `ErrSSHConnectMissingTarget`.
- `SSHConsoleService` — loopback WebSocket bridge for the embedded
  console. `NewSSHConsoleService() *SSHConsoleService`. Types:
  `SSHConsoleEndpoint`, `LocalIdentityAttemptError` (alias of
  `sshclient.LocalIdentityAttemptError`), `NoUsableLocalIdentityError`
  (alias of `sshclient.NoUsableLocalIdentityError`). Errors:
  `ErrSSHConsoleNotConfigured`, `ErrSSHConsoleProfileNotFound`,
  `ErrSSHConsoleMissingAlias`, `ErrSSHConsoleInvalidToken`,
  `ErrSSHConsoleSessionStoreNotSet`.
- `SSHHostKeyService` — lists and removes the host keys the app has pinned
  in the local store (`ListHostKeys`, `RemoveHostKey`).
  `NewSSHHostKeyService(embedded sshclient.Client) *SSHHostKeyService`.
  Types: `SSHHostKeyInfo`. Errors: `SSHHostKeyMissingHostError`,
  `ErrSSHUnavailable`. It is not bound to the window, so the app does
  not show it.
- `SSHLocalService` — thin Wails wrapper over `pkg/sshlocal`.
  `NewSSHLocalService() *SSHLocalService`. Types: `SSHConfigHostEntry`,
  `SSHLocalKeyInfo`.

### Package `cmd/xkey/cmd` (SSH surface)

`SSHCmd` (`Use: "ssh"`) and its subtree (`ssh.go`, `ssh_connect.go`,
`ssh_console_cmd.go`, `ssh_local.go`, `ssh_sessions.go`) — see
[cli.md](cli.md) for every verb and flag. Typed errors:
`ErrSSHMissingKeyName`, `ErrSSHMissingImportFile`,
`ErrSSHInvalidKeyType`, `ErrSSHMissingHost`, `ErrSSHMissingHostKey`,
`ErrSSHReadHostKeyFile`, `ErrSSHParseHostKey`, `ErrSSHClientConstruct`,
`ErrSSHKeyBackendRequiresBarrier`, `ErrSSHKeyStoreOpenFailed`,
`ErrSSHConnectTarget`, `ErrSSHKnownHostsPolicy`,
`ErrSSHProfileAddRequired`, `ErrSSHProfileMoveFolder`,
`SSHKeyBackendError{Backend, Err}`, `SSHStdinConflictError{Reader}`, and
`SSHConfigError{Op, Err}`. A barrier that does not open is
`ErrBarrierStoreOpenFailed` (shared with the other barrier-backed commands).

## Invariants

- `sshstore.ResolveBackend` never migrates data between the
  barrier-routed and plain-engine forms — see
  [architecture.md](architecture.md#shape-chosen-one-shared-storage-resolver-routed-by-barrier-state).
- Once a barrier root key exists, the CLI opens the SSH store only inside
  the barrier; a needed password that is missing or a
  barrier that does not open is `ErrBarrierStoreOpenFailed`, never a plain
  store (`xkeySSHBackend`,
  `ssh.go`). The password is read once per command (`sshBarrierPassword`),
  and for a `tpm2` barrier only when it was made with one and no TPM
  auto-unseal policy opens it (`openBarrier`, `barrier_store.go`).
- `connect`, `console` and `keys import` of an encrypted key off a terminal
  refuse `--barrier-password-stdin` for every kind of barrier, without one,
  and with a server (`refuseSSHStdinConflict`, `ssh.go`).
- `connect` and `console` take a target for a plain hostname only when no
  profile has that name; a store that cannot be opened or read is an error
  (`lookupSSHProfile`, `ssh_connect.go`).
- The local key backends keep their keys in the same barrier, under `keys/`,
  and start at the first key that names one (`sshKeyBackends`, `ssh.go`).
- `sshHostPublicKeyFromFlags` (`ssh.go`) requires the **full** host public
  key (`--key` or `--file`) — `ErrSSHMissingHostKey` when neither is set.
  A pin cannot be created from a fingerprint alone.
- `buildLocalSSHArgs` / `SSHConnectService.launchPassthrough` never add
  `-o`/known-hosts/agent-socket options — the defining property of "local
  passthrough" is that xkey adds nothing to the `ssh` invocation beyond
  `-p`/`-i`/the target.
- `resolveSSHConnect` sets `Local = true` whenever `--identity` or
  `--ssh-config-alias` is non-empty or the profile's key source is
  `local`, and `runSSHConnect` takes the local path whenever no key name
  is resolved (from flags or profile). `resolveSSHConsole` does the same
  for `ssh console` (which has `--identity` but no `--ssh-config-alias`).
  A key-less invocation always falls through to local/passthrough rather
  than erroring.
- `SSHConsoleService`'s issued tickets are **single-use**: `resolve`
  deletes the ticket from its map on first lookup. It refuses a ticket
  older than `consoleTicketTTL` (2 minutes), and `issueTicket` removes such
  tickets when it issues the next one.
- `SSHConsoleService.hostKeyPolicy` and `SSHConnectService.strictPolicy`
  both default to `"ask"`; `knownHostsPolicy` on both defaults to
  `"barrier"` — chosen so a fresh install's first connection raises a
  fingerprint prompt instead of hard-failing against an empty pin store.
  See [`go-xkms/docs/ssh-sessions/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-sessions/engineering.md#host-key-policy-on-the-websocket-bridge)
  for the full TOFU policy semantics.

## Configuration

| Source | Key / variable | Read by |
|---|---|---|
| Environment | `XKMSD_URL`, `XKEY_XKMSD_URL` | `sshClient` (CLI) via `resolveXKMSdEndpoint` — selects the server (any scheme) when `--server` is unset and `--local` is not given |
| Environment | `XKMSD_TOKEN` | `sshClient` (CLI) via `resolveXKMSdToken` — bearer token on every transport; when unset, the login `xkey auth login` stored for the server, matched by the TLS identity the server presents, or on a transport without TLS by the configured server name (`xkmsdServerRef`) |
| Environment | `XKMSD_TLS_CA`, `XKMSD_TLS_CERT`, `XKMSD_TLS_KEY` | `sshClient` (CLI) — server trust and mTLS client credential on TLS transports |
| Environment / config file | `XKMSD_SERVER_NAME`, then `xkmsd.server_name` | `resolveXKMSdServerName` (CLI) — names a server reached without TLS, so the login `xkey auth login` stored for it is found |
| Config file | `xkmsd.tls_ca_file` | `resolveXKMSdTLSCAFile` (CLI) — CA bundle used when neither `--tls-ca` nor `XKMSD_TLS_CA` is set |
| Config file | `xkmsd.address` | `sshClient` (CLI) — same effect as `XKMSD_URL`, lower precedence. A config file has no `xkmsd_url` key: the global viper's `xkmsd_url` is bound only to `--xkmsd-url` (`cmd/xkey/cmd/root.go:251`) |
| Config file | `State.StorageEngine` (`pkg/config`) | `xkeySSHStorageEngineKind` — selects `file`/`pebble`/`memory` for the plain-engine store; defaults to `file` |
| Environment | `SSH_AUTH_SOCK` | `sshlocal.ListLocalKeys`, `ResolveLocalSigners` (via the SDK) — system agent socket |
| Environment | `TERM` | `runSSHConsole` (CLI) — terminal type sent to the remote PTY; falls back to `xterm-256color` |
| Environment | `USER`, `LOGNAME` | `defaultOwner` (CLI) — default `--owner` when unset |
| Environment | `XKEY_BARRIER_PASSWORD` | `sshBarrierPassword` (CLI) — barrier password when neither `--barrier-password-stdin` nor `--barrier-password-file` is given |
| Config file / environment | `piv.pkcs11_token`, `piv.pkcs11_library`, `XKEY_PIV_PKCS11_PIN` | `sshKeyBackends` (CLI) via `vaultPKCS11Token` — token label, module and user PIN of the local `pkcs11` key backend |

There is no `ssh:` section in the xkey config file — every other setting
(`--known-hosts-policy`, `--key-source`, host-key/known-hosts store
policy) is a CLI flag, or, on the GUI, an in-memory `SSHConnectService`/
`SSHConsoleService` setter (`SetKnownHostsPolicy`, `SetHostKeyPolicy`,
`SetStrictHostKeyChecking`, `SetTerminalCommand`) with no
`pkg/config`-backed persistence: `pkg/gui/app.go` never calls
any of them at startup, so whatever the Settings → SSH page does to
restore a choice across restarts happens entirely on the frontend side,
outside this module's Go surface.

## Known gaps
- **Encrypted PEM import does not work over every transport.** The xkey
  CLI's `ssh keys import` reads the passphrase via `sshPassphraseProvider`
  (terminal, no echo, or stdin). The local store, `http(s)://` and
  `quic://` servers take it. The `grpc(s)://`, `unix://` and `mcp(s)://`
  clients have no passphrase field and do not send it, so an encrypted PEM
  is refused there.

## Tests

- `pkg/sshstore/store_test.go` — `ResolveBackend` (barrier-routed,
  plain-engine, missing-data-dir error).
- `pkg/sshlocal/hosts_test.go`, `keys_test.go` — config-host
  resolution and local-key discovery/dedup, including the
  missing-config/missing-agent non-error paths.
- `pkg/gui/services/ssh_service_test.go`,
  `ssh_profile_service_test.go`, `ssh_local_service_test.go` — key
  CRUD/backend selection, profile CRUD/folder operations, and local
  discovery pass-through.
- `pkg/gui/services/ssh_connect_service_test.go` — profile/one-time/
  config-host connect launch paths, terminal resolution, and session
  bookkeeping (register/watch/`StopAll`).
- `pkg/gui/services/ssh_console_service_test.go` — ticket issuance,
  policy defaults, session save/list/delete, and token resolution.
- `pkg/gui/services/ssh_hostkey_service_test.go` — host-key list and
  remove, an empty list, missing client, empty host, a host without a pin,
  store errors, and a removed pin that is asked for again.
- `pkg/gui/services/ssh_console_e2e_test.go` — a fresh
  `SSHConsoleService` (default policies, empty pin store) driven through a
  real WebSocket client and an in-process SSH server, so it covers first
  contact on a fresh install, which a test that pre-pins the host does not.
- `cmd/xkey/cmd/ssh_cmds_test.go` — every `keys`/`host-keys`/
  `authorized-keys` verb, success and error cases. A successful
  `keys import` is in `ssh_import_test.go`.
- `cmd/xkey/cmd/ssh_connect_test.go` — `resolveSSHConnect` /
  `buildLocalSSHArgs` resolution logic (profile merge, `--local`
  inference, target parsing).
- `cmd/xkey/cmd/ssh_local_test.go` — `ssh local hosts`/`keys` output.
- `cmd/xkey/cmd/ssh_store_test.go` — `xkeySSHBackend` /
  `resolveXKeySSHDataDir` resolution, including the refusal of a
  barrier-encrypted store without a password.
- `cmd/xkey/cmd/ssh_barrier_test.go` — the store opened with the barrier
  password and its inputs, standard-input conflicts, a store that cannot be
  opened, alias-only `console`, `--known-hosts-policy` values, and local
  `keys generate --backend`.

## See also

- [Architecture](architecture.md) — why the storage/transport/local-key
  layers are shared this way
- [CLI](cli.md) — every `xkey ssh` verb and flag
- [API](api.md) — GUI bindings and the two shared packages
