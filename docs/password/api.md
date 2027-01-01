# Static Passwords — API

> **Status: NORMATIVE** · Feature: `password` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Two separate transports, matching the "store location vs. session state"
split in [architecture.md](architecture.md):

## Local: CLI, GUI bindings, and the daemon IPC socket

Store CRUD (`add`/`get`/`list`/`remove`) and the GUI's
`pkg/gui/services.StaticPasswordService` (Wails bindings, see
[engineering.md](engineering.md)) reach the store directly — no network
transport, no `xkmsd` server required.

`StaticPasswordService`: entries `ListPasswords`, `GetPassword`,
`AddPassword(AddPasswordParams)`,
`UpdatePassword(UpdatePasswordParams, loadedAt)`,
`DeletePassword(idOrName, loadedAt)`, `DeletePasswordForce(idOrName, loadedAt)`,
`SearchPasswords`; generation
`GeneratePassword(length, charset)`, `Generate(length, upper, lower, digits,
symbols)`; folders `ListFolders`, `CreateFolder`, `ListPasswordsByFolder`,
`MovePassword(id, folderPath, loadedAt)`, `RenameFolder`, `DeleteFolder`; backup and import
`BackupPasswords`, `SaveBackupFileAs`, `OpenBackupFileDialog`,
`RestorePasswords`, `OpenImportFileDialog`, `PreviewImport`, `ImportPasswords`,
`GetSupportedImportFormats`; store `Lock`, `Unlock`, `GetStoreStatus`,
`SetAccessMode`; vault `VaultStatus`, `EnrollPassphrase`, `RotatePassphrase`,
`RemoveVaultFactor`, `RecoverWithPassphrase`, `EnrollPasskey`,
`UnlockWithPasskey`, `RecoverWithPasskey`, `EnrollKeyFactor`,
`RecoverWithKeyFactor`, `UnlockWithKeyFactor`, `BrowserUnlockWithKeyFactor`,
`ApproveBrowserVaultRequest`, `DenyBrowserVaultRequest`. No view of the app
calls `GetPassword`, `DeletePasswordForce`, `SearchPasswords`,
`ListPasswordsByFolder`, `MovePassword`, `GetSupportedImportFormats`,
`GetStoreStatus`, `SetAccessMode` or `BrowserUnlockWithKeyFactor`; the app's
IPC handler calls the last one.

`xkey touch` and `xkey password type` talk to the running `xkey fido2`
daemon over a local Unix domain socket (mode `0600`), the same IPC server
documented in [autofill/api.md](../autofill/api.md) (`touch`,
`type_password` message types). With the app running instead, `touch`
approves a request waiting in the app, and `type_password` is refused.
`xkey password list --source
daemon|auto` and `xkey password status --source daemon|auto` use the same
socket to ask the daemon for its live view of its store
(`ipc.Client.StatePasswordList`/`StatePasswordStore`) — read-only, no
values. Only the app answers these queries, from its own store (the barrier
store once a barrier exists). `xkey fido2` and `xkey extension serve` reply
that they do not serve live state, and `--source auto` then reads the CLI's
on-disk store.

The browser extension's native host asks xKey to unlock the server vault with
the IPC message `vault` (`pkg/ipc/vault_types.go`; flow in
[architecture.md](architecture.md)). `vault` carries `VaultPayload{action, origin, fingerprints}`; the one
action is `unlock_key_factor`. The answer is `VaultResult{unlocked}`.

## Remote: `xkmsd` session server

`xkey password unlock`/`lock`/`access-mode`, the `xkey password vault`
verbs, and `xkey password status --source xkmsd` are the one part of this
feature that crosses the network. They call go-xkms
`go-xkms/sdk/go/transport.PasswordService` (`PasswordStoreUnlock`,
`PasswordStoreLock`, `PasswordStoreStatus`, `PasswordStoreSetAccessMode`,
`PasswordVaultStatus`, `PasswordVaultEnroll`, `PasswordVaultRotate`,
`PasswordVaultRemoveFactor`, `PasswordVaultRecover`) through the CLI's
`PasswordStoreClientService`, which adds `Connect` and `Close`, against an
`xkmsd` server selected by `--xkmsd-url`, `XKMSD_URL`/`XKEY_XKMSD_URL` or
config, through the shared `newXKMSdClient` helper every xkey command group
uses for xkmsd connectivity. The interface also has entry CRUD
(`PasswordAdd`, `PasswordGet`, `PasswordList`, `PasswordUpdate`,
`PasswordDelete`) and `PasswordGenerate`, which the CLI does not call (the GUI's server-side
generator uses `PasswordGenerate`). The
GUI's `StaticPasswordService` reaches the same session and vault verbs
through `SetClient(transport.Client)`.

No REST or gRPC surface is defined by this feature folder itself; `xkmsd`'s
own transport implementation (TLS, auth, wire framing) is documented where
`xkmsd` is documented, not here.
