# FIDO2 Daemon and GUI Device Host — API

> **Status: NORMATIVE** · Feature: `fido2` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST/gRPC/QUIC/MCP/embedded surface. `xkey` is a local agent, not a
server; the six-transport rule governs go-xkms's own control surfaces, and
this feature exposes none of them. The CTAP2-over-USB-HID surface the
authenticator itself presents is
[`virtual-authenticator/api.md`](../virtual-authenticator/api.md).

## Local IPC

The daemon's Unix socket (`--socket` or the environment variable
`XKEY_IPC_SOCKET`, no config file key; default derived from `XKEY_HOME`, else
`$XDG_RUNTIME_DIR/xkey/xkey.sock`, else a per-user fallback) is the local API this folder owns a slice
of. Its access control is filesystem permissions and a check of the peer's
user ID: the server drops a client that is not this user, root or the user
who ran `sudo`. There is no other authentication. Message types relevant here (`pkg/ipc/protocol.go`):

| Message | Client method | Used by |
|---|---|---|
| `touch` | `Client.Touch()` | `xkey touch` |
| `type_password` | `Client.TypePassword(name)` | `xkey touch --password`, `xkey password type` |
| `status` | `Client.Status()` | `xkey fido2 status`, `xkey unlock`'s post-unlock confirmation, and the running-daemon check of `xkey fido2 provision-attestation`, `init-token`, `change-so-pin` and `xkey provision` |
| `unlock` | `Client.Unlock(pin)` | `xkey unlock` |

`autofill`, `pkcs11`, `pairing`, `state` and `vault` share the same socket
and server but belong to other features: `autofill` and `vault` to the
password vault, `pkcs11` to
[`pkcs11/api.md`](../pkcs11/api.md), `pairing` to browser-extension pairing ([`autofill/api.md`](../autofill/api.md)), `state` to
whichever subsystem a query names.

`state` carries `StatePayload{action}`; actions `pin`, `barrier`,
`password_store`, `password_list`. The answer is
`StateResult{pin, barrier, password_store, password_list}`. `pin`:
`initialized`, `so_pin_set`, `user_pin_set`, `strategy`, `so_pin_supported`,
`failed_attempts`, `max_attempts`, `is_locked`, `recovery_seconds`.
`password_store`: `available`, `locked`, `backend`, `access_mode`, `count`.
`password_list`: `entries[]` of `name`, `title`, `username`, `url`,
`folder_path`, `created_at`, `updated_at`. No secret value is returned.

A `status` answer carries the credential store as
`StorageResult{type, path, prefix, encrypted_at_rest}`; `type` is `memory`,
`file` or `barrier`.

## Outbound: the attestation CA

`xkey fido2 provision-attestation` is a client of an existing go-xkms
capability, not a new one: it calls `SignCSR` on the xkms enterprise CA
through `go-xkms/sdk/go/transport` (the same transport the rest of `xkey`'s
`--xkmsd-url`-driven commands use). The CA's own transport surface is
documented under the CA and trust-bootstrap feature docs in the root
`docs/` tree, not here.

## Error mapping

There is no HTTP status mapping because there is no HTTP. IPC responses
carry a status of `ok` or `error` (`StatusOK`, `StatusError`) and, on error, a message the CLI wraps in
one of the typed errors listed in
[`engineering.md`](engineering.md#error-semantics).
