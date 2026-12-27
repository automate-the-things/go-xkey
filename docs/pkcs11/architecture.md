# PKCS#11 — Architecture

> **Status: NORMATIVE** · Feature: `pkcs11` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

This folder covers xkey's own PKCS#11 surface: the GUI's module/slot/token
lifecycle management (`PKCS11Service`), the two `PKCS11Transport`
implementations xkey contributes (in-process and IPC-socket), and the
IPC server side that answers them. It does not cover the PKCS#11 module
itself (`go-xkms/cmd/pkcs11-module`, a cgo shared library other applications
`dlopen`) or the PKCS#11 crypto **backend** (a way to store xkms keys on an
HSM) — both are root-owned and documented at
[`go-xkms/docs/pkcs11-provider-module/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/pkcs11-provider-module/)
and [`go-xkms/docs/pkcs11-backend/`](https://github.com/automate-the-things/go-xkms/blob/main/docs/pkcs11-backend/architecture.md)
respectively. There is no `xkey pkcs11` CLI verb group; PKCS#11 is a
`--backend pkcs11` (or `--device-backend pkcs11`) option accepted by
several unrelated commands — see [cli.md](cli.md).

## The problem

A PKCS#11 module (`go-xkms/cmd/pkcs11-module`) is loaded by a *third-party*
process — Firefox, OpenSSL, `ssh` via an engine, an unrelated crypto.Signer
helper — that has no relationship to xkey beyond dlopen'ing the `.so`. That
process needs to reach whichever xkms instance actually holds the keys and
PKCS#11/HSM sessions. Two shapes of caller exist:

- **In-process**: code running inside the xkey binary itself, where an
  `xkms` service singleton is already initialized in the same address
  space (e.g. `PKCS11IPCHandler` in the desktop app, which answers the
  socket).
- **Out-of-process**: a module instance loaded into a *different* process
  that needs to reach the one xkey desktop instance holding the unsealed
  barrier and the already-authenticated hardware token session, rather
  than opening (and authenticating) its own competing session against the
  same physical token.

Both shapes need to satisfy the same contract the root module already
defines: `pkcs11module.PKCS11Transport` (`go-xkms/pkg/pkcs11/module/transport.go`),
re-exported as `xkms.PKCS11Transport` (`go-xkms/sdk/go/pkcs11_manager.go`). xkey
owns two implementations of it.

## Shape chosen: two `PKCS11Transport` implementations, one per call site

`pkg/pkcs11.EmbeddedTransport` (`service.go`) delegates every
operation directly to the matching method of the local `xkms` singleton
(`xkms.Get()`) — no IPC, no socket, and no key logic of its own. Only
`GeneratePIVCSR` goes through `pkg/pivslot`, which the CLI and the desktop
app also use. It implements all 21 operations
of `xkms.PKCS11Transport`: key generation, sign/verify, symmetric and
asymmetric encrypt/decrypt, key derivation (HKDF / ECDH), key wrap/unwrap
and import/export, and the eight PIV slot operations. It is what
`PKCS11IPCHandler` (below) delegates to on the server side.
`NewEmbeddedTransport` returns `ErrServiceNotInitialized` when the xkms
singleton is not initialized. `xkey usb device start`
(`usbDevicePKCS11Transport`, `cmd/xkey/cmd/usb_device.go`) asks for it
while local app access is off, but that command never initializes xkms,
so with the setting off the start fails with `xkey/pkcs11: xkms service
not initialized`.

While local app access is on, `xkey usb device start` uses `IPCTransport`,
to reach the keys the unlocked GUI holds, and hands it to
`ccid.NewPKCS11Bridge`, which translates the virtual smartcard's APDUs
into PKCS#11 calls. This is the only working mode. If no GUI answers, it
fails with `ErrUSBDeviceGUINotListening` rather than falling back to
in-process keys: the setting says which process holds the keys, and a silent
switch would open a second copy of the store behind the user's back.

`pkg/pkcs11.IPCTransport` (`ipc_transport.go`) is a JSON-over-Unix-socket
client for the out-of-process case: a caller that is not the xkey process
dials the socket a *running* xkey instance already listens on and asks it
to perform the operation using the session that instance holds. Socket
resolution, in order: the constructor argument, then
`ipc.DefaultSocketPath()` — the same resolver the xkey CLI uses for its
`--socket` fallback (`XKEY_IPC_SOCKET`, then the `XKEY_HOME`-derived
instance socket, then the XDG runtime default). Each request opens a fresh
connection (`sendMessage`) and closes it; `Close` is a no-op because there
is no persistent connection to release.

## Shape chosen: one wire action per transport operation

`IPCTransport` carries every `PKCS11Transport` operation: `Connect`
round-trips a `barrier_status` request to prove the socket is live, and
each other method is one action whose request and result are the SDK
transport types themselves (`pkg/ipc` `PKCS11Payload` /
`PKCS11Result`). Reusing those types keeps one definition of each
operation's fields, so the wire cannot drift from the contract it carries.
Dispatch and validation are map-based (`pkcs11Handlers`,
`pkcs11Validators` in `pkg/ipc`): a request missing its body or a
required field is rejected before any handler runs.

Rejected: a subset carrying only signing and PIV certificate reads. A
caller that picks the IPC transport (local app access on) would get a
`PKCS11Transport` that fails most of its contract, and the in-process and
socket paths would behave differently for the same token.

## Shape chosen: barrier-gated on the server side, not the client side

`PKCS11IPCHandler` (`pkg/gui/services/pkcs11_ipc_handler.go`) is the
IPC-server-side counterpart: it implements `ipc.PKCS11Handler` by
delegating each method to the matching method of an `EmbeddedTransport` it
holds, so the socket can release nothing the in-process call would not.
Two requests that name no backend are the exception: `get_piv_certificate`,
and `sign` with a `piv-<slot>` key ID, are answered for the backend chosen on
the PIV page (see [api.md](api.md#ipc-wire-protocol-unix-domain-socket)).
Every handler method except
`HandlePKCS11BarrierStatus` calls `checkBarrier()` first and fails closed
with `ipc.ErrBarrierSealed` when the caller-supplied `isSealed` callback
reports the barrier sealed — `barrier_status` itself must never require an
unsealed barrier, or a caller could never distinguish "sealed" from
"unreachable." The check lives in the handler (the trust boundary
between an untrusted socket peer and the running xkey process), not in
`IPCTransport` on the client side, which has no way to know the remote
barrier's state ahead of a round trip.

## Shape chosen: GUI-only, interactive token/slot lifecycle management

`PKCS11Service` (`pkg/gui/services/pkcs11_service.go`) is a Wails
binding, not part of the `PKCS11Transport` contract at all. It operates
the root-owned `go-xkms/pkg/pkcs11/manager.Manager` directly (aliased
`xkms.PKCS11Manager` in `go-xkms/sdk/go/pkcs11_manager.go`) to register PKCS#11
shared libraries, enumerate slots and tokens, initialize a fresh token (SO
PIN + user PIN), and open/track authenticated sessions per (module, slot).
This stays GUI-only by design: it is an inherently interactive,
credential-entry workflow — PIN and SO PIN prompts, YubiKey
management-key handling, SoftHSM2 auto-configuration — that the CLI's
headless PIV verbs do not need. The CLI instead takes a token's library
path and label as flags or config keys and its PIN from standard input or
an environment variable (`xkey piv --backend pkcs11 --pkcs11-library ...
--pkcs11-token ... --pkcs11-pin-stdin`, or `XKEY_PIV_PKCS11_PIN`).
`xkms.AutoInitialize` creates the backend, and the CLI then logs in to the
token without a prompt (`ensurePKCS11Backend`, `cmd/xkey/cmd/piv_pkcs11.go`); see
[cli.md](cli.md).

`PKCS11Service` does not duplicate the manager's slot-enumeration or
session logic — it is a thin adapter that converts `xkms.PKCS11ModuleInfo`
/ `xkms.PKCS11SlotInfo` into frontend-facing JSON-tagged structs, adds
SoftHSM2 auto-configuration, YubiKey management-key validation, and a
`testedModules` cache so a `TestConnection` probe (reached from the Admin
view's **Add Backend** dialog through `AdminService.TestBackendConnection`,
to validate a library before committing to it) does not pay a
second `C_Initialize` cost — YubiKey's `libykcs11` enumerates USB/CCID on
every load, which is measurably slow.

## Persistence: config-file backed, not barrier-routed

A registered PKCS#11 module is persisted to the unified xkey config file
as a `config.LocalBackendConfig{Category: "pkcs11", PKCS11: &PKCS11BackendConfig{LibraryPath}}`
entry (`pkg/config/config.go`) via `config.Load()` /
`config.Save()`. At GUI startup, `App.restorePKCS11Modules`
(`pkg/gui/app.go`) re-registers every persisted `pkcs11`-category
entry through `PKCS11Service.RegisterModuleFromConfig`, which — unlike
`RegisterModule` — does not re-persist, avoiding a write-on-every-restore
loop. This is plaintext config, not barrier-encrypted state: it holds a
library path and display name, never a PIN or SO PIN, so it carries no
secret to protect.

## Rejected alternative: a parallel GUI-side slot registry

`PKCS11Service` could have kept its own module/slot bookkeeping instead of
calling into `go-xkms/pkg/pkcs11/manager.Manager`. That would duplicate slot
enumeration, hot-plug refresh, and session tracking the root package
already owns for every `xkms` PKCS#11 consumer — exactly the kind of
second implementation this repository's ownership rules forbid. Every
xkey PKCS#11 capability, GUI or CLI, reaches the same root manager or the
same root `PKCS11Transport` contract.

## See also

- [Engineering](engineering.md) — exported surface, invariants, errors, tests
- [CLI](cli.md) — every `--backend pkcs11` / `--pkcs11-*` flag, by command
- [API](api.md) — GUI Wails bindings and the IPC wire protocol
- [User Guide](user.md) — task-oriented usage
- Root PKCS#11 module: [`go-xkms/docs/pkcs11-provider-module/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/pkcs11-provider-module/)
- Root PKCS#11 manager and backend: [`go-xkms/docs/pkcs11-provider-module/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/pkcs11-provider-module/engineering.md#pkgpkcs11manager), [`go-xkms/docs/pkcs11-backend/`](https://github.com/automate-the-things/go-xkms/blob/main/docs/pkcs11-backend/architecture.md)
