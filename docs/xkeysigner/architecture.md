# xkeysigner — Architecture

> **Status: NORMATIVE** · Feature: `xkeysigner` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

`go-xkms/pkg/xkeysigner` implements Go's `crypto.Signer` by delegating to the
**xKey GUI application** over a Unix domain socket, so a go-xkms process
can authenticate with an mTLS client certificate backed by a PIV key the
GUI holds — without importing any `pkg/*` package (no import cycle:
`go-xkms/pkg/xkeysigner` lives in the **root `go-xkms` module**, not in
`go-xkey`, and only talks to xkey over IPC bytes).

```
Application (go-xkms SDK client, xkmsd, CLI, ...)
      |
crypto.Signer (xkeysigner.Signer)
      |
Unix domain socket, JSON messages ($XKEY_IPC_SOCKET or platform default)
      |
xKey GUI app's IPC server (pkg/gui/services.PKCS11IPCHandler)
      |
PIV slot (9a / 9c / 9d / 9e) via the embedded PKCS#11 transport
      |
Backend of this computer that is chosen for PIV (the request names no backend)
```

## Which backend and key answer

xkeysigner sends the slot and no backend. `PKCS11IPCHandler` then resolves the
request with the app's `PIVService`:

- **Backend.** The one chosen on the app's PIV page, or `software` until a
  choice is made. No other backend is tried. The request is refused if no
  backend is chosen, if the app is connected to a server, or if the chosen
  backend is on a server. `PIVService` records with the choice that it was made
  on a server, and refuses it after the disconnect until the user chooses again.
  The page calls `SetBackend` only when the user chooses. When it opens, it reads
  the choice with `GetBackend`.
- **Token.** `PIVService` keeps the module, slot, label and serial number of the
  token when it is chosen. At each request, the app must be connected to that
  slot, and the token in it must have the same label and serial number. The
  request is refused if one of them differs or cannot be read, until the user
  chooses again. `PIVService` also keeps the kind of the backend with the choice,
  because the registry entry of a token goes away with the token. A token is known
  by the type of its backend, not by its name.
  The backend that is checked is the one that signs, and a connect, disconnect
  or close of a token waits until the request is done. The certificate store is
  bound to the connection (`tokenCertificates`, `pkg/gui/app.go`); without a
  store for the checked connection the certificate is not read.
- **TPM.** The library has one name for every TPM. `PIVService` keeps the device
  of the chosen entry, and the open TPM must use the same device path. The TPM
  that the app finds itself has no entry and is always the open one. In
  both cases the address of the open TPM must be local: a device file, a local
  socket or a loopback IP address. A host name is not resolved and is refused.
- **Key.** `pkg/pivslot` finds the key of the slot, and the handler signs with
  that key itself, so a key that replaces it during the request does not sign.
  A key that no listed key states for the slot is used only when the token
  confirms it, and no key is used when the token states another algorithm for
  the slot.
  The handler applies the rules of the xkms service for hash and padding
  (`slotSignInput`). It then applies the key versions and the key policy of that
  service to the key (`admitSlotKey`) and counts the use, so a request with a
  wrong hash, padding or length is not a use. If only FIPS 140 is allowed
  (`GODEBUG=fips140=only`), the handler also refuses a PSS salt longer than the
  hash, a BLAKE2 hash with RSA, an RSA signature without a hash by a key in
  memory, and Ed25519 with a context but no prehash, before the use is counted. A key without a record is treated
  as the service treats it. A key that is not the current version is refused. The
  key must also be in the backend's list. A key with a name of its own is used
  only if the list leaves no doubt: it is the only key with that public key, it
  belongs to the system tenant, it states no slot, and no other key has its name.
- **Certificate format.** A certificate request without a format gets PEM, and the
  answer names the format.
- **Same key as the certificate.** The handler keeps the public key of the last
  certificate that each slot gave out, for either spelling of the slot (`9a` or
  `9A`). It refuses to sign with another key until
  the certificate is requested again. A sign request without an earlier
  certificate request is allowed. All clients share this record, because the
  IPC server does not tell the handler which client sent a request. The record
  is empty again when the IPC server restarts, for example after a lock.

A request that names a backend goes to that backend unchanged. The refusals
reach the client as fixed messages (`publicErrors`, `pkg/ipc/server.go`),
without detail of the backend. The [user guide](user.md) lists them.

## The daemon on the other end is the GUI app, not `xkey fido2`

This is the one fact easy to leave
implicit and worth stating precisely, because it is easy to assume any
running xkey process answers this socket:

- `pkg/ipc.Handler` (the base interface every IPC server handler must
  satisfy) does **not** include the PKCS#11 methods. A separate,
  optional interface, `ipc.PKCS11Handler`, carries them: key operations
  (`HandlePKCS11GenerateKey`, `HandlePKCS11Sign`, `HandlePKCS11Verify`,
  encrypt/decrypt, derive, wrap/unwrap, import/export), PIV slot and
  certificate operations (`HandlePKCS11ListPIVSlots`,
  `HandlePKCS11GetPIVCertificate`, `HandlePKCS11GeneratePIVKey`,
  `HandlePKCS11GeneratePIVCSR` and the store/delete/import/export
  certificate methods) and `HandlePKCS11BarrierStatus`. xkeysigner uses
  only the sign and get-certificate actions. The server type-asserts for
  the interface per message (the `MessageTypePKCS11` entry of the dispatch
  table in `pkg/ipc/server.go`): a `pkcs11` message fails with
  `ErrHandlerFailed` ("handler does not implement PKCS11Handler") if the
  registered handler doesn't provide it.
- **Only the GUI app registers a handler that implements it.**
  `pkg/gui/app.go`'s `startIPCServer` constructs a `guiIPCHandler`
  wrapping `services.PKCS11IPCHandler`
  (`pkg/gui/services/pkcs11_ipc_handler.go`), which delegates to the GUI's
  embedded PKCS#11 transport. The headless `xkey fido2` daemon
  (`cmd/xkey/cmd/fido2.go`) starts its **own** IPC server on the same
  default socket path with a `fido2Device` handler that implements only
  the base `ipc.Handler` (touch/type-password/status) — sending it a
  `pkcs11` message fails. The same holds for `xkey extension serve`
  (`cmd/xkey/cmd/extension_serve.go`), whose `headlessHandler` implements
  the base, autofill, pairing and unlock interfaces but not
  `ipc.PKCS11Handler`.

Practically: `xkeysigner.NewSigner` only succeeds while the **xKey GUI
application is running** (desktop session, or a headless Wails/GUI process
if one is started that way). A host running only `xkey fido2` cannot serve
xkeysigner requests.

## Why IPC instead of a Go import

The alternative — importing an `pkg/*` PKCS#11 client type directly —
would create a dependency from the root `go-xkms` module onto `xkey`,
inverting the SDK ownership boundary (`xkey` consumes `go-xkms` via `go-xkms/sdk/go`; nothing in `go-xkms`
should need to import `xkey`). A small JSON-over-Unix-socket protocol
avoids that entirely: `go-xkms/pkg/xkeysigner` depends on nothing from `xkey`, and
the wire contract (`pkg/ipc`) is the only coupling.

## Where it's consumed

`go-xkms/sdk/go/xkey_auth.go`'s `xkeyAuthResolver` wraps `xkeysigner.TLSClientConfig`
and `xkeysigner.NewSigner`, and is reached through the public SDK option
`xkms.WithXKeyAuth(socketPath)` (`go-xkms/sdk/go/options.go`): a go-xkms
SDK client can authenticate to `xkmsd` via mTLS using whatever PIV 9a
certificate the local xKey GUI is presenting, with no certificate or key
material handled by the calling process directly — every signing operation
crosses the socket to the GUI, which is the only thing that ever touches
the private key.

## PIV slots

| Slot | Name | Typical use |
|---|---|---|
| `9a` | Authentication | TLS client auth (the default, and what `WithXKeyAuth` always requests) |
| `9c` | Digital Signature | Document/code signing |
| `9d` | Key Management | Key agreement/wrapping |
| `9e` | Card Authentication | Physical access, contactless |

`SignerConfig.Slot` accepts any of the four; `NewSigner` validates against
`validPIVSlots` and returns `ErrInvalidSlot` for anything else
(`go-xkms/pkg/xkeysigner/signer.go`).

## Trust and failure model

- Each `Sign` call opens a **fresh** socket connection, sends one JSON
  request, reads one response, and closes — there is no persistent session
  or connection pooling (`Signer.sendIPC` in `signer.go`).
- A 5-second limit (`ipcTimeout`) applies to the connect, and then a new
  5-second deadline to the send and receive together, so a hung or absent GUI
  process fails fast rather than blocking a caller indefinitely.
- The GUI app runs its IPC server only while local app access is on, the app is
  unlocked and the barrier is unsealed (`ipcServerWanted`, `pkg/gui/app.go`). A
  lock or a seal removes the socket, and `xkeysigner` then fails with
  `ErrSocketNotFound`.
- The barrier also gates every key and certificate operation on the GUI side:
  `PKCS11IPCHandler` runs each one through `invokePKCS11`, which calls
  `checkBarrier()` before delegating to the embedded transport
  (`pkg/gui/services/pkcs11_ipc_handler.go`), so a sealed
  barrier makes `xkeysigner` fail exactly as any other PKCS#11 consumer of
  a sealed key would — there is no separate bypass for this path.
- The private key itself never crosses the socket in either direction;
  only signatures (for `sign`) and the certificate (for
  `get_piv_certificate`) do.

## See also

- [PKCS#11 Module](https://github.com/automate-the-things/go-xkms/blob/main/docs/pkcs11-provider-module/user.md) -- PKCS#11 token integration
- [xkey configuration](../configuration/README.md) -- the connection to an xkmsd server and its CA bundle
- [piv](../piv/architecture.md) -- PIV itself
