# xkeysigner — User Guide

> **Status: NORMATIVE** · Feature: `xkeysigner` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

xkeysigner isn't something you run directly — it's the piece that lets a
go-xkms client (the `xkmsd` server itself, another service, a CLI tool
built on the SDK) authenticate to another go-xkms endpoint using a
certificate in the xKey app's **software** PIV store, instead of a certificate
and private key file sitting on disk.

## What you need running

**The xKey desktop application must be open.** This is the one thing to
check first if authentication that's supposed to use your PIV key isn't
working: xkeysigner only talks to the GUI app's background IPC connection,
not to the headless `xkey fido2` or `xkey extension serve` commands. If
you normally only run one of those (for example, on a server), this path
isn't available there —
xkeysigner is a desktop-with-a-PIV-key feature.

Local app access is off by default. Turn it on with `xkey app-access enable`
(or **Settings → Browser → Let other apps use my keys while xKey is open**),
then open and unlock xKey.

You'll also want a certificate loaded into PIV slot `9a` (authentication)
— that's the slot everything built on this always requests, and always on the
app's `software` backend: a certificate held only on a hardware token or a TPM
backend is not found. If the software backend has no certificate in that slot,
authentication fails; see the [PIV user guide](../piv/user.md) for getting a
certificate onto the slot.

## What using it looks like

Day to day, you don't interact with xkeysigner directly — a developer or
operator configures whatever tool is connecting to a go-xkms server to use
it (for example, passing `xkms.WithXKeyAuth("")` when building an SDK
client, or an equivalent configuration flag in a tool built on the SDK).
From that point on:

1. The tool connects to your local xKey app over a local socket — nothing
   leaves your machine for this step.
2. It asks the app for the certificate in your PIV slot, and uses it to
   present a client certificate during the TLS handshake to the remote
   go-xkms server.
3. When the remote server needs your signature to complete the handshake,
   the tool sends the data to the app; the app performs the actual signing
   operation with the key in its software PIV store and sends back only the
   signature.

If your xKey barrier is sealed, this fails the same way any other
PIV/PKCS#11 operation through the app would — unseal it first.

## If it isn't working

- **"socket not found"** — the xKey app isn't running, local app access
  is off, or the build does not start its IPC listener. Run
  `xkey app-access enable`, then open and unlock xKey. If the app is
  running and you still see this, the tool may be looking for the socket
  in a different place than the app opened it (this happens when
  `XKEY_HOME` is set, or `XDG_RUNTIME_DIR` is not): point the tool at the
  app's socket with `XKEY_IPC_SOCKET`.
- **"no certificate available"** — nothing is provisioned in PIV slot `9a` of
  the app's `software` backend; load one there. A certificate on another
  backend is not used.
- **Signing hangs, then times out (the IPC call itself allows up to 5
  seconds)** — check the app for anything it might be waiting on you for
  (a PIN prompt, for example), depending on how the slot's key is backed.
