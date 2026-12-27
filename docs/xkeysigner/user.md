# xkeysigner — User Guide

> **Status: NORMATIVE** · Feature: `xkeysigner` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

xkeysigner isn't something you run directly — it's the piece that lets a
go-xkms client (the `xkmsd` server itself, another service, a CLI tool
built on the SDK) authenticate to another go-xkms endpoint using a
certificate in a PIV slot of the xKey app, instead of a certificate and
private key file sitting on disk.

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
then open and unlock xKey. If xKey is already open, use the setting, or restart
xKey after the command.

You also need a key and its certificate in PIV slot `9a` (authentication).
Everything built on xkeysigner asks for that slot. See the
[PIV user guide](../piv/user.md) for getting a certificate onto the slot.

The app looks in the backend that is chosen on its **PIV** page, and in no
other one:

- After the app starts, the backend is `software` until you choose another one on
  the PIV page. Opening the page does not change the choice.
- The backend can be the software store, the TPM or a hardware token of this
  computer. A backend on a server is not used. The PIV page lists one only while
  the app is connected to that server.
- While the app is connected to a server, it refuses these requests. If you chose
  a backend during the connection, choose one again after you disconnect.
- A hardware token must be connected, and it must be the one you chose. The app
  knows it by its label and serial number. After you disconnect a token or put
  another one in the reader, connect the token and choose it again. A connect or
  disconnect waits until a signature that is under way is done.
- If there is more than one TPM, the one you chose must be the one xKey has open.
- The TPM must be in this computer: a device file, a local socket, or a loopback
  IP address such as `127.0.0.1`. A host name is refused, also `localhost`.
- If the key has a usage policy, the policy applies and each signature counts.
  A request that the app refuses because its input is wrong does not count.

If you choose another backend while a tool is running, the tool must ask for
the certificate again. Restart the tool if it does not do this itself.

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
   operation with the key in that slot and sends back only the signature. The
   key must still be the one of the certificate from step 2.

If xKey is locked or its barrier is sealed, the app closes its socket and the
tool cannot connect. Unlock or unseal xKey first.

## If it isn't working

- **"socket not found"** — the xKey app isn't running, it is locked or
  sealed, or local app access is off. Run
  `xkey app-access enable`, then open and unlock xKey. If the app is
  running and you still see this, the tool may be looking for the socket
  in a different place than the app opened it (this happens when
  `XKEY_HOME` is set, or `XDG_RUNTIME_DIR` is not): point the tool at the
  app's socket with `XKEY_IPC_SOCKET`.
- **"no certificate available"** — the app did not give out a certificate
  for the slot. Either the chosen backend has none in PIV slot `9a`, or the app
  refused the request. The reason is in the app's log; see the table below.
- **"signing operation failed"** — the app did not sign. The reason is in the
  app's log; see the table below.
- **Signing hangs, then times out (the IPC call itself allows up to 5
  seconds)** — check the app for anything it might be waiting on you for
  (a PIN prompt, for example), depending on how the slot's key is backed.

The app answers a refused request with one of these messages. xkeysigner does
not pass the message on: a tool that uses it shows one of the two errors above.
A tool that uses `xkms.WithXKeyAuth` shows only "xkey IPC authentication failed"
for any failure before it connects to the server.
The app's log has the message. A program that talks to the socket itself reads
it in the response.

| Message | What it means | What to do |
|---|---|---|
| `ipc: barrier is sealed` | xKey is sealed. | Unseal xKey. |
| `ipc: no backend is chosen for PIV` | The app does not know which backend to use. | Choose a backend on the PIV page. |
| `ipc: the backend chosen for PIV is on a server` | The app is connected to a server, or the backend was chosen while it was. | Disconnect from the server, then choose a backend of this computer. |
| `ipc: the connected token is not the one chosen for PIV` | The chosen token is not connected, another token is in its place or was connected after it, or the app cannot tell which token it is, for example because it has no serial number. A certificate request also gets this message if the certificate in the slot is not of the key in the slot. | Connect the token you want to use, then choose that token on the PIV page. If the message comes back, store the certificate of the key in the slot. |
| `ipc: the TPM in use is not the one chosen for PIV` | xKey has another TPM open than the one you chose, no TPM is open, the app cannot tell which device your choice uses, or the TPM is not in this computer. | Choose the TPM that xKey uses, or set the device of the chosen backend to that TPM and choose it again. |
| `ipc: the backend chosen for PIV does not list the key of the slot` | The backend has a key in the slot, but the app cannot find it for certain in the list of keys. | Choose a backend where xKey created the key of the slot. |
| `ipc: the key of the PIV slot is not the one of the certificate given out last` | The backend or the key changed after the tool got its certificate, or the certificate in the slot is not of the key in the slot. | Restart the tool, so that it asks for the certificate again. If the message comes back, store the certificate of the key in the slot. |
| `ipc: invalid message` | The app could not read the request. | Use a version of the program that fits your version of xKey. |
| `ipc: handler returned error` | Any other failure, for example an empty slot or a key policy that does not allow the signature. | Look in the app's log. |
