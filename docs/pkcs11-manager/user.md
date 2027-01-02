# PKCS#11 Module/Token Manager — User Guide

> **Status: NORMATIVE** · Feature: `pkcs11-manager` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## What this does

When you add a PKCS#11 module (a SoftHSM2 software token, a YubiKey's PIV
applet, or any other PKCS#11 HSM) in the xkey GUI's **Admin** view, every
token currently present in that module gets its own entry in the backend
list -- carrying its label, manufacturer, model, and serial number -- so
you can see what's actually plugged in, not only the slot you connected.

## Adding a module

Available in personal mode. In enterprise mode the Admin view is hidden.

1. Open **Admin** and click **Add Backend**.
2. Choose **PKCS#11 / HSM**, or **YubiKey**, which looks for `libykcs11.so`
   in the usual install locations for you.
3. Enter the path to the PKCS#11 library (for SoftHSM2, this is usually
   `/usr/lib/softhsm/libsofthsm2.so`), or pick one of the **Detected
   Modules** xkey found on the system. For SoftHSM2, xkey creates a
   configuration under `~/.config/softhsm2/` if `SOFTHSM2_CONF` is unset and
   none exists.
4. xkey probes the library and lists the slots the module reports, by
   token label (or `Slot <N>` when a slot has none). Pick one.
5. To set up a fresh token, tick **Initialize token** and enter its label,
   SO PIN and user PIN.
6. Enter the token's PIN (for a YubiKey, also its management key, which is
   required) and add the backend. xkey registers the module, initializes
   the token if you asked it to, and connects to the slot.

Once the module is registered, every slot with a token in it appears in
the backend list. A slot with no token inserted gets no entry.

You can list the slots and test the connection of a library that is added
already; its module and connections stay as they are. To test the PIN of a
slot that is connected, disconnect the slot first.

## Keeping the list current

The per-token entries are brought up to date whenever xkey re-reads the
module's slots: when the module is added, when a token is initialized
(the label and serial number you just set show up without a separate
step), each time you connect to a slot, and at startup, when saved
modules are loaded again. A newly inserted token then appears, and one you
removed disappears.

The **Refresh** button at the top of the Admin view does the same for every
module: it re-reads the slots and then reloads the list, so a token you
insert or remove shows up at once.

A token's entry shows as connected while xkey has a connection to that
token. The module's own entry shows as connected while any of its tokens is.
**Disconnect** on the module's entry closes one connection, the one the entry
names; if another token is still connected, the entry then names that one.

## Removing a module

**Remove** on the module's PKCS#11 entry, or on the entry of any of its
tokens, removes the module and all of its tokens' entries at the same time --
there is no separate step to clean up individual slot entries. Open
connections to its tokens are closed, the module is taken out of the saved
configuration, and it is no longer the default backend. If you add it again,
choose it as the default again.

xkey refuses to remove a module when its ID stands for two different
libraries in the configuration; change one of the IDs first. While xkey is
connected to a server, the list shows the server's backends, and a PKCS#11
module cannot be removed from there.
