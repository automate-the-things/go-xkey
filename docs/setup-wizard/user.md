# Setup Wizard — User Guide

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The wizard runs the first time you open xKey. It sets up two PINs and the
encrypted storage behind them.

The release files `xkey-<version>-linux-<arch>` and
`xkey-<version>-linux-<arch>-fips` contain the desktop app. They need GTK 3
and WebKitGTK 4.1 (`libgtk-3-0` and `libwebkit2gtk-4.1-0` on Debian and
Ubuntu, `gtk3` and `webkit2gtk4.1` on Fedora). Start the file with `--gui`.
The `xkey-cli-<version>-…` files have no desktop app. You can also build the
app from source:

```
make build   # needs Docker; without it use make build-local (needs Node.js and the webkit, libusb and bluetooth development packages)
build/bin/xkey --gui
```

## Your two PINs

| PIN | You use it for | Where it lives |
|---|---|---|
| **User PIN** | unlocking the app, FIDO2, PKCS#11, the password store | in your head, and (quick setup) a copy in the `xKey` folder of your password store |
| **SO PIN** | unlocking after too many wrong attempts, factory reset | **only where you put it** |

The SO PIN is your recovery credential. xKey shows it to you **once** and
keeps no copy, because the password store is unlocked by the User PIN, and
a recovery code stored behind the thing it recovers is not a recovery code.
Write it on paper, put it in a different password manager, or keep it in a
safe. Anywhere except this device.

## Quick setup (personal)

1. Choose **Quick Setup**, then **Personal**.
2. On **Generated Credentials**, reveal the **SO PIN** and record it. The
   copy button puts it on the clipboard for 30 seconds.
3. Tick **I have recorded the SO PIN somewhere outside this device**.
   Continue stays disabled until you do, and setup refuses to run without
   it.
4. Review and apply.

The User PIN is also shown on that step and is saved to the `xKey` folder of
the password store for the first lock. Note it too; once the app locks you
need it to open the store it is in.

If you go back and run Quick Setup again, new PINs are generated and the
acknowledgement resets. The earlier SO PIN is gone. Quick Setup also clears the
storage choice and the passwords you entered in the manual setup, and resets
every other choice that it does not show, such as auto-unseal. The choices on
the review page stay as you see them there.

If Quick Setup or Skip Setup fails, the Welcome step shows the error. Nothing is
closed, and you can try again.

## Manual setup (personal)

You choose both PINs and confirm each one. There is no acknowledgement step
because you already know them. **Save User PIN to password store** keeps a
copy of the User PIN for convenience; the SO PIN is not saved whichever way
the switch is set.

## Enterprise

The Security Officer chooses **Enterprise** in the wizard, provisions the
installation and chooses the SO PIN themselves. Each user is later onboarded by entering the SO PIN the
administrator gives them, then choosing their own User PIN. The SO PIN is
not stored on the user's device at any point.

## When setup stops

Setup prepares this computer's TPM before anything else. If the computer has
a TPM and that step fails, setup stops and tells you which step failed.
Nothing was saved: no PINs, no encrypted storage, no data directory and no
configuration. You have two ways on:

- Fix the TPM and run setup again with the same SO PIN. Keys the TPM already
  made are kept and used again, so a different SO PIN would not match them.
- Go back, choose manual setup and select **Passphrase** under **Data
  Sealing**. Setup then goes on without the TPM and tells you the TPM is not
  in use.

A computer with no TPM at all does not stop here: setup goes on and warns
that TPM provisioning was skipped, unless you asked for the TPM.

Setup is complete only when no step reported an error and the configuration
was saved. If a later step reports an error, xKey lists the errors and shows
the wizard again at the next start. A step that setup can go on without, such
as auto-unseal, gives only a warning when it fails. The PINs and the encrypted
storage that the run already made stay, and the next run uses them:

- Choose manual setup and enter the User PIN, or the master password, of the
  earlier run. Another User PIN is refused. Built-in encryption that does not
  open is kept, not replaced.
- If the earlier run made an encrypted volume, enter the password it was made
  with. A wrong password stops setup before anything is written.
- If another file system is mounted at the xKey home, encrypted storage
  cannot be used there. Unmount it, or choose built-in encryption if it holds
  no encrypted storage.
- Enterprise: run provisioning again with the same SO PIN. A user who is
  onboarded while the encrypted volume is locked must unlock it first.

## Managing the PINs from the command line

There is no `xkey setup` command: the wizard runs only in the desktop app,
because it has to show you the SO PIN once and take your acknowledgement.

After setup, manage both PINs with `xkey pin`. It uses the same PIN backend
the wizard chose (software or TPM2; `xkey pin status` shows which), and
refuses rather than falling back to software when that backend cannot be
reached. `xkey pin set-so` changes this SO PIN, not the FIDO2
authenticator's SO PIN, which is a separate credential.

A TPM2 PIN store has no SO PIN: setup says so in a warning, and
`xkey pin set-so` fails there. See [Strategies](cli.md#strategies).

The command line cannot show you the SO PIN either: `xkey password list` and
`xkey password get` read the password store, and the wizard never puts the
SO PIN there.

Verbs, flags and input: [cli.md](cli.md).

## Too many wrong User PINs

Unlocking xKey, in its window or with `xkey unlock` against a running
`xkey extension serve`, is limited to 8 wrong attempts before it refuses
outright, whatever you type next. (A locked desktop app opens no local
socket, so `xkey unlock` cannot reach it; unlock it in its window.) This is a
separate budget from anything the authenticator itself enforces, kept
specifically because a locked device's own credential store is sealed and
cannot count attempts against itself while it is sealed — the very state a
wrong PIN leaves it in.

If you hit the limit, the SO PIN clears it:

```
xkey pin reset-lockout
```

That puts the count back to 8. On a TPM2 PIN store the command needs the
lockout authorization of the TPM instead. That is the SO PIN only if you chose
**Set TPM Hierarchy Authorization Passwords** in the wizard.

`xkey pin set-user` does not help here: on a
software PIN store it refuses when a User PIN already exists. No `xkey pin`
verb resets a forgotten User PIN with the SO PIN. There is no way to clear the
limit on a software PIN store without the SO PIN — which is the point: see "If you lose the SO PIN"
below for what that means if you no longer have it.

## If you lose the SO PIN

xKey cannot recover it, and nothing in the app will show it. As long as you
still know the User PIN the device keeps working, but you cannot clear a
lockout or factory reset from the app. Treat that
as the moment to move your credentials off the device while you still
can. If both PINs are lost, the device has to be re-initialised by removing
its data directory (`~/.xkey/data/`, or `data/` under `$XKEY_HOME` when that
is set, or `$XKEY_DATA_DIR` when that is set) and re-running the wizard
(below), and everything stored on it is lost.

## Re-running the wizard

Set `"setup_complete": false` in `gui.json` in the `xkey` folder of your
user configuration directory (`~/.config/xkey/gui.json` on Linux) and
restart xKey.
Existing data is not touched. Use the PINs and passwords that are already set
(see "When setup stops").
