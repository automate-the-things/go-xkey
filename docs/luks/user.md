# LUKS2 Encrypted Storage — User Guide

> **Status: NORMATIVE** · Feature: `luks` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this protects, and what it doesn't

LUKS2 encrypts the **whole xKey home directory** at the filesystem level —
your credentials, passwords, trust anchors, OIDC tokens, and every other
file xKey writes, all at once, using kernel-level AES-256-XTS via dm-crypt.
It protects data **at rest**: someone who steals the disk, or reads it
through another OS, cannot read anything in it without the passphrase (or a
TPM-sealed key, if you set up auto-unseal).

It does **not** replace the Barrier, which encrypts each secret
individually once you run `xkey barrier init`; until then the stores are
plain files at `0600` (see
[virtual-authenticator/user.md](../virtual-authenticator/user.md#at-rest-encryption-of-the-passkey-store)).
The two are independent: LUKS with an initialized Barrier gives you both
layers, and either one alone gives you only that layer.

## Setting it up

From the CLI, create the container before running anything else. It needs root:

```
sudo HOME="$HOME" xkey luks2 seal --size 500M    # default size is 100M
```

Every `luks2` command (`seal`, `unseal`, `lock`, `import-data`, `migrate`,
`wipe`) finds the xKey home from the environment it runs in (`XKEY_HOME`,
else `$HOME`), not from the user who called `sudo`. Where `sudo` resets `HOME`
to root's, pass your own every time, as the commands on this page do with
`sudo HOME="$HOME" xkey luks2 ...`, or name the files with `--path` and
`--mount-point`. `migrate` has no `--mount-point`: its `--path` names the
new container, `--source-path` the existing one, and its mount point always
comes from the home, so under `sudo` it always needs `HOME` or `XKEY_HOME`.
`seal` prints the LUKS file and mount point it used.

The container is `~/.xkey/xkey.luks` (or `$XKEY_HOME/xkey.luks`), and it is
mounted on `~/.xkey`. The unlock gate described below looks only at this
path: a container you create elsewhere with `--path` is not detected, and
every later `luks2` command needs the same `--path` (for `migrate`, the same
`--source-path`).

During first-run setup (GUI wizard, or the command above), choose the
encrypted-storage option and pick a size
(on the CLI, `--size` defaults to 100M, plenty for most installs; the GUI
asks for a whole number of gigabytes between 1 and 100; you can grow it
later with `xkey luks2 migrate`). The GUI requires a passphrase of at least
8 characters. You'll be asked for a passphrase — write it down
somewhere safe; it cannot be recovered if lost, and there is no backdoor.

## Using xKey day to day

**GUI**: if you set up LUKS, xKey shows an unlock screen at startup when the
volume isn't already open (for example, after a reboot). Enter your
passphrase there. If you configured TPM-backed auto-unseal, this step is
skipped automatically when the platform state matches what was sealed. Until
you unlock, none of your stores (passwords, passkeys, SSH keys, ...) are
available — this is intentional: xKey refuses to create or touch any of
those stores while the volume is locked, so nothing can end up written to
your disk unencrypted.

**CLI**: if a command touches your data and the volume is locked, xKey asks
you to unlock it:

```
$ xkey oath generate myservice
Encrypted storage detected at /home/you/.xkey/xkey.luks
Run with sudo to unlock: sudo xkey luks2 unseal
```

Run `sudo HOME="$HOME" xkey luks2 unseal`, enter your passphrase, then re-run your
original command. If you're already root, xKey prompts for the passphrase
directly, inline, and continues.

A few commands are exceptions and run without unlocking, because they exist
specifically to manage the encrypted container or the parts of xKey that
must work before it's open: `xkey luks2 *` itself, `xkey barrier *`, `xkey
pin *`, `xkey usb *`, `xkey provision *`, and `xkey extension host`.

## Locking it again

```bash
sudo HOME="$HOME" xkey luks2 lock       # CLI
```

or the "Lock" action in the GUI's storage settings. Locking closes the
mount; everything under it becomes unreadable again until the next unlock.

## If you forget your passphrase

There is no recovery. Back up your passphrase somewhere durable (a password
manager, a printed copy in a safe) before you rely on this. If you also
enabled TPM auto-unseal, losing the TPM (a new motherboard, a firmware
reset that changes PCR values) has the same effect as forgetting the
passphrase unless you kept a manual copy.

## Migrating and resizing

```bash
sudo HOME="$HOME" xkey luks2 migrate --size 500M          # grow, keep same passphrase
sudo HOME="$HOME" xkey luks2 migrate --wipe --wipe-standard dod7   # grow and securely erase the old container
```

`migrate` mounts both containers on temporary directories
(`xkey-migrate-old-*` and `xkey-migrate-new-*`). If one stays mounted, xKey
warns you and leaves its directory in place. Do not delete it: it shows the
contents of the container. Lock it with
`xkey luks2 lock --path <container> --mount-point <directory>` first, then
remove the empty directory.

## If `seal` or `import-data` is interrupted partway through

Both commands are careful never to leave your data with only one copy, or
none, if they're interrupted — a crash, a lost connection over SSH, a
wrong passphrase, a full disk. They do it two different ways, so recovery
looks different for each.

### `seal`, when it migrates existing data

If `seal` finds existing data in your xKey home when it runs, it first
stages that data in a temporary plaintext directory, then copies the stage
into the newly created encrypted volume. Only after that copy is verified
and the volume is locked does `seal` delete the original data. If the
staging itself fails (the error names `copy_to_temp`), `seal` removes the
incomplete staging directory, or names it in the error when it cannot. Your
original data is untouched, and the new container already exists but holds no
data. If anything fails after the staging, the staging directory is left in
place and its path is printed instead of being silently discarded:

```
Migration failed: staged copy preserved at /tmp/xkey-migrate-1234567890
This directory holds an UNENCRYPTED copy of your plaintext secrets -- copy what you need out of it, then securely delete it (e.g. `shred -u -r /tmp/xkey-migrate-1234567890`)
```

The `shred` command in this hint does not work as printed: GNU `shred`
has no `-r` option and does not descend into directories. To securely
delete the staging directory, shred every file in it and then remove the
directory tree:

```bash
sudo find /tmp/xkey-migrate-1234567890 -type f -exec shred -u {} +
sudo rm -r /tmp/xkey-migrate-1234567890
```

Your original data is untouched in this case, unless the error names
`remove_original`: then part of the original can be gone, but the locked
volume already holds the complete, verified copy. Otherwise, recovery isn't simply
"re-run `seal`": by the time it reports a staged copy, `seal` has already
created the encrypted container, so running `seal` again refuses with
"luks: encrypted container already exists". Instead, recover with `import-data`, pointing it at the container `seal`
already created and the reported staging directory.

`seal` creates the container before it stages your home, and the staging
copy takes everything in the home, so with the default `--path` the
staging directory holds a copy of the new container as
`xkey.luks`. `import-data` copies its whole source with no exclusion, so
delete that copy first (it holds no secrets: it is the empty container
`seal` just created, and the original stays at `~/.xkey/xkey.luks`):

```bash
sudo rm /tmp/xkey-migrate-1234567890/xkey.luks
sudo HOME="$HOME" xkey luks2 import-data --source /tmp/xkey-migrate-1234567890 \
  --cleanup
```

If you gave `seal` a `--path` outside your xKey home, the staging
directory holds no container and the `rm` step does not apply.

If you gave `seal` a `--path`, add the same `--path` here; otherwise omit
it, since both commands default to `~/.xkey/xkey.luks`. Once the import
succeeds, `--cleanup` deletes the staging copy's contents and leaves the
staging directory itself behind, empty; remove it with `rmdir` afterwards.

### `import-data`

`import-data` always targets a container that already exists, and your
source directory is never touched until the copy has succeeded and the
volume has been locked (cleanup, if you passed `--cleanup`, only runs after
that). If it fails while unlocking or copying and the volume was locked
again, fix whatever the error reported and re-run the same command: the
copy writes each file again over what the failed run left in the volume.
Two cases need more first. If the source contains the container (the
default source `~/.xkey` holds the default container), every run copies
the container into the volume it holds: pass a `--source` that does not hold the `--path`
file. If the volume is still open at the temporary mount point (below),
lock it before you re-run.

Unlike `seal`, `import-data` doesn't stage a separate plaintext copy — it
unlocks the volume at a *temporary mount point* (rather than your normal
mount point, so it doesn't collide with data already there) and copies
your source directly into it. If a copy or lock failure leaves that
temporary mount point still mounted, deleting it would destroy the data
just copied into it, so `import-data` reports it instead:

```
Warning: /tmp/xkey-import-1234567890 is still mounted; leaving it in place. Run 'xkey luks2 lock' against it, then remove it manually once its contents are no longer at risk.
```

In that case, confirm its contents look right, then lock it by mount point
and remove the now-empty directory:

```bash
sudo HOME="$HOME" xkey luks2 lock --mount-point <path>
sudo rmdir <path>
```

If `import-data --unseal` fails at the very last step, after reporting
success and copying your data in, your data is already safe inside the
locked container; you just need `sudo HOME="$HOME" xkey luks2 unseal` to open it — no
temporary mount point is involved at that point.

## Destroying an encrypted volume for good

```bash
sudo HOME="$HOME" xkey luks2 wipe --standard dod7
```

This overwrites the container file with the selected pattern before
removing it. There is a confirmation prompt (type `DESTROY`) unless you pass
`--force`. This is irreversible.
