# Secret Service — User Guide

> **Status: NORMATIVE** · Feature: `secret-service` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## What this is for

Letting ordinary Linux desktop tools — `git`, browsers, `secret-tool`, and
anything else that expects GNOME Keyring or KWallet — store and retrieve
passwords through xkey's own encrypted vault, instead of running a second
secret store alongside xkey.

## Prerequisites

- A barrier already initialized: `xkey barrier init` (see
  [`../seal/user.md`](../seal/user.md)).
- A D-Bus session bus — present on any normal desktop login session.
- For git: git's libsecret credential helper, the program
  `git-credential-libsecret`, on your `PATH`. Some distributions package it;
  otherwise build it from git's `contrib/credential/libsecret`.
- For the command-line examples: `secret-tool` (package `libsecret-tools` on
  Debian and Ubuntu).

## Running the daemon

Stop any other secret service first (GNOME Keyring, KWallet): the daemon
does not replace one that is running, it reports that a service is already
running and exits.

```
xkey secret-service
```

Leave it running (in a terminal, a systemd user service, or similar) for as
long as you want xkey to answer as the system's secret store. The first
time some client asks it to unlock, and no password was supplied up front,
it prompts on its own terminal:

```
Enter barrier password to unlock the secret service:
```

Without a terminal it reads the first line of its piped standard input
instead.

To avoid that prompt, supply the password up front. Nothing creates the
password file for you: create it empty with restrictive permissions, then
put the barrier password on its first line with an editor:

```
install -m 600 /dev/null ~/.xkey/barrier-password
xkey secret-service --barrier-password-file ~/.xkey/barrier-password
```

The first line of the file is used. Keep the file at mode `0600` — anyone
who can read it can unlock your secret store.

The `XKEY_BARRIER_PASSWORD` environment variable works the same way.
`--barrier-password-stdin` works too (see [cli.md](cli.md)), but standard
input is read once, at startup: after a client locks the store, it cannot
be unlocked again without restarting the daemon. Use the file or the
environment variable if clients may lock it.

## Locking and unlocking

There is one lock for everything this daemon exposes: the barrier itself.
The daemon holds its own unsealed barrier in memory: a client that calls
the Secret Service `Lock` method seals it, and stopping the daemon
(`Ctrl-C`/`SIGTERM`) drops it. Running `xkey barrier seal` in another
terminal opens a separate barrier instance and does not lock the running
daemon. Locking locks every collection and item at once; nothing sealed can be read until it is unlocked again — no session-bus
client, including a compromised one, can read a secret while it is locked.

## Using it with git

```
git config --global credential.helper libsecret
```

After that, the first `git push`/`pull` against a host you have not
authenticated to prompts once; the credential is then stored through xkey
and reused silently on every later request, exactly as it would be with
GNOME Keyring.

## Using it with secret-tool

```
secret-tool store --label="My API token" service myservice username me
# (prompts for the secret value on stdin)

secret-tool lookup service myservice username me

secret-tool clear service myservice username me
```

## What "collections" mean here

A folder in xkey's password manager (see
[`../password/user.md`](../password/user.md)) is a Secret Service "collection",
whatever its name; a nested folder is a collection of its own. In the D-Bus path
of a folder with spaces, accents or `/` in its name, each such character is
written as a code, for example `Work_20Passwords` for `Work Passwords`. A folder
that cannot be exported is logged and skipped, and the others are still
exported.

After an upgrade of xkey, an old path can name another folder. If you wrote a
collection path into a script or a tool's settings, look it up again: read
`Collections`, or call `ReadAlias`, and use the path you get.

The default collection (what most tools use when they do not ask for one by
name) is the root folder. If a tool deletes the default collection, its
passwords are deleted, but the collection stays.

Passwords the app saved in the barrier are visible to Secret Service clients:
this is the same store, viewed through a different protocol, not a separate
copy. Passwords added with `xkey password add`, or
saved in the app before `xkey barrier init`, are in a separate store and are
not visible here.

## FIPS mode

Under `GODEBUG=fips140=only` or `GODEBUG=fips140=on` (or a FIPS build), the daemon refuses the
encrypted D-Bus session transport (`dh-ietf1024-sha256-aes128-cbc-pkcs7`)
and accepts only the unencrypted `plain` transport; a client must open its
session with `plain`. This is safe: that transport only ever crosses the local
D-Bus session bus on this machine, never a network.
