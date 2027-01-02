# FIDO2 Daemon and GUI Device Host — User Guide

> **Status: NORMATIVE** · Feature: `fido2` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This page covers running `xkey fido2` day to day: approving touches from a
script, checking what it is doing, and turning
on real attestation. For setting the device up in the first place —
storage, backend, PIN, flags — see
[`virtual-authenticator/user.md`](../virtual-authenticator/user.md).

## Quick start

`xkey fido2` creates its security key through `/dev/uhid`, which a normal
user cannot open; that is why the lines below use `sudo`. To run it without
`sudo`, set the device up once:

```bash
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
# log out and back in, then (after xkey barrier init --strategy software, with XKEY_BARRIER_PASSWORD set):
xkey fido2 --storage barrier
```

```bash
# Software backend (the default)
sudo xkey fido2

# TPM-backed keys: run `xkey tpm install` first
sudo xkey fido2 --backend tpm2

# Keys on a paired phone: run `xkey device pair` first
sudo xkey fido2 --backend phone
```

Once, establish the PIN in a persistent store, then stop with Ctrl-C.
`--storage file` keeps the PIN and the credential records, not the software
backend's keys: its passkeys stop working after a restart. Type the PIN; the
`read -rs` line waits for typed input, so paste it on its own:

```bash
read -rs PIN
```

```bash
printf '%s' "$PIN" | sudo xkey fido2 --storage file --set-pin-stdin
unset PIN
```

Afterwards, prompt in the terminal for presence:

```bash
sudo xkey fido2 --storage file --interactive
```

`--interactive` reads presence from the terminal, so it cannot share stdin
with `--set-pin-stdin`; and the default `memory` storage would lose the PIN
when the daemon exits. With the default `software` backend, `--storage file`
keeps the PIN and the credential records but not the passkeys' signing keys;
for daily use, start with `--storage barrier` instead (below).

Pick one form and stay with it. Without `--storage-path`, the store lives in
the data directory of the user who runs the daemon: under `sudo` that is
root's home, without it yours, so `sudo xkey fido2 --storage file` and
`xkey fido2 --storage file` open two different stores. Or pass the same
`--storage-path` to both.

`--backend` accepts only `software`, `tpm2` and `phone`. Credentials are kept
in memory unless `--storage file` or `--storage barrier` is given.
`--storage barrier` needs a barrier, so run `xkey barrier init` first. What
the daemon needs to open it depends on the strategy of the barrier, which
`xkey barrier status` shows:

- `tpm2`: the TPM that sealed it, and the barrier password only when the
  barrier was made with one.
- `software` and every other strategy: the barrier password.

The password comes from `--barrier-password-stdin`, else from
`XKEY_BARRIER_PASSWORD`, else from `--barrier-password-file`. Standard input is
read once, when the barrier asks for its password, and not at all when the
barrier needs none. When it cannot be read or is empty, the daemon does not
start and does not try the other two. With `--barrier-password-stdin`, no PIN
is read from standard input.

`--storage barrier` keeps passkeys usable after a
restart with every backend; `tpm2` passkeys need the same TPM. `--storage
file` does so only with `--backend phone` or with `--cdp`. Otherwise it keeps
the PIN and the credential records but not the signing keys. When passkeys
will not outlast the daemon, it logs a warning at start (see
[virtual-authenticator/user.md](../virtual-authenticator/user.md#first-run)). Every
flag, its environment variable and its config-file key are in
[virtual-authenticator/cli.md](../virtual-authenticator/cli.md#xkey-fido2--run-the-authenticator).

`--require-touch` defaults to `true`, so every ceremony waits for presence.
Presence is answered in the terminal with `--interactive`, or through a
desktop notification (`--notify`, default `dialog`) followed by `xkey touch`.
Under `sudo` the default `dialog` opens a zenity dialog; approving there
answers the request without `xkey touch`.
A script can approve with `xkey touch` against the daemon's IPC socket
([below](#approving-a-touch-without-touching-anything)).

## Two SO PINs

`xkey fido2` has no SO PIN flags. The host PIN service's SO and User PINs
are managed by `xkey pin` (`set-so`, `set-user`, `change-so`, `change-user`,
`verify`, `status`, `reset-lockout`). The authenticator's own CTAP2 SO PIN
is a separate credential, set with `xkey fido2 init-token` and changed with
`change-so-pin`; over CTAP it is reached through the `authenticatorConfig`
vendor subcommand ([engineering.md](engineering.md#so-pin-and-the-token-lifecycle-security-reference)).
See
[virtual-authenticator/cli.md](../virtual-authenticator/cli.md#the-token-lifecycle--init-token-change-so-pin-and-provision-attestation).

## Approving a touch without touching anything

Once the daemon is running with its default `--notify dialog` (or `--notify
none` for a headless host), a pending WebAuthn ceremony waits for something
to call the IPC socket:

```bash
xkey touch
```

A script driving CI can poll this after triggering a ceremony, or the
daemon can be run with `--require-touch=false` so a verified PIN stands in
for the touch entirely — see
[`virtual-authenticator/user.md`](../virtual-authenticator/user.md#the-flag-that-changes-the-security-story).

`xkey touch --password NAME` types a stored password through the virtual
keyboard instead. A bare `xkey touch` does the same with the
`--default-password` name, but only when no ceremony is waiting for
presence; a pending ceremony is approved first.

## `xkey unlock` is not for this daemon

`xkey unlock` unlocks a running `xkey extension serve`. The `xkey fido2`
daemon has no app lock and rejects the request ("handler does not implement
UnlockHandler"). Unlock the desktop app in its own window.

## Checking what is running

```bash
xkey fido2 status
```

Reports whether a daemon is listening, which storage it opened, and —
critically — whether that storage is encrypted at rest. `file` storage is
plaintext; `barrier` is encrypted; `memory` never touches disk. Script
against the exit code: non-zero means no daemon is listening or the status
query failed; the error text says which.

## Turning on real attestation

A freshly set-up device has no attestation certificate: its registrations
work, but tell a relying party nothing about what created the credential.
If your organization runs its own CA and you want a WebAuthn Level 2 packed
attestation with a chain to that CA:

```bash
xkey fido2 provision-attestation
```

Before you start:

1. Set `XKEY_FIDO2_STORAGE=file` (or `barrier`), and `XKEY_FIDO2_STORAGE_PATH`
   if the daemon uses one, or the `fido2.storage` config key: this command
   has no `--storage` flag, and it refuses the default `memory` storage.
   With `barrier`, also export `XKEY_BARRIER_PASSWORD`: neither this command
   nor `init-token` has a barrier password flag or prompts for one.
2. Stop the daemon — it owns the device state while running, and
   `xkey fido2 status` tells you whether it is up.
3. Set the authenticator's SO PIN once with `xkey fido2 init-token`; without
   it the command refuses, because provisioning is SO-gated.
4. Have the xkmsd endpoint and credentials ready that xkey uses to reach the
   CA.

Run it as the same user as the daemon, so it opens the same store:

```bash
export XKEY_FIDO2_STORAGE=file
xkey fido2 init-token            # once
xkey fido2 provision-attestation
```

This is Security Officer work — it asks for the SO PIN (or reads it from
standard input with `--so-pin-stdin`, or from `XKEY_SO_PIN`), because turning
on attestation is provisioning a new trust claim, not an everyday
operation. The private key is generated on the device and never leaves it;
only a certificate signing request travels to the CA.

After provisioning, make sure the daemon presents what you just installed.
`packed` is in effect when nothing sets `fido2.attestation` or
`--attestation`; it is the value to pass explicitly if you set either:

```bash
xkey fido2 --attestation packed ...
```

`--attestation tpm` requires the TPM2 key backend; `provision-attestation`
works with any backend, since the attestation key is separate from the
credential keys it vouches for.

## The GUI runs its own authenticator

The desktop GUI bundles the same authenticator, credential store and RP
policy into its own process — it is not a client of `xkey fido2`. Do not
run both against the same data directory: you get two authenticators with
two independent PIN states, and whichever one currently holds `/dev/uhid`
is the one a browser actually uses.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| `xkey touch` says "No pending request" | nothing is waiting for presence right now | trigger the ceremony first, or check `--notify` reached you |
| `xkey touch` says "touch: operation failed" while a request waits | one cause: the daemon could not write the touch to its log, so it refused the touch | check that the daemon can write its log (`--log-file`, or where its error output goes), then start the ceremony again |
| `xkey fido2 status` exits non-zero | the error says "daemon is not running": no daemon is listening. Any other error: the status query failed | start it with `xkey fido2`; for another error, correct the cause it names |
| `provision-attestation` refuses with a storage error | `fido2.storage` is `memory`, the default | set `XKEY_FIDO2_STORAGE=file` (or `barrier`) for the command; it has no `--storage` flag |
| `provision-attestation` says the daemon is running | the daemon owns the device state while it runs | stop it, run the command, start it again |
| registrations still show `fmt: none` after provisioning | `fido2.attestation` or `--attestation` is set to `none` | restart the daemon with `--attestation packed` |
| the GUI and `xkey fido2` disagree about credentials | both are running against the same or different data directories | run only one against a given store at a time |
| `xkey fido2 --backend tpm2` exits with status 78 | the TPM rejected the Platform SRK PIN from `--pin-file`, `--pin-stdin` or `XKEY_PIN` | fix the PIN source, then start the daemon again (see below) |
| `--pin-file` is refused as accessible to group or other users | the PIN file's mode allows more than its owner | `chmod 600` the file |

### Exit status 78: Platform SRK PIN rejected

With `--backend tpm2`, the daemon checks the user PIN against the Platform
SRK (enrolled by `xkey tpm srk enroll`) once at start. That check is a real
TPM authorisation, counted by the TPM's dictionary-attack protection, so a
daemon that kept restarting on a wrong PIN would lock the TPM out. When the
TPM rejects the PIN the daemon stops with exit status **78** (`EX_CONFIG`)
and does not try again.

The unit [deployment.md](../configuration/deployment.md#5-install-the-unit-and-the-drop-in)
installs lists that status in
`RestartPreventExitStatus=78`, so `Restart=on-failure` leaves the unit
stopped. Correct the PIN file (it must be mode `0600` or stricter), then
`systemctl start xkey`. Any other start failure keeps exit status 1 and the
usual restart policy.

## Where to go next

- Setting up and configuring the authenticator:
  [`virtual-authenticator/user.md`](../virtual-authenticator/user.md)
- Logging in headlessly, no browser:
  [`headless-webauthn/user.md`](../headless-webauthn/user.md)
- Automating presence for agents and CI:
  [`agent-automation/user.md`](../agent-automation/user.md)
- Using a phone as the secure element:
  [`phone-hsm/user.md`](../phone-hsm/user.md)
