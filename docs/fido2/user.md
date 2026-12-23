# FIDO2 Daemon and GUI Device Host — User Guide

> **Status: NORMATIVE** · Feature: `fido2` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page covers running `xkey fido2` day to day: approving touches from a
script, unlocking a locked instance, checking what it is doing, and turning
on real attestation. For setting the device up in the first place —
storage, backend, PIN, flags — see
[`virtual-authenticator/user.md`](../virtual-authenticator/user.md).

## Quick start

`xkey fido2` creates its security key through `/dev/uhid`, which a normal
user cannot open; that is why the lines below use `sudo`. To run it without
`sudo`, set the device up once:

```bash
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
# log out and back in, then:
xkey fido2 --storage file
```

```bash
# Software backend (the default)
sudo xkey fido2

# TPM-backed keys
sudo xkey fido2 --backend tpm2

# Keys on a paired phone
sudo xkey fido2 --backend phone

# Once: establish the PIN in a persistent store, then stop with Ctrl-C
read -rs PIN
printf '%s' "$PIN" | sudo xkey fido2 --storage file --set-pin-stdin
unset PIN

# Afterwards: prompt in the terminal for presence
sudo xkey fido2 --storage file --interactive
```

`--interactive` reads presence from the terminal, so it cannot share stdin
with `--set-pin-stdin`; and the default `memory` storage would lose the PIN
when the daemon exits.

`--backend` accepts only `software`, `tpm2` and `phone`. Credentials are kept
in memory unless `--storage file` or `--storage barrier` is given. Every
flag, its environment variable and its config-file key are in
[virtual-authenticator/cli.md](../virtual-authenticator/cli.md#xkey-fido2--run-the-authenticator).

`--require-touch` defaults to `true`, so every ceremony waits for presence.
Presence is answered in the terminal with `--interactive`, or through a
desktop notification (`--notify`, default `dialog`) followed by `xkey touch`.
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
keyboard instead, which is what a bare touch does by default if
`--default-password` is configured.

## Unlocking a locked instance

If an enrollment or a ceremony is refused with "operation denied" and you
did not expect that, the daemon is probably locked:

```bash
printf '%s' "$PIN" | xkey unlock --pin-stdin
```

The command tells you which subsystems it released — for example `Unlocked:
app lock, barrier` — and confirms the daemon actually reports itself
unlocked afterward, rather than trusting its own success message. Too many
wrong PINs here lock the verb out entirely (independent of the PIN
backend's own lockout); a Security Officer clears it with `xkey pin
reset-lockout`.

## Checking what is running

```bash
xkey fido2 status
```

Reports whether a daemon is listening, which storage it opened, and —
critically — whether that storage is encrypted at rest. `file` storage is
plaintext; `barrier` is encrypted; `memory` never touches disk. Script
against the exit code: non-zero means no daemon is listening.

## Turning on real attestation

A freshly set-up device has no attestation certificate: its registrations
work, but tell a relying party nothing about what created the credential.
If your organization runs its own CA and you want a WebAuthn Level 2 packed
attestation with a chain to that CA:

```bash
xkey fido2 provision-attestation
```

This is Security Officer work — it prompts for the SO PIN, because turning
on attestation is provisioning a new trust claim, not an everyday
operation. The private key is generated on the device and never leaves it;
only a certificate signing request travels to the CA. Stop the daemon
first — it owns the device state while running, and `xkey fido2 status`
tells you whether it is up.

After provisioning, make sure the daemon is actually configured to present
what you just installed:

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
| "operation denied" on an otherwise-working daemon | the instance is locked | `xkey unlock --pin-stdin` |
| `xkey touch` says "No pending request" | nothing is waiting for presence right now | trigger the ceremony first, or check `--notify` reached you |
| `xkey unlock` reports "still locked" after a correct PIN | the PIN opened the app lock but a governed subsystem (e.g. the barrier) stayed sealed | the message names which one; address that subsystem directly |
| `xkey fido2 status` exits non-zero | no daemon is listening | start it with `xkey fido2` |
| `provision-attestation` refuses with a storage error | `--storage memory` was configured | switch to `file` or `barrier` before provisioning |
| `provision-attestation` says the daemon is running | the daemon owns the device state while it runs | stop it, run the command, start it again |
| registrations still show `fmt: none` after provisioning | `fido2.attestation` was not set to `packed` | restart the daemon with `--attestation packed` |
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
