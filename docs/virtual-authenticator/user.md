# Virtual FIDO2 Authenticator — User Guide

> **Status: NORMATIVE** · Feature: `virtual-authenticator` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this does

Turns your machine into a FIDO2 security key. Once it is running, your browser
sees an ordinary USB authenticator and "sign in with a security key" works — no
hardware to buy, none to lose.

Your credentials live wherever you tell them to: in software, in the machine's
TPM, or on a paired phone.

## Prerequisites

- Linux (the UHID path is Linux-only; the Chrome DevTools bridge is the
  cross-platform route for browser testing).
- Permission to create a UHID device. A normal user cannot open `/dev/uhid`
  until it is set up once, as root:

  ```
  sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
  ```

  `xkey uhid setup` refuses to run without root. Log out and back in
  afterwards so the new group applies. `fido2: UHID open failed` or
  `fido2: UHID create failed` almost always means this step is missing, not a
  broken build.

## First run

```
xkey fido2
```

That works, and it uses `--storage memory`, which means **your credentials
disappear when you stop it**. Fine for a look; not what you want next.

`--storage file` (in `~/.xkey/data/fido2` by default) keeps the PIN and the
credential records, but the signing keys of the `software` and `tpm2` backends
are held in memory and are lost when the daemon stops: after a restart the
site no longer finds a usable credential. The daemon logs `passkeys last for
this session only` at start when that is the case. To keep passkeys usable
after a restart, use the barrier store, which keeps the records and the
backend's keys. The daemon has put files of its own in `~/.xkey/data` by now,
and a barrier needs an empty directory, so give it an xkey home of its own.
Make the barrier once:

```
xkey barrier init --strategy software --data-dir ~/.xkey/passkeys/data
```

Then start the daemon with that home, and leave its other files where they
are:

```
export XKEY_HOME=~/.xkey/passkeys XKEY_DATA_DIR=~/.xkey/data
```

```
read -rs -p 'Barrier password: ' XKEY_BARRIER_PASSWORD; echo; export XKEY_BARRIER_PASSWORD
```

```
xkey fido2 --storage barrier
```

These variables are for the shell that starts the daemon. They also move the
socket that `xkey touch` uses, so set them there too, or copy the `environment`
field of the daemon's warning instead, which keeps the socket.

Or use `--backend phone` with `--storage file` or `barrier`, whose keys stay
on the paired phone. `--backend tpm2` keeps its passkeys across a restart only
with `--storage barrier`, and only on the same TPM.

Run one daemon for each store. A second `xkey fido2` on the same `file` or
`barrier` store does not start and says `another daemon uses this passkey
store`.

The desktop app logs a similar warning when its passkeys end with the session:
while the barrier is not unsealed, and always when `state.storage_engine` is
set to `memory`. In that second case the records of all passkeys made in the
app are lost, also when the key is in a cloud KMS or on a PKCS#11 token; that
key stays where it is, but the passkey no longer works. When its configuration
cannot be loaded, the app logs that it cannot tell whether passkeys outlast it.
The FIDO2 page shows the same text as a notice under its status banner, on
every tab. The notice cannot be closed; it is absent when passkeys are kept.

`--barrier-password-stdin` reads standard input to its end, so typed at a
terminal the password is shown and needs Ctrl-D to finish; use it for a pipe
or a redirect, and otherwise the environment variable as above or
`--barrier-password-file`.

## The configuration to actually use

Once, before the first start of any `xkey fido2`, initialize the barrier (after
a first start, make it as in [First run](#first-run)):

```
xkey barrier init --strategy software
```

Then type the barrier password. Each `read -rs` line is a block of its own:
it waits for typed input, so a pasted line after it would be read as the
password or the PIN.

```
read -rs -p 'Barrier password: ' XKEY_BARRIER_PASSWORD; echo; export XKEY_BARRIER_PASSWORD
```

Type the new FIDO2 PIN:

```
read -rs -p 'New FIDO2 PIN: ' PIN; echo
```

Start the daemon:

```
echo "$PIN" | xkey fido2 \
    --storage barrier --backend software --attestation packed \
    --pin --set-pin-stdin --require-touch \
    --notify dialog
```

Use `--set-pin-stdin` on the first start only. Once the store holds a PIN, the
daemon refuses it (`fido2: --set-pin-stdin refused: a PIN is already
configured in this store`); drop the flag and the pipe afterwards.
`--set-pin-stdin` cannot be combined with `--barrier-password-stdin`: both
read standard input, the barrier password is read first and takes all of it,
and the PIN then reads nothing, so the daemon logs the failure and starts
without setting a PIN. Pass the barrier password through
`XKEY_BARRIER_PASSWORD` or `--barrier-password-file` when you set the PIN.

- **`--storage barrier`** — encrypts the credential records and, with the
  `software` and `tpm2` backends, also keeps what they need to sign, so
  passkeys keep working after a restart. It needs `xkey barrier init --strategy software` first and
  the barrier password
  from `--barrier-password-stdin`, `--barrier-password-file` or
  `XKEY_BARRIER_PASSWORD`. `--storage file` keeps the records and the PIN
  but not the keys of the `software` and `tpm2` backends.
- **`--backend software`** — the keys live in xkey's own store.
  `--backend phone` puts them in a paired phone's secure element; run
  `xkey device pair` first. A pairing made while the xkey home had a barrier
  needs the barrier password at each start, whatever `--storage` is.
  `--backend tpm2` creates the keys in the machine's
  TPM; run `xkey tpm install` first, and if you enrolled a Platform SRK PIN
  (`xkey tpm srk enroll`), pass it with `--pin-file` or `XKEY_PIN`, because
  standard input already carries the CTAP2 PIN. The `tpm2` backend keeps its
  keys across a restart only with `--storage barrier`.
- **`--attestation packed`** — the authenticator tells relying parties
  what it is. `none` says nothing. `tpm` attests with the TPM and requires
  `--backend tpm2`.
- **`--pin` / `--require-touch`** — a PIN and a deliberate act, the way a real
  key works. Both are already the defaults.

Then register with any site or service that supports security keys, and it will
find it.

## The flag that changes the security story

```
--require-touch=false
```

It tells the authenticator not to ask for a touch after a verified PIN. That is
what an agent or a CI job needs — there is nobody there to touch anything, but
the job can send the PIN with the ceremony — and it is what you do not want on
your laptop, where the touch is the deliberate act that proves you are there.

There is no flag that satisfies user verification without a human. The PIN is
the verification; the authenticator reports it because it checked it. A
ceremony that carries no PIN still waits for a touch, which a script can supply
with `xkey touch`.

## At-rest encryption of the passkey store

`--storage barrier` and the GUI (once you run `xkey barrier init`) encrypt
the credential store with go-qrdb's seal barrier — the only at-rest
encryption xkey has. `--storage file` (and the GUI before the barrier is
initialized) is a plain file at `0600`: readable by anything running as you,
same as any other config file with no encryption of its own. That is a valid
choice — not everyone wants a barrier password in their startup — but you
should choose it knowingly. Every time the daemon or the GUI opens an
unencrypted store it logs one warning, `passkey store is unencrypted at rest`,
naming the exposure and the fix. The daemon's warning has these fields:

| Field | What it says |
|---|---|
| `path` | the directory of the store |
| `setup` | the command to run once: `xkey barrier init --strategy software --data-dir '<directory>'` |
| `environment` | the variables to start the daemon with after it; only there when the barrier needs an xkey home of its own, because the default data directory holds other files |
| `remedy` | the start options to use after it: `--storage barrier --barrier-password-file FILE`, with the other options as they are |

**`xkey barrier init` alone does not encrypt the daemon's passkeys.** Only a
daemon started with those options writes to the barrier. Passkeys already in
the file store stay there as they are, and no command moves them to the
barrier: register them again, and remove the old ones at each site.

Keep `--data-dir` when you copy the command: it is the directory the daemon
opens, and without it `XKEY_DATA_DIR` or the `data_dir` setting can lead the
command elsewhere. When there is an `environment` field, put its text before
`xkey fido2` on every start: without it the daemon looks for the barrier in the
default data directory. Both fields can be copied from the log line as they
stand; if a path has a quote or a backslash, take the decoded value of the
field.

`--storage memory` never touches disk, so it never carries this warning.
`xkey fido2 status` also reports which store is live and whether it is
encrypted — see [`cli.md`](cli.md#xkey-fido2-status).

## Choosing where the keys live

| `--backend` | Keys live in | Someone with your disk can… |
|---|---|---|
| `software` | xkey's own store | copy them, subject to storage protection |
| `tpm2` | the machine's TPM | not copy them |
| `phone` | a paired phone's secure element | not copy them |

**A relying party cannot tell these apart.** If you tell someone your
credentials are hardware-backed, `--backend` is the thing that makes it true.

## Per-site policy

```
xkey fido2 policy list
xkey fido2 policy set …
xkey fido2 profile show
```

Set `XKEY_FIDO2_STORAGE=file` first, or the policy is gone when the command
ends — see [`cli.md`](cli.md#xkey-fido2-policy--xkey-fido2-profile--per-relying-party-policy).

## Testing in a browser without the device

```
xkey fido2 --cdp --cdp-port 9222
```

This connects xKey to a running Chrome through its DevTools port. Anything
that can reach that port can use the passkeys — keep it on loopback and off
shared machines.

In this mode xKey creates no USB device. It adds a virtual authenticator to
Chrome, and that authenticator answers every ceremony. **Use it for tests, not
to protect an account:**

- **The browser makes and holds the private key while it runs.** xKey stores a
  copy in its credential store and gives it back to the browser at the next
  start. The keys are not held in hardware, whichever `--backend` you use.
- **Nobody is asked for a touch or a PIN.** The bridge reports presence and
  user verification for every ceremony. `--require-touch` and `--pin` do not
  change that.
- **After each sign-in xKey saves the new sign count**, so a restart does not
  bring back a lower one.

Passkeys made this way come back at the next start with `--storage file` or
`--storage barrier`, whichever `--backend` you use. With `--storage memory`
they do not. With `--storage file` the store then contains each passkey's
record together with its private key, with no encryption of its own: anyone who
can read the files can use the passkeys. `--storage barrier` encrypts both.

A test that does not need its passkeys again after a restart can use Chrome's
virtual authenticator on its own instead — see
[`../agent-automation/user.md`](../agent-automation/user.md#headless-browsers-and-automation).

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| `fido2: UHID open failed` or `fido2: UHID create failed` | no permission for `/dev/uhid` | `sudo xkey uhid setup`, then log out and back in |
| credentials gone after a restart | `--storage memory`, the default; or `--storage file` with the `software` or `tpm2` backend and without `--cdp`, which keeps the records but loses the signing keys; or a change from `file` to `barrier` storage, which moves no passkeys | register them again and use `--storage barrier`, or `--backend phone` with `file` or `barrier` storage |
| `fido2: another daemon uses this passkey store; stop it first` | a second `xkey fido2` on the same `file` or `barrier` store | use the daemon that runs, or stop it first |
| the browser hangs at "touch your key" | you were never prompted | `--notify none` with `--require-touch` — set `--notify dialog` |
| the site does not offer the key | the daemon is not running, or the device was not created | `xkey fido2 status` |
| "no credentials" on a site you registered with | credentials are per relying party, and were lost or are in another store | check `--storage` and `--storage-path` |
| PIN blocked | too many wrong attempts | the authenticator's PIN retry policy, same as real hardware |
| a `tpm2` backend refuses to start | the TPM is unreachable | it will not fall back to software — fix the TPM |
| it works for you but not for an agent | the agent cannot touch anything | send the PIN with the ceremony and run with `--require-touch=false`, or have the agent call `xkey touch` |
| "this device has no Security Officer PIN" | the token was never initialized, so administrative operations are refused | `xkey fido2 init-token` — see [`cli.md`](cli.md#the-token-lifecycle--init-token-change-so-pin-and-provision-attestation) |
| "the FIDO2 daemon is running and owns the device state" | `init-token`, `change-so-pin` and `provision-attestation` write persisted state the running daemon would overwrite | stop the daemon, run the command, start it again |

## Where to go next

- Logging in headlessly: [`../headless-webauthn/user.md`](../headless-webauthn/user.md)
- Automating presence for agents and CI: [`../agent-automation/user.md`](../agent-automation/user.md)
- Using a phone as the secure element: [`../phone-hsm/user.md`](../phone-hsm/user.md)
- The server side that verifies all this: [`go-xkms/docs/webauthn/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/user.md)
