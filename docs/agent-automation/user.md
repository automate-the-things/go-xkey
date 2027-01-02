# Agent Automation — User Guide

> **Status: NORMATIVE** · Feature: `agent-automation` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem this solves

Security keys work because a person touches them. An agent or a CI job has no
person, so it normally falls back to a token in a file — which is copyable,
long-lived, and exactly what a hardware credential was supposed to replace.

This feature lets a machine use a real credential unattended, with the trade
made explicitly rather than by accident — and without the authenticator ever
claiming a human did something a human did not do.

## The flags

A normal user cannot open `/dev/uhid`, so give your account access once, as
root, before the first run:

```
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
# log out and back in, then start xkey fido2 as yourself
```

Start the authenticator with automation on:

```
xkey fido2 \
    --storage file \
    --backend tpm2 \
    --require-touch=false \
    --notify none
```

- **`--require-touch=false`** — after a verified PIN, do not ask for a touch.
  The PIN is the deliberate act, and the job can send it.
- **`--notify none`** — stops it prompting for someone who is not there.
- **`--storage file`** — the PIN and the credential records survive a restart
  (with `memory`, the default, nothing does). The signing keys do not: the
  `software` and `tpm2` backends hold them in memory, so after a restart a
  credential registered earlier no longer signs. To keep credentials between
  runs, use `--storage barrier`, with the `software` or the `tpm2`
  backend, after `xkey barrier init --strategy software`. The file is not encrypted; `--storage barrier` encrypts
  it. It lives in `~/.xkey/data/fido2` unless `--storage-path` names another
  directory.
- **`--backend tpm2`** — the credential is bound to this machine and cannot be
  copied off it. Unless `--storage barrier` is used, it lasts only as long as
  the daemon that created it. This is the part that makes automating its use reasonable.

There is no flag that satisfies user verification without a human. The PIN
you send with each ceremony is the verification; the authenticator reports it
because it checked it.

`--require-touch=false` with `--notify dialog` will pop a dialog nobody sees
whenever a ceremony arrives without a PIN. `--notify none` **without**
`--require-touch=false` will wait silently for a touch nobody was asked for,
then time out. Set both.

## Sending the PIN without a terminal

```
printf '%s' "$XKEY_PIN" | xkey auth login --pin-stdin \
    --server "$XKMS" --email agent-build@example.com
```

`auth register` and `auth login` take the authenticator's PIN from
`--pin-stdin`, then `XKEY_PIN`. There is no `--pin` value flag, because a value on the command line is visible to every other
process on the host via `ps`. Use `--pin-stdin`.

The same two sources drive `xkey unlock`, for an xkey instance that owns an
app lock (the GUI or headless app):

```
printf '%s' "$XKEY_PIN" | xkey unlock --pin-stdin
```

### If `unlock` keeps refusing

A wrong PIN over `unlock` is only allowed 8 times before it refuses outright,
whatever PIN you send next — a budget kept separately from, and in addition
to, the authenticator's own PIN retry counter. Each refusal tells you how many
attempts are left:

```
Error: unlock: failed: app_lock: invalid PIN (2 attempt(s) remaining)
```

Once it reaches zero, only a Security Officer can clear it:

```
xkey pin reset-lockout
```

That runs against the same data directory the daemon uses, so it works even
while the daemon is up and blocked — it does not go through the socket.

## Supplying a touch on demand

```
xkey touch
xkey touch --password upstream-portal
```

A synthetic touch: it approves the ceremony the daemon is waiting on. That is
how a ceremony with no PIN completes unattended — call it when the request is
pending, or in a loop, since a touch with nothing pending is a no-op unless the
daemon has a `--default-password` to type. With `--password` it types a named
vault entry — useful where the thing asking for a password is not a browser.

## A complete CI job

```
# Once per host: sudo xkey uhid setup (see "The flags"), and xkey tpm install.
# The first start on a new store sets the authenticator's PIN from stdin.
printf '%s' "$XKEY_PIN" | xkey fido2 --storage file --backend tpm2 \
    --set-pin-stdin --require-touch=false --notify none &

# Wait for the daemon, but not forever.
tries=0
until xkey fido2 status >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -ge 30 ] && { echo "xkey fido2 did not start" >&2; exit 1; }
    sleep 1
done

# $PIN is the server's SPKI pin; $XKEY_PIN is the authenticator's CTAP2 PIN.
printf '%s' "$XKEY_PIN" | xkey auth register --pin-stdin \
                   --server "$XKMS" --spki-pin "$PIN" \
                   --email agent-build@example.com
printf '%s' "$XKEY_PIN" | xkey auth login --pin-stdin \
                   --server "$XKMS" --email agent-build@example.com

export XKEY_IPC_SOCKET="$XDG_RUNTIME_DIR/xkey/xkey.sock"
xkmsctl --server "$XKMS" --token "$(xkey auth token --server "$XKMS")" key list
```

`auth register` needs a PIN on the authenticator; a new store has none,
which is why the first start passes `--set-pin-stdin`. That flag sets the
first PIN only: on a store that already holds one, `xkey fido2` refuses to
start, so a job that keeps its store between runs drops `--set-pin-stdin` after
the first. With `--storage file` and `--backend tpm2`, as here, a kept store
holds the PIN but no usable signing key, so each run registers again.

If `XKEY_PIN` is exported, the daemon also takes it as the Platform SRK PIN of
`--backend tpm2`, so it must be the PIN you enrolled with `xkey tpm srk enroll`.

`XKEY_IPC_SOCKET` is how the SDK finds the running xkey rather than wanting a
key file.

## What you are actually trading

`--require-touch=false` changes the credential from "a person has this and
touched it" to "this machine has this and knows its PIN". For an agent that is
the correct statement — the machine *is* the identity. On your laptop it is
not, which is why these flags are opt-in and default off.

Three consequences worth being clear-eyed about:

- **Anything that can open the IPC socket, while the authenticator is unlocked,
  can use the credential.** File permissions on
  `$XDG_RUNTIME_DIR/xkey/xkey.sock` are the access control.
- **The server cannot tell.** An automated login looks exactly like a human one,
  by design. If you need to distinguish them, give agents their own accounts.
- **The server is told the truth.** A ceremony that carried a PIN reports user
  verification; one that did not, does not, and a policy that requires it will
  refuse that credential. Nothing here fakes the flag.

`--cdp` deserves its own line: it connects to Chrome's debugging port (default `9222`),
which anything that reaches it can use to drive a Chrome virtual authenticator whose
presence and verification are simulated by Chrome. Loopback only, and off
outside tests.

## Headless browsers and automation

**Observed behaviour:** point a real browser at xkey's virtual authenticator
(`xkey fido2` over its native UHID/USB path, no `--cdp`) and `getInfo` reports
`uv=false`. Chrome reads that and raises its own native PIN dialog on every
`GetAssertion` that requests user verification — a dialog that lives in the
browser's UI, not on the wire, so nothing driving the page over CDP or a
WebDriver session can answer it. Registration can look like it works around
this because Chrome takes the `pinUvAuthToken` route there, but assertions
stop cold.

**An unsealed barrier does not set `uv=true`.** CTAP 2.1 §6.1.2/§6.2.2 define the UV flag as the
outcome of a verification method — PIN, biometric — performed *inside that
ceremony*, not a property inherited from an earlier, unrelated event such as
unsealing at startup; WebAuthn L2 §5.2.1 lets a relying party gate
`credProtect` level 3 credential selection and administrator enrolment on
that bit being true, and go-quicbaas does exactly that, so a fabricated
`uv=true` would satisfy those gates with no human anywhere in the ceremony
that produced it. The fix belongs on the client driving the browser, not in
the authenticator's answer to `getInfo`.

Two client-side ways to get past the dialog, depending on what the test
actually needs from the ceremony:

### (a) Chrome's own virtual authenticator, via CDP

Chrome DevTools Protocol's `WebAuthn` domain lets a test add a virtual
authenticator that Chrome trusts directly — once one is added, Chrome never
shows its native PIN/touch UI for that page, because the ceremony is answered
by the virtual authenticator instead of the platform stack. Set
`hasUserVerification: true` and `isUserVerified: true` on it and every
assertion carries a genuine (for the test) UV bit with no dialog:

Playwright:

```js
const context = await browser.newContext();
const page = await context.newPage();
const cdp = await context.newCDPSession(page);

await cdp.send('WebAuthn.enable');
const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: {
    protocol: 'ctap2',
    transport: 'internal',
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
  },
});

// … drive registration/login on the page as usual …

await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
```

Raw CDP (`chrome-remote-interface`, or any client of `ws://…/json` targets):

```js
const CDP = require('chrome-remote-interface');

const client = await CDP();
const { WebAuthn } = client;

await WebAuthn.enable();
const { authenticatorId } = await WebAuthn.addVirtualAuthenticator({
  options: {
    protocol: 'ctap2',
    transport: 'usb',
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
  },
});

// … navigate the page and run the WebAuthn ceremony …

await WebAuthn.removeVirtualAuthenticator({ authenticatorId });
await client.close();
```

This is a *different* mechanism from xkey's own `--cdp` bridge
([`../virtual-authenticator/user.md`](../virtual-authenticator/user.md#testing-in-a-browser-without-the-device)).
`--cdp` adds the same kind of Chrome virtual authenticator, copies xkey's
stored credentials into it, and saves the credentials Chrome creates to xkey's
`--storage`. Chrome answers the ceremony and simulates presence and
verification, so xkey asks for no PIN and no touch; xkey creates no virtual USB
device in this mode.
`WebAuthn.addVirtualAuthenticator` on its own needs no xkey instance at all —
Chrome supplies the authenticator entirely — which is the right tool when a
test only needs *a* working WebAuthn credential (exercising a relying
party's own registration/login flow) and has no reason to touch xkey.

### (b) Ask the relying party for `userVerification: "discouraged"`

If the flow under test does not need the UV bit, the simplest fix is on the
relying party's assertion options — no browser trick required, and it works
against real xkey hardware too:

```js
const options = {
  challenge: challengeFromServer,
  rpId: 'kms.example.com',
  allowCredentials: [{ id: credentialId, type: 'public-key' }],
  userVerification: 'discouraged',
};

const assertion = await navigator.credentials.get({ publicKey: options });
```

What the RP gives up: it cannot treat this assertion as evidence a
human was verified for that ceremony, only that a credential holder was
present. Any policy gated on UV — administrator enrolment, `credProtect`
level 3 selection, a step-up requirement — has to ask for
`userVerification: "required"` (or leave it at the WebAuthn default,
`"preferred"`, which most authenticators still satisfy) on the calls that
actually need it, and keep `"discouraged"` scoped to the flows that do not.

### `--auto-uv` does not exist, and would not help here anyway

`--auto-uv` on `xkey fido2` is rejected for the same
reason `uv=true`-from-unseal is rejected above: it would report verification
that had not happened. The trade that remains for machine identity is
`--require-touch=false` with a real PIN sent on every ceremony (see "The
flags", above) — the daemon still performs a verification, it just performs
it against a PIN the machine holds rather than a human touching a key. That
is a different trade from either recipe here: it changes what the
*credential* means (a machine identity, not a claim of human presence),
where the two recipes above only change how a *test* gets past a browser
dialog that is not answerable over CDP.

## One xkey per agent on a shared host

Give each agent its own home, and every command follows it:

```bash
export XKEY_HOME=$HOME/agents/builder/.xkey   # this agent's instance
xkey fido2 &                                   # listens on $XKEY_HOME/run/xkey.sock
xkey fido2 status                              # the Socket: line names the socket you reached
xkey extension install chrome --profile-dir "$HOME/agents/builder/chrome"
```

The last command pairs that Chrome profile with this instance only. To target an
instance explicitly, pass `--socket` or set `XKEY_IPC_SOCKET`.

## Provision an agent instance

Setting up a new agent's instance by hand means running `barrier init`, the
PIN service, `fido2 init-token`, `piv generate` for each slot and `ssh keys
generate` separately. `xkey provision --agent <name>` runs all of it in one
non-interactive call:

```bash
export XKEY_SO_PIN="$SO_PIN"
export XKEY_BARRIER_PASSWORD="$BARRIER_PASSWORD"
printf '%s' "$USER_PIN" | xkey provision --home "$HOME/agents/builder/.xkey" \
    --agent builder --pin-stdin
```

A target home is required, explicitly: `--home`, or an inherited
`XKEY_HOME`. There is no fallback to xkey's default home (`~/.xkey`) —
provisioning into your own default home by accident is exactly the mistake
this command exists to prevent.

It takes three separate secrets, each through the input xkey already uses
for it elsewhere — never one standing in for another:

- **User PIN** (`--pin-stdin`/`XKEY_PIN`) becomes the host PIN service's
  User PIN.
- **SO PIN** (`--so-pin-stdin`/`XKEY_SO_PIN`) becomes both the host PIN
  service's SO PIN and the FIDO2 authenticator's own, separate Security
  Officer PIN.
- **Barrier password** (`--barrier-password-stdin`/`--barrier-password-file`/
  `XKEY_BARRIER_PASSWORD`, or a prompt when run at a terminal) initializes
  the barrier.

Making the SO PIN equal the user PIN would erase the separation the host PIN
service exists to enforce — the SO can reset or unblock the user, but the
user cannot reset the SO — so this command requires all three and refuses by
name if one is missing, rather than reusing another. Standard input is one
stream, so only one of the three flags above can read from it in a single
call. Give the other two another way: a PIN as an environment variable, the
barrier password as a file or an environment variable. This command cannot read
a PIN from a file.

Running it again against an already-provisioned home refuses unless you add
`--force`, in which case it does whatever is still needed (PIN, FIDO2, PIV)
and reports the SSH step as skipped. To add an SSH key to such a home, run
`xkey ssh keys generate`. It takes the barrier password if the barrier needs
one.

Add `--chrome-profile-dir <dir>` to also pair a Chrome profile in the same
call, and `--json` for scripting:

```bash
export XKEY_SO_PIN="$SO_PIN"
export XKEY_BARRIER_PASSWORD="$BARRIER_PASSWORD"
printf '%s' "$USER_PIN" | xkey provision --home "$HOME/agents/builder/.xkey" \
    --agent builder --pin-stdin \
    --chrome-profile-dir "$HOME/agents/builder/chrome" --json
```

The report — human-readable or JSON — names the `XKEY_HOME` export line, the
socket path, the FIDO2 AAGUID and token state, the PIV slots that were set
up, and the SSH public key and fingerprint. It never prints a secret.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| the ceremony hangs, then times out | a touch was required and nobody supplied it: no PIN on the ceremony, or `--require-touch` still on | send the PIN with `--pin-stdin` and run with `--require-touch=false`; or answer with `xkey touch` |
| the relying party refuses the credential for lacking user verification | the ceremony carried no PIN, so no verification happened | set a PIN on the authenticator and send it with the ceremony |
| a dialog nobody sees | `--notify dialog` in an unattended context | `--notify none`, or `--notify log` to keep a record |
| `daemon is not running` | the daemon is not running, or `--socket` disagrees | start `xkey fido2`; check the path |
| the SDK will not authenticate | `XKEY_IPC_SOCKET` unset or wrong | export it |
| credentials gone after the job restarts | `--storage memory`, or `--storage file` with the `software` or `tpm2` backend | use `--storage barrier` |
| the PIN turned up in a CI log | a leftover `--pin <value>` in a script | switch to `--pin-stdin` — `auth`, `unlock` and `provision` have no `--pin` flag at all (on `xkey fido2`, `--pin` is only the on/off switch for PIN support) |
| `unlock` refuses every PIN, even one you know is right | the unlock-attempt budget hit zero | `xkey pin reset-lockout` against the daemon's data directory |
| it works locally, not in the container | `$XDG_RUNTIME_DIR` differs, or no TPM | set `--socket` explicitly; check the backend |

## Where to go next

- The authenticator itself: [`../virtual-authenticator/user.md`](../virtual-authenticator/user.md)
- Enrolling and signing in headlessly: [`../headless-webauthn/user.md`](../headless-webauthn/user.md)
- The password vault behind `xkey touch --password`: [`go-xkms/docs/password-vault/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/password-vault/user.md)
