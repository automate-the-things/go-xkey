# Agent Automation — CLI

> **Status: NORMATIVE** · Feature: `agent-automation` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. This feature is a set of flags and two verbs rather than a
command group of its own.

## The daemon flags that make automation possible

On `xkey fido2` ([`../virtual-authenticator/cli.md`](../virtual-authenticator/cli.md)):

| Flag | Default | Use it when |
|---|---|---|
| `--require-touch=false` | `true` | nobody is there to touch; the PIN on the ceremony stands in |
| `--notify none` | `dialog` | nobody is there to see a prompt |
| `--notify log` | `dialog` | nobody is there, but you want a record |
| `--cdp` | `false` | driving a browser in tests |
| `--default-password` | `""` | a bare touch should type a specific password |
| `--pin-stdin`, `--pin-file`, `XKEY_PIN` | none | `--backend tpm2` under a service manager: the user PIN that authorizes the Platform SRK, with nobody at a prompt |

`--notify` also takes `passive` (a desktop notification). `--pin-stdin` and
`--set-pin-stdin` cannot both read standard input in one invocation.

```
xkey fido2 --storage file --storage-path "$XDG_DATA_HOME/xkey" \
           --backend tpm2 --require-touch=false --notify none
```

There is no flag that satisfies user verification without a human. The PIN
sent with each ceremony is the verification, and the daemon reports it
because it checked it.

## The PIN on the ceremony

`xkey auth register`, `xkey auth login`, `xkey unlock` and `xkey provision`
take the user PIN two ways, resolved by `resolvePINInput`
(`cmd/xkey/cmd/pin_input.go`), in precedence order:

| Source | Notes |
|---|---|
| `--pin-stdin` | read the PIN from standard input |
| `XKEY_PIN` | environment variable |

```
printf '%s' "$XKEY_PIN" | xkey auth login --pin-stdin \
    --server "$XKMS" --email agent-build@example.com
```

Use `--pin-stdin`. There is no `--pin` value flag: a
value on the command line is visible to every other process on the host via
`ps`, which is a wider audience than the IPC socket or the server connection
the PIN is usually headed for. `--spki-pin` is the server's public-key pin, an
unrelated value flag on `xkey auth register` — it never carries a credential, only a
fingerprint, and is recorded on the server entry for later runs.

## `xkey unlock`

For an xkey instance that owns an app lock — the GUI or the headless app.
`xkey fido2` owns none.

| Flag | Type | Default | Notes |
|---|---|---|---|
| `--pin-stdin` | bool | `false` | read the PIN from standard input |
| `--socket` | string | auto-detect | IPC socket path (a global flag; `XKEY_IPC_SOCKET` sets it too) |

Without `--pin-stdin` the PIN comes from `XKEY_PIN`; with neither, `unlock`
refuses with `unlock: a PIN is required (--pin-stdin or XKEY_PIN)`.

```
printf '%s' "$XKEY_PIN" | xkey unlock --pin-stdin
```

### The unlock-attempt budget

A wrong PIN over `unlock` is counted against its own budget of 8 attempts
(`AppLockPINMaxAttempts`), independent of and in addition to whatever counter
the PIN backend or hardware strategy keeps. It exists because
that other counter is not always reachable: the software PIN backend keeps
none of its own, and a sealed barrier's counter lives behind the very barrier
the PIN is trying to open. The budget is persisted outside the barrier, at
`<dataDir>/pin/unlock_attempts`, so it survives a daemon restart and is
enforced even while the barrier stays sealed.

A rejection reports the attempts left, both in the printed error and in the
IPC response's `remaining_attempts` field, for a script to act on without
parsing prose:

```
$ printf '%s' "wrong" | xkey unlock --pin-stdin
Error: unlock: failed: app_lock: invalid PIN (5 attempt(s) remaining)
```

Once the budget reaches zero, `unlock` refuses outright — the PIN is not
evaluated at all — until a Security Officer resets it:

```
xkey pin reset-lockout
```

`xkey pin set-user` does not clear it on a software PIN store: it refuses when a
user PIN already exists.

`reset-lockout` runs against the daemon's own data directory, not through the
socket: the daemon and the CLI invocation are different processes, and the budget is
a file both reach independently, not daemon state the CLI can only poke over
IPC.

### `unlock` confirms the state it reports

`unlock` prints what it released, for example `Unlocked: app lock, barrier`,
and exits zero only when the daemon confirms it is unlocked afterwards.
Specifically:

| Daemon outcome | Exit | Output |
|---|---|---|
| unlock granted, daemon reports unlocked | `0` | `Unlocked: …` |
| unlock granted, daemon still reports locked | non-zero | `unlock: the daemon is still locked` |
| unlock released the app lock, barrier still sealed | non-zero | `unlock: incomplete: still locked: …`, then what did unlock |
| unlock refused | non-zero | `unlock: failed: <the daemon's reason>` |
| no daemon at the socket | non-zero | `unlock: daemon is not running` |
| daemon owns no app lock (e.g. `xkey fido2`) | `0` | `Unlocked` plus `Lock state could not be confirmed: this daemon does not report one` |

So a script may gate on the exit code:

```
if ! printf '%s' "$XKEY_PIN" | xkey unlock --pin-stdin; then
    echo "still locked - do not start the ceremony" >&2
    exit 1
fi
```

`xkey fido2 status` reports the same state, and the two agree. A locked
authenticator refuses CTAP2 operations with `operation denied`, which reads as
a declined touch rather than a lock — which is why `unlock` must not report a
success it has not confirmed.

### The PIN `unlock` checks is the one `xkey pin status` names

`unlock`'s PIN goes to the same governing backend as `xkey pin verify --type
user` and the GUI's own unlock — software, TPM2 or PKCS#11, resolved once
per data directory and recorded at `<dataDir>/pin/strategy`.
A device provisioned through the desktop GUI's TPM2 wizard, then driven
headlessly from a container or CI runner with no TPM reachable, has a
governing strategy the automation host cannot serve. `xkey extension serve`
resolves it once at startup and refuses to come up at all rather than
starting against a different backend than the one that governs the device
— so `unlock` against such a host fails with `unlock: daemon is not running`, not a live
PIN rejection. `xkey pin verify` (no daemon involved) refuses per call with
a typed error naming the unreachable strategy, for the same reason. Run
`xkey pin status` first to see which backend governs before scripting
against a device you did not provision yourself; a `tpm2` answer on a host
with no TPM device means the automation cannot authenticate there, full
stop — there is no software fallback to reach for.

## `xkey touch`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--password` | string | `""` | name of the password to type |
| `--socket` | string | auto-detect | IPC socket path (global flag) |

```
xkey touch
xkey touch --password upstream-portal
```

A synthetic touch: it approves the daemon's pending user-presence request. That
is how a ceremony that carries no PIN completes unattended — a script calls
`xkey touch` when the request is pending, or in a loop, since a touch with
nothing pending is a no-op as long as the daemon has no `--default-password`
(with one, a bare touch types it). With `--password` it types the named entry
from the vault through the keyboard layer — which is how a non-browser context
gets a stored password.

## `xkey agent`

Not part of this feature, despite the name. `xkey agent` manages the agent
server on the master machine, which accepts enrolled remote devices and
proxies their requests to local xkey services (`cmd/xkey/cmd/agent.go`,
`cmd/xkey/cmd/agent_verbs.go`). Its verbs are `start`, `stop`, `status`,
`code`, `pending`, `approve <request-id>`, `reject <request-id>` and
`remove <agent-id>`; every verb and flag is in
[`../agent/cli.md`](../agent/cli.md).

## `xkey provision`

Runs the whole first-time setup for one agent's instance — barrier init, the
host PIN service, the FIDO2 authenticator's Security Officer PIN, all four
primary PIV slots (9a, 9c, 9d, 9e), and an SSH key — in one non-interactive
call (`cmd/xkey/cmd/provision.go`). It calls the same service-layer
functions `barrier init`, `pin set-so`/`set-user`, `fido2 init-token`, `piv
generate` and `ssh keys generate` each already call; there is no separate
implementation of any of those ceremonies.

| Flag | Type | Default | Notes |
|---|---|---|---|
| `--home` | string | `""` | target xkey home; `XKEY_HOME` is used if this is empty; one of the two is required |
| `--agent` | string | `""` | the agent's display name (required) |
| `--force` | bool | `false` | provision a home that is already initialized |
| `--pin-stdin` | bool | `false` | read the user PIN from standard input |
| `--so-pin-stdin` | bool | `false` | read the SO PIN from standard input |
| `--barrier-password-stdin` | bool | `false` | read the barrier password from standard input |
| `--barrier-password-file` | string | `""` | read the barrier password from a file (first line) |
| `--chrome-profile-dir` | string | `""` | also pair a Chrome profile with this instance |
| `--json` | bool | `false` | print the report as JSON |

```
export XKEY_SO_PIN="$SO_PIN"
export XKEY_BARRIER_PASSWORD="$BARRIER_PASSWORD"
printf '%s' "$USER_PIN" | xkey provision --home ~/agents/agent-a/.xkey \
    --agent agent-a --pin-stdin
```

There is no `--pin` or `--so-pin` value flag, for the same reason as
everywhere else in this feature: `XKEY_PIN` and `XKEY_SO_PIN` are the
environment fallbacks. Neither `--home` nor an inherited `XKEY_HOME` falls
back to xkey's own default home resolution (`~/.xkey`) — provisioning into
the operator's own default home by accident is exactly the failure this
command exists to prevent on a host running one xkey instance per agent.

This command takes three separate secrets, each through the exact input
xkey already uses for it elsewhere:

| Secret | Source (in precedence order) | Becomes |
|---|---|---|
| User PIN | `--pin-stdin`, then `XKEY_PIN` (`resolvePINInput`) | the host PIN service's User PIN |
| SO PIN | `--so-pin-stdin`, then `XKEY_SO_PIN` (`resolveSOPINInput`) | both the host PIN service's SO PIN and the FIDO2 authenticator's own, separate Security Officer PIN |
| Barrier password | `--barrier-password-stdin`, `--barrier-password-file`, `XKEY_BARRIER_PASSWORD`, then an interactive prompt on a terminal (`resolveBarrierPassword`) | the barrier's password |

Making the SO PIN equal the user PIN would erase the SO/user separation the
host PIN service exists to enforce (the SO can reset or unblock the user;
the user cannot reset the SO), so `xkey provision` never does that: all
three secrets are required, and a missing one refuses with its own typed
error (`ErrProvisionUserPINRequired`, `ErrProvisionSOPINRequired`,
`ErrProvisionBarrierPasswordRequired`) naming which one — never a fallback
to one of the other two. Standard input is one stream, so only one of the
three flags above may read from it in a single invocation; supply the other
two another way: a PIN by its environment variable, the barrier password by
file or environment variable. `xkey provision` has no flag that reads a PIN
from a file.

`--force` provisions an already-initialized home instead of refusing. It
completes every step that still can run (PIN, FIDO2, PIV) and reports SSH key
generation as skipped rather than failing the whole command: this command
generates an SSH key only on a fresh home, before its own barrier step runs.
On an initialized home, generate one with `xkey ssh keys generate`, which
takes the barrier password if the barrier needs one (see [`../ssh/cli.md`](../ssh/cli.md)).

The report (human-readable, or `--json`) names the `XKEY_HOME` export line,
the resolved IPC socket path, the FIDO2 AAGUID and token state, the PIV slots
that were set up, and the SSH public key and fingerprint. It never prints a
secret.

## A complete CI setup

```
# Once per host: sudo xkey uhid setup, and xkey tpm install for --backend tpm2.
# 1. the authenticator, unattended: a PIN-verified ceremony asks for no touch.
#    The first start on a new store sets the authenticator's PIN from stdin.
printf '%s' "$XKEY_PIN" | xkey fido2 --storage file --storage-path "$XDG_DATA_HOME/xkey" \
           --backend tpm2 --set-pin-stdin --require-touch=false --notify none &
tries=0
until xkey fido2 status >/dev/null 2>&1; do
    tries=$((tries + 1)); [ "$tries" -ge 30 ] && exit 1
    sleep 1
done

# 2. trust the server's CA once, then enrol and sign in, sending the PIN each time
xkey trust add ca-chain.crt --purpose user-ca --source "file:ca-chain.crt"
printf '%s' "$XKEY_PIN" | xkey auth register --pin-stdin --server "$XKMS" \
                   --email agent-build@example.com
printf '%s' "$XKEY_PIN" | xkey auth login --pin-stdin --server "$XKMS" \
                   --email agent-build@example.com

# 3. use it
export XKEY_IPC_SOCKET="$XDG_RUNTIME_DIR/xkey/xkey.sock"
xkmsctl --server "$XKMS" --token "$(xkey auth token --server "$XKMS")" key list
```

Step 1's flags are the automation. `--set-pin-stdin` sets the first PIN only: on
a store that already holds one, `xkey fido2` refuses to start, so drop the flag
after the first run. If `XKEY_PIN` is exported, the daemon also takes it as the
Platform SRK PIN of `--backend tpm2`, so it must be the PIN you enrolled with
`xkey tpm srk enroll`. Step 2 sends the authenticator PIN with each
ceremony; the daemon verifies it, sets UV because it did, and asks for no touch
because `--require-touch` is off. Step 2's `trust add` is what lets `auth`
verify the server by its CA. With no CA bundle, pass `--spki-pin` to
`auth register` instead: the pin is saved when the server is first registered,
and `auth login` uses it. Or pass `--tls-ca ca-chain.crt` to both commands to
trust the file without adding it to the store. Step 3's environment variable is how the SDK finds the running xkey
instead of wanting a key file.

The variant with no PIN (`xkey fido2 --pin=false …`) needs presence supplied
instead: run `xkey touch --socket "$XDG_RUNTIME_DIR/xkey/xkey.sock"` in a loop
beside the ceremony. The credential it produces carries no user verification,
and a relying party that requires UV will refuse it.

## What you are trading

`--require-touch=false` turns "a person has this key and touched it" into "this
machine has this key and knows its PIN". With `--backend tpm2` that is a
machine-bound credential that can act on its own — which is what you want for
an agent, and is the reason not to run these flags on a workstation.

Anything that can open the IPC socket while the authenticator is unlocked can
use the credential. The socket's file permissions are the access control.

## Exit codes

`0` on success. Non-zero for a wrong or missing PIN, a socket that is not there
(the daemon is not running, or `--socket` disagrees), or a ceremony that timed
out because a touch was required and nobody supplied it.

## Parity coverage

The `go-xkms` parity runner covers `xkmsctl`. This feature is covered by
this repository's `test/xkmsd/logins` — a suite that only runs at all because the
automation works — plus the xkey IPC and agent-lifecycle unit suites.
