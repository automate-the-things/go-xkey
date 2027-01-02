# Headless WebAuthn — User Guide

> **Status: NORMATIVE** · Feature: `headless-webauthn` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this is for

Signing in with a security key, with no browser and nobody present. It is how an
agent, a CI job or a daemon gets a real credential instead of a token sitting in
a file.

## Prerequisites

- An attached security key or a running `xkey fido2` daemon — it holds the
  credential. See
  [`../virtual-authenticator/user.md`](../virtual-authenticator/user.md).
- The server's URL and its **SPKI pin**.
- A server that accepts new accounts. `--setup-token` does not change that.
- The authenticator's **CTAP2 PIN**, if it has one. The quick-setup wizard sets
  one, so on a default install you need it.

## Enrolling

```
xkey auth register \
    --server https://kms.example.com:8443 \
    --spki-pin "$SPKI_PIN" \
    --email agent-build@example.com --display-name "Build agent"
```

Two things people get wrong here:

**Pass `--spki-pin`.** At enrolment you may not have the CA bundle yet. Without
the pin you are creating a credential for whatever answered.

**Pass `--email`.** It is the canonical login key the server resolves the
account by, and it has no default: an OS account name (in a container usually
`root` or a bare number) is a different identifier, and the command refuses it
before it connects.

## When your key has a PIN

There is no browser here to prompt you, so a key with a PIN set refuses the
ceremony until you supply it. Pipe it in — that keeps it out of the process list
and your shell history:

```
printf '%s' "$CTAP_PIN" | xkey auth register --pin-stdin \
    --server https://kms.example.com:8443 \
    --spki-pin "$SPKI_PIN" --email agent-build@example.com
```

`XKEY_PIN` works too. There is no `--pin` flag: a PIN on the command line can be
read out of `ps` by anyone on the machine.

If you leave the PIN out, the command tells you so by name rather than reporting
a CTAP error. If you get it wrong, it tells you how many attempts remain. **Do
not keep guessing**: after too many wrong PINs in a row the key needs a power
cycle, and a key that runs out of attempts needs a factory reset that destroys
the credentials on it.

A key with no PIN configured needs none of this and works as before.

## Signing in

```
printf '%s' "$CTAP_PIN" | xkey auth login --pin-stdin \
    --server https://kms.example.com:8443 --email agent-build@example.com
xkey auth status
```

Drop the `--pin-stdin` pipe if your authenticator has no PIN.

Then use the session anywhere:

```
export TOKEN=$(xkey auth token --server https://kms.example.com:8443)
xkmsctl --server https://kms.example.com:8443 --token "$TOKEN" key list
```

When the session expires, run `xkey auth login` again: a WebAuthn session has
no refresh token, so `xkey auth refresh --server URL` works only for `--piv`
sessions. `xkey auth logout --server URL` ends a session. For a `--piv`
session, both refuse to send its tokens to a server with another key, or when
the session does not record its server. They need no registration of the server.
A server whose CA is not in a trust store needs `--tls-ca` here as well.

## The PIV alternative

If the server already trusts a certificate in one of your PIV slots:

```
xkey auth login --server https://kms.example.com:8443 --piv --slot 9a --backend pkcs11
```

This is mTLS rather than WebAuthn — a different kind of evidence for the same
outcome.

## A CI job, start to finish

A normal user cannot open `/dev/uhid`, so the daemon fails until the host is
set up once, as root:

```
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
# log out and back in (or start a new login session for the CI user)
```

Then, in the job:

```
# $SPKI_PIN is the server's SPKI pin; $CTAP_PIN is the authenticator's CTAP2 PIN.
# First run on a new store: --set-pin-stdin gives it its first PIN.
printf '%s' "$CTAP_PIN" | xkey fido2 --storage file --backend software \
    --set-pin-stdin --require-touch=false --notify none &
tries=0
until xkey fido2 status >/dev/null 2>&1; do
    tries=$((tries + 1)); [ "$tries" -ge 30 ] && exit 1
    sleep 1
done

printf '%s' "$CTAP_PIN" | xkey auth register --pin-stdin \
                   --server "$XKMS" --spki-pin "$SPKI_PIN" \
                   --email agent-build@example.com
printf '%s' "$CTAP_PIN" | xkey auth login --pin-stdin \
                   --server "$XKMS" --email agent-build@example.com

xkmsctl --server "$XKMS" --token "$(xkey auth token --server "$XKMS")" key list
```

The store is `~/.xkey/data/fido2` unless `--storage-path` names another
directory. A new store has no PIN, and `auth register --pin-stdin` against it
fails with PIN-not-set, so the first daemon start seeds one with
`--set-pin-stdin`. That flag sets the first PIN only: on a store that already
holds a PIN the daemon refuses to start, so a job that reuses its store drops
`--set-pin-stdin` from the second run on. The wait loop holds the job until the
daemon answers, and gives up after 30 seconds.

The job registers and logs in while one daemon runs. A job that reuses its
store in a later run also needs the signing key: with `--storage file` the
`software` backend keeps the PIN and the credential record but holds the key
in memory, so after a restart the credential no longer signs. To reuse a
credential across runs, run `xkey barrier init --strategy software` once for
the CI user and start
the daemon with `--storage barrier`, supplying the barrier password with
`--barrier-password-file` or `XKEY_BARRIER_PASSWORD` (standard input already
carries the CTAP2 PIN).

Do not name the CTAP2 PIN variable `XKEY_PIN` in the job's environment: with
`--backend tpm2`, the daemon reads `XKEY_PIN` as the Platform SRK PIN.

The PIN sent with each ceremony is the user verification, and
`--require-touch=false` tells the daemon not to ask for a touch on top of it.
`--notify none` stops it prompting for someone who is not there. Both flags are
right here and wrong on a laptop. There is no flag that reports a verification
nobody performed: a ceremony that carries no PIN waits for `xkey touch`, and
its credential is registered without user verification.

`--backend tpm2` would make the key impossible to copy off the machine, but it
needs more setup, and keeps its keys across a daemon restart only with
`--storage barrier` and the same TPM. Before using it, run `xkey tpm install` and, if you want an SRK PIN,
`xkey tpm srk enroll`; give the CI user access to `/dev/tpmrm0`; and pass the
SRK PIN with `--pin-file`, because standard input carries the CTAP2 PIN.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| SPKI pin mismatch | the server did not verify | **stop.** Confirm the pin out of band |
| "no FIDO2 authenticator available" | no security key attached and no `xkey fido2` daemon running | start it first |
| a bare 401 with no detail | intentional — the server does not say why | read the client's error, then the server log |
| the server does not have the login route | WebAuthn is not configured there, or for `--piv` no token issuer is | server-side |
| it hangs at login | the authenticator is waiting for a touch: no PIN was sent, or `--require-touch` is still on | send the PIN with `--pin-stdin` and run the daemon with `--require-touch=false`; or answer with `xkey touch` |
| the token works, then stops | the session expired | `xkey auth login` again; `xkey auth refresh --server URL` renews only `--piv` sessions |
| refresh or logout says the server has a different key, or that the session does not record it | the server's key changed, or the stored session does not name the server that issued it | find out why the key changed. For refresh, then run `xkey auth login --piv` again with the options of the first login. For logout, first have the old session ended at the server |
| 429 | login rate limiter | back off |

## Where to go next

- The authenticator holding the credential: [`../virtual-authenticator/user.md`](../virtual-authenticator/user.md)
- Running unattended: [`../agent-automation/user.md`](../agent-automation/user.md)
- Getting the SPKI pin and the CA bundle: [`../platform-trust/user.md`](../platform-trust/user.md)
- The server side: [`go-xkms/docs/webauthn/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/user.md)
