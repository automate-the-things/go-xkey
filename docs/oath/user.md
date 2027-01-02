# OATH TOTP/HOTP — User Guide

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Add a credential

Once a barrier exists, each command needs the barrier password (see
[At-rest protection](#at-rest-protection)). The piped examples below cannot
prompt for it, because standard input carries the secret: also pass
`--barrier-password-file` or set `XKEY_BARRIER_PASSWORD`.

```bash
# Easiest: scan the QR code a service shows on screen
xkey oath scan --name "GitHub"

# Or paste the secret directly (there is no --secret value flag; it is
# read from standard input or XKEY_OATH_SECRET)
echo JBSWY3DPEHPK3PXP | xkey oath add --name "GitHub" --secret-stdin --issuer "GitHub"

# Or paste the otpauth:// URI from the QR code
xkey oath add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" --name "GitHub"

# Keep a credential with a configured backend (e.g. a PKCS#11 token "token1")
echo JBSWY3DPEHPK3PXP | xkey oath add --name "VPN" --secret-stdin --backend token1
```

Without `--name`, a credential from a QR code or URI is named after its
issuer and account, here `GitHub (user@example.com)`. `generate` and
`remove` need the credential's full name (any case), so run `xkey oath
list` to see the exact name. They also accept the credential's ID, which
`list` does not print: the name in lower case for a credential added with
`--name` and a secret, and `issuer:account` in lower case for one added from
a QR code or URI, even with `--name` (or just the issuer or account when the
other is empty).

`add` and `scan` take `--backend`. Without it, a credential goes to
`backends.defaults.oath` in the config, else `software`. `list`, `generate`
and `remove` work across every backend.

## Generate a code

```bash
xkey oath generate "GitHub"
# 123456  (expires in 15s)

xkey oath generate --all
```

In the app, the OATH view shows the code of each TOTP account and renews it
when its period ends. A HOTP account has a **Next code** button instead: each
click makes one code and uses one counter value, so click only when you need a
code. The backend selector filters the list and also chooses where a new
account is stored. With **All Backends**, a new account goes to the default
backend.

## List credentials

```bash
xkey oath list

# Reveal secrets (for backup)
xkey oath list --secrets

# Export as otpauth:// URIs (for regenerating a QR code)
xkey oath list --uri
```

## Remove a credential

```bash
xkey oath remove "GitHub"
xkey oath remove --force "GitHub" "AWS"
```

## At-rest protection

After `xkey barrier init`, `xkey oath` at the default store location keeps
credentials in the barrier, and each command needs the barrier password: a
terminal prompt, `--barrier-password-file`, `--barrier-password-stdin` or
`XKEY_BARRIER_PASSWORD`. That holds for a barrier created with `xkey barrier
init --strategy software`. A `tpm2` barrier made by `xkey barrier init` opens for `xkey oath` only
through an enrolled TPM auto-unseal policy (`xkey tpm policy auto-unseal`); the
barrier password does not open it. With the policy enrolled the command
unseals through the TPM but still asks for a password, so in scripts set
`XKEY_BARRIER_PASSWORD` to any value. See
[seal/user.md](../seal/user.md) to set the barrier up.

Credentials already in `oath.json` are not moved into the barrier. Before
`xkey barrier init`, take a copy with `xkey backup create`, or list them
with `xkey oath list --secrets`; afterwards add each one again (see
[Migrate credentials to a new machine](#migrate-credentials-to-a-new-machine)),
then delete the old file.

Without a barrier,
credentials are stored as plain JSON at `~/.xkey/data/oath.json` for the
`software` backend, with one `oath@<backend>.json` beside it for each other
backend (or wherever `--store` points; an explicit `--store` never uses the
barrier). `XKEY_DATA_DIR` moves the data directory. Protect those files with filesystem permissions.

## Migrate credentials to a new machine

Use `xkey backup create` and `xkey backup restore`: they carry OATH
credentials, each back to the backend it came from.

`xkey oath list --uri` followed by `xkey oath add --uri` is not a faithful
copy. The URI holds only the issuer and the account name, not the name or
the backend shown by `list`, and a credential added with `--name` and a
secret has no account name. Such a credential's URI gives its issuer as the
name (only with no issuer is the name empty, which `add` refuses), and two of them with the same issuer get the same ID,
so the second `add --uri` fails as a duplicate even with `--name`. To
re-add one by hand, read its secret, name, issuer and backend from `xkey
oath list --secrets` and add it again with the secret, `--name`, `--issuer`
and `--backend` (and `--type`, `--algorithm`, `--digits` or `--period`
where `list` shows a value other than the default; `add` has no counter
flag, so an HOTP credential restarts at counter 0). A URI whose label has an
account name works with `add --uri`; pass `--name` and `--backend` to keep
the name and backend. `list --uri` escapes the label twice, so an account
name with a space or another character that needs escaping comes back with
the escape (`%20`) in it: re-add such a credential by hand as above.

```bash
# On the old machine
xkey oath list --secrets

# On the new machine, for each credential
echo JBSWY3DPEHPK3PXP | xkey oath add --name "VPN" --issuer "Corp" --secret-stdin --backend token1
```

## Back up credentials

```bash
xkey backup create         # an encrypted backup that keeps names and backends
xkey oath list --secrets   # shows each secret in the listing
xkey oath list --uri       # adds each otpauth:// URI, for a QR code; see above before re-adding from it
```
