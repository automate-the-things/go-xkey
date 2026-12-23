# OATH TOTP/HOTP — User Guide

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Add a credential

```bash
# Easiest: scan the QR code a service shows on screen
xkey oath scan

# Or paste the secret directly (there is no --secret value flag; it is
# read from standard input or XKEY_OATH_SECRET)
echo JBSWY3DPEHPK3PXP | xkey oath add --name "GitHub" --secret-stdin --issuer "GitHub"

# Or paste the otpauth:// URI from the QR code
xkey oath add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

# Keep a credential with a configured backend (e.g. a PKCS#11 token "token1")
echo JBSWY3DPEHPK3PXP | xkey oath add --name "VPN" --secret-stdin --backend token1
```

Without `--backend`, a credential goes to `backends.defaults.oath` in the
config, else `software`. `list`, `generate` and `remove` work across every
backend.

## Generate a code

```bash
xkey oath generate "GitHub"
# 123456  (expires in 15s)

xkey oath generate --all
```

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

Once you run `xkey barrier init`, every `xkey oath` command at the default
store location encrypts credentials transparently — nothing else to do. See
[seal/user.md](../seal/user.md) to set the barrier up (including
TPM auto-unseal, so an agent never needs a password). Without a barrier,
credentials are stored as plain JSON at `~/.xkey/data/oath.json` for the
`software` backend, with one `oath@<backend>.json` beside it for each other
backend (or wherever `--store` points; an explicit `--store` never uses the
barrier). `XKEY_DATA_DIR` or the `data_dir` config key moves the data
directory. Protect those files with filesystem permissions.

## Migrate credentials to a new machine

```bash
# On the old machine: list prints a block per credential; keep the URI lines
xkey oath list --uri

# On the new machine, for each URI
xkey oath add --uri "otpauth://totp/..."
```

`xkey backup create` and `xkey backup restore` also carry OATH credentials,
each back to the backend it came from.

## Back up credentials

```bash
xkey oath list --secrets   # shows each secret in the listing
xkey oath list --uri       # adds each otpauth:// URI, re-importable with oath add --uri
```
