# OATH TOTP/HOTP — CLI

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Every flag below is read from `cmd/xkey/cmd/oath.go`'s `init()` and matches
`xkey oath <verb> --help` built from this checkout.

## `xkey oath add`

| Flag | Default | Description |
|---|---|---|
| `--name` | (required unless `--uri` supplies one) | Credential name (e.g., "GitHub") |
| `--issuer` | | Service issuer name |
| `--secret-stdin` | `false` | Read the base32-encoded secret key from standard input |
| `--uri` | | `otpauth://` URI (from a QR code) |
| `--type` | `totp` | `totp` or `hotp` |
| `--algorithm` | `SHA1` | `SHA1`, `SHA256`, `SHA512` |
| `--digits` | `6` | `6`, `7`, or `8` |
| `--period` | `30` | TOTP time step, seconds |
| `--store` | `~/.xkey/data/oath.json` (resolved via `resolveDataDir`) | Store path. An explicit value always selects a plain file, bypassing the barrier — see [architecture.md](architecture.md) |
| `--backend` | `backends.defaults.oath`, else `software` | Backend to store the credential in; any OATH-capable backend in the unified config (`software`, or a `backends.local` entry of category `software` or `pkcs11`). An unknown name is refused with an error naming it |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input, when the default store resolves to the barrier |
| `--barrier-password-file` | | Read the barrier password from a file (first line) |

There is no `--secret` or `--barrier-password` value flag: a value on the
command line is visible to every other process on the host via `ps`. The
secret comes from `--secret-stdin` or `XKEY_OATH_SECRET`; the barrier
password from `--barrier-password-stdin`, `--barrier-password-file`, or
`XKEY_BARRIER_PASSWORD`. Once a barrier exists, every `oath` verb asks for
the barrier password (`resolveSecretStoreBackend`, `barrier_store.go`). A
piped secret occupies standard input, so with a password-sealed barrier the
piped examples below also need `--barrier-password-file` or
`XKEY_BARRIER_PASSWORD`.

`--barrier-password-stdin` reads all of standard input (`stdinReader`,
`pin_input.go`), and so does `--secret-stdin`: given together, whichever is
read second finds standard input empty and fails. The `remove` and `scan`
confirmations read the same standard input, so with
`--barrier-password-stdin` pass `remove --force` or `scan --yes`; otherwise
`remove` finds no answer and skips each credential, and `scan`'s prompt,
which comes before the store opens, takes the first line of standard input
(the password) as its answer: anything but empty, `y` or `yes` prints
`Cancelled.` and exits 0 with nothing added, and a password without a
trailing newline fails with `failed to read input`. `--barrier-password-file` and
`XKEY_BARRIER_PASSWORD` leave standard input free.

```bash
echo JBSWY3DPEHPK3PXP | xkey oath add --name "GitHub" --secret-stdin --issuer "GitHub"
XKEY_OATH_SECRET=JBSWY3DPEHPK3PXP xkey oath add --name "AWS" --algorithm SHA256 --digits 8
echo JBSWY3DPEHPK3PXP | xkey oath add --name "MyService" --secret-stdin --type hotp
xkey oath add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" --name "GitHub"
xkey oath add --uri "otpauth://totp/..." --name "My GitHub"
echo JBSWY3DPEHPK3PXP | xkey oath add --name "VPN" --secret-stdin --backend token1
```

A credential name or ID must be unique across every backend. Without
`--name`, a URI credential is named `<issuer> (<account>)`, e.g.
`GitHub (user@example.com)`. With no issuer, or an account that starts with
the issuer, the name is the account alone; with no account it is the issuer.
`generate` and `remove` match the full name
(case-insensitive) or the ID only. Run `xkey oath list` to see the exact
name. `list` does not print the ID: it is the name in lower case for a
credential added with `--name` and a secret, and `issuer:account` in lower
case (or just the issuer or account when the other is empty) for one added
from a URI or QR code, even with `--name` (`generateCredentialID`,
`pkg/oath/credential.go`).

## `xkey oath list` (alias `ls`)

| Flag | Default | Description |
|---|---|---|
| `--store` | `~/.xkey/data/oath.json` | Store path |
| `--secrets` | `false` | Show secret keys |
| `--uri` | `false` | Show `otpauth://` URIs |
| `--barrier-password-stdin`, `--barrier-password-file` | | Same as `add` |

Lists credentials from every backend; each entry shows its `Backend:`.

```bash
xkey oath list
xkey oath list --secrets
xkey oath list --uri
```

## `xkey oath generate [name...]` (aliases `gen`, `code`)

| Flag | Default | Description |
|---|---|---|
| `--store` | `~/.xkey/data/oath.json` | Store path |
| `--all` | `false` | Generate codes for every credential |
| `--barrier-password-stdin`, `--barrier-password-file` | | Same as `add` |

With neither a name nor `--all` the verb fails (`ErrOATHMissingCredential`).
A name that is not found, or an account that gives no code, is reported on
standard error and skipped; the verb still exits 0. A TOTP code is printed with
its remaining seconds. Generating an HOTP code advances the counter and saves it
before the code is printed. If the counter cannot be saved, or another program
used it or replaced the account, no code is shown for that account.

```bash
xkey oath generate "GitHub"
xkey oath generate --all
xkey oath generate "GitHub" "AWS"
```

## `xkey oath remove [name...]` (aliases `rm`, `delete`)

| Flag | Default | Description |
|---|---|---|
| `--store` | `~/.xkey/data/oath.json` | Store path |
| `--force` | `false` | Skip the confirmation prompt |
| `--barrier-password-stdin`, `--barrier-password-file` | | Same as `add` |

With no name the verb fails (`ErrOATHMissingRemoveArg`). Without `--force`
each removal asks `[y/N]`. A name that is not found is reported on standard
error and skipped; the verb still exits 0.

```bash
xkey oath remove "GitHub"
xkey oath remove --force "GitHub"
xkey oath remove "GitHub" "AWS" "Slack"
```

## `xkey oath scan`

Captures the desktop display(s) and decodes a QR code into a credential.
The credential goes to the backend `--backend` names, else to the default
backend.

| Flag | Default | Description |
|---|---|---|
| `--store` | `~/.xkey/data/oath.json` | Store path |
| `--backend` | `backends.defaults.oath`, else `software` | Backend to store the credential in; same as `add` |
| `--name` | (from QR) | Override the credential name |
| `--display` | `-1` | Display index to scan (`-1` = all) |
| `--list-displays` | `false` | List available displays and exit |
| `-y, --yes` | `false` | Skip the confirmation prompt |
| `--index` | (unset) | Select a QR code by index when multiple are found, on one display or on several (without it, several codes list and fail with `ErrOATHMultipleQRFound`). An `--index` that selects none of the codes found, even when only one is found, fails with `oath: --index is out of range` |
| `--barrier-password-stdin`, `--barrier-password-file` | | Same as `add` |

```bash
xkey oath scan
xkey oath scan --display 0
xkey oath scan --name "My GitHub"
xkey oath scan --yes
xkey oath scan --list-displays
xkey oath scan --index 1
xkey oath scan --backend token1
```

Without `--name`, the credential is named from the QR code by the same rule as
`add --uri`; run `xkey oath list` to see it before `generate` or `remove`.

## `otpauth://` URI format

```
otpauth://TYPE/LABEL?secret=...&issuer=...&algorithm=...&digits=...&period=...
```

`TYPE` is `totp` or `hotp`; `LABEL` is the account identifier (e.g.
`GitHub:user@example.com`). `counter` (HOTP only) sets the initial counter.

## Store resolution

Shared by every verb above (`openOATHStore`, `cmd/xkey/cmd/oath.go`):

1. `--store` explicitly set (`cmd.Flags().Changed("store")`) → plain
   files at that path (`software`) and beside it, named after it
   (`--store /tmp/a.json` → `/tmp/a@<id>.json`), no barrier involved. A
   store file name containing `@` is refused.
2. Otherwise, the default data directory's barrier-or-file decision
   (`resolveSecretStoreBackend`, shared with `xkey backup` and `xkey oath
   sync`) — see [architecture.md](architecture.md) and
   [seal/cli.md](../seal/cli.md).

Either way the store holds one partition per OATH-capable backend, so
`list`, `generate` and `remove` reach every backend. `xkey backup` and
`xkey extension serve` open the same partitions, and a restored credential
returns to the backend it was backed up from.

## Phone sync

`xkey oath sync`, `xkey oath push <name-or-id>` and `xkey oath pull` move
credentials to and from a paired phone. They take the same `--store`,
`--barrier-password-stdin`/`--barrier-password-file` flags as above, plus
`--device` (paired device name) and `--timeout` (default `1m0s`). Documented
in full, alongside the rest of the phone-pairing verb catalog, in
[phone-hsm/cli.md](../phone-hsm/cli.md#oath-sharing-and-sync).
