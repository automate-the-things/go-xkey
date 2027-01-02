# Static Passwords — User Guide

> **Status: NORMATIVE** · Feature: `password` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Store a password

```bash
xkey password add --name "DatabaseProd" --password-stdin < password.txt

# With title, username and URL metadata
XKEY_STATIC_PASSWORD="tok_abc123" xkey password add --name "GitHubWork" \
  --title "GitHub (Work)" --username "jdoe" --url "https://github.com"

# Generate one instead of typing it
xkey password add --name "ServiceAccount" --generate --length 64
```

There is no `--password` value flag: a value on the command line is visible
to every other process on the host via `ps`. The password comes from
`--password-stdin` or `XKEY_STATIC_PASSWORD` instead.

`xkey password add` writes the CLI's own store (`~/.xkey/data/staticpw`, or
`--store`). The app keeps its passwords in a different store: in the barrier
once `xkey barrier init` has run, otherwise in its own `passwords`
directory. Autofill reads the app's store. An entry added with
`xkey password add` is offered to the browser only by
`xkey extension serve --no-barrier` (see
[`../autofill/user.md`](../autofill/user.md)).

## Retrieve a password

```bash
# Print just the password, for piping
xkey password get "DatabaseProd"
DB_PASS=$(xkey password get "DatabaseProd")

# List everything (values masked by default)
xkey password list

# Reveal values -- reads the on-disk store directly, not the daemon
xkey password list --source disk --show-passwords
```

`get` and `remove` act only on the CLI's own store. With the app running,
`xkey password list` shows the app's store instead, so a name it lists may
not be found by `get`; use `xkey password list --source disk` to list the
CLI's store.

## Type a password without copy/paste

With `xkey fido2` running, either of these types the password as if a
physical keyboard entered it:

```bash
xkey password type "DatabaseProd"
xkey touch --password "DatabaseProd"
```

`xkey fido2` needs access to `/dev/uhid` to type. If its log warns that the
virtual keyboard is unavailable, typing will not work.

`xkey fido2` types from the password store in its own data directory
(`XKEY_DATA_DIR`, else the xKey home from `XKEY_HOME` or `$HOME`). Where `sudo` resets `HOME` to root's, `sudo xkey
fido2` reads root's store, not the one you filled with `xkey password add`:
run it as `sudo HOME="$HOME" xkey fido2`.

`xkey touch` with no `--password` approves a pending WebAuthn user-presence
request instead, or types the configured `--default-password` — this is
the YubiKey-style "just touch it" behavior.

## Remove a password

```bash
xkey password remove "DatabaseProd"           # asks to confirm
xkey password remove --force "ServiceAccount" "WiFi"
```

The command exits with an error when any named entry was not removed. A name
that fails does not stop the others.

## Check where the store lives

```bash
xkey password status
```

Reports whether a running app answered (it reports its own store, the
barrier store once a barrier exists) or the CLI's on-disk store directory
did. `xkey fido2` and `xkey extension serve` do not answer this query: with
only one of them running, the command reads the on-disk store and says the
daemon does not serve live state.

## Session-based access (requires an `xkmsd` server)

These verbs manage your personal vault and its password session on a remote
`xkmsd` server, not the local store's location:

```bash
# First time: create your personal vault (prints a one-time recovery code)
XKEY_VAULT_PASSPHRASE=... xkey password vault enroll --xkmsd-url https://xkms.example.com

# Unlock your personal entries with your own passphrase until you lock
XKEY_VAULT_PASSPHRASE=... xkey password unlock --xkmsd-url https://xkms.example.com
# ...or with a passkey on your FIDO2 security key (enrolled with vault enroll --passkey)
XKEY_PIN=... xkey password unlock --passkey --xkmsd-url https://xkms.example.com
xkey password lock --xkmsd-url https://xkms.example.com

# See the session's access mode and lock state
xkey password status --source xkmsd --xkmsd-url https://xkms.example.com
```

## Unlock your server vault with a key

Your personal vault on an `xkmsd` server can open with a key xKey holds: a
PIV card (slot 9d), a certificate's key, or a TPM key bound to a named TPM
policy. In the app's vault panel, *Add key* enrolls one (pick the factor,
the xKey backend and the key) and *Unlock with key* uses it; on the command
line, `xkey password vault enroll --key-factor` and
`xkey password unlock --key`.

On the command line the key comes from xKey's local key store, which lives
in the barrier, so the barrier must exist first. `--key-factor` also needs
`--key-backend`, the xKey key backend holding the key; for `piv`, that
backend must already hold a key in slot 9d. `xkey barrier init --strategy
software` asks for the barrier password twice in the terminal, so run it on
its own:

```bash
xkey barrier init --strategy software
```

Then enroll the key:

```bash
xkey password vault enroll --key-factor piv --key-backend software \
  --xkmsd-url https://xkms.example.com
```

The key is the factor itself: no passphrase is needed. On a vault that
already has a factor, open your session first (`xkey password unlock`).

The barrier password comes from `--barrier-password-stdin`,
`--barrier-password-file` or `XKEY_BARRIER_PASSWORD`. With none of them, the
command asks for it in the terminal.

**From the web console.** The console's *Unlock with xKey* reaches the app
through the xKey browser extension. The app shows *Unlock your password
vault?* with the page's address and the key; approve it only if you just
asked the console to unlock. xKey then unlocks the vault itself -- the page
never receives a key or a secret. A page that is not your server's console
is refused without asking you, and a request nobody approves expires after
two minutes. The headless `xkey extension serve` has no window to ask in and
refuses these requests; run the app.

## Back up the vault from the GUI

**Passwords → Backup** writes either plain JSON or, with **Encrypt backup**
checked, an encrypted file under a password you choose. The save window
suggests the name `xkey-passwords-backup.json`. Give an encrypted file a name
that ends in `.enc`: **Restore** then checks **File is encrypted** for you. The password
is stretched with Argon2id (64 MiB, random salt; PBKDF2-SHA256 under the Go
FIPS 140 module), so a stolen backup file
resists offline guessing. **Restore** needs the same password and the same
AES size you chose when backing up.

Restore keeps the entries you have: it skips an entry when one with the same
name in the same folder exists. If some entries cannot be restored, the others
still are. The message says how many were restored and names each one that was
not.

Encrypted backups in the older unsalted format are refused ("not a salted
password backup"): they used an unsalted hash of the password. Restore is
not possible from them in this release; make a fresh backup. Encrypted backups
of format version 1 are refused too ("unsupported password backup version").

## At-rest protection

Run `xkey barrier init` once; every password store then encrypts at rest
automatically. See [seal/user.md](../seal/user.md), including TPM
auto-unseal so an agent or headless daemon never needs the barrier
password.
