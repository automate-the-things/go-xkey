# Headless WebAuthn — CLI

> **Status: NORMATIVE** · Feature: `headless-webauthn` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`, group `auth` (`cmd/xkey/cmd/auth.go`). Needs an attached
security key or a running `xkey fido2` daemon to hold the credential — see
[`../virtual-authenticator/cli.md`](../virtual-authenticator/cli.md).
Server entries and tokens are stored under `auth/` in the xKey data directory,
encrypted at rest when a barrier is active (`cmd/xkey/cmd/auth.go:324`).

| Verb | Does |
|---|---|
| `register` | register with a new xkms server |
| `login` | authenticate to a registered server |
| `logout` | revoke and remove a stored session |
| `refresh` | rotate a PIV session's token pair |
| `status` | show the authentication status of every server |
| `token` | print the current token for a server |

`register` and `login` run the WebAuthn ceremony against a local CTAP2
authenticator, a real security key or `xkey fido2`. With none to open they
fail; no credential is ever made up locally.

## `xkey auth register`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--server` | string | — | **yes** |
| `--spki-pin` | string | `""` | when the CA is not yet trusted |
| `--tls-ca` | string | `""` | when the CA is in neither the trust store nor the system store |
| `--setup-token` | string | `""` | not needed: the server's registration endpoints do not read it |
| `--email` | string | — | **yes** |
| `--display-name` | string | the login key | no |
| `--pin-stdin` | bool | `false` | when the authenticator has a CTAP2 PIN set |

```
xkey auth register \
    --server https://kms.example.com:8443 \
    --spki-pin 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 \
    --email agent-build@example.com --display-name "Build agent"
```

### How the server is verified

`auth register` and `auth login` accept three CA sources, and they combine:

| Situation | What to pass | What is verified |
|---|---|---|
| the CA is in the xKey trust store (`xkey trust add`) | nothing | the chain, against the trust store plus the system roots |
| the CA is in a PEM file | `--tls-ca ca-chain.crt` | the chain, against that file plus the trust store and system roots |
| you have no CA, only a pin | `--spki-pin <hex>` | the server's public key, which is the trust anchor |
| you have both a CA file and a pin | `--tls-ca` and `--spki-pin` | the chain **and** the pin, on top of each other |

The trust store anchors only the certificates whose purpose is `user-ca`,
`bootstrap-ca` or `general` (`authTrustStoreCertificates`, `cmd/xkey/cmd/auth.go:307`). The attestation
purposes (`tpm-manufacturer`, `android-hardware`, `idevid-issuer`,
`vm-vendor`) anchor device and VM attestation chains, not a session to a server, and `synced`
certificates, received from a paired device, anchor nothing. Each CA source
adds to verification; none bypasses it. The pin is recorded on the server
entry when the server is first registered, so it is passed once: later
`register` and `login` runs reuse it.

The trust store is read on every `auth` connection that has no pin or that
passes `--tls-ca`, so a CA added with
`xkey trust add ca-chain.crt --purpose user-ca` is enough on its own — pinning
is not the only route to a server whose CA you already trust.

A bare `--spki-pin` with no `--tls-ca` stays trust-on-first-use: the pin *is*
the trust anchor and no chain is built, so an unrelated CA sitting in the trust
store cannot break a working pinned invocation.

**Pass `--spki-pin` when enrolling against a server whose CA you do not have
yet.** It verifies the server before a credential is created for it.

**Pass `--email`.** It is the canonical login key the server resolves the
account by, and it has no default. There is no `--username` flag: a value
that is not an email address, such as an OS user name, is refused before any
connection.

### Supplying the authenticator's CTAP2 PIN

An authenticator with a PIN set refuses both ceremonies outright
(`CTAP2_ERR_PIN_REQUIRED`) unless the request carries the PIN — there is no
browser here to prompt for one. **The quick-setup wizard configures a PIN, so
this applies to a default install.** An authenticator with no PIN configured
needs none, and both verbs work unchanged without these flags.

There is no `--pin` value flag on `xkey auth register`/`xkey auth login`
(see `pinUsage` in `cmd/xkey/cmd/pin_input.go`): a
value on the command line is visible to every other process on the host via
`ps`. Unrelated to the authenticator's PIN is `--spki-pin`, the server's
public-key pin — the two are easy to confuse on `auth register`, where both
appear.

The PIN is resolved by `resolvePINInput` (`cmd/xkey/cmd/pin_input.go`), the
same resolver and the same precedence order `xkey unlock` uses:

| Source | Precedence | Notes |
|---|---|---|
| `--pin-stdin` | 1 | **preferred** — keeps the PIN out of `ps` and shell history |
| `XKEY_PIN` | 2 | environment variable |

```
printf '%s' "$PIN" | xkey auth register --pin-stdin \
    --server https://kms.example.com:8443 --email agent-build@example.com

printf '%s' "$PIN" | xkey auth login --pin-stdin \
    --server https://kms.example.com:8443 --email agent-build@example.com
```

`--pin-stdin` with nothing on standard input is an error, not an empty PIN:
continuing silently would fail later inside the authenticator with a CTAP error
that names neither the PIN nor the flag.

`login --piv` takes no CTAP2 PIN — possession of the slot key is the credential,
and no authenticator ceremony runs. With `--backend pkcs11`, the token's own PIN
comes from the `XKEY_PIV_PKCS11_PIN` environment variable.

### When the PIN is missing or wrong

| What happened | What you see |
|---|---|
| the key has a PIN and none was supplied | `this authenticator requires a PIN; supply it with --pin-stdin …` |
| the PIN was wrong | `invalid PIN (N attempts remaining before lockout)` |
| too many wrong PINs in a row | `pinUvAuthParam blocked; power-cycle the authenticator` — the key needs a power cycle |
| the attempts ran out | `PIN blocked` — the key needs a reset, which destroys its credentials |
| the key has no PIN but one was supplied | `no PIN is set on this authenticator` |

The remaining-attempts count comes from the authenticator's own counter, so it
is what the device will actually enforce. Take it seriously: a key that reaches
zero is locked out.

## `xkey auth login`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--server` | string | — | **required** |
| `--email` | string | — | **required** for WebAuthn, the canonical login key; not used with `--piv` |
| `--piv` | bool | `false` | authenticate with a PIV slot certificate over mTLS instead of WebAuthn |
| `--tls-ca` | string | `""` | extra PEM CA bundle, on top of the xKey trust store |
| `--slot` | string | `9a` | PIV slot, with `--piv` |
| `--backend` | string | `software` | PIV backend: `software` or `pkcs11`, with `--piv` |
| `--pin-stdin` | bool | `false` | when the authenticator has a CTAP2 PIN set |
| `--barrier-password-stdin` | bool | `false` | read the barrier password from standard input; with `--piv --backend software` |
| `--barrier-password-file` | string | `""` | read the barrier password from a file (first line); with `--piv --backend software` |

The software PIV backend's key store sits behind the barrier, so `--piv
--backend software` needs the barrier password: `--barrier-password-stdin`,
`--barrier-password-file` or the `XKEY_BARRIER_PASSWORD` environment variable.

```
xkey auth login --server https://kms.example.com:8443 --email agent-build@example.com
xkey auth login --server https://kms.example.com:8443 --piv --slot 9a --backend pkcs11
```

`login` reuses the SPKI pin recorded at registration as the server's trust
anchor, and reads the same CA sources `register` does. A recorded pin stays in
force: with `--tls-ca`, the chain is verified as well as the pin. The same applies to
`login --piv`, `auth refresh` and `auth logout`: a server registered without a
pin is verified against the trust store rather than the system store alone.
`login --piv` also accepts a server that was never registered, and so do
`auth refresh` and `auth logout` for the session of such a login: no
registration is needed. The server is then verified by the trust store, the
system store and `--tls-ca`, and it must hold the key the session records. When
there is a registration, its pin and its URL are used. If its URL differs from
the one given only in a trailing slash or in upper and lower case, both fail
with `ErrAuthServerLookupFailed`, and the message names the registered URL.

`--piv` is a different route, not a fallback: mTLS with a slot certificate
rather than a WebAuthn assertion. Useful where the relying party already trusts
a certificate. The server is verified before the slot certificate is sent, and
the login goes only to the key the server showed then; a server that cannot be
verified ends with `ErrAuthConnectFailed`. A PIV login stores a refresh token with the access token; a
WebAuthn login does not.

## Session management

| Verb | Flags |
|---|---|
| `auth status` | `--server` (filter to one server); prints text, there is no JSON output |
| `auth token` | `--server` (**required**) |
| `auth refresh` | `--server` (**required**), `--tls-ca` — rotates the stored access/refresh token pair |
| `auth logout` | `--server` (**required**), `--tls-ca` — revokes the stored session and removes it locally |

```
xkey auth status
export TOKEN=$(xkey auth token --server https://kms.example.com:8443)
xkmsctl --server https://kms.example.com:8443 --token "$TOKEN" key list
```

`auth token` is the bridge to everything else: it prints a session token that
`xkmsctl` and any SDK consumer can use, or that xKey itself reads as
`XKMSD_TOKEN`. It exits non-zero when there is no token. An expired token is
still printed, with exit status 0 and a warning on standard error.

`auth logout` on a PIV session revokes the refresh token on the server first
and deletes the local entry only once that succeeds; a WebAuthn session has
nothing to revoke, so only its local entry goes. `auth refresh` on a WebAuthn
session fails with `ErrAuthRefreshTokenMissing`. The server detects reuse of a
rotated refresh token and revokes the whole token family; log in again after
that.

Both verbs send the tokens of a PIV session only to the server that issued it.
A server with another key gives `AuthServerChangedError`. A stored session that
does not record its server gives `AuthServerUnknownError`, before any
connection. In both cases no token is sent and the stored session stays.

- **Refresh refused:** find out why the key changed. Then run `xkey auth login
  --piv --server <url>` with the `--slot`, `--backend` and `--tls-ca` of the
  first login. A new login does not end the old session.
- **Logout refused:** nothing was revoked. Have the session ended at the server
  that issued it before a new login replaces the local entry.
- **The server's registry entry is damaged:** the command ends, because the
  entry may hold a pin. Check the server's key with its operator, not over this
  connection. Then put back a known good copy of the entry: the file in the
  `auth` directory of the xkey data directory that holds `servers/` and the
  server's host name. Only without such a copy, move the damaged file away and
  run `xkey auth register` with the options of the first registration. That
  sends the account's email and can replace the stored token without ending its
  session.

`auth status` prints one block per server:

```
Registered Servers (2):

  Server:         https://kms.example.com:8443
  Protocol:       rest
  Registered:     2025-06-15T10:30:00Z
  Last Connected: 2025-06-15T14:22:00Z
  Token:          valid (fido2, expires in 23h45m)
  Refreshable:    no (re-run xkey auth login when it expires)

  Server:         https://kms-dev.example.com:8443
  Protocol:       rest
  Registered:     2025-06-10T08:00:00Z
  Last Connected: never
  Token:          none
```

`Refreshable` appears when a token is stored. For a PIV session it says `yes
(xkey auth refresh --server URL)`, or `no, the session does not record its
server`, with what to do. `CA Fingerprint` appears when a pin is recorded.

## A CI enrolment, end to end

```
# One-time host setup, as root: sudo xkey uhid setup, then log in again.
# First run on a new store: --set-pin-stdin gives it its first PIN.
printf '%s' "$CTAP_PIN" | xkey fido2 --storage file --backend software \
    --set-pin-stdin --require-touch=false --notify none &
tries=0
until xkey fido2 status >/dev/null 2>&1; do
    tries=$((tries + 1)); [ "$tries" -ge 30 ] && exit 1
    sleep 1
done

# $SPKI_PIN is the server's SPKI pin; $CTAP_PIN is the authenticator's PIN.
printf '%s' "$CTAP_PIN" | xkey auth register --pin-stdin \
                   --server "$XKMS" --spki-pin "$SPKI_PIN" \
                   --email agent-build@example.com
printf '%s' "$CTAP_PIN" | xkey auth login --pin-stdin \
                   --server "$XKMS" --email agent-build@example.com
xkmsctl --server "$XKMS" --token "$(xkey auth token --server "$XKMS")" key list
```

`--require-touch=false` and `--notify none` are what make it work unattended,
and are exactly what you would not set on a workstation. The PIN on each
ceremony is the user verification: the daemon asks for no touch after
verifying it, and reports UV because it did. Nothing here claims a
verification that did not happen.

The job registers and logs in while one daemon runs. `--storage file` keeps
the PIN and the credential record, but the `software` and `tpm2` backends hold
the signing key in memory, so a later run that reuses the store cannot sign
with the old credential. With both backends, reuse needs `--storage barrier`
(after `xkey barrier init --strategy software`, with the password from
`--barrier-password-file` or `XKEY_BARRIER_PASSWORD`). `--backend tpm2` also
needs the same TPM in the later run, `xkey tpm install` first, `xkey tpm srk enroll` if you want an SRK
PIN, access to `/dev/tpmrm0` for the CI user, and the SRK PIN from
`--pin-file` (standard input carries the CTAP2 PIN; do not export the CTAP2
PIN as `XKEY_PIN`, which the `tpm2` backend reads as the SRK PIN).

## Exit codes

`0` on success. Non-zero for an SPKI mismatch, an unreachable server, a missing
authenticator, a server that does not accept new accounts, a missing or
wrong CTAP2 PIN, or a failed ceremony.

An SPKI mismatch is the one to stop on rather than retry.

## Parity coverage

The `go-xkms` parity runner covers `xkmsctl`, not `xkey`. This feature's real
coverage is this repository's `test/xkmsd/logins`, which builds `xkey` and drives
registration and login against a live server.
