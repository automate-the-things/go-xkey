# OIDC — Architecture

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Two backends

xkey's OIDC has a **local** backend — everything below: providers, browser
logins, refresh loops and tokens on this host — and, when an xkmsd is
configured (`--xkmsd-url`, `XKMSD_URL` or the config), a **server** backend:
`login`, `token`, `refresh` and `providers` then act on the server's OIDC
credentials, which xkmsd holds and refreshes ([go-xkms/docs/oidc-credentials](https://github.com/automate-the-things/go-xkms/tree/main/docs/oidc-credentials/)).
`import` works only with a server. `logout` is refused without `--local`
(`ErrOIDCServerLogout`), and `aws`, `status` and `stop` are always local.
`providers list` shows both; `--local` keeps a command on the local backend.
Without an xkmsd only the local backend exists. Both run
on the one OIDC core, `go-xkms/pkg/oidc` from the pinned go-xkms module
(`cmd/xkey/cmd/oidc_server.go` holds the server-mode dispatch).

## Scope

The `go-xkms/pkg/oidc` package (it lives in go-xkms so xkmsd shares
it; this repository keeps only `pkg/oidc/aws` and `pkg/oidc/handlers`) is an OpenID Connect relying party: PKCE
authorization-code login against any OIDC-compliant provider, an AWS Console
native DPoP login, provider configuration management, and an access/refresh
token lifecycle including a background auto-refresh worker. This document
covers the CLI's (`xkey oidc ...`) session storage architecture specifically
— where the access, refresh, and ID tokens obtained from a provider live at
rest and in memory. The OIDC protocol client (`go-xkms/pkg/oidc/client.go`),
discovery (`go-xkms/pkg/oidc/provider.go`), and DPoP (`go-xkms/pkg/oidc/dpop.go`) are out of
scope here; see the package's own doc comments.

The xkey GUI's OIDC service (`pkg/gui/services/oidc_service.go`) is a
separate consumer of the same `go-xkms/pkg/oidc.TokenStore` interface with its own
storage wiring (`SetDataDir`/`SetBackend`); this document is about the CLI's
`xkey oidc login`/`token`/`refresh`/`logout` commands only. See
[engineering.md](engineering.md#gui-token-store) for the GUI's
own barrier-first decision, which — unlike the CLI's plain-file fallback
below — keeps tokens in memory only rather than on disk when no barrier is
available.

The AWS login *mechanism* itself (not its storage) is shared rather than
duplicated: `pkg/oidc/aws.Login` runs the DPoP-bound PKCE authorization
flow — the callback listener, the browser hand-off, the code exchange — and
`aws.RefreshCredentials` runs one credential refresh. Both the CLI's `xkey
oidc aws` command and the GUI's `OIDCService.Login` (for an
`OIDCProviderTypeAWS` provider) call these; `pkg/oidc/handlers.NewForMode`
is the shared output-mode dispatch (`aws-credentials`/`json`/`exec`/`none`)
both use to turn the resulting credentials into a credentials-file write, a
JSON print, or an exec invocation. The CLI layers its own session
persistence, background-refresh process management and terminal output on
top; the GUI layers its own `OIDCLoginResult`/auto-refresh-goroutine wiring.
Neither reimplements the OAuth exchange itself.

In the GUI, a refresh loop belongs to one provider with the settings it had at
the start. A saved change of its name or of any refresh setting, also the
interval or the script, ends the loop; so do its deletion, a logout and a
completed new login. A login starts the loop again when an interval is set and
the provider issued a refresh token. For a standard provider the user can also
start it without a login. For an AWS provider only a login can start it, because
the refresh token is held by the loop and not in the token store. See
[engineering.md](engineering.md#gui-token-store) for the rules.

## The problem

The CLI keeps its active OIDC session — an OAuth2 access token, refresh
token, and ID token — on this host. It is the CLI's most sensitive artifact,
since the refresh token is a durable bearer credential for the provider
account. Two exposures have to be closed: the tokens must not sit on disk
unencrypted while a barrier is available and protects every other CLI secret
(`xkey oath`, `xkey fido2 --storage barrier`, the Noise pairing key), and they
must not live in memory as ordinary Go strings, which cannot be wiped and
may be paged out to swap.

## The decision

The CLI OIDC token store sits behind the same barrier-first, warn-and-proceed
decision every other CLI secret store makes, and holds the token
values in protected memory while resident in the process — two independent,
complementary properties:

1. **At rest**: `openOIDCTokenStore` (`cmd/xkey/cmd/oidc_token_store.go`)
   calls `resolveSecretStoreBackend` (`barrier_store.go`) — the exact
   function `xkey oath` and `xkey fido2` call — to decide whether a
   barrier is initialized. A barrier-encrypted `xkms.StorageBackend` is used
   when one is; a plain unencrypted file store is used, with the one
   standard "unencrypted at rest" warning `resolveSecretStoreBackend`
   logs, when none is. There is no second encryption scheme, no separate
   wrapping key, and no code path that decides this question independently
   of `resolveSecretStoreBackend`.

2. **In memory**: `OIDCStoredToken`'s `AccessToken`, `RefreshToken`, and
   `IDToken` fields are `*secure.Buffer` (`go-xkms/sdk/go/secure`) — mlocked,
   guard-paged memory — rather than plain Go strings, reached only through
   accessor and setter methods. This mirrors `pkg/oath`'s `Credential`,
   which holds its shared TOTP/HOTP secret the same way. `Destroy()` wipes
   the buffers; every command path and the auto-refresh loop calls it once
   the token is no longer needed.

Both properties compose through one storage primitive:
`xkms.StorageBackend.Put`/`Get`/`Delete`, keyed at a single fixed key
(`oidc/tokens.json` when not overridden), holding the JSON serialization of
one `OIDCStoredToken`. Property 1 decides which concrete `StorageBackend`
implementation backs that key (barrier-encrypted vs. plain file); property 2
is orthogonal and applies either way.

## Why one active session, not one per issuer

`go-xkms/pkg/oidc.TokenStore` (used by the GUI) indexes tokens by issuer, supporting
multiple concurrent provider sessions. The CLI does not use that model: a
`login` overwrites the one stored session and stores a new ID for it under the
key `oidc/session-id`, `token`/`refresh`/
`logout` always operate on that one stored entry, and the `--provider` flag
on `refresh` selects which provider's *endpoints* to use, not which of
several stored sessions to update. `openOIDCTokenStore` keeps this
single-active-session behavior deliberately — extending the CLI to concurrent
multi-provider sessions is a product decision separate from how tokens are
stored, and this design does not make it. `oidcCLITokenStore` is therefore a single Put/Get/Delete
key, not the issuer-keyed `go-xkms/pkg/oidc.DAOStore` the GUI uses; reusing it
would require inventing a synthetic per-CLI issuer
key with no real meaning.

## No migration, by design

The store has exactly one format: the JSON serialization of one
`OIDCStoredToken` under the store key. Every command reaches it through
`openOIDCTokenStore`: `saveOIDCLogin` stores a new login, `loadToken` reads the
session for display, and a refresh uses `loadOIDCSession` and
`oidcSessionRecord.replace`, which leaves the store as it is when it no longer
holds the session that was loaded. `oidcCLITokenStore.Load` and
`loadOIDCSession` return `ErrOIDCNoTokensFound` — the same as "nothing stored" — for a value that does
not unmarshal as an `OIDCStoredToken` or has an empty issuer, prompting the
operator to run `xkey oidc login` again, never a hard parse failure. There is
no reader for any other token-file shape: the stack's pre-release-alpha policy
(no deprecated fields, no legacy read paths, no compat shims) rules one out,
and logging in again costs the operator one browser round trip.

## Where the store lives

| Condition | Location |
|---|---|
| No `--token-store` override, barrier initialized | `<xkey data dir>` via the barrier-backed `xkms.StorageBackend`, key `oidc/tokens.json` |
| No `--token-store` override, no barrier | `<xkey data dir>`, unencrypted go-qrdb file store, key `oidc/tokens.json` |
| `--token-store <dir>` explicitly set | `<dir>` exactly, unencrypted go-qrdb file store — bypasses barrier auto-detection entirely, matching `xkey oath <subcommand> --store` |

`<xkey data dir>` is the shared `resolveDataDir("")` chain
(`cmd/xkey/cmd/datadir.go`). The OIDC commands have no `--data-dir` flag and
pass an empty flag value, so the chain is `XKEY_DATA_DIR`, then the `data_dir`
config key, then `~/.xkey/data`. The token store lives beside every other
barrier-aware CLI store.

The AWS DPoP session store (`oidc_aws.go`, `oidc_aws_session_store.go`) is a
**separate** store holding the AWS-specific refresh token and the DPoP signing
key, or a reference to that key when the TPM holds it (see
[Where the DPoP key lives](#where-the-dpop-key-lives)). It sits behind the identical decision:

| Condition | Location |
|---|---|
| No `--session-store` override, barrier initialized | `<xkey data dir>` via the barrier-backed `xkms.StorageBackend`, key `oidc/aws-session.json` |
| No `--session-store` override, no barrier | `<xkey data dir>`, unencrypted go-qrdb file store, key `oidc/aws-session.json` |
| `--session-store <dir>` explicitly set (directly on `xkey oidc aws`, or saved on an AWS provider via `xkey oidc providers add --session-store`) | `<dir>` exactly, unencrypted go-qrdb file store — bypasses barrier auto-detection entirely |

`--session-store`'s flag default (`~/.xkey/aws-session`) is not
where the session is written when left at that default; the flag's
value is still used, always, to derive the default log-file and PID-file
directories for `--background`/`--auto-refresh` (`getAWSDefaultLogFile`,
`getAWSPIDFile`) — those are not secrets, so they keep the
`~/.xkey/logs`/`~/.xkey/pids` layout regardless of where the session data
lives, exactly like `--token-store`'s default does for the RP token store's
own log/PID paths (`getDefaultLogFile`, `getPIDDir`).

## The auto-refresh loop and the background worker

`runAutoRefresh` (`oidc.go`) is the ticking loop behind `xkey oidc login
--auto-refresh N` (foreground) and the detached process `--background`
starts (`runBackgroundWorker`, re-executing `xkey oidc login
--background-worker ...`). Both callers resolve the token store — and, for a
barrier-backed store, unseal the barrier — exactly **once**, before the loop
starts, and pass that one `*oidcCLITokenStore` handle into `runAutoRefresh`.
Every tick's load/refresh/replace cycle (`loadOIDCSession`,
`oidcSessionRecord.replace`) reuses that same handle; nothing
inside the loop calls `openOIDCTokenStore` or `resolveBarrierPassword`
again. A barrier password prompt or `--barrier-password-file` read happens
once per process lifetime, not once per refresh interval.

The loop refreshes only the session of its own login. When the store holds the
session of another login, or none, at the start of a refresh, the loop sends
nothing and ends with `ErrOIDCSessionChanged`. The background worker reads the
client secret from the saved provider, so `xkey oidc login` refuses
`--background` with a secret that is not saved there
(`ErrOIDCBackgroundSecretNotSaved`).

Refreshed tokens are saved only when the stored session is still the one that
the refresh loaded. They are not saved in these cases:

- **Another login replaced the session during the refresh, or the session was
  removed.** The loop ends with `ErrOIDCSessionChanged`.
- **The session is still of this login, but its stored record changed during the
  refresh**, for example by `xkey oidc refresh`. The changed record stays, and
  the loop goes on.
- **The tokens cannot be put into protected memory, or the store returns an
  error.** The loop goes on.

When the loop goes on, it writes the error to its log and its status. The next
refresh loads the session from the store again. The `--exec` script does not run
for tokens that were not saved.

The detached background process is a separate `os/exec` invocation with no
controlling terminal, so it cannot satisfy an interactive barrier password
prompt, and it has no standard input to read a piped
`--barrier-password-stdin` value from either (there is no `--barrier-password`
value flag to forward in the first place: a value on the command line would
be visible in that process's `ps` output to any local user).
`startBackgroundRefresh` forwards `--barrier-password-file <path>` on the
child's argv when the parent had it set, and `XKEY_BARRIER_PASSWORD` reaches
the child through ordinary environment inheritance (`exec.Command` with no
`Env` override inherits the parent's environment) rather than an explicit
argument.

`xkey oidc aws` has its own loop, `runAWSAutoRefreshSaving` (`oidc_aws.go`).
The background worker (`runAWSBackgroundWorker`) and the foreground loop both run
it. Each new refresh token is saved to the AWS session store, unless the stored
session was removed or no longer holds a token of this login or its refresh. The
foreground loop saves nothing when its login stored no session. A failed save is
logged as a warning and does not stop the refresh.

## Rejected alternatives

- **A second, OIDC-specific encryption scheme** (e.g. an AES-GCM key fixed or
  derived independently of the barrier). A key compiled into the binary is
  not a secret, so it gives no confidentiality; without a barrier the GUI
  keeps tokens in memory only (see
  [engineering.md](engineering.md#gui-token-store)). The CLI's
  other secret stores (`xkey oath`, `xkey fido2 --storage barrier`) have no
  second scheme either; reusing `resolveSecretStoreBackend` here keeps exactly
  one CLI mechanism that decides "is the barrier initialized," rather than a
  second, independently-drifting one.
- **Reading or converting a token file in any other format.** Rejected per
  the stack's no-backward-compatibility policy during the pre-release alpha: a
  conversion path is itself a legacy read path this stack does not carry.
- **Per-issuer token storage** (reusing `go-xkms/pkg/oidc.DAOStore` directly).
  Rejected because the CLI offers one active session, not concurrent provider
  sessions; per-issuer storage would change that product behaviour silently,
  and a storage design is not the place to decide it.

## See also

- [engineering.md](engineering.md) — exported surface, invariants, tests
- [cli.md](cli.md) — every `xkey oidc` verb and flag
- `pkg/oath` — `Credential`'s `*secure.Buffer` pattern this design mirrors
- `barrier_store.go` — `resolveSecretStoreBackend`, the shared barrier decision

## AWS Console Native Login

xkey supports direct AWS Console authentication using AWS's native OIDC signin endpoints with DPoP (Demonstrating Proof-of-Possession). This provides temporary AWS credentials without needing IAM identity providers or role trust policies.

### How It Works

1. xkey generates an EC P-256 DPoP key pair, in memory or, with `--dpop-key tpm`, in the TPM
2. Opens browser to AWS signin endpoint (`https://{region}.signin.aws.amazon.com`)
3. User authenticates with AWS credentials
4. Receives authorization code via callback
5. Exchanges code for DPoP-bound tokens
6. AWS returns temporary credentials (access key, secret key, session token)
7. Writes credentials to `~/.aws/credentials`

### DPoP (Demonstration of Proof-of-Possession)

DPoP (RFC 9449) is a security mechanism that binds tokens to a specific client by requiring proof of possession of a private key. This prevents token theft and replay attacks.

**How DPoP works:**

1. Client generates an ephemeral EC P-256 key pair
2. Each token request includes a DPoP proof JWT signed with the private key
3. The proof contains: HTTP method, target URL, unique identifier, and timestamp
4. Server validates the proof and binds the token to the client's public key
5. Subsequent requests must include proofs signed with the same private key

**DPoP Proof JWT Structure:**

```json
{
  "typ": "dpop+jwt",
  "alg": "ES256",
  "jwk": {
    "kty": "EC",
    "crv": "P-256",
    "x": "...",
    "y": "..."
  }
}
{
  "jti": "unique-id",
  "htm": "POST",
  "htu": "https://us-east-1.signin.aws.amazon.com/v1/token",
  "iat": 1706800000
}
```

### Where the DPoP key lives

`--dpop-key`, or the setting of a saved AWS provider, chooses what holds the key
of a CLI login. The GUI login always uses a software key.

| Value | Private key | What the stored session holds |
|---|---|---|
| `software` (default) | Made in the memory of the process | The private key (`dpop_key_pem`) |
| `tpm` | Made in the TPM, which it cannot leave unwrapped. It has the platform policy, so the session ends after a change of the boot state | The kind, the name and the thumbprint of the key (`dpop_key_kind`, `dpop_key_ref`, `dpop_key_thumbprint`), and no private key |

A TPM key works as follows (`oidc_aws_dpop_tpm.go`, `pkg/oidc/aws/tpm_key.go`):

- **Storage.** Each login makes a new P-256 signing key under the Platform SRK.
  The TPM keeps no copy. The key store in `<xkey data dir>/tpm` holds the key
  in the wrapped form that only this TPM can load.
- **Policy.** The key has the platform policy, which binds it to the values that
  PCR 7 and PCR 11 have when the key is made.
- **Login.** The session store is opened and the key is made before the browser
  opens. When one of them fails, the login fails. There is no fallback to a
  software key. A login whose session cannot be stored also fails. When
  `--session-store` is empty, no session store is opened and no session is
  stored. No session is stored either when AWS returns no refresh token. The
  login does not fail for these two reasons.
- **Refresh.** The key is found by its name. The background worker compares its
  thumbprint with the one in the session once, when it starts
  (`awsHeldSessionKey`). The foreground loop goes on with the key of its own
  login. xkey opens the TPM for each use and closes it after.
- **Change of the boot state.** When PCR 7 or PCR 11 changes, the TPM refuses the
  key. The refresh fails before a request is sent to AWS. The session has ended,
  and a new login is needed. A running refresh loop does not stop: it reports the
  error at each interval. The TPM makes no new key until the Platform SRK is
  enrolled again.
- **Deletion.** The cleanup of keys is best effort. A login that replaces the
  session tries to delete the TPM key of the old session. It opens the TPM for
  that only after the new session is stored. A login that fails, or
  that ends without a stored session, tries to delete its own key, but only while
  no session holds the key. An error after the session was stored leaves the key.
  When the TPM does not answer in time while it makes the key, the login leaves
  the deletion to a later login. When a deletion fails, xkey prints a warning with
  the name of the key.

  A note in the data directory names each key that no stored session holds. The
  next login, with a TPM key or a software key, tries to delete the keys whose
  note is due. It finds the notes only when it uses the same data directory
  (`XKEY_DATA_DIR`). A software login opens the TPM only when a note is due or
  when it replaces a session that has a TPM key. A failed deletion does not fail
  the login.

  - The note of a login that has not stored its session has the process ID of that
    login. It is due only when the system says that this process has ended. A
    process of another user counts as running.
  - The note of a key that is no longer needed says `retired`. That is the key of
    a replaced session, or of a login that failed or stored no session. The note
    is due at once, also while the process that wrote it still runs.
  - A note that cannot be read, or that has neither a valid process ID nor
    `retired`, is not due. The same holds when the system does not say whether the
    process has ended. The key and the note stay, and each login prints a warning
    with the name of the note and the reason.

  The note is removed just before the session is stored. A login that stops
  between these two steps leaves its key in the key store, and no later login
  deletes it. xkey prints no message about that key. The old session stays stored,
  and its key is not deleted. When storing the session fails, the key gets its
  note back.

The commands are in [cli.md](cli.md#the-dpop-key-in-the-tpm).

## Authentication Flows

### Standard OIDC Authorization Code Flow with PKCE

1. Discovers endpoints via `/.well-known/openid-configuration`, unless manual endpoints are given
2. Generates PKCE code verifier (43 random bytes, 58 base64url characters; the GUI uses 32 bytes, 43 characters) and challenge (SHA-256)
3. Generates cryptographic state parameter (32 bytes)
4. Starts the local callback server on `oidc.callback_host` at the redirect URL's port
5. Opens browser to authorization endpoint
6. Receives authorization code and validates state
7. Exchanges code for tokens
8. Validates ID token and extracts claims
9. Stores tokens locally

### AWS DPoP Authorization Flow

1. Generates EC P-256 DPoP key pair, in memory or in the TPM (`--dpop-key`)
2. Generates PKCE code verifier and challenge (trimmed of `=` padding per AWS spec)
3. Generates cryptographic state parameter
4. Starts the local callback server on `oidc.callback_host` for `http://127.0.0.1:<oidc.callback_port>/oauth/callback` (AWS requires the literal `127.0.0.1` host and `/oauth/callback` path; the port is configuration)
5. Opens browser to `https://{region}.signin.aws.amazon.com/v1/authorize`
6. Receives authorization code
7. Generates DPoP proof JWT signed with private key
8. Exchanges code for tokens (includes DPoP header)
9. Handles `use_dpop_nonce` error with automatic retry (at most 3 attempts in all)
10. Receives AWS credentials (access key, secret key, session token)
11. Writes credentials to `~/.aws/credentials`

---

## Security Considerations

- **PKCE** is mandatory for all flows, protecting against code interception
- **DPoP** binds tokens to the client's key, preventing token theft
- **State parameters** are cryptographically random (32 bytes) for CSRF protection
- The token and AWS session stores are barrier-encrypted at rest once `xkey barrier init` has been run
- A software DPoP private key is stored in the session store for refresh operations. For a key in the TPM, the session store holds only its kind, name and thumbprint
- Logout only clears local tokens - use provider's revocation endpoint for immediate invalidation
- When using `--exec`, tokens are passed via environment variables - avoid logging them

---

## See Also

- [xkey documentation index](../README.md)
- [AWS Signin OIDC](https://docs.aws.amazon.com/signin/latest/userguide/oidc-native.html)
- [DPoP RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)
- [PKCE RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)
- [Okta Developer Docs](https://developer.okta.com/docs/)
