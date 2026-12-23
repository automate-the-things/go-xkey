# OIDC — Architecture

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Two backends

xkey's OIDC has a **local** backend — everything below: providers, browser
logins, refresh loops and tokens on this host — and, when an xkmsd is
configured (`--xkmsd-url`, `XKMSD_URL` or the config), a **server** backend:
the same `xkey oidc` commands then act on the server's OIDC credentials,
which xkmsd holds and refreshes ([docs/oidc-credentials](https://github.com/automate-the-things/go-xkms/tree/main/docs/oidc-credentials/)).
`providers list` shows both; `--local` keeps a command on the local backend.
Without an xkmsd the local backend is exactly what it always was. Both run
on the one OIDC core, `go-xkms/pkg/oidc` from the pinned go-xkms module
(`cmd/xkey/cmd/oidc_server.go` holds the server-mode dispatch).

## Scope

The `go-xkms/pkg/oidc` package (moved there from xkey so xkmsd shares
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
[engineering.md](engineering.md#gui-token-store-go-xkms1203) for the GUI's
own barrier-first decision, which — unlike the CLI's plain-file fallback
below — keeps tokens in memory only rather than on disk when no barrier is
available (go-xkms#1203).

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

## The problem

Before go-xkms#4, `cmd/xkey/cmd/oidc.go` persisted the CLI's active OIDC
session as plaintext JSON at a fixed path (`~/.xkey/tokens.json`), through a
hand-rolled `os.ReadFile`/`os.WriteFile` pair independent of every other
secret-bearing CLI store. That put an OAuth2 access token, refresh token,
and ID token — the CLI's most sensitive artifact, since the refresh token is
a durable bearer credential for the provider account — on disk unencrypted
whenever a barrier was available and protecting every other CLI secret
(`xkey oath`, `xkey fido2 --storage barrier`, the Noise pairing key), and
held them as ordinary Go strings in the process the whole time they were in
memory.

## The decision

The CLI OIDC token store moves behind the same barrier-first, warn-and-proceed
decision every other CLI secret store already makes, and holds the token
values in protected memory while resident in the process — two independent,
complementary properties:

1. **At rest**: `openOIDCTokenStore` (`cmd/xkey/cmd/oidc_token_store.go`)
   calls `resolveSecretStoreBackend` (`barrier_store.go`) — the exact
   function `xkey oath` and `xkey fido2` already call — to decide whether a
   barrier is initialized. A barrier-encrypted `xkms.StorageBackend` is used
   when one is; the historical unencrypted file is used, with the one
   standard "unencrypted at rest" warning `resolveSecretStoreBackend` already
   logs, when none is. There is no second encryption scheme, no separate
   wrapping key, and no code path that decides this question independently
   of `resolveSecretStoreBackend`.

2. **In memory**: `OIDCStoredToken`'s `AccessToken`, `RefreshToken`, and
   `IDToken` fields are `*secure.Buffer` (`sdk/go/secure`) — mlocked,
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
multiple concurrent provider sessions. The CLI never adopted that model: a
`login` always replaces whatever was previously stored, `token`/`refresh`/
`logout` always operate on that one stored entry, and the `--provider` flag
on `refresh` selects which provider's *endpoints* to use, not which of
several stored sessions to update. `openOIDCTokenStore` keeps this
single-active-session behavior deliberately — extending the CLI to concurrent
multi-provider sessions is a product decision independent of go-xkms#4 and
is not made here. `oidcCLITokenStore` is therefore a single Put/Get/Delete
key, not the issuer-keyed `go-xkms/pkg/oidc.DAOStore` the GUI uses; reusing it
would have required inventing a synthetic per-CLI issuer
key with no real meaning.

## No migration, by design

go-xkms#4 deletes the CLI's ad hoc plaintext format outright: the
`os.WriteFile`/`os.ReadFile` bodies of `storeToken`/`loadToken`,
`saveTokenStore` and the `OIDCTokenStore{Tokens []OIDCStoredToken}` envelope
are gone, not deprecated. `storeToken`/`loadToken` survive only as thin
`openOIDCTokenStore` + `Save`/`Load` wrappers. `oidcCLITokenStore.Load` treats a value that fails to unmarshal
as the current format — including a file left over in the old shape, if one
happens to still exist at the (different) default location — the same as
"nothing stored": `ErrOIDCNoTokensFound`, prompting the operator to run
`xkey oidc login` again, never a hard parse failure. The stack's
pre-release-alpha policy (no deprecated fields, no legacy read paths, no
compat shims) makes this the correct choice rather than carrying a
migration path for a data format a handful of local CLI users held
temporarily.

## Where the store lives

| Condition | Location |
|---|---|
| No `--token-store` override, barrier initialized | `<xkey data dir>` via the barrier-backed `xkms.StorageBackend`, key `oidc/tokens.json` |
| No `--token-store` override, no barrier | `<xkey data dir>`, unencrypted go-qrdb file store, key `oidc/tokens.json` |
| `--token-store <dir>` explicitly set | `<dir>` exactly, unencrypted go-qrdb file store — bypasses barrier auto-detection entirely, matching `xkey oath --store` |

`<xkey data dir>` is the shared `resolveDataDir("")` chain
(`cmd/xkey/cmd/datadir.go`). The OIDC commands have no `--data-dir` flag and
pass an empty flag value, so the chain is `XKEY_DATA_DIR`, then the
`data_dir` config key, then `~/.xkey/data`. This is a deliberate change
from the pre-#4 fixed `~/.xkey/tokens.json`: the token store now lives
alongside every other barrier-aware CLI store instead of at its own special
top-level path.

The AWS DPoP session store (`oidc_aws.go`, `oidc_aws_session_store.go`) is a
**separate** store holding the AWS-specific DPoP signing key and refresh
token; it was out of scope for go-xkms#4 and unaffected by that change, but
go-xkms#1325 closes the gap by moving it behind the identical decision:

| Condition | Location |
|---|---|
| No `--session-store` override, barrier initialized | `<xkey data dir>` via the barrier-backed `xkms.StorageBackend`, key `oidc/aws-session.json` |
| No `--session-store` override, no barrier | `<xkey data dir>`, unencrypted go-qrdb file store, key `oidc/aws-session.json` |
| `--session-store <dir>` explicitly set (directly on `xkey oidc aws`, or saved on an AWS provider via `xkey oidc providers add --session-store`) | `<dir>` exactly, unencrypted go-qrdb file store — bypasses barrier auto-detection entirely |

`--session-store`'s flag default (`~/.xkey/aws-session`) is no longer
where the session itself is written when left at that default; the flag's
value is still used, always, to derive the default log-file and PID-file
directories for `--background`/`--auto-refresh` (`getAWSDefaultLogFile`,
`getAWSPIDFile`) — those are not secrets, so they keep the historical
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
Every tick's `Load`/refresh/`Save` cycle reuses that same handle; nothing
inside the loop calls `openOIDCTokenStore` or `resolveBarrierPassword`
again. A barrier password prompt or `--barrier-password-file` read happens
once per process lifetime, not once per refresh interval.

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

## Rejected alternatives

- **A second, OIDC-specific encryption scheme** (e.g. an AES-GCM key fixed or
  derived independently of the barrier). The GUI's own `go-xkms/pkg/oidc.FileTokenStore`
  no-barrier fallback did exactly this through go-xkms#1203 — a key compiled
  into the binary is not a secret, so it gave `tokens.json` no real
  confidentiality — and was replaced by an in-memory-only store rather than
  fixed by inventing a better independent key (see
  [engineering.md](engineering.md#gui-token-store-go-xkms1203)); go-xkms#1325
  later deleted `FileTokenStore` itself once nothing called it. The CLI's
  other secret stores (`xkey oath`, `xkey fido2 --storage barrier`) never had
  this second scheme; reusing `resolveSecretStoreBackend` here keeps exactly
  one CLI mechanism that decides "is the barrier initialized," rather than a
  second, independently-drifting one.
- **Migrating the pre-#4 plaintext file automatically.** Rejected per the
  stack's no-backward-compatibility policy during the pre-release alpha: an
  automatic migration path is itself a legacy read path this stack does not
  carry.
- **Per-issuer token storage** (reusing `go-xkms/pkg/oidc.DAOStore` directly).
  Rejected because the CLI's UX has never supported concurrent provider
  sessions; adopting it here would be a silent, unrequested product change
  bundled into a storage-hardening fix.

## See also

- [engineering.md](engineering.md) — exported surface, invariants, tests
- [cli.md](cli.md) — every `xkey oidc` verb and flag
- `pkg/oath` — `Credential`'s `*secure.Buffer` pattern this design mirrors
- `barrier_store.go` — `resolveSecretStoreBackend`, the shared barrier decision

## AWS Console Native Login

xkey supports direct AWS Console authentication using AWS's native OIDC signin endpoints with DPoP (Demonstrating Proof-of-Possession). This provides temporary AWS credentials without needing IAM identity providers or role trust policies.

### How It Works

1. xkey generates an EC P-256 DPoP key pair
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

## Authentication Flows

### Standard OIDC Authorization Code Flow with PKCE

1. Generates PKCE code verifier (32 random bytes, 43 base64url characters) and challenge (SHA-256)
2. Generates cryptographic state parameter (32 bytes)
3. Discovers endpoints via `/.well-known/openid-configuration`
4. Opens browser to authorization endpoint
5. Starts the local callback server on `oidc.callback_host` at the redirect URL's port
6. Receives authorization code and validates state
7. Exchanges code for tokens
8. Validates ID token and extracts claims
9. Stores tokens locally

### AWS DPoP Authorization Flow

1. Generates EC P-256 DPoP key pair
2. Generates PKCE code verifier and challenge (trimmed of `=` padding per AWS spec)
3. Generates cryptographic state parameter
4. Opens browser to `https://{region}.signin.aws.amazon.com/v1/authorize`
5. Starts the local callback server on `oidc.callback_host` for `http://127.0.0.1:<oidc.callback_port>/oauth/callback` (AWS requires the literal `127.0.0.1` host and `/oauth/callback` path; the port is configuration)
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
- DPoP private keys are stored in the session store for refresh operations
- Logout only clears local tokens - use provider's revocation endpoint for immediate invalidation
- When using `--exec`, tokens are passed via environment variables - avoid logging them

---

## See Also

- [xkey documentation index](../README.md)
- [AWS Signin OIDC](https://docs.aws.amazon.com/signin/latest/userguide/oidc-native.html)
- [DPoP RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)
- [PKCE RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)
- [Okta Developer Docs](https://developer.okta.com/docs/)
