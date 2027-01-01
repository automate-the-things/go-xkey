# OIDC — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`xkey oidc` performs browser-based OIDC login against any OIDC-compliant
provider (PKCE authorization code) or AWS Console native login (DPoP), and
manages the resulting session and saved provider configurations. See
[architecture.md](architecture.md) for where the session is stored and why;
this document is the flag reference.

## Server mode (an xkmsd configured)

With `--xkmsd-url`, `XKMSD_URL` or the config set, the commands act on the
server's OIDC credentials instead of this host's; `--local` (on every
`xkey oidc` command) keeps the local backend.

| Command | Server behaviour |
|---|---|
| `providers add --name N [--template T] [--scope user\|tenant] [--issuer/--client-id/--client-secret/--scopes/--token-endpoint/--authorization-endpoint/--device-endpoint/--token-encoding/--device-style]` | Creates server credential N |
| `providers list [--tenant T]` | Server credentials, then the local providers |
| `providers remove N [--scope ...]` | Deletes server credential N |
| `login --provider N [--scope ...]` | The provider's device login, run by the server; prints the code and URL and waits |
| `token --provider N [--show-full] [--codex-auth-out PATH]` | A current access token; or a codex `auth.json` (`chatgptAuthTokens` mode, no refresh token) |
| `refresh --provider N` | Refreshes now |
| `import N (--codex-auth PATH \| --access-token V [--refresh-token V]) [--create] [--template T]` | Imports a login (server only) |
| `logout` | Refused: remove the credential, or add `--local` |

`--scope` is `user` (personal, default) or `tenant` (shared); `--owner` and
`--tenant` (on `login`, `token`, `refresh`, `import` and `providers
add`/`remove`; `providers list` takes `--tenant` only) address another owner's or tenant's credential where allowed.
Flags that only mean something to the local backend (`--exec`,
`--auto-refresh`, `--background`, `--no-browser`, `--redirect-url`,
`--jwks-uri`, the AWS flags, ...) are refused in server mode with a pointer
to `--local`. `login` also refuses `--callback-host`, `--callback-port`,
`--token-store`, `--barrier-password-stdin` and `--barrier-password-file`.
`token` and `refresh` refuse the last three of these. `providers add` refuses
the callback flags and `--token-store`, and `providers remove` refuses
`--token-store`. The full server reference is
[go-xkms/docs/oidc-credentials/cli.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/oidc-credentials/cli.md).

## Session storage flags (login, token, refresh, logout)

| Flag | Default | Meaning |
|---|---|---|
| `--token-store <dir>` | `~/.xkey/tokens` | Its parent directory (`~/.xkey` by default) holds every derived artifact: `oidc-providers.json`, `pids/` and `logs/`. Also, when explicitly set, the token content itself is written to an unencrypted go-qrdb file store in exactly this directory, bypassing barrier auto-detection (matches `xkey oath <subcommand> --store`). Left at its default, the token content instead follows the barrier decision below, independently of this path. |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input. There is no `--barrier-password` value flag; a value on the command line is visible in `ps`. |
| `--barrier-password-file <path>` | | Read the barrier password from the first line of this file. |

Environment: `XKEY_BARRIER_PASSWORD` is read when neither barrier flag is
set. `XKEY_DATA_DIR` (or `--data-dir` on commands that accept it) overrides
the directory the no-override barrier decision resolves under.

**What actually happens**, in order:

1. `--token-store` explicitly set → the token is read/written as an
   unencrypted store in exactly that directory. No barrier involved.
2. `--token-store` left at its default, a barrier is initialized (`xkey
   barrier init` has been run) → the token is barrier-encrypted; a barrier
   password is required (from a flag, a file, the environment, or an
   interactive prompt) or the command fails with a typed refusal rather than
   writing plaintext.
3. `--token-store` left at its default, no barrier initialized → the token
   is written unencrypted under the data directory (a warning is logged
   once, naming the store and suggesting `xkey barrier init`).

## `xkey oidc login`

Interactive browser-based OIDC login (PKCE).

```
xkey oidc login [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--provider` | | Use a saved provider configuration by name |
| `--issuer` | | OIDC provider issuer URL |
| `--client-id` | | OAuth2 client ID |
| `--client-secret` | | OAuth2 client secret (optional) |
| `--redirect-url` | `http://localhost:<oidc.callback_port>/callback` | Local callback URL; an explicit value keeps its own port |
| `--callback-host` | `oidc.callback_host` (`localhost`) | Host the local callback listener binds |
| `--callback-port` | `oidc.callback_port` (`8085`) | Port of the default redirect URL |
| `--scopes` | `openid,profile,email` | Scopes to request (comma-separated) |
| `--no-browser` | `false` | Print the authorization URL instead of opening a browser |
| `--exec` | | Execute a script after login (receives a JSON payload on stdin and as env vars) |
| `--auto-refresh` | `0` | Auto-refresh interval in seconds (0 disables) |
| `--background` | `false` | Run auto-refresh as a detached process (requires `--auto-refresh`); a `--client-secret` that no saved `--provider` holds is refused |
| `--log-file` | `<parent of --token-store>/logs/<provider>.log` (`default.log` without a provider) | Log file for background refresh |
| `--authorization-endpoint`, `--token-endpoint`, `--jwks-uri` | | Manual endpoints, supplied together, skip `.well-known` discovery entirely; `--userinfo-endpoint` is optional alongside them |
| `--token-encoding` | `form` | Token request body encoding: `form` or `json` |
| plus the session storage flags above | | |

`--provider <name>` loads a saved provider's issuer/client/scopes/manual
endpoints/token encoding/exec/auto-refresh/background/log-file settings as
defaults; the flags above override them, except that `--auto-refresh 0` and
`--background=false` do not turn off a saved setting. A provider of type `aws`
is delegated to the AWS DPoP flow automatically. It uses the saved AWS
settings, and of the flags above only `--no-browser`, `--exec`,
`--auto-refresh`, `--background`, `--log-file`, `--callback-host`,
`--callback-port` and the barrier password flags apply.

## `xkey oidc aws`

Direct AWS Console native login (DPoP). See `pkg/oidc`'s DPoP documentation
for the mechanism; this command's session (the refresh token, and the DPoP
private key or the name of the key [in the TPM](#the-dpop-key-in-the-tpm)) is stored separately from the standard OIDC session, in its own
barrier-or-fallback store — the same decision the session storage flags
table above describes for `--token-store`, applied to `--session-store`
instead (see [architecture.md](architecture.md) for the full "where the
store lives" table). In order:

1. `--session-store` explicitly set (directly here, or saved earlier on an
   AWS provider via `xkey oidc providers add --session-store`) → the session
   is read/written as an unencrypted store in exactly that directory. No
   barrier involved.
2. `--session-store` left at its default, a barrier is initialized → the
   session is barrier-encrypted; a barrier password is required (from a
   flag, a file, the environment, or an interactive prompt) or the command
   fails with a typed refusal rather than writing plaintext.
3. `--session-store` left at its default, no barrier initialized → the
   session is written unencrypted under the data directory (a warning is
   logged once, naming the store and suggesting `xkey barrier init`).

`--session-store`'s flag value is, in every case, also used to derive the
default log-file and PID-file directories for `--background`/
`--auto-refresh`: `logs/` and `pids/` in its parent directory. Those are never
secret, so with the default value they stay in `~/.xkey/logs`/`~/.xkey/pids`
regardless of where the session data itself lands. `xkey oidc status` and
`xkey oidc stop` look in the parent directory of `--token-store`: after a
`--session-store` in another parent directory, give them a `--token-store`
in that same parent directory.

```
xkey oidc aws [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--region`, `-r` | (required) | AWS region; `a-z 0-9 -` only when written to the credentials file |
| `--profile` | `default` | AWS profile name to write credentials to; `A-Z a-z 0-9 . _ - @ + : /` only |
| `--cross-device` | `false` | Cross-device authentication flow |
| `--no-browser` | `false` | Print URL instead of opening a browser |
| `--output`, `-o` | `aws-credentials` | `aws-credentials`, `json`, `exec`, or `none` |
| `--credentials-file` | `~/.aws/credentials` | AWS credentials file path; replaced atomically with mode `0600`, other profiles kept |
| `--exec` | | Script to run with `--output exec`, which requires it; the other output modes do not run it |
| `--auto-refresh` | `0` | Auto-refresh interval in seconds |
| `--session-store` | `~/.xkey/aws-session` | Session store directory; see the barrier-or-fallback decision above |
| `--dpop-key` | `software` | What holds the DPoP key: `software`, `tpm` or `phone` (not available yet); see [The DPoP key in the TPM](#the-dpop-key-in-the-tpm) |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input |
| `--barrier-password-file <path>` | | Read the barrier password from the first line of this file |
| `--background` | `false` | Run auto-refresh in background |
| `--log-file` | `~/.xkey/logs/aws-<region>.log` | Log file for background refresh |
| `--callback-host`, `--callback-port` | `oidc.callback_host`/`oidc.callback_port` | Local callback listener; AWS redirects to `127.0.0.1`, so only `localhost`, `127.0.0.1`, or `""` can serve it |

Environment: `XKEY_BARRIER_PASSWORD` is read when neither barrier flag is
set, the same as the session storage flags table above.

## `xkey oidc token`

Display the current session's token information.

```
xkey oidc token [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--show-full` | `false` | Show full access/ID/refresh token values; without it the access and ID tokens are truncated and the refresh token is not shown |
| plus the session storage flags above | | |

## `xkey oidc refresh`

Refresh the access token using the stored refresh token.

```
xkey oidc refresh [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--provider` | | Use a saved provider's manual endpoints, token encoding and client secret; required when the session was established with manual endpoints or a client secret |
| plus the session storage flags above | | |

Without `--provider`, refresh re-discovers the issuer's endpoints from
`.well-known` and posts form-encoded, exactly as `login` would without a
provider, but sends no client secret. With `--provider`, it reuses that
provider's saved manual endpoints, token encoding and client secret, so a
session that skipped discovery at login keeps working after refresh. The
provider's issuer and client ID must be those of the session, or the refresh
is refused.

## `xkey oidc logout`

Clear the stored session (local only — does not revoke at the provider).

```
xkey oidc logout [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--all` | `false` | The CLI keeps exactly one active session, so `--all` and the default form both remove that one entry; only the confirmation line differs (`All tokens cleared.`) |
| plus the session storage flags above | | |

## `xkey oidc status`

Show running background refresh processes (from PID/status files under
`pids/` in the parent directory of `--token-store`, `~/.xkey/pids` by default; unaffected by the barrier decision).

```
xkey oidc status [--token-store <dir>]
```

## `xkey oidc stop [provider]`

Stop a running background refresh process.

```
xkey oidc stop [provider] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--all` | `false` | Stop all background refresh processes |
| `--token-store <dir>` | `~/.xkey/tokens` | Its parent directory holds `pids/` |

## `xkey oidc providers list` / `add` / `remove`

Manage saved provider configurations (`oidc-providers.json` in the parent
directory of `--token-store`, `~/.xkey/oidc-providers.json` by default
— not kept under the barrier, which covers the token store only).

```
xkey oidc providers list [--token-store <dir>]
xkey oidc providers add --name <name> [flags]
xkey oidc providers remove <name> [--token-store <dir>]
```

`list` has the alias `ls`. All three take `--token-store` (default
`~/.xkey/tokens`); the providers file is in its parent directory.

`add`'s common flags: `--name` (required), `--type` (`oidc` default or
`aws`), `--exec`, `--auto-refresh`, `--background`, `--log-file`.
Standard-OIDC flags (`--type oidc`): `--issuer` (required), `--client-id`
(required), `--client-secret`, `--redirect-url`, `--callback-host`,
`--callback-port`, `--scopes`, `--authorization-endpoint`,
`--token-endpoint`, `--jwks-uri`, `--userinfo-endpoint`, `--token-encoding`.
AWS flags (`--type aws`): `--region`/`-r` (required), `--profile`,
`--credentials-file`, `--output`/`-o`, `--cross-device`, `--session-store`,
`--dpop-key`.
`remove` (aliases `rm`, `delete`) also stops any running background refresh
for that provider.

## Examples

```bash
# Save a provider, then log in by name
xkey oidc providers add --name okta --issuer https://example.okta.com --client-id CLIENT_ID \
  --scopes openid,profile,email,offline_access
xkey oidc login --provider okta

# Barrier-encrypted session (barrier initialized via `xkey barrier init --strategy software`;
# a tpm2 barrier opens here only through an enrolled `xkey tpm policy auto-unseal` policy)
xkey oidc login --issuer https://example.okta.com --client-id CLIENT_ID \
  --scopes openid,profile,email,offline_access --barrier-password-file ~/.xkey/barrier.pw

# Inspect and refresh (a refresh needs a refresh token, which the `offline_access` scope asks for)
xkey oidc token
xkey oidc refresh

# Background auto-refresh every 14 minutes, barrier-backed, non-interactive
xkey oidc login --provider okta --auto-refresh 840 --background --barrier-password-file ~/.xkey/barrier.pw
xkey oidc status
xkey oidc stop okta

# Explicit directory, bypassing the barrier entirely. The saved providers are read
# from its parent directory, so --provider okta needs a directory directly in ~/.xkey
xkey oidc login --provider okta --token-store ~/.xkey/scratch-tokens

# Clear the session
xkey oidc logout
```

## AWS console login: command, output and sessions

### Command: `xkey oidc aws`

Direct AWS Console authentication with DPoP.

```
xkey oidc aws [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--region`, `-r` | (required) | AWS region (e.g., us-east-1, eu-west-1) |
| `--profile` | `default` | AWS profile name to write credentials to |
| `--cross-device` | `false` | Enable cross-device authentication flow |
| `--no-browser` | `false` | Print URL instead of opening browser |
| `--output`, `-o` | `aws-credentials` | Output mode: aws-credentials, json, exec, none |
| `--credentials-file` | `~/.aws/credentials` | Path to AWS credentials file |
| `--exec` | | Script to run with `--output exec`, which requires it; the other output modes do not run it |
| `--auto-refresh` | `0` | Auto-refresh interval in seconds |
| `--session-store` | `~/.xkey/aws-session` | Directory of an unencrypted AWS session store (bypasses the barrier when set) |
| `--dpop-key` | `software` | What holds the DPoP key: `software`, `tpm` or `phone` (not available yet) |
| `--background` | `false` | Run auto-refresh in background |
| `--log-file` | `~/.xkey/logs/aws-<region>.log` | Log file for background refresh |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input |
| `--barrier-password-file` | | Read the barrier password from the first line of this file |
| `--callback-host` | `oidc.callback_host` (`localhost`) | Host the local callback listener binds; AWS redirects to `127.0.0.1`, so only `localhost`, `127.0.0.1` or `""` can serve it |
| `--callback-port` | `oidc.callback_port` (`8085`) | Port of the `http://127.0.0.1:<port>/oauth/callback` redirect URL (1-65535) |

### Examples

```bash
# Basic login (writes to ~/.aws/credentials default profile)
xkey oidc aws --region us-east-1

# Login to specific profile
xkey oidc aws --region us-east-1 --profile my-profile

# Cross-device login (shows URL for another device)
xkey oidc aws --region us-east-1 --cross-device

# Output credentials as JSON (for scripting)
xkey oidc aws --region us-east-1 --output json

# Auto-refresh credentials every 14 minutes (runs in foreground)
xkey oidc aws --region us-east-1 --auto-refresh 840

# Auto-refresh in background (doesn't block terminal)
xkey oidc aws --region us-east-1 --auto-refresh 840 --background

# Check background refresh status
xkey oidc status

# Stop background refresh
xkey oidc stop aws-us-east-1
```

### Output Modes

| Mode | Description |
|------|-------------|
| `aws-credentials` | Write to `~/.aws/credentials` file (default) |
| `json` | Output credentials as JSON to stdout |
| `exec` | Pass credentials to script via environment variables |
| `none` | Authenticate but don't output credentials |

**JSON Output Format** (the AWS CLI `credential_process` shape; `Expiration`
is left out when unknown):

```json
{
  "Version": 1,
  "AccessKeyId": "ASIAXXX...",
  "SecretAccessKey": "xxx...",
  "SessionToken": "xxx...",
  "Expiration": "2025-02-01T18:00:00Z"
}
```

**Environment Variables (for --exec):**

| Variable | Description |
|----------|-------------|
| `AWS_ACCESS_KEY_ID` | AWS access key ID |
| `AWS_SECRET_ACCESS_KEY` | AWS secret access key |
| `AWS_SESSION_TOKEN` | AWS session token |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | AWS region (set when known) |
| `AWS_CREDENTIAL_EXPIRATION` | Credential expiration time, UTC (`pkg/oidc/handlers/exec.go`) |
| `OIDC_ACCESS_TOKEN`, `OIDC_REFRESH_TOKEN`, `OIDC_ID_TOKEN`, `OIDC_TOKEN_TYPE`, `OIDC_EXPIRES_IN`, `OIDC_EXPIRY`, `OIDC_SCOPE` | The underlying token values, each set only when present |

### Session Storage

AWS sessions are stored for refresh token management:

```json
{
  "region": "us-east-1",
  "profile": "default",
  "access_key_id": "ASIAXXX...",
  "expiration": "2025-02-01T18:00:00Z",
  "refresh_token": "xxx...",
  "dpop_key_pem": "<PEM-encoded EC private key>"
}
```

A software DPoP key is stored with the session because refresh requests must be signed with the same key that was used for the initial token request.

The session of a DPoP key that is held by hardware has three other fields instead:

| Field | Description |
|---|---|
| `dpop_key_kind` | What holds the key: `software`, `tpm` or `phone`. A session without this field is a software session, and the refresh stops at any other value |
| `dpop_key_ref` | The reference the hardware finds the key by |
| `dpop_key_thumbprint` | The RFC 7638 thumbprint of the public key. A key with another thumbprint is refused |

A `tpm` or `phone` session has these three fields and no `dpop_key_pem`: it never holds a private key.

### The DPoP key in the TPM

`--dpop-key` chooses what holds the DPoP key of the login:

| Value | The key |
|---|---|
| `software` (default) | Is made in memory, and its private key is stored in the session |
| `tpm` | Is made in this machine's TPM and cannot leave it. The session holds its name |
| `phone` | Not available yet. The login is refused |

```bash
# Once per machine: the key is made under the Platform SRK
xkey tpm install
xkey tpm srk enroll

# Log in with a key in the TPM
xkey oidc aws --region us-east-1 --dpop-key tpm

# Save the choice with a provider (field aws_dpop_key of oidc-providers.json)
xkey oidc providers add --name aws-prod --type aws --region us-east-1 --dpop-key tpm
xkey oidc login --provider aws-prod
```

Any other value is refused before the command does anything, and is never saved. `xkey oidc providers list` shows the choice as `DPoP key` when it is not `software`.

With `tpm`, xkey never uses a software key instead:

- When the TPM does not open, or has no Platform SRK, the login fails before the browser opens. It also fails there when the session store does not open, because the key is of no use without its session. `--session-store` names another directory.
- A refresh opens the key by its name. When the TPM cannot use the key, the refresh fails, sends no request to AWS, and writes no credentials.
- A login that replaces a stored session tries to delete the TPM key of that session, and a login that fails, or that ends without a stored session, tries to delete its own key. When a deletion fails, xkey prints a warning with the name of the key. The next login tries again, with `--dpop-key tpm` or `software`, even while the earlier login still runs with `--auto-refresh`. It must use the same data directory (`XKEY_DATA_DIR`). The next login also tries to delete the key of a login that was stopped, once the process ID of that login is no longer in use. A login deletes its own key only while no session holds the key: after an error that comes later, the key stays with the stored session. A login that stops just before its session is stored can leave a key that no later login deletes, and xkey prints no message about it. The old session then stays stored and keeps its key.
- `xkey oidc logout` does not remove an AWS session, so its key stays in the TPM until the next login replaces the session.

**After an update of the firmware, the Secure Boot state or the kernel.** The TPM uses the key only while the machine boots as it did when the Platform SRK was enrolled. After a change, the session has ended, and the TPM also makes no new key until the Platform SRK is enrolled again. An enrolled Platform SRK is replaced only by these steps:

```bash
xkey tpm clear        # destroys every key in the TPM, not only the DPoP key
xkey tpm install
xkey tpm srk enroll
xkey oidc aws --region us-east-1 --dpop-key tpm
```

To keep the other keys in the TPM, log in with `--dpop-key software` instead.

---

## Provider Types

xkey supports two types of OIDC providers:

### Standard OIDC (`--type oidc`)

Any OpenID Connect-compliant identity provider, with or without a
`.well-known/openid-configuration` discovery document (see
[Manual Endpoints](#manual-endpoints-skipping-discovery)).

**Required fields:**
- `--issuer` - Provider issuer URL. Used for discovery unless manual
  endpoints are supplied, and always checked against the ID token's `iss`
  claim.
- `--client-id` - OAuth2 client ID

**Optional fields:**
- `--client-secret` - For confidential clients
- `--redirect-url` - Callback URL (default: `http://localhost:<oidc.callback_port>/callback`)
- `--callback-host` - Host of the default redirect URL (default: `oidc.callback_host`, `localhost`). It is not saved: `xkey oidc login` binds its own `--callback-host` or `oidc.callback_host`
- `--callback-port` - Port of the default redirect URL (default: `oidc.callback_port`, `8085`)
- `--scopes` - Scopes to request, for example `openid,profile,email`; `providers add` has no default
- `--authorization-endpoint`, `--token-endpoint`, `--jwks-uri`,
  `--userinfo-endpoint` - Manual endpoints; see
  [Manual Endpoints](#manual-endpoints-skipping-discovery)
- `--token-encoding` - Token request body encoding, `form` (default) or
  `json`; see [Token Encoding](#token-encoding)

### Manual Endpoints (skipping discovery)

Some providers publish no `.well-known/openid-configuration` document — for
example a CLI-only OAuth2 client that only ever hands out an authorization
and a token endpoint out of band. Supply `--authorization-endpoint`,
`--token-endpoint`, and `--jwks-uri` together (`--userinfo-endpoint` too, if
the provider has one) and `xkey oidc login` / `xkey oidc providers add`
never dial `.well-known` at all — the supplied endpoints are used directly.
This mirrors `go-xkms/pkg/oidc.ProviderConfig.SkipDiscovery` in the Go SDK, which the
xkey GUI and CLI both build on.

```bash
xkey oidc providers add --name no-discovery \
  --issuer https://auth.example.com \
  --client-id YOUR_CLIENT_ID \
  --scopes openid,profile,email \
  --authorization-endpoint https://auth.example.com/authorize \
  --token-endpoint https://auth.example.com/token \
  --jwks-uri https://auth.example.com/jwks

xkey oidc login --provider no-discovery
```

Supplying only some of the three required endpoints is refused before any
network request is made, naming exactly which flags are still missing:

```
$ xkey oidc providers add --name partial --issuer https://i --client-id c \
    --authorization-endpoint https://i/authorize
Error: oidc: incomplete manual endpoint configuration: --token-endpoint, --jwks-uri
```

A provider's manual endpoints are saved with it, so `xkey oidc refresh
--provider no-discovery` also skips discovery; refreshing without
`--provider` still falls back to the issuer's `.well-known` document.

### Token Encoding

Token requests (authorization-code exchange and refresh) are form-encoded
(`application/x-www-form-urlencoded`, RFC 6749) by default. A provider whose
token endpoint expects `application/json` instead sets
`--token-encoding json` on `xkey oidc providers add` (or `xkey oidc login`
for a one-off, unsaved provider):

```bash
xkey oidc providers add --name json-token-endpoint \
  --issuer https://auth.example.com \
  --client-id YOUR_CLIENT_ID \
  --scopes openid,profile,email \
  --token-encoding json
```

An unrecognized value (anything other than `form` or `json`) is refused
immediately. The encoding decision is made in one place,
`go-xkms/pkg/oidc.EncodeTokenRequestBody`, used by both the CLI and the `pkg/oidc`
library the GUI is built on, so the two never diverge.

### Callback listener

Both flows receive the authorization code on a local HTTP listener. Where it
binds is configuration, never a literal: the `oidc` section of the xkey config
(`oidc.callback_host`, `oidc.callback_port`; environment
`XKEY_OIDC_CALLBACK_HOST`, `XKEY_OIDC_CALLBACK_PORT`), overridden per command
by `--callback-host` and `--callback-port`. The listener binds the callback
host on the port of the redirect URL the browser is sent to, so an explicit
`--redirect-url` (or a saved provider's) decides the port and the callback
port only shapes the default redirect URL. The default host, `localhost`,
binds both loopback families (`127.0.0.1` and `::1` where present), because
the browser resolves the redirect host `localhost` to either; an address
binds that address; an empty string binds every interface. The default
redirect URL follows the host: `http://localhost:<port>/callback` for
`localhost` and the empty host, `http://<callback_host>:<port>/callback`
otherwise, so the browser is always sent where the listener is. An explicit
`--redirect-url` (or a saved provider's) must be plain `http`, because the
listener does not serve TLS, and the callback host must be able to serve its
host: a `localhost` redirect needs `localhost`, a loopback address or the
empty host; an IP redirect needs that address or the empty host, and
`localhost` also serves a loopback address; any other
name needs an explicit address or the empty host, never loopback. A
combination that cannot serve the redirect is refused before the browser
opens, as is a `--callback-port` outside 1-65535. The listener answers on the
redirect URL's path, whatever path the provider was registered with. The desktop GUI's OIDC
login uses the same `oidc` section and the same rules; it has no flags, so
the section is its only path. AWS always sends
the browser to `127.0.0.1`, so `xkey oidc aws` serves `127.0.0.1` for
`localhost`, `127.0.0.1` and the empty host, and refuses any other callback
host before opening the browser.

### AWS Provider (`--type aws`)

Direct AWS Console authentication using DPoP.

**Required fields:**
- `--region` - AWS region

**Optional fields:**
- `--profile` - AWS profile name (default: `default`)
- `--credentials-file` - AWS credentials file (default: `~/.aws/credentials`)
- `--output` - Output mode (default: `aws-credentials`)
- `--cross-device` - Enable cross-device authentication
- `--session-store` - Session store directory
- `--dpop-key` - What holds the DPoP key: `software` (default) or `tpm`; see [The DPoP key in the TPM](#the-dpop-key-in-the-tpm)

### Adding Providers

```bash
# Standard OIDC provider
xkey oidc providers add --name google \
  --type oidc \
  --issuer https://accounts.google.com \
  --client-id YOUR_CLIENT_ID \
  --scopes openid,profile,email

# AWS provider with all settings
xkey oidc providers add --name aws-prod \
  --type aws \
  --region us-east-1 \
  --profile production \
  --auto-refresh 840 \
  --background \
  --log-file ~/.xkey/logs/aws-prod.log

# Login using saved provider
xkey oidc login --provider aws-prod
```

### Provider List Output

```
OIDC Providers (3):

  Name:         google
  Type:         oidc
  Issuer:       https://accounts.google.com
  Client ID:    123456.apps.googleusercontent.com
  Redirect URL: http://localhost:8085/callback
  Scopes:       openid, profile, email

  Name:         aws-prod
  Type:         aws
  Region:       us-east-1
  Profile:      production
  Credentials:  ~/.aws/credentials
  Output:       aws-credentials
  Auto-Refresh: 840 seconds
  Background:   yes
  Log File:     /home/user/.xkey/logs/aws-prod.log

  Name:         okta-aws
  Type:         oidc
  Issuer:       https://dev-123.okta.com
  Client ID:    0oa1234567
  Redirect URL: http://localhost:8085/callback
  Scopes:       openid, profile, email, offline_access
  Exec:         ./scripts/aws-oidc-login.sh
  Auto-Refresh: 2700 seconds
```

`./scripts/aws-oidc-login.sh` is in this repository (with its test,
`scripts/test-aws-oidc-login.sh`); it is not a release asset, so run it from a
checkout. It reads `OIDC_ID_TOKEN` and `OIDC_EMAIL` (the session name), which
xkey sets, and `AWS_ROLE_ARN` (required), `AWS_REGION` (default `us-east-1`),
`AWS_PROFILE_NAME` (default `oidc`), `SESSION_DURATION` (default `3600`) and
`AWS_SHARED_CREDENTIALS_FILE` (default `~/.aws/credentials`), which you set. It
calls `aws sts assume-role-with-web-identity` (it needs the `aws` CLI and `jq`)
and writes the credentials to that profile of the credentials file.

---

## Command Reference

### oidc login

Perform interactive browser-based OIDC login.

```
xkey oidc login [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--provider` | | Use saved provider configuration by name |
| `--issuer` | | OIDC provider issuer URL |
| `--client-id` | | OAuth2 client ID |
| `--client-secret` | | OAuth2 client secret (optional) |
| `--redirect-url` | `http://localhost:<oidc.callback_port>/callback` | Local callback URL; an explicit value keeps its own port |
| `--callback-host` | `oidc.callback_host` (`localhost`) | Host the local callback listener binds; `localhost` is both loopback families |
| `--callback-port` | `oidc.callback_port` (`8085`) | Port of the default redirect URL |
| `--scopes` | `openid,profile,email` | Scopes to request |
| `--token-store` | `~/.xkey/tokens` | Directory of an unencrypted token store (bypasses the barrier when set) |
| `--no-browser` | `false` | Print URL instead of opening browser |
| `--exec` | | Execute script after login |
| `--auto-refresh` | `0` | Auto-refresh interval in seconds |
| `--background` | `false` | Run auto-refresh in background |
| `--log-file` | (auto-generated) | Log file for background refresh |
| `--authorization-endpoint` | | Manual authorization endpoint; skips discovery (requires `--token-endpoint` and `--jwks-uri`) |
| `--token-endpoint` | | Manual token endpoint; skips discovery (requires `--authorization-endpoint` and `--jwks-uri`) |
| `--jwks-uri` | | Manual JWKS URI; skips discovery (requires `--authorization-endpoint` and `--token-endpoint`) |
| `--userinfo-endpoint` | | Manual userinfo endpoint (optional, used only with manual endpoints) |
| `--token-encoding` | `form` | Token request body encoding: `form` or `json` |

**When `--provider` specifies an AWS provider, all AWS-specific settings are loaded and the AWS login flow is used automatically.**

**Providers with no `.well-known/openid-configuration` document:** supply
`--authorization-endpoint`, `--token-endpoint`, and `--jwks-uri` together (add
`--userinfo-endpoint` if the provider has one) and discovery is skipped
entirely — no request to `.well-known` is made. Supplying only some of the
three required endpoints is refused with an error naming exactly which flags
are still missing. See [Manual Endpoints](#manual-endpoints-skipping-discovery)
above.

### oidc aws

Direct AWS Console authentication with DPoP. See [AWS Console Native Login](architecture.md#aws-console-native-login) and the section [above](#aws-console-login-command-output-and-sessions).

### oidc token

Display current token information.

```
xkey oidc token [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--token-store` | `~/.xkey/tokens` | Directory of an unencrypted token store (bypasses the barrier when set) |
| `--show-full` | `false` | Show full token values |

### oidc refresh

Refresh the access token using the stored refresh token.

```
xkey oidc refresh [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--token-store` | `~/.xkey/tokens` | Directory of an unencrypted token store (bypasses the barrier when set) |
| `--provider` | | Use a saved provider's manual endpoints, token encoding and client secret; required to refresh a provider added with manual endpoints or a client secret |

Without `--provider`, refresh re-discovers the issuer's endpoints from its
`.well-known` document and posts a form-encoded request without a client secret.
With `--provider`, it uses that provider's saved manual endpoints (skipping
discovery, same as login), token encoding and client secret, so a provider configured
without discovery keeps working after the initial login.

### oidc logout

Clear stored tokens (local only - does not revoke at provider).

```
xkey oidc logout [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Kept for compatibility; the CLI keeps one active session, so `--all` and the default form both remove it (`runOIDCLogout` in `cmd/xkey/cmd/oidc.go`) |

### oidc status

Show running background refresh processes.

```
xkey oidc status [flags]
```

**Output:**

```
Background Refresh Processes (2):

  Provider:     aws-us-east-1
  PID:          12345
  Started:      2025-02-01 17:30:00 (45 minutes ago)
  Log file:     /home/user/.xkey/logs/aws-us-east-1.log

  Provider:     okta-aws
  PID:          12346
  Started:      2025-02-01 17:00:00 (1 hours 15 minutes ago)
  Log file:     /home/user/.xkey/logs/okta-aws.log
```

Log and PID files default to `logs/` and `pids/` beside the token store
directory (`getDefaultLogFile`, `getPIDDir` in `cmd/xkey/cmd/oidc.go`). With a status file present the block also shows `Last Refresh`,
`Next Refresh` and `Refreshes`.

### oidc stop

Stop a running background refresh process.

```
xkey oidc stop [provider] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Stop all background refresh processes |
| `--token-store` | `~/.xkey/tokens` | Its parent directory holds `pids/` |

`status` takes the same `--token-store` flag.

### oidc providers list

List all configured providers.

```
xkey oidc providers list [flags]
```

Aliases: `ls`

`list`, `add` and `remove` take `--token-store` (default `~/.xkey/tokens`);
the providers file is `oidc-providers.json` in its parent directory.

### oidc providers add

Add a new provider configuration.

```
xkey oidc providers add [flags]
```

**Common flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--name` | (required) | Provider name |
| `--type` | `oidc` | Provider type: `oidc` or `aws` |
| `--exec` | | Script to execute after login (`--type aws`: only with `--output exec`) |
| `--auto-refresh` | `0` | Auto-refresh interval in seconds |
| `--background` | `false` | Run auto-refresh in background |
| `--log-file` | | Log file for background refresh |

**Standard OIDC flags (`--type oidc`):**

| Flag | Default | Description |
|------|---------|-------------|
| `--issuer` | (required) | OIDC provider issuer URL |
| `--client-id` | (required) | OAuth2 client ID |
| `--client-secret` | | OAuth2 client secret |
| `--redirect-url` | `http://localhost:<oidc.callback_port>/callback` | Callback URL saved with the provider |
| `--callback-host` | `oidc.callback_host` (`localhost`) | Host of the default redirect URL; not saved for the listener that `xkey oidc login` binds |
| `--callback-port` | `oidc.callback_port` (`8085`) | Port of the default redirect URL |
| `--scopes` | | Scopes to request |
| `--authorization-endpoint` | | Manual authorization endpoint; skips discovery (requires `--token-endpoint` and `--jwks-uri`) |
| `--token-endpoint` | | Manual token endpoint; skips discovery (requires `--authorization-endpoint` and `--jwks-uri`) |
| `--jwks-uri` | | Manual JWKS URI; skips discovery (requires `--authorization-endpoint` and `--token-endpoint`) |
| `--userinfo-endpoint` | | Manual userinfo endpoint (optional, used only with manual endpoints) |
| `--token-encoding` | `form` | Token request body encoding: `form` or `json` |

**AWS flags (`--type aws`):**

| Flag | Default | Description |
|------|---------|-------------|
| `--region`, `-r` | (required) | AWS region |
| `--profile` | `default` | AWS profile name |
| `--credentials-file` | `~/.aws/credentials` | AWS credentials file path |
| `--output`, `-o` | `aws-credentials` | Output mode |
| `--cross-device` | `false` | Enable cross-device authentication |
| `--session-store` | `~/.xkey/aws-session` | Session store directory |
| `--dpop-key` | `software` | What holds the DPoP key: `software`, `tpm` or `phone` (not available yet) |

### oidc providers remove

Remove a provider (automatically stops any running background refresh).

```
xkey oidc providers remove [name] [flags]
```

Aliases: `rm`, `delete`

---

## Custom Script Execution (--exec)

The `--exec` flag runs a custom script after login, useful for:

- Exchanging OIDC tokens for cloud credentials
- Updating configuration files
- Triggering downstream automation

### Environment Variables

| Variable | Description |
|----------|-------------|
| `OIDC_PROVIDER` | Provider issuer URL |
| `OIDC_ISSUER` | Issuer URL |
| `OIDC_CLIENT_ID` | OAuth2 client ID |
| `OIDC_ACCESS_TOKEN` | Access token |
| `OIDC_REFRESH_TOKEN` | Refresh token |
| `OIDC_ID_TOKEN` | ID token (JWT) |
| `OIDC_EXPIRES_AT` | Expiration (RFC3339) |
| `OIDC_EXPIRES_IN` | Seconds until expiration |
| `OIDC_SCOPES` | Granted scopes |
| `OIDC_SUBJECT` | User subject claim |
| `OIDC_EMAIL` | User email |
| `OIDC_NAME` | User name |

### JSON Payload (stdin)

```json
{
  "provider": "https://accounts.google.com",
  "issuer": "https://accounts.google.com",
  "client_id": "YOUR_CLIENT_ID",
  "access_token": "ya29...",
  "refresh_token": "1//...",
  "id_token": "eyJhbG...",
  "expires_at": "2025-02-01T17:00:00Z",
  "expires_in": 3600,
  "scopes": ["openid", "profile", "email"],
  "subject": "1234567890",
  "email": "user@example.com",
  "name": "John Doe"
}
```

### Examples

```bash
# Extract access token
xkey oidc login --provider google \
  --exec 'cat | jq -r .access_token > /tmp/token.txt'

# Debug - print full payload
xkey oidc login --provider google \
  --exec 'cat | jq .'

# AWS STS exchange (for OIDC providers, not AWS native), through
# scripts/aws-oidc-login.sh from a checkout of this repository (not a release
# asset); it needs AWS_ROLE_ARN set
xkey oidc login --provider okta \
  --exec './scripts/aws-oidc-login.sh'
```

---
