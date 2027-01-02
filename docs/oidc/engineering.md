# OIDC — Engineering

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This document covers the CLI's token-store surface
(`cmd/xkey/cmd/oidc_token_store.go`, `cmd/xkey/cmd/oidc.go`), the GUI's token
store security decision (`pkg/gui/services/oidc_service.go`,
[below](#gui-token-store)), the AWS credentials-file writer
(`pkg/oidc/handlers/aws_credentials.go`), and the holder of the AWS login's
DPoP key (`pkg/oidc/aws`, `cmd/xkey/cmd/oidc_aws_dpop_key.go`,
`cmd/xkey/cmd/oidc_aws_dpop_tpm.go`). For the OIDC protocol client,
discovery, and DPoP, see `pkg/oidc`'s own doc comments.

## Exported surface

`OIDCStoredToken` is unexported-field, method-accessed:

```go
type OIDCStoredToken struct {
	Provider  string    // display name; always == Issuer in this package
	Issuer    string    // the OIDC provider's issuer URL (JWT iss claim)
	ClientID  string    // the OAuth2 client ID the token was issued to
	ExpiresAt time.Time // the access token's calculated expiry
	Scopes    []string  // granted OAuth2 scopes

	// unexported: accessToken, refreshToken, idToken *secure.Buffer
}

func (t *OIDCStoredToken) SetAccessToken(b []byte) error
func (t *OIDCStoredToken) AccessToken() []byte
func (t *OIDCStoredToken) SetRefreshToken(b []byte) error
func (t *OIDCStoredToken) RefreshToken() []byte
func (t *OIDCStoredToken) HasRefreshToken() bool
func (t *OIDCStoredToken) SetIDToken(b []byte) error
func (t *OIDCStoredToken) IDToken() []byte
func (t *OIDCStoredToken) Destroy()
```

`MarshalJSON`/`UnmarshalJSON` are the one persistence boundary where the
protected fields leave protected memory (`oidcStoredTokenJSON`), the
instant before a `Put` and the instant after a `Get`. The tokens are
`xkms.SecretBytes` there, not Go strings. The accessors return a copy that
the caller wipes with `secure.Wipe`.

`openOIDCTokenStore(cmd *cobra.Command, storeFlagPath string) (*oidcCLITokenStore, error)`
is the one function that decides where the CLI's active session lives — see
[architecture.md](architecture.md) for the decision table. `storeToken`/
`loadToken` are thin `openOIDCTokenStore` + `Save`/`Load` convenience
wrappers kept for call-site brevity and used throughout the package's own
tests.

`*oidcCLITokenStore` (unexported — the CLI has no need to export it):

```go
func (s *oidcCLITokenStore) Save(token *OIDCStoredToken) error
func (s *oidcCLITokenStore) Load() (*OIDCStoredToken, error)
func (s *oidcCLITokenStore) Clear() (existed bool, err error)
```

The DPoP key of the AWS login (`pkg/oidc/aws`):

```go
type KeyKind string // KeyKindSoftware, KeyKindTPM, KeyKindPhone

func ParseKeyKind(s string) (KeyKind, error) // empty is KeyKindSoftware

type ProofKey interface {
	GenerateProof(opts *oidc.DPoPProofOptions) (string, error)
}

type HeldKey struct {
	Key       ProofKey
	PublicKey *ecdsa.PublicKey
}

type KeyHolder interface {
	Kind() KeyKind
	LoginKey(ctx context.Context) (key *HeldKey, ref string, err error)
	RefreshKey(ctx context.Context, ref string) (*HeldKey, error)
}

type TPMKeys interface {
	MakeKey(ctx context.Context, name string) (crypto.MessageSigner, error)
	OpenKey(ctx context.Context, name string) (crypto.MessageSigner, error)
	DeleteKey(ctx context.Context, name string) error
}

func NewTPMKeyHolder(keys TPMKeys) KeyHolder
func IsTPMKeyName(name string) bool
func Thumbprint(key *ecdsa.PublicKey) (string, error) // RFC 7638
func NewClientWithProofKey(config *ClientConfig, key ProofKey) (*Client, error)
```

`LoginOptions.KeyHolder` chooses the key of a login; nil is a software key.
`LoginResult` names the key in `Key`, `KeyKind`, `KeyRef` and
`KeyThumbprint`; its `DPoPKey` is set for a software key only. The CLI's
`awsTPMKeys` (unexported) implements `TPMKeys` on the local TPM.

## Invariants

- **A token's protected fields are never a plain Go string except at true
  display/transport boundaries** (an HTTP request body, an exec payload, a `--show-full`
  display line). Every other read goes through `AccessToken()`/
  `RefreshToken()`/`IDToken()` and is used immediately, not retained.
  The one exception is `parseIDToken` (`cmd/xkey/cmd/oidc.go`), which reads
  the claims: go-jose parses a token only from a string, so the ID token
  becomes a Go string there.
- **`Destroy()` is called on every `OIDCStoredToken` a command or the
  auto-refresh loop obtains**, on every return path — including the error
  paths, via `defer`. The auto-refresh loop's per-tick token is loaded and
  destroyed inside a dedicated function call (`doTick`, a function literal
  wrapping one load → refresh → save → exec cycle) specifically so `defer
  record.destroy()`, which calls `token.Destroy()`, fires at the end of *that*
  call rather than accumulating across the whole life of the loop.
- **`oidcCLITokenStore` is opened once per process invocation that uses it**
  — once in `runOIDCLogin` (foreground or before spawning the background
  process), once in `runBackgroundWorker` (the detached process), once in
  each of `runOIDCToken`/`runOIDCRefresh`/`runOIDCLogout` — and the handle is
  threaded through, never re-derived mid-command. `runAutoRefresh` takes a
  `*oidcCLITokenStore` parameter for exactly this reason: so the ticking loop
  cannot accidentally re-resolve (and, for a barrier-backed store,
  re-unseal) the store on every interval.
- **No plaintext fallback on a barrier that fails to open.** A barrier that
  is initialized but cannot be unsealed (wrong password, no password
  source available) is `ErrBarrierStoreOpenFailed` wrapped in
  `ErrOIDCTokenStoreFailed` — never a silent downgrade to the plain-file
  path. Only the *absence* of a barrier (no `xkey barrier init` ever run)
  takes the plain-file path, and only after logging the standard warning.
- **`Load` on a value that does not parse as `OIDCStoredToken`, or whose
  `Issuer` is empty, returns `ErrOIDCNoTokensFound`**, not a parse error —
  this is what makes "no migration" safe: a leftover file in an older format (or an
  empty `{}`) reads as "log in again," never a crash. A session whose refresh
  token is not kept as its refresh key says, or whose kind of refresh key is
  unknown, is refused: `Load` returns `ErrOIDCSessionRefused`.
- **A refresh of the CLI's OIDC session saves its tokens only over the session
  that it loaded.** When the stored session changed meanwhile, or the save
  fails, the refreshed tokens are not saved. `xkey oidc refresh` then fails. The
  auto-refresh loop then ends only when the store holds the session of another
  login, or none. See
  [architecture.md](architecture.md#the-auto-refresh-loop-and-the-background-worker).

- **A callback page never renders request input as markup.** Every page a
  local callback listener shows the browser (the CLI's
  `handleOIDCCallback`, the GUI's `OIDCService.Login` handler, and
  `pkg/oidc/aws`'s `handleLoginCallback`) is written by
  `oidc.WriteCallbackPage` (`go-xkms/pkg/oidc/callback.go`), which renders an
  `oidc.CallbackPage{Title, Message}` through `html/template`. The provider's
  `error` and `error_description` parameters are attacker-controlled (anyone
  who can steer the browser to the loopback URL while a login is pending
  sets them), so they reach the page only as escaped text; only the CLI
  shows them, the GUI and AWS pages show a fixed message. Every page carries
  `Content-Type: text/html; charset=utf-8`, `X-Content-Type-Options:
  nosniff`, `Content-Security-Policy: default-src 'none'; style-src
  'unsafe-inline'` (`oidc.CallbackPageContentSecurityPolicy`) and
  `Referrer-Policy: no-referrer`, so the page loads and runs nothing and the
  callback URL, which carries the authorization code, is never sent on as a
  Referer. A page that cannot be written (the browser hung up) is a
  `*oidc.CallbackPageError`; it does not change the login's outcome.
- **Provider-controlled text reaches a terminal or a log only through
  `oidc.SanitizeProviderText`** (`go-xkms/pkg/oidc/callback.go`). A hostile or
  compromised provider can put escape sequences in any string it returns,
  and a terminal would act on them: clear the screen, spoof a prompt, or
  write the clipboard with OSC 52. The sanitiser removes every
  ESC-introduced sequence whole (CSI, OSC, DCS, SOS, PM, APC and the short
  forms) along with its 8-bit C1 form, whether that form is encoded as UTF-8
  or sent as a lone byte. It turns tab, CR, LF, VT, FF, NEL, U+2028 and
  U+2029 into a space, so a provider cannot forge a log line. It drops every
  other C0 and C1 control, DEL and every Unicode bidi control, and replaces
  invalid UTF-8 with U+FFFD. The result is at most
  `oidc.MaxProviderTextLen` (512) bytes, cut on a rune boundary and ending
  with `oidc.ProviderTextTruncated` (`...[truncated]`) when text was cut.
  The sanitiser is applied at these points:
  - the callback's `error` and `error_description` in the CLI's
    `handleOIDCCallback`, the GUI's `OIDCService.Login` handler and
    `pkg/oidc/aws`'s `handleLoginCallback`, before either reaches an
    error;
  - `oidc.TokenRequestError.Error()`, which renders the token endpoint's
    `error` and `error_description` sanitised. The `Code` and `Description`
    fields keep the provider's raw text, so a caller that prints a field
    directly must sanitise it, as the GUI's `OIDCService.RefreshToken` does;
  - `pkg/oidc/aws`'s token request error (`error_description`, or
    `error` when there is no description);
  - the ID-token `sub`, `email` and `name` claims that `xkey oidc login`
    and `xkey oidc token` print (`writeOIDCIdentity`), and the access key
    ID that `xkey oidc aws` prints (`writeAWSLoginSummary`).

  Values handed to an `--exec` script or written to a credentials file are
  data, not display, so they are not sanitised.
- **The TPM key of an AWS login stays in the TPM's key hierarchy.**
  `awsTPMKeys` makes it as a P-256 signing key under the Platform SRK. Each
  login makes a key of its own, named `oidc-aws-dpop-` plus a random part. The
  session holds the key's kind, reference and thumbprint, never a private key.
- **A hardware key is never replaced by a software key.** A login or a refresh
  whose key cannot be made, opened or used fails with
  `*aws.KeyUnavailableError`. The key is made before the authorization URL is
  shown. For a hardware key, when `--session-store` is not empty, the session
  store is opened before the key is made. For a software key, the store is
  opened after the login, and only when there is a session to store. For both
  kinds, the session is stored after the login, and only when
  `--session-store` is not empty and AWS returned a refresh token. Otherwise
  no session is stored, and the login does not fail for that reason. There is
  one exception: a login with `--background`, a positive interval for
  `--auto-refresh` and an empty `--session-store` is refused before the browser
  opens, with `ErrAWSBackgroundNeedsSessionStore`.
- **An AWS login tries to store its session before it hands out credentials.**
  A login that is refused because its session cannot be stored hands out
  nothing. When
  the output step fails after that, the command fails and the stored session
  stays. Output settings that cannot work (an unknown `--output`, or `exec`
  without a command) are refused before the login starts, so the saved session
  stays as it was.
- **A failed save with a software key does not always fail the AWS login.**
  When the store cannot be opened or the session cannot be saved, a login with
  `--background` and a positive interval for `--auto-refresh` fails with
  `ErrAWSSessionNotStored`. That error keeps its cause: for a barrier that does not open, `errors.Is` matches
  both `ErrAWSSessionNotStored` and `ErrBarrierStoreOpenFailed`. In
  any other login, a barrier that does not open is a refusal
  (`ErrBarrierStoreOpenFailed`), and any other fault only prints a warning.
- **Deleting the key of a failed login is best effort.** See
  [architecture.md](architecture.md#where-the-dpop-key-lives).

### AWS credentials file

`AWSCredentialsHandler.Handle` (the `aws-credentials` output mode, shared by
`xkey oidc aws` and the GUI through `handlers.NewForMode`) writes the token
endpoint's credentials into an INI file that the AWS CLI and SDKs read. A
value that could end its line would let a hostile token response add keys
such as `credential_process`, which AWS tooling executes. So:

- **Every value is validated before anything touches the disk, and an
  invalid one is refused, never sanitised.** `validate` runs before the
  directory is created or the file is read; on refusal the existing file
  is byte-for-byte unchanged and no temporary file is left behind. The
  rules (`awsValueRule`, checked byte by byte):

  | Value | Allowed | Sentinel |
  |---|---|---|
  | `AccessKeyID` | `A-Z 0-9`, 16 to 128 bytes | `ErrAWSInvalidAccessKeyID` |
  | `SecretAccessKey` | printable ASCII `0x21`-`0x7E` (no space, tab or control), non-empty | `ErrAWSInvalidSecretAccessKey` |
  | `SessionToken` (when present) | base64 alphabet `A-Z a-z 0-9 + / =` | `ErrAWSInvalidSessionToken` |
  | profile name | `A-Z a-z 0-9 . _ - @ + : /`, non-empty | `ErrAWSInvalidProfile` |
  | region (configured, else from the response) | `a-z 0-9 -` | `ErrAWSInvalidRegion` |

  None of these admits `\n`, `\r`, NUL or any other control byte. Only the
  secret admits `[`, and only the secret and the session token admit `=`.
  Both only ever appear after `key = ` on their own line. The expiration is formatted by xkey (`2006-01-02T15:04:05Z`, in
  UTC), not copied from the response.
- **Refusals never echo the value.** The error is a `*DetailError` over the
  field's sentinel, carrying only the length or the offending byte offset
  (for example `handlers: invalid AWS secret access key: disallowed byte at
  offset 9`).
- **The file is replaced atomically with mode `0600`.** `writeCredentialsFile`
  writes a temporary file in the same directory, `fsync`s it, `chmod`s it to
  `0600`, renames it over the target and `fsync`s the directory
  (`fsutil.WriteFileAtomic`). A failure before the rename removes the temporary file and
  leaves the target untouched. A pre-existing file with a looser mode ends
  up `0600`. The directory is created `0700` when missing.
- **A login edits the text of the file and changes only its own keys.**
  `setCredentialsProfile` replaces the managed keys (`awsKeyOrder`:
  `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`,
  `region`, `aws_credential_expiration`) in the handler's profile. A managed
  key with no new value, such as an old session token, is removed. Every
  other line stays byte for byte the same, in that profile too: comments,
  blank lines, unknown keys, continuation lines, line endings and the order
  of the profiles.
  - The name in a header ends at the last `]` of the line, as it does for the
    AWS CLI. Text after that `]` is ignored.
  - A line that is indented deeper than its key continues the value of that
    key, also when it looks like a header. Each white space character that
    Python knows counts as one. Blank lines and whole-line comments (the first
    character after the indentation is `#` or `;`) are the exception: they are
    kept at any indentation, and they do not end the value.
  - An indented header directly after a profile that got added keys loses its
    indentation. Otherwise it would continue the last of them.
  - A managed key is replaced where it stands, as a whole line: a comment
    after the value, and indented lines that continue it, go with the old
    value. Blank lines and whole-line comments between those lines stay. A repeated or indented managed key is removed. Keys that are then
    missing are added after the last key of the profile, in the order above.
  - A profile that is not in the file is added at the end, after a line
    break when the last line has none.
  - When the file has the same profile twice, every copy gets the new
    credentials, so a reader that merges the copies and a reader that takes
    one of them both find them. The copies are not joined: the AWS CLI
    refuses a file with a repeated profile, before the login and after it,
    until the user removes one.
- The path is the handler's `CredentialsPath` (`--credentials-file`) with
  a leading `~/` expanded against `$HOME`; `AWS_SHARED_CREDENTIALS_FILE` is
  not consulted.

## GUI token store

`OIDCService.SetDataDir` (`pkg/gui/services/oidc_service.go`) and
`OIDCService.SetBackend` are the GUI's two token-store paths,
selected by `App.initializeDataDir` (`pkg/gui/app.go`) exactly the way
every other GUI store picks between its barrier-backed and no-barrier forms.
Both build the store with `newOIDCTokenStore(kv)`, which serves `kv` as the
DAO factory for every database (`xkms.NewStoreDAOFactory`) and opens
`oidc.NewDAOStore(factory)` (`go-xkms/pkg/oidc/dao_store.go`) on it:

- **With a barrier**: `SetBackend` adapts `backend` to a `qrdbsdk.KVStore`
  (`xkms.NewKVStoreAdapter`, wrapping `go-xkms/pkg/storage/kvadapter` — xkey hosts no
  go-qrdb node of its own, so this is how it reaches go-qrdb's DAO layer)
  and builds the token store over it. Tokens
  persist as go-qrdb DAO entities (`OIDCTokenEntity`, keyed by normalized
  issuer), encrypted by the barrier backend (see
  [`go-xkms/docs/datastore/architecture.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/datastore/architecture.md)'s
  "Feature-owned databases").
- **Without a barrier**: `SetDataDir` builds the token store over
  `qrdbsdk.NewMemoryKVStore()` and logs one `slog.Warn` — "no barrier available:
  OIDC tokens are kept in memory only and will not survive a restart" —
  naming the remedy (`xkey barrier init`), the same log-once pattern
  `initializeDataDir`'s FIDO2 passkey-store fallback already uses.
  Tokens are held for the life of the process and are gone on the next
  restart; nothing named `tokens.json` or otherwise is ever written for
  them. Provider *configuration* (issuer, client ID, scopes — not secret)
  still round-trips through `oidc-providers.json` in the same data
  directory either way; only the token content is memory-only.

A login needs a store: without one it is refused before the browser opens. A
login or a refresh succeeds only when its tokens were saved. It fails when the
store refuses the save, or is removed or replaced meanwhile; the tokens may then
still be in the previous store. A failed login starts neither its script nor
the auto-refresh.

`tokenUse` ties all work to the login it uses:

- A logout ends the logins, refreshes and refresh loops of the provider and the
  scripts that have not started. After it, only a new login works.
- A deleted or renamed provider ends them too, once the changed list is saved.
- A completed login ends the older work on the same tokens.
- Sealing the barrier removes the store, so no waiting script starts;
  unsealing sets it again.

Providers with one issuer share their stored tokens, so these events apply to
all of them. The exceptions are deletion and renaming, which end only the work
of that provider. AWS logins do not use the store.

`DAOStore` (go-qrdb DAO, barrier-encrypted when the factory's store is adapted
from a barrier backend) is the only `TokenStore` implementation.

## Errors

| Sentinel | Meaning |
|---|---|
| `ErrOIDCNoTokensFound` | Nothing is stored, or what is stored does not parse as the current format. A refused session is `ErrOIDCSessionRefused` instead |
| `ErrOIDCTokenStoreFailed` | `Save` failed, or `openOIDCTokenStore` could not resolve a backend (wraps the underlying cause — often `ErrBarrierStoreOpenFailed`) |
| `ErrOIDCTokenLoadFailed` | A command's `Load` call failed for a reason other than "not found" |
| `ErrOIDCProtectedMemory` | The mlocked allocation for a token field failed (`secure.NewBufferFromBytes` error) |
| `ErrBarrierStoreOpenFailed` | (`barrier_store.go`) An initialized barrier exists but could not be unsealed |
| `ErrOIDCInvalidRefreshToken` | `refresh` (or the auto-refresh loop) has no refresh token to use; the loop stops |
| `ErrOIDCSessionChanged` | The stored session is not, or no longer, the one that the refresh began with, so the refreshed tokens are not saved. `refresh` returns it as the cause of `ErrOIDCTokenStoreFailed`. The auto-refresh loop returns it only when the store holds the session of another login, or none |
| `ErrOIDCSessionRefused` | The refresh key of the session and the way its refresh token is kept do not fit together, or the kind of the refresh key is unknown. Such a session is neither stored nor used. `token` and `refresh` fail with it as the cause of `ErrOIDCTokenLoadFailed`. The auto-refresh loop writes it to its output or log and stops |
| `ErrOIDCProviderChanged` | The saved provider that a background worker reads its client secret from is gone, or its name, issuer, client ID or saved token endpoint is not the one that the login selected. The worker sends no further request, writes the error with the provider name to its log and stops |
| `ErrOIDCStoreNotConditional` | The backend of the token store has no compare-and-swap, so a refresh cannot save its tokens only over the session that it loaded. The refreshed tokens are not saved. `refresh` fails with it as the cause of `ErrOIDCTokenStoreFailed`. The auto-refresh loop writes it to its output or log and tries again at the next interval |

The AWS credentials writer (`pkg/oidc/handlers/errors.go`):

| Sentinel | Meaning |
|---|---|
| `ErrAWSInvalidAccessKeyID`, `ErrAWSInvalidSecretAccessKey`, `ErrAWSInvalidSessionToken`, `ErrAWSInvalidProfile`, `ErrAWSInvalidRegion` | A value failed its rule; wrapped in `DetailError` with the length or byte offset, never the value |
| `ErrAWSResponseMissingCredentials` | The response has no credentials, or an empty access key ID or secret |
| `ErrAWSProfileRequired`, `ErrAWSCredentialsPathRequired` | The handler has no profile or no path |
| `ErrAWSCredentialsRead`, `ErrAWSCredentialsWrite` | Reading or atomically replacing the file failed (wraps the cause) |

The DPoP key of the AWS login (`pkg/oidc/aws/errors.go`, `tpm_key.go`, and
`cmd/xkey/cmd` for the `ErrAWS...` names):

| Error | Meaning |
|---|---|
| `*aws.KeyUnavailableError` | The key of `Kind` cannot be made, opened or used; wraps `Cause` and matches `aws.ErrDPoPKeyUnavailable` |
| `aws.ErrUnknownDPoPKeyKind` | The kind is not `software`, `tpm` or `phone` |
| `aws.ErrMissingDPoPKey` | There is no key, or a hardware holder gave a software key or no reference |
| `aws.ErrInvalidDPoPPublicKey`, `aws.ErrDPoPKeyMismatch` | The public key is not usable, or the proof was not signed by it |
| `aws.ErrNotTPMKeyName` | The reference is not the name of a TPM login key, so no key is looked up |
| `ErrAWSKeyHolderNotSupported` | No holder exists for this kind (`phone`) |
| `ErrAWSSessionKeyMismatch` | The key that was found has another thumbprint than the session |
| `ErrAWSHardwareSessionNotStored` | The session store of a login with a hardware key cannot be opened, or its session cannot be stored, so the login fails. It is not returned when `--session-store` is empty. When AWS returned no refresh token, no session is stored, so only the opening of the store can return it |
| `ErrAWSSessionNotStored` | The session of a login with a software key, `--background` and a positive interval for `--auto-refresh` cannot be stored, or its store cannot be opened, so the login fails and no background worker starts; wraps the cause |
| `ErrAWSBackgroundNeedsSessionStore` | A login with `--background` and a positive interval for `--auto-refresh` has an empty `--session-store`, so it is refused before the browser opens |
| `ErrAWSTPMNoPlatformSRK` | The TPM has no Platform SRK |
| `ErrAWSTPMBootStateChanged` | The boot state changed since the Platform SRK was enrolled |
| `ErrAWSTPMKeyRefused` | The TPM works but did not use the session's key |
| `ErrAWSTPMTimeout` | One use of the TPM took longer than a minute |
| `ErrAWSTPMUnsupportedHash` | A signature with a hash other than SHA-256 was asked for |

`ErrAWSKeyHolderNotSupported`, `ErrAWSSessionKeyMismatch` and the `ErrAWSTPM...`
errors reach the caller as the cause of a `*aws.KeyUnavailableError`.

The token-store sentinels are wrapped through `SentinelCauseError`
(`errors.go`), so `errors.Is` matches both the feature-level sentinel and
the underlying cause.

## Configuration

| Flag | Commands | Meaning |
|---|---|---|
| `--token-store <dir>` | `login`, `token`, `refresh`, `logout`, `status`, `stop`, `providers ...` | Default `~/.xkey/tokens`; its parent directory (`~/.xkey`) roots the derived `oidc-providers.json`, `pids/` and `logs/` paths regardless of the barrier decision; an explicit `--token-store` also selects an unencrypted go-qrdb file store in exactly that directory for the token content itself (bypasses barrier auto-detection) |
| `--barrier-password-stdin` | `login`, `token`, `refresh`, `logout`, `aws` | Read the barrier password from standard input |
| `--barrier-password-file <path>` | `login`, `token`, `refresh`, `logout`, `aws` | First line of the named file |
| `--dpop-key <kind>` | `aws`, `providers add` | What holds the DPoP key of an AWS login: `software` (default) or `tpm`. `phone` is a known value with no holder yet, so it is refused, as is any other value. `providers add` saves it as `aws_dpop_key` |
| `XKEY_BARRIER_PASSWORD` | (environment) | Read when neither flag is set; the source the detached background worker relies on via environment inheritance |
| `XKEY_DATA_DIR` | (shared, `resolveDataDir`) | Overrides where the barrier-backed and no-barrier-fallback stores are rooted (default `~/.xkey/data`); the OIDC commands have no `--data-dir` flag |

There is no `--barrier-password` value flag: a value on the command line is
visible to every other process on the host via `ps`.

Resolution order for the barrier password: `--barrier-password-stdin`, then
`--barrier-password-file`, then `XKEY_BARRIER_PASSWORD`, then an interactive
terminal prompt (`resolveBarrierPassword`, `extension_serve.go`) — the same
order and the same function every other barrier-aware CLI command uses.

## Tests

`OIDCStoredToken`'s
protected-field accessors and `oidcCLITokenStore` are exercised directly by
the files below.

| File | Covers |
|---|---|
| `oidc_test.go` | Sealed round-trip through the explicit-file path (`TestStoreAndLoadToken`), not-found and empty-store handling, JSON marshal/unmarshal parity through the protected fields, file permissions |
| `oidc_cmds_test.go` | `login`/`token`/`refresh`/`logout` end-to-end against the explicit-file path, including refresh token rotation and provider-scoped manual-endpoint refresh |
| `oidc_test.go` (`TestHandleOIDCCallback_EscapesReflectedError`) | A `<script>` / `"><img onerror>` error redirect reaches the page escaped, with the four security headers set |
| `go-xkms/pkg/oidc/callback_test.go` (`TestWriteCallbackPage_*`) | `WriteCallbackPage` escaping, headers, the title-only page, and the typed write failure |
| `pkg/oidc/aws/login_test.go`, `pkg/gui/services/oidc_callback_test.go` (`*Inert*`) | The same injection against the AWS handler and against the GUI's real callback listener |
| `go-xkms/pkg/oidc/callback_test.go` (`TestSanitizeProviderText*`, `FuzzSanitizeProviderText`) | OSC 52, OSC 8, CSI, DCS/APC/PM/SOS, nF and Fs escapes, 8-bit C1 sequences (raw and UTF-8), NUL and other C0, line breaks, bidi overrides, invalid UTF-8, length bounding on a rune boundary; the fuzz target checks for any input that the output is inert, bounded and idempotent |
| `*TerminalInert*`, `TestTokenRequestError_RendersProviderTextInert`, `TestClient_Exchange_TokenEndpointErrorIsInert` | An OSC 52 + `ESC[2J` + 8-bit CSI + NUL payload sent through every call path listed under Invariants (CLI, GUI and AWS callback errors, the GUI log line, the OIDC and AWS token-endpoint errors, the GUI refresh error, printed claims and the AWS access key ID) comes out as plain text |
| `oidc_barrier_test.go` | The barrier decision itself: no-barrier warning + plain-file fallback, barrier-encrypted round-trip across two independent `openOIDCTokenStore` calls (proving a fresh process can unseal and read), wrong-password and no-password typed refusals, `--token-store` bypassing barrier auto-detection, and `TestRunAutoRefresh_ReusesTheSameOpenBarrier_NotReopenedPerTick` — which invalidates the barrier password on the test's `cobra.Command` immediately after the store is opened, then proves three successful refresh ticks still complete, so any hypothetical re-resolution inside the loop would have failed |
| `oidc_aws_barrier_test.go` | The identical barrier decision for the AWS DPoP session store: no-barrier warning + plain-file fallback under `<xkey data dir>/oidc/aws-session.json`, barrier-encrypted round-trip across two independent `openAWSSessionStore` calls proving neither the refresh token nor the DPoP private key PEM appears in the on-disk ciphertext, wrong-password and no-password typed refusals, and an explicit `--session-store` bypassing barrier auto-detection |
| `oidc_aws_session_not_stored_test.go` | AWS logins whose session is not stored: a background refresh with an empty `--session-store` refused before the browser; a barrier that does not open failing the login in every mode; a refused login that writes no credentials, runs no `--exec` program and starts no worker; output settings that cannot work refused before any request, with the saved session unchanged; no store opened when there is nothing to store; the session kept when the output fails; any other store fault only a warning in the foreground |

The GUI token store's barrier-first decision is covered by:

| File | Covers |
|---|---|
| `go-xkms/pkg/oidc/store_test.go` | `normalizeIssuer` |
| `go-xkms/pkg/oidc/dao_store_test.go` | `DAOStore`'s CRUD, closed-store, duplicate-issuer (upsert), concurrency, and pagination behavior on a real in-process DAO factory; tokens persisting through the factory into the `oidc` database; a nil factory and an unserved `oidc` database refused with `ErrDAOCreation` |
| `go-xkms/sdk/go/oidc/oidc_test.go` | `NewDAOStore`/`DatabaseName` through the `go-xkms/sdk/go/oidc` re-export, with the nil-factory error reaching `go-xkms/pkg/oidc.ErrDAOCreation` across the alias |
| `pkg/gui/services/oidc_token_store_security_test.go` | No barrier: no file named `tokens*` is ever written to the data directory, `svc.tokenStore` is an `*oidc.DAOStore`, a token round-trips within the session, and the warning logs exactly once naming the exposure; with a barrier: `SetBackend` still round-trips through the storage backend under the `oidc/tokens/` key prefix |
| `pkg/gui/services/oidc_token_save_test.go` | Refused saves, a store that is missing, removed or replaced, and what a logout, a deletion, a newer login and a stop end |
| `pkg/gui/oidc_token_store_warning_test.go` | The same behavior end to end through `App.initializeDataDir()`, mirroring `fido2_passkey_store_warning_test.go`'s pattern for the FIDO2 passkey store: the warning fires without a barrier and does not fire with one, and the `oidc/` data directory carries no token file |

The AWS credentials writer is covered in `pkg/oidc/handlers`:

| File | Covers |
|---|---|
| `aws_credentials_validate_test.go` | Injection refusal (`\n`, `\r`, `[`, `=`, NUL in each field and the profile/region) with the existing file byte-for-byte unchanged and no temporary file left; no `~/.aws` created for a refused write; real-shaped STS credentials round-tripping with other profiles preserved, UTC expiration and mode `0600` over a pre-existing `0644` file; each rule's bounds; errors that report offsets, not values; deterministic formatting; rename-failure cleanup. Every file it writes is under `t.TempDir()`, and the `Handle` tests redirect `HOME` and `AWS_SHARED_CREDENTIALS_FILE` there and write through the default `~/.aws/credentials` path |
| `aws_credentials_test.go` | Required-field errors, create/update/add-profile merge, region override, expiration toggle, edits inside the login's own profile, other profiles kept byte for byte, an unreadable file, path expansion |

The TPM key of the AWS login is covered by:

| File | Covers |
|---|---|
| `pkg/oidc/aws/tpm_key_test.go` | `NewTPMKeyHolder` on keys in memory: names, one key per login, typed failures, deletion of an unusable key, no lookup of any other reference |
| `cmd/xkey/cmd/oidc_aws_dpop_key_test.go` | The kinds of a stored session, refused key material, the worker's refusals, the thumbprint check, a refresh with a held key |
| `cmd/xkey/cmd/oidc_aws_dpop_setting_test.go` | `--dpop-key` on both commands, refused values that are not saved, the saved value driving a login, a TPM that does not open refused before the browser, no TPM opened for `software` |
| `cmd/xkey/cmd/oidc_aws_dpop_tpm_test.go` | Login and refresh with a key in a TPM, the key's properties, a session without a private key, a missing Platform SRK, a changed boot state, a TPM that is gone at refresh, key deletion |

Only `oidc_aws_dpop_tpm_test.go` needs the TPM simulator (build tag
`tpm_simulator`). One of its tests,
`TestRunAWSBackgroundWorker_TPMKey_ReopensTheKeyFromTheSession`, restarts the
TPM and uses the programs `swtpm` and `swtpm_setup` instead.

Run just this feature's tests. `make test-oidc` runs
`pkg/oidc/...` (the `aws` and `handlers` packages) with the Makefile's
`TEST_TAGS` (`Makefile`); the CLI's OIDC tests have no target of
their own, so run them with the same base tags:

```
make test-oidc
GOWORK=off go test -tags 'production codec_json tpm_simulator' ./cmd/xkey/cmd/ -run 'OIDC|AWS|PlatformPCRChange|Background|Refresh|Token|StopProcess'
```

The filter also runs some tests of other features. It leaves out these tests of
the `oidc*_test.go` files in `cmd/xkey/cmd`: `TestBuildAuthorizationURL`,
`TestExpandPath`, `TestFormatDuration`, `TestGenerateCode*`,
`TestGenerateState*`, `TestGetConfigPath`, `TestIsProcessRunning_*`,
`TestLoadProvider`, `TestOpenLaunchURL_RejectsInvalidURL`,
`TestPlatformLocksFiles`, `TestReadSecretFlag_*` and `TestSameOrigin`. To run
them too, run the package without `-run`.

`oidc_barrier_test.go`'s tests drive a real passphrase barrier
(`services.NewBarrierService`), so they cost real key-derivation time
(roughly 1-3s per barrier-touching test) — the same tradeoff
`oath_barrier_test.go` already accepts for the identical reason: proving the
unseal path actually works end to end, not a mock.

## Storage

### Token Store

One active session, stored as a single JSON object under the key
`oidc/tokens.json`. It is barrier-encrypted when `xkey barrier init` has been
run. Otherwise it is an unencrypted go-qrdb file store under the xkey data
directory, or in exactly the `--token-store` directory when that flag is set.
The fields are `provider`, `issuer`, `client_id`, `access_token`,
`refresh_token`, `id_token`, `expires_at` and `scopes`
(`cmd/xkey/cmd/oidc_token_store.go:199`). See
[architecture.md](architecture.md#where-the-store-lives).

### Provider Configuration

Default: `~/.xkey/oidc-providers.json`

```json
{
  "providers": [
    {
      "name": "google",
      "type": "oidc",
      "issuer": "https://accounts.google.com",
      "client_id": "YOUR_CLIENT_ID"
    },
    {
      "name": "no-discovery",
      "type": "oidc",
      "issuer": "https://auth.example.com",
      "client_id": "YOUR_CLIENT_ID",
      "authorization_endpoint": "https://auth.example.com/authorize",
      "token_endpoint": "https://auth.example.com/token",
      "jwks_uri": "https://auth.example.com/jwks",
      "token_encoding": "json"
    },
    {
      "name": "aws-prod",
      "type": "aws",
      "aws_region": "us-east-1",
      "aws_profile": "production",
      "aws_dpop_key": "tpm",
      "auto_refresh": 840,
      "background": true,
      "log_file": "/home/user/.xkey/logs/aws-prod.log"
    }
  ]
}
```

`authorization_endpoint`, `token_endpoint`, `jwks_uri`, and
`userinfo_endpoint` are omitted (or empty) for a normal discovery-based
provider; setting `authorization_endpoint`, `token_endpoint`, and `jwks_uri`
together skips discovery for that provider from then on, on both `login` and
`refresh --provider <name>`. `token_encoding` is `form` when omitted.

`aws_dpop_key` is the value of `--dpop-key`. It is left out for `software`, the
default. `oidc login --provider <name>` uses the saved value for an `aws`
provider; `login` has no `--dpop-key` flag.

### AWS Session Store

Stores the refresh token and the DPoP key, or a reference to it, for AWS
credential refresh.
Barrier-encrypted when `xkey barrier init` has been run, an unencrypted file
under the xkey data directory with one warning otherwise, or an unencrypted
store in exactly the directory `--session-store` names when it is explicitly set (directly, or saved on the
provider). See [architecture.md](architecture.md#where-the-store-lives) and
[cli.md](cli.md#xkey-oidc-aws) for the full decision.

Three fields of `AWSStoredSession` describe a DPoP key held by hardware:

| Field | Content |
|---|---|
| `dpop_key_kind` | `software`, `tpm` or `phone` (`aws.ParseKeyKind`). A session without it is a software session, which carries its key in `dpop_key_pem` |
| `dpop_key_ref` | The opaque reference that `aws.KeyHolder.RefreshKey` finds the key by. For `tpm` it is the key's name |
| `dpop_key_thumbprint` | The RFC 7638 thumbprint of the public key |

A login with a software key writes none of the three. `awsCLISessionStore.Save`
refuses a `tpm` or `phone` session that carries `dpop_key_pem` or no reference,
and a software session that carries a reference or a thumbprint
(`ErrAWSSessionKeyMaterial`), and a session of an unknown kind. The background
worker restores the key through `awsSessionProofKey`: an unknown kind is
`aws.ErrUnknownDPoPKeyKind`, a hardware key that is missing or has another
thumbprint is `*aws.KeyUnavailableError`, and neither falls back to a software
key. For `tpm` the worker opens the key by its name through
`aws.NewTPMKeyHolder`. No holder for `phone` exists yet, so the worker refuses
it (`ErrAWSKeyHolderNotSupported`).

---

## Go SDK: Built-in Templates

The `pkg/oidc` package includes built-in provider templates that provide sensible defaults for common providers.

### Available Templates

| Template | Description | DPoP | Default Output |
|----------|-------------|------|----------------|
| `aws` | AWS Console credentials (native AWS OIDC) | Yes | aws-credentials |
| `aws-exec` | AWS Console credentials with exec script | Yes | exec |
| `google` | Google accounts | No | exec |
| `microsoft` | Microsoft Entra ID (Azure AD) | No | exec |
| `okta` | Okta (requires issuer URL) | No | exec |
| `auth0` | Auth0 (requires issuer URL) | No | exec |
| `keycloak` | Keycloak (requires issuer URL) | No | exec |
| `openai` | OpenAI ChatGPT login (the codex CLI's); device login or import | No | none |
| `anthropic` | Anthropic Claude Code long-lived token (`claude setup-token`); imported, never refreshed | No | none |

`BuiltinTemplates` in `go-xkms/pkg/oidc/templates.go` is the source of this table.

### Using Templates in Go

`NewExtendedProviderConfig` and `ExtendedProviderConfig` are in
`go-xkms/pkg/oidc`; the SDK package `go-xkms/sdk/go/oidc` does not re-export
them.

```go
import "github.com/jeremyhahn/go-xkms/pkg/oidc"

// Create config from template
config, err := oidc.NewExtendedProviderConfig("aws")
if err != nil {
    return err
}

// Set region (required for AWS)
config.Region = "us-east-1"

// Customize as needed
config.AWSProfile = "production"
config.AutoRefresh = 840
config.Background = true

// Validate
if err := config.Validate(); err != nil {
    return err
}

// Get template for endpoint resolution
template, err := oidc.GetTemplate("aws")
if err != nil {
    return err
}
authEndpoint, tokenEndpoint := config.ResolveEndpoints(template, config.Region)
```

### Template Properties

```go
type ProviderTemplate struct {
    Name                      string
    Description               string
    Issuer                    string      // For standard OIDC
    AuthorizeEndpointTemplate string      // May contain {region}
    TokenEndpointTemplate     string      // May contain {region}
    ClientID                  string
    ClientIDCrossDevice       string
    Scopes                    []string
    DPoP                      bool
    DefaultOutput             OutputMode
    DefaultAWSProfile         string
    DefaultAutoRefresh        int
    SupportsRemoteFlow        bool
    CustomResponseHandler     string
    RequiresRegion            bool
    TokenEncoding             TokenEncoding // empty means form
    DeviceStyle               DeviceStyle   // empty means RFC 8628
    Flows                     []Flow        // empty means authorization code only
    NoRefresh                 bool
    TokenLifetime             time.Duration
}
```

Field list from `go-xkms/pkg/oidc/templates.go`.

### DPoP Key Management

A software key:

```go
import "github.com/jeremyhahn/go-xkms/sdk/go/oidc"

// Generate new DPoP key
dpopKey, err := oidc.GenerateDPoPKey()

// Generate proof for token request
proof, err := dpopKey.GenerateProof(&oidc.DPoPProofOptions{
    HTTPMethod: "POST",
    HTTPUri:    "https://us-east-1.signin.aws.amazon.com/v1/token",
    Nonce:      serverProvidedNonce,
})

// Serialize for storage
pemData, err := dpopKey.SerializePrivateKey()

// Deserialize
loadedKey, err := oidc.DeserializeDPoPKey(pemData)
```

`oidc.NewDPoPKeyFromSigner` makes a DPoP key that signs through a
`DPoPSigner`, such as a key in hardware. Its private key cannot be exported:
`SerializePrivateKey` returns `oidc.ErrDPoPKeyNotExportable`. For the AWS login,
`--dpop-key` chooses the holder ([Configuration](#configuration)).

### Output Handlers

```go
import (
    "github.com/automate-the-things/go-xkey/pkg/oidc/handlers"
)

// AWS credentials handler
awsHandler := handlers.NewAWSCredentialsHandler("production").
    WithPath("~/.aws/credentials").
    WithRegion("us-east-1")

// JSON handler
jsonHandler := handlers.NewJSONHandler().
    WithAWSOnly()

// Exec handler
execHandler := handlers.NewExecHandler("./my-script.sh")

// Chain handlers
chain := handlers.NewChainHandler(awsHandler, execHandler)
if err := chain.Handle(ctx, tokenData); err != nil {
    return err
}
```

---
