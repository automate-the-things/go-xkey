# OIDC — API

> **Status: NORMATIVE** · Feature: `oidc` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

xkey serves no OIDC transport of its own: it is a relying party of the
providers it logs in to. Its API is the GUI's Wails binding `OIDCService`
and the Go packages `pkg/oidc/aws` and `pkg/oidc/handlers`, which the CLI
(`cmd/xkey/cmd/oidc_aws.go`) and the GUI share. The connected xkmsd's
server-side credentials have their own binding, `OIDCServerService`, listed
in [../gui/api.md](../gui/api.md). Design: [architecture.md](architecture.md).
Exported surface, invariants and tests: [engineering.md](engineering.md).

## GUI binding: `OIDCService` (`oidc_service.go`)

| Capability | Method |
|---|---|
| Provider templates | `GetTemplates() []OIDCProviderTemplateInfo` |
| List / get providers | `GetProviders() []OIDCProviderEntry`, `GetProvider(name string) (*OIDCProviderEntry, error)` |
| Add / update / delete a provider | `AddProvider(entry *OIDCProviderEntry) error`, `UpdateProvider(name string, entry *OIDCProviderEntry) error`, `DeleteProvider(name string) error` |
| Discovery | `DiscoverProvider(issuer string) (*oidc.Provider, error)` |
| Log in / out | `Login(providerName string) (*OIDCLoginResult, error)`, `Logout(providerName string) error` |
| Tokens | `GetTokenInfo(providerName string) (*OIDCTokenInfo, error)`, `GetRawTokenResponse(providerName string) (string, error)`, `GetAccessToken(providerName string) (string, error)`, `GetAllTokens() []OIDCTokenInfo`, `RefreshToken(providerName string) (*OIDCTokenInfo, error)` |
| Auto-refresh | `StartAutoRefresh(providerName string) error`, `StopAutoRefresh(providerName string) error`, `StopAllRefresh() error`, `GetRefreshStatus(providerName string) (*OIDCRefreshStatus, error)`, `GetAllRefreshStatus() []OIDCRefreshStatus` |
| Run a script or program on a token | `ExecuteScript(providerName string, script string) (*OIDCExecResult, error)`, `ExecuteProgram(providerName string, programPath string) (*OIDCExecResult, error)`, `ExecuteScriptFile(providerName string, filePath string) (*OIDCExecResult, error)` |
| Saved scripts | `SaveScript(name string, content string) (*OIDCSavedScript, error)`, `ListScripts() ([]*OIDCSavedScript, error)`, `GetScriptContent(fileName string) (string, error)`, `DeleteScript(fileName string) error`, `GetSavedScriptPath(fileName string) (string, error)`, `BrowseScriptFile() (string, error)` |
| Go-side (wiring, called by `App`) | `SetCallback`, `SetCallbackUnavailable`, `Callback`, `SetDataDir`, `SetBackend`, `SetTokenStore`, `SetContext`, `SetBrowserOpen`, `SetAWSEndpointOverrides`, `Close` |

## Package API

`pkg/oidc/aws` — AWS sign-in with DPoP:

- `NewClient(config *ClientConfig, dpopKey *oidc.DPoPKey) (*Client, error)`;
  `(*Client).AuthCodeURL`, `Exchange`, `Refresh`, `AuthorizeEndpoint`,
  `TokenEndpoint`, `GetConfig`, `SetDPoPKey`, `GetDPoPKey`,
  `SetDPoPNonce`, `GetDPoPNonce`
- `NewClientWithProofKey(config *ClientConfig, key ProofKey) (*Client, error)`:
  a client that signs through the `ProofKey` interface (`GenerateProof`), which
  `*oidc.DPoPKey` satisfies; `GetDPoPKey` returns nil for any other key
- `KeyKind` (`KeyKindSoftware`, `KeyKindTPM`, `KeyKindPhone`);
  `ParseKeyKind(s string) (KeyKind, error)`, where an empty string is `software`
- The `KeyHolder` interface (`Kind`, `LoginKey`, `RefreshKey`), which gives out
  a `HeldKey` (`Key`, `PublicKey`). No holder for `tpm` or `phone` exists yet.
  `software` means a `*oidc.DPoPKey` in this process's memory, which `Login`
  checks. `tpm` and `phone` are set by this package where it opens the device, and
  never taken from what a holder or a signer says: `Login` refuses any other
  holder that claims them (`ErrUnknownDPoPKeyKind`) before it asks for a key. A
  `KeyKind` does not prove that the private key cannot be copied
- Every proof is read before the token request. Its header may hold only `typ`
  (`dpop+jwt`), `alg` (`ES256`) and `jwk`, and the `jwk` only `kty`, `crv`, `x` and
  `y` of a public P-256 key. A proof with anything else, also an optional member
  such as `kid`, is not sent (`ErrInvalidDPoPPublicKey`), and for a
  `Login` neither is one that names another key than the holder's `PublicKey`
  (`ErrDPoPKeyMismatch`). A refresh does not compare its key with the one of the
  login yet
- `Exchange` and `Refresh` call `GenerateProof` directly. They return the error of
  their context when it has ended before or during that call, and send nothing;
  a key that waits for a device holds them up until the device answers or gives up
- `Thumbprint(key *ecdsa.PublicKey) (string, error)`: RFC 7638, P-256 only
- `Login(ctx context.Context, opts LoginOptions, onAuthURL func(authURL string)) (*LoginResult, error)`;
  `LoginOptions.KeyHolder` makes the DPoP key (nil: a software key), and
  `LoginResult` reports it as `Key`, `KeyKind`, `KeyRef` and `KeyThumbprint`,
  with `DPoPKey` set for a software key only. A later refresh needs the key of
  the login: for `software`, store `DPoPKey` with the refresh token, also when
  the holder gave a `KeyRef`; for `tpm` and `phone`, store `KeyKind`, `KeyRef`
  and `KeyThumbprint`, and get the key from the holder's `RefreshKey`
- `RefreshCredentials(ctx context.Context, client *Client, refreshToken string) (*TokenResponse, string, error)`
- `ParseTokenResponse(data []byte) (*TokenResponse, error)`; `(*TokenResponse).ToTokenData`,
  `GetCredentials`, `GetExpirationTime`, `IsCredentialsExpired`,
  `CredentialsTimeRemaining`, `HasCredentials`, `IsError`

`pkg/oidc/handlers` — where a token goes after login:

- `NewForMode(mode, profile, credentialsFile, execCmd string) (OutputHandler, error)`
- The `OutputHandler` interface, implemented by `NewAWSCredentialsHandler(profile string)`,
  `NewExecHandler(command string)`, `NewJSONHandler()`, `NewNoopHandler()` and
  `NewChainHandler(handlers ...OutputHandler)`
- `ValidateTokenData(data *TokenData) error`

## Errors

`OIDCService` sentinels (`pkg/gui/services/errors.go`):
`ErrOIDCProviderNotFound`, `ErrOIDCProviderExists`,
`ErrOIDCProviderNameRequired`, `ErrOIDCInvalidProvider`,
`ErrOIDCInvalidIssuer`, `ErrOIDCDiscoveryFailed`, `ErrOIDCInvalidLaunchURL`,
`ErrOIDCLoginFailed`, `ErrOIDCAWSRegionRequired`, `ErrOIDCCallbackFailed`,
`ErrOIDCCallbackTimeout`, `ErrOIDCCallbackNoCode`, `ErrOIDCStateMismatch`,
`ErrOIDCTokenExchangeFailed`, `ErrOIDCTokenNotFound`,
`ErrOIDCTokenStoreUnavailable`, `ErrOIDCNoRefreshToken`,
`ErrOIDCRefreshFailed`, `ErrOIDCLogoutFailed`, `ErrOIDCAutoRefreshDisabled`,
`ErrOIDCRefreshAlreadyRunning`, `ErrOIDCExecEmpty`, `ErrOIDCExecFailed`,
`ErrOIDCTemplateNotFound`, `ErrOIDCScriptNameRequired`,
`ErrOIDCScriptContentRequired`, `ErrOIDCScriptNotFound`,
`ErrOIDCScriptDirUnavailable`.

`pkg/oidc/aws` sentinels: `ErrMissingRegion`, `ErrMissingClientID`,
`ErrMissingDPoPKey` (no key; also a `tpm` or `phone` holder that gave an
`*oidc.DPoPKey`, the only type found to be a software key, or a key with an empty
reference), `ErrTokenRequestFailed`, `ErrAuthorizationFailed`,
`ErrInvalidResponse`, `ErrMissingCredentials`, `ErrDPoPNonceRequired`,
`ErrCredentialsExpired`, `ErrNonceRetryExhausted`, `ErrLoginFailed`,
`ErrCallbackFailed`, `ErrLoginTimeout`, `ErrStateMismatch`,
`ErrNoAuthorizationCode`, `ErrTokenExchangeFailed`, `ErrRefreshFailed`,
`ErrUnknownDPoPKeyKind` (a kind that is not one of the three, or a holder that
only claims `tpm` or `phone`), `ErrDPoPKeyUnavailable`, `ErrInvalidDPoPPublicKey`
(a public key that is not on P-256, or a proof whose header is not that of an
ES256 DPoP proof with such a key: another or a repeated member name, or a
coordinate that is not exactly 32 bytes in unpadded base64url),
`ErrDPoPKeyMismatch` (a key does not sign for the public key it is
known by: before the browser step for a `software` holder, and before the token
request of a login for a proof that names another key).
`KeyUnavailableError` (`Kind`, `Cause`) matches `ErrDPoPKeyUnavailable`.

`pkg/oidc/handlers` sentinels: `ErrExecCommandRequired`,
`ErrExecCommandFailed`, `ErrJSONMarshalFailed`,
`ErrAWSCredentialsPathRequired`, `ErrAWSProfileRequired`,
`ErrAWSCredentialsWrite`, `ErrAWSCredentialsRead`,
`ErrAWSResponseMissingCredentials`, `ErrAWSInvalidAccessKeyID`,
`ErrAWSInvalidSecretAccessKey`, `ErrAWSInvalidSessionToken`,
`ErrAWSInvalidProfile`, `ErrAWSInvalidRegion`, `ErrInvalidAWSResponse`,
`ErrNilTokenResponse`, `ErrOutputWriteFailed`, `ErrUnknownOutputMode`,
`ErrExecModeRequiresCommand`.

Both packages also define `DetailError` and `SentinelCauseError`, which
carry context around a sentinel.

## See also

- [cli.md](cli.md) — every `xkey oidc` verb and flag
- [user.md](user.md) — task-oriented usage
