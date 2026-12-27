# Token Store

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `tokenstore` package API for login tokens; cross-cutting, no feature folder.

Unified JWT token storage for xkey. All tokens obtained from OIDC, FIDO2, PIV and bootstrap logins are persisted through a single interface, keyed by normalized server URL.

**Package:** `pkg/tokenstore/`

## Overview

The token store decouples token acquisition (OIDC, FIDO2, PIV, bootstrap) from token consumption (API Explorer, CLI commands). Tokens are stored as JSON entries keyed by normalized server URL (lowercase, trailing slash stripped), so `https://KMS.Example.Com/` and `https://kms.example.com` resolve to the same entry (`pkg/tokenstore/dao_store.go:26`).

## API

### Types

| Type | Description |
|------|-------------|
| `TokenEntry` | JWT with metadata: ServerURL, TokenType, Source, Token, RefreshToken, ExpiresAt, IssuedAt, Issuer, Subject, ServerID, ServerName (`types.go:41`) |
| `TokenStore` | Persistence interface (`types.go:96`) |
| `DAOStore` | Persistence via a go-qrdb `GenericDAO` over a `qrdbsdk.KVStore` (`dao_store.go:33`, built by `NewDAOStore` at `dao_store.go:44`) |
| `FileStore` | File-backed store opened by `Open(dir)` (`login.go:34`) |
| `ServerRef` | The server a login is selected for: `ID` or `Name` (`login.go:59`) |
| `TokenEntity` | The qrdb entity a `TokenEntry` is stored as (`entity.go:20`) |
| `MemoryTokenStore` | In-memory store for testing/ephemeral use (`memory_store.go:25`, built by `NewMemoryTokenStore`) |

`ServerID` is qrdb's SPKI SHA-256 thumbprint of the server's TLS leaf.
`LoginToken(ctx, store, ref)` (`login.go:77`) selects the newest login for a
server by `ServerID`, or by `ServerName` on a transport without TLS.

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `SourceOIDC` | `"oidc"` | Token from OIDC login |
| `SourceFIDO2` | `"fido2"` | Token from FIDO2 authentication |
| `SourceBootstrap` | `"bootstrap"` | Token from bootstrap flow |
| `SourcePIV` | `"piv"` | Token from PIV authentication |
| `TypeBearer` | `"bearer"` | Access token |
| `TypeRefresh` | `"refresh"` | Refresh token |

### TokenStore Interface

| Method | Signature | Description |
|--------|-----------|-------------|
| `Save` | `Save(ctx, entry) error` | Persist token keyed by server URL |
| `Load` | `Load(ctx, serverURL) (*TokenEntry, error)` | Retrieve token for server |
| `Delete` | `Delete(ctx, serverURL) error` | Remove token for server |
| `List` | `List(ctx) ([]*TokenEntry, error)` | All entries sorted by URL |
| `Close` | `Close() error` | Mark store closed (shared backend not closed) |

`DAOStore` also has `Page(ctx, qrdbsdk.PageQuery)` (`dao_store.go:176`), which returns one page of `TokenEntity` values.

### TokenEntry Methods

| Method | Description |
|--------|-------------|
| `IsExpired()` | Returns true if token has expired (zero ExpiresAt = never expires) |
| `Validate()` | Checks required fields (ServerURL, Token) |
| `HasRefreshToken()` | Returns true if a refresh token is stored |

## Configuration

`DAOStore` requires a `qrdbsdk.KVStore` (built from a `storage.Backend` via `xkms.NewKVStoreAdapter`). When the backend is backed by a barrier, all token data is encrypted at rest. Construct the KV adapter and the DAO store directly:

```go
kvStore, err := xkms.NewKVStoreAdapter(barrierBackend)
store, err := tokenstore.NewDAOStore(kvStore)
```

### URL Normalization

All server URLs are normalized before storage:
1. Converted to lowercase
2. Trailing slash stripped

This ensures consistent key derivation regardless of how the URL is provided.

## Errors

| Error | Description |
|-------|-------------|
| `ErrNilBackend` | Nil storage backend provided |
| `ErrStoreClosed` | Store has been closed |
| `ErrTokenNotFound` | No token for the given URL |
| `ErrInvalidServer` | Empty server URL |
| `ErrNilEntry` | Nil token entry provided |
| `ErrTokenExpired` | Token has expired |
| `ErrInvalidDir` | Empty directory passed to `Open` |
| `ErrDAOCreation` | `NewDAOStore` could not build the DAO (a struct type) |
| `OpenError` | `Open` could not open the store in its directory; wraps the cause |
| `AmbiguousServerNameError` | `LoginToken` found logins for more than one server under one `ServerName` |
| `LoginExpiredError` | The selected login has expired; matches `ErrTokenExpired` with `errors.Is` |

Errors are declared in `pkg/tokenstore/errors.go:22-100`.

## Cross-References

- [Barrier Architecture](../seal/architecture.md) - Encryption at rest
- [Server Registry](server-registry.md) - Maps server URLs to CA fingerprints
- API Explorer ([gui/](../gui/architecture.md)) - Reads tokens from the store (`Execute` and `ListAvailableTokens` in `pkg/gui/services/api_explorer_service.go`)
