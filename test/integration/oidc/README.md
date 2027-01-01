# Xkey OIDC Integration Tests

This directory contains integration tests for the Xkey OIDC functionality using a real ORY Hydra OIDC server.

## Overview

The OIDC integration tests drive the `xkey oidc` command against a real OpenID Connect provider (ORY Hydra). Only `TestOIDC_Login_NoBrowser` and `TestOIDC_FullWorkflow` need Hydra, and they fail when it is not reachable. The other tests do not contact it.

## Architecture

```
Docker Compose
├── hydra (ORY Hydra v2.2.0)
│   ├── Public API: port 4444 (in the container; random port on the host)
│   └── Admin API: port 4445 (in the container; random port on the host)
└── test-runner
    ├── setup-hydra.sh (creates OAuth2 clients)
    └── go test (runs integration tests)
```

## Test Coverage

The tests run the `xkey oidc` command: `TestOIDC_HelpOutput`,
`TestOIDC_ProvidersHelp`, `TestOIDC_ProvidersAdd` (and its variants),
`TestOIDC_ProvidersList`, `TestOIDC_ProvidersListEmpty`,
`TestOIDC_ProvidersRemove`, `TestOIDC_ProvidersRemove_NotFound`,
`TestOIDC_InvalidArgs`, `TestOIDC_Status_NoTokens`, `TestOIDC_Login_NoBrowser`,
`TestOIDC_Token_NoTokens`, `TestOIDC_Refresh_NoTokens`,
`TestOIDC_Logout_NoTokens`, `TestOIDC_Logout_All`, `TestOIDC_MultipleProviders`
and `TestOIDC_FullWorkflow`.

## Running Tests

### Via Make (Recommended)

```bash
make integration-test-oidc
```

This runs `docker compose -f test/integration/oidc/docker-compose.yml up --build --abort-on-container-exit --exit-code-from test-runner`, which:
1. Builds the test-runner image, with the `xkey` binary in it
2. Starts ORY Hydra in dev mode
3. Creates the test OAuth2 clients
4. Runs all OIDC integration tests
5. Stops the containers when the test runner exits, with its exit code

The containers are not removed; run `docker compose -f test/integration/oidc/docker-compose.yml down` afterwards.

The test-runner build context is the directory above the checkout, and the Dockerfile path is `xkey/test/integration/oidc/Dockerfile`, so the checkout must be in a directory named `xkey`. The build also needs go-qrdb, go-quicraft, go-truststrap, go-codec, go-frost and go-objstore in the directory two levels above the checkout.

### Manually with Docker Compose

```bash
cd test/integration/oidc
docker compose up --build --abort-on-container-exit --exit-code-from test-runner
```

### Running Specific Tests

```bash
# Set XKEY_TEST_HYDRA_PUBLIC_URL first: http://hydra:4444 inside the test container,
# or on the host http:// plus the output of `docker compose port hydra 4444`.
# XKEY_BINARY names a pre-built xkey binary; without it the tests build one.
go test -v -tags integration ./test/integration/oidc/... -run TestOIDC_FullWorkflow
```

## Test Clients

The `setup-hydra.sh` script creates three OAuth2 clients:

| Client | Grant Types | Scopes | Use Case |
|--------|-------------|--------|----------|
| xkey-test-client-credentials | client_credentials | api:read, api:write | Machine-to-machine |
| xkey-test-authcode | authorization_code, refresh_token | openid, profile, email, offline_access | Interactive login |
| xkey-test-oidc | client_credentials, refresh_token | openid, profile, email, offline_access | OIDC testing |

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| XKEY_TEST_HYDRA_PUBLIC_URL | http://127.0.0.1:4444 | Hydra public API URL |
| XKEY_TEST_OIDC_CLIENT_ID | xkey-test-oidc | OIDC test client ID; `setup-hydra.sh` exports the ID Hydra assigns |
| XKEY_TEST_OIDC_CLIENT_SECRET | xkey-test-oidc-secret | OIDC test client secret; the default applies only when XKEY_TEST_OIDC_CLIENT_ID is unset |
| XKEY_BINARY | (none: the tests build one) | Path of a pre-built `xkey` binary |
| HYDRA_PUBLIC_URL | http://127.0.0.1:4444 | Hydra public API URL that `setup-hydra.sh` exports as XKEY_TEST_HYDRA_PUBLIC_URL; the compose file sets `http://hydra:4444` |
| HYDRA_ADMIN_URL | http://127.0.0.1:4445 | Hydra admin API URL where `setup-hydra.sh` creates the clients; the compose file sets `http://hydra:4445` |

## Known Limitations

1. **Client Credentials Flow**: Does not return ID tokens (no end-user involved)
2. **Authorization Code Flow**: Requires interactive login (tested for URL generation only)

## Troubleshooting

### Hydra Fails to Start
- Find the host ports with `docker compose port hydra 4444` and `docker compose port hydra 4445`
- Verify Docker is running
- Check `docker compose logs hydra`

### Tests Timeout
- Increase the healthcheck interval in docker-compose.yml
- Verify network connectivity between containers

### Client Creation Fails
- Check Hydra admin endpoint is accessible
- Verify jq is installed in the test container

## References

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [RFC 7636 - PKCE](https://tools.ietf.org/html/rfc7636)
- [ORY Hydra Documentation](https://www.ory.sh/docs/hydra/)
