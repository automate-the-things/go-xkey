# Headless WebAuthn — API

> **Status: NORMATIVE** · Feature: `headless-webauthn` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Transport shapes:
[`go-xkms/docs/key-management/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/key-management/api.md).

## There is no separate API

This feature calls the **ordinary** WebAuthn ceremonies. There is no
headless-specific endpoint, no server flag, and no relaxed policy — which is the
security property worth stating plainly: an agent authenticates through exactly
the surface a human does.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Begin / finish registration | `POST /api/v1/webauthn/registration/begin` · `/finish` | `BeginRegistration` · `FinishRegistration` | same as REST | excluded by design (`mcp.ErrIdentityCeremonyExcluded`) | `FIDO2Service.*` |
| Begin / finish login | `POST /api/v1/webauthn/login/begin` · `/finish` | `BeginAuthentication` · `FinishAuthentication` | same as REST | excluded by design (`mcp.ErrIdentityCeremonyExcluded`) | `FIDO2Service.*` |
| SDK ceremony variants | `POST /api/v1/webauthn/sdk/registration/begin` · `/finish` · `/sdk/authentication/begin` · `/finish` | — | same as REST | — | — |
| PIV login (`--piv`) | `POST /api/v1/auth/login/piv` | — | same as REST | — | — |
| Refresh | `POST /api/v1/auth/refresh` | — | same as REST | — | — |
| Who am I | `GET /api/v1/auth/me` | — | same as REST | — | — |
| Validate | `GET /api/v1/auth/validate` | — | same as REST | — | — |
| Logout | `POST /api/v1/auth/logout` | — | same as REST | — | — |

The `/sdk/...` variants are the ones a non-browser client uses, and are what the
headless client drives.

**The CTAP2 PIN is not part of any of this.** It is consumed locally, by the
authenticator, to authorize `authenticatorMakeCredential` and
`authenticatorGetAssertion`; no request or response above carries it, and no
server ever sees it. `--pin-stdin` therefore changes what happens on the wire
between xkey and the security key, and nothing about what happens on the
network.

The ceremony routes, `/auth/login/piv` and `/auth/refresh` are `RouteAuthPublic`:
**they are the authentication**, and sit behind the login rate limiter.
`/auth/me`, `/auth/validate` and `/auth/logout` are `RouteAuthSession` and need a
live session. The `auth/*` routes are
gated on `hasIssuer`: without a token issuer configured they are not registered
at all, which is why `xkey auth login` against such a server fails with a 404
rather than an authentication error.

Full detail: [`go-xkms/docs/webauthn/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/api.md).

## Local authenticator and IPC

`xkey auth register` and `xkey auth login` reach the authenticator as a FIDO2
HID device: `webauthnEnumeratorFactory` (`cmd/xkey/cmd/webauthn_ceremony.go`)
enumerates attached CTAP2 devices, and the `xkey fido2` virtual authenticator
is one of them through its uhid device. They do not use xkey's IPC socket.

xkey's Unix IPC socket (`pkg/ipc`, default `$XDG_RUNTIME_DIR/xkey/xkey.sock`,
or `<XKEY_HOME>/run/xkey.sock` when `XKEY_HOME` is set, overridden by
`XKEY_IPC_SOCKET`) is a different route: `go-xkms/sdk/go`'s
`WithXKeyAuth` option (`go-xkms/sdk/go/options.go`) connects to it, falling back to
`XKEY_IPC_SOCKET` or the platform default, so an SDK consumer can authenticate
through a running xkey rather than through a key file.

## Token shape

A finish response carries either a single token or an access/refresh pair,
depending on whether the server has a `TokenPairGenerator` injected. The
handlers select by type assertion, so **the same route returns different shapes
on different deployments** — a client must handle what its server produces.

## Status mapping

| Condition | REST |
|---|---|
| ceremony succeeded | 200 with token(s) |
| any ceremony failure | **401, uniformly** |
| public registration disabled | 403 |
| rate limited | 429 |
| no token issuer configured | route absent (404) |

The uniform 401 is deliberate — the server does not tell a client which part
failed. When debugging a headless enrolment, the client's own typed error and
the server's log are where the reason is.

## Versioning

W3C WebAuthn on the wire; nothing here is versioned by go-xkms. The `/sdk/...`
routes are an addition, not a replacement.
