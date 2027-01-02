# Headless WebAuthn — Engineering Contract

> **Status: NORMATIVE** · Feature: `headless-webauthn` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

The authenticator half of both ceremonies runs through
`go-xkms/pkg/webauthn/client.HardwareAdapter`, re-exported at
`go-xkms/sdk/go/webauthnclient` — the single canonical WebAuthn ceremony driver's
CTAP2 adapter. `cmd/xkey/cmd/webauthn_ceremony.go`'s
`fido2Ceremony` type is a thin wrapper over it: `newFIDO2Ceremony` opens a
`webauthnclient.HardwareAdapter` (failing closed via
`ErrWebAuthnAuthenticatorUnavailable` when no authenticator can be
enumerated), and `Register`/`Assert` call its `MakeCredential`/`GetAssertion`.
Full driver contract:
[`go-xkms/docs/webauthn/engineering.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/engineering.md)
§"The headless client".

The server-side ceremony calls (`BeginRegistration` / `FinishRegistration` /
`BeginAuthentication` / `FinishAuthentication`) are made directly by
`cmd/xkey/cmd/auth.go` over its SDK transport connection (`AuthClientService`)
— xkey does not (yet) drive them through the driver's `Client`/`RelyingParty`
seam; only the authenticator side is unified. `xkmsctl` follows the same
shape: its own SDK-transport calls plus the same `HardwareAdapter`.

xkey supplies the adapter's authenticator (its own virtual/hardware CTAP2
device), the CLI (`cmd/xkey/cmd/auth.go`, `auth_piv.go`,
`auth_session.go`), and storage (`pkg/tokenstore`,
`pkg/serverregistry`).

## CLI contract

`xkey auth register`:

| Flag | Default | Meaning |
|---|---|---|
| `--server` | — | **required** — server URL |
| `--spki-pin` | `""` | SPKI SHA-256 pin for certificate pinning |
| `--tls-ca` | `""` | extra PEM CA bundle, on top of the xKey trust store |
| `--setup-token` | `""` | sent as a bearer token; the server's registration endpoints do not read it |
| `--email` | — | **required** — the canonical login key to enrol |
| `--display-name` | the login key | human-readable name |
| `--pin-stdin` | `false` | read the authenticator's CTAP2 PIN from standard input |

`xkey auth login`:

| Flag | Default | Meaning |
|---|---|---|
| `--server` | — | **required** |
| `--email` | — | **required** for WebAuthn — the canonical login key to authenticate; not required and not read with `--piv`, where the slot certificate identifies the user |
| `--tls-ca` | `""` | extra PEM CA bundle, on top of the xKey trust store |
| `--piv` | `false` | authenticate with a PIV slot certificate over mTLS instead of WebAuthn |
| `--slot` | `9a` (`PIVSlotAuthentication`) | PIV slot, with `--piv` |
| `--backend` | software | PIV key backend: `software` or `pkcs11`, with `--piv` |
| `--pin-stdin` | `false` | read the authenticator's CTAP2 PIN from standard input (WebAuthn path only) |
| `--barrier-password-stdin` | `false` | read the barrier password from standard input (`--piv --backend software`) |
| `--barrier-password-file` | `""` | read the barrier password from a file, first line (`--piv --backend software`) |

There is no `--pin` value flag on either verb: a value on the command line is
visible to every process on the host. `XKEY_PIN` is the only other PIN source,
and `XKEY_BARRIER_PASSWORD` the other barrier-password source.

## CTAP2 PIN input

The PIN flag of `xkey auth register` and `xkey auth login` is declared by one helper
and read by one resolver — `addPINFlags` and `resolvePINInput` in
`cmd/xkey/cmd/pin_input.go`. `xkey unlock` uses the same pair, so the
precedence (`--pin-stdin` -> `XKEY_PIN`) cannot drift between verbs.

Invariants:

- **An empty resolved PIN is a legitimate value**, not an error: an
  authenticator with no PIN configured needs none. Commands that require one —
  `unlock` — apply that policy themselves.
- **`--pin-stdin` with nothing on standard input is an error**
  (`ErrPINInputStdinEmpty`). Defaulting silently to an empty PIN is what makes
  the subsequent CTAP failure illegible.
- **A command that resolves a PIN without declaring the flags is a wiring
  defect** and is reported (`ErrPINInputFlagsMissing`) rather than silently
  resolving no PIN.
- **The PIN is never logged, printed, or placed in a documented command line.**
  Examples use `--pin-stdin`.

The PIN reaches the authenticator through xkey's own `CeremonyRequest{OptionsJSON,
Origin, PIN}` (`webauthn_ceremony.go`), which carries it by name: a positional
signature holding `Origin` and `PIN` adjacent would let a transposition send
the PIN to the relying party as an origin. `fido2Ceremony.Register`/`Assert`
copy it field-for-field into `webauthnclient.CeremonyOptions{OptionsJSON,
Origin, PIN}` for the driver's `HardwareAdapter.MakeCredential`/`GetAssertion`,
which in turn set `fido2.WebAuthnRegistrationOptions.PIN` /
`fido2.WebAuthnAssertionRequest.PIN` for `go-xkms/pkg/fido2`.

**Every hop is `*secure.Secret`** (`go-xkms/sdk/go/secure`), not a plain
string: the resolved PIN is sealed into protected memory by
`sealCeremonyPIN` immediately after `resolvePINInput` returns it, and is
never held as plaintext in a struct. `Authenticator.AuthorizeWithPIN` and the
`GetPINToken` step beneath it open the secret only for the instant the CTAP
2.1 6.5.5.7 pinHashEnc computation needs its bytes, then destroy the buffer.
A nil `*secure.Secret` is the zero value for "no PIN configured", replacing
the empty string.

Both ceremonies authorize through the one `Authenticator.AuthorizeWithPIN`
path inside `go-xkms/pkg/fido2` — there is no second authorization route.

## PIN failure reporting

`ceremonyFailure` classifies an authenticator refusal before it reaches the
operator:

| Condition | Result |
|---|---|
| `CTAP2_ERR_PIN_REQUIRED` and no PIN supplied | `ErrWebAuthnPINRequired`, naming the flags that supply one |
| `CTAP2_ERR_PIN_REQUIRED` and a PIN WAS supplied | the ceremony sentinel, verbatim — the authorization was attempted and rejected |
| anything else | the ceremony sentinel, with the cause preserved |

A wrong PIN arrives as `fido2.PINAttemptsError`, which wraps `ErrInvalidPIN`
with the authenticator's own remaining-attempts counter
(`Authenticator.PINRetries`, CTAP 2.1 6.5.5.2), so a key approaching lockout
says so. `errors.Is(err, fido2.ErrInvalidPIN)` still matches.

Session verbs: `xkey auth status [--server <url>]`, `xkey auth token --server <url>`,
`xkey auth refresh --server <url> [--tls-ca <file>]` (only `--piv` sessions carry a refresh
token; a WebAuthn session fails with `ErrAuthRefreshTokenMissing`),
`xkey auth logout --server <url> [--tls-ca <file>]`.

## Invariants

- **The relying party is unmodified.** These are the standard
  SDK ceremony routes (`/api/v1/webauthn/sdk/...`) that `xkey auth` reaches
  through the transport client's `BeginRegistration` and siblings; there is
  no headless-specific endpoint and
  no server-side relaxation.
- **`--spki-pin` is verified before any credential is created.** Enrolling
  against an unverified server is the failure this flag exists to prevent.
- **The xKey trust store is a first-class CA source for `auth`.**
  `defaultAuthClientFactory` (`cmd/xkey/cmd/auth.go`) builds the client's
  `*tls.Config` from the system roots, the trust store `xkey trust add`
  populates, and `--tls-ca`. A CA the operator has added is therefore sufficient
  on its own; pinning is not the only route.
- **A bare `--spki-pin` remains trust-on-first-use.** With no `--tls-ca` on the
  same command line the pin is the trust anchor and no chain is built, so an
  unrelated certificate in the trust store cannot break a working pinned
  invocation. Named together with `--tls-ca`, the pin is additive on top of
  chain validation (`xkms.VerifySPKIPinnedConnection`) rather than discarded.
- **A setup token has no effect on registration.** The server's own
  registration setting decides whether it accepts a new account.
- **`--piv` is a different authentication path, not a fallback.** It uses mTLS
  with a slot certificate; WebAuthn is not attempted. The server is identified
  first, and the login is bound to that key.
- **A PIV session belongs to the server that issued it.** `auth refresh` and
  `auth logout` compare the server's key with the one the session records
  (`connectSession`, `cmd/xkey/cmd/auth_session.go`) before they send a token.
  A session with a refresh token and no recorded server is refused. The server
  needs no registry entry: without one it is verified as `auth login --piv`
  verifies it. Only a missing entry leads there (`sessionServerEntry`). An entry
  that cannot be read, or one under another spelling of the URL, ends the
  command, because it may hold a pin.
- **The login key is an email, and it has no default.** The server resolves
  both ceremonies with `GetUserByEmail`, so `--email` is the only identifier
  that reaches a principal; there is no `--username` flag. A guessed default
  could only miss that lookup, and on a relying party with public registration
  a miss is a sign-up that enrols the credential onto an account nobody created.
- **Tokens are session credentials.** `pkg/tokenstore` holds them; treat
  the store's protection as the credential's protection.
- **Concurrency.** One ceremony at a time per authenticator; the CTAP2 channel
  is not multiplexed.

## Error semantics

Failures surface as xkey's own typed errors (`cmd/xkey/cmd/auth.go`,
`auth_session.go`, `auth_piv.go`, `webauthn_ceremony.go`): `ErrAuthServerRequired`, `ErrAuthEmailRequired`,
`ErrAuthLoginKeyNotEmail`, `ErrAuthConnectFailed`,
`ErrAuthBeginRegistrationFailed`, `ErrAuthFinishRegistrationFailed`,
`ErrAuthRegistrationRejected`, `ErrAuthBeginAuthenticationFailed`,
`ErrAuthFinishAuthenticationFailed`, `ErrAuthLoginRejected`,
`ErrAuthNoToken`, `AuthServerChangedError`, `AuthServerUnknownError`,
`ErrAuthClientCreationFailed`, `ErrAuthTLSCARead`, `ErrAuthTLSCAParse`,
`ErrAuthTrustStoreRead`, `ErrAuthStorageCreationFailed`,
`ErrAuthRegistryCreationFailed`, `ErrAuthTokenStoreCreationFailed`,
`ErrAuthRegistrationFailed`, `ErrAuthServerLookupFailed`,
`ErrAuthServerListFailed`, `ErrAuthTokenListFailed`, `ErrAuthTokenLoadFailed`,
`ErrAuthTokenSaveFailed`, `ErrAuthSessionClientCreationFailed`,
`ErrAuthRefreshTokenMissing`, `ErrAuthRefreshFailed`,
`ErrAuthRefreshSaveFailed`, `ErrAuthLogoutFailed`,
`ErrAuthLogoutDeleteFailed`, `ErrAuthPIVClientCreationFailed`,
`ErrAuthPIVSignerCreationFailed`, `ErrAuthPIVLoginFailed`,
`ErrWebAuthnAuthenticatorUnavailable`,
`ErrWebAuthnRegistrationFailed`, `ErrWebAuthnAssertionFailed`,
`ErrWebAuthnPINRequired`, `ErrWebAuthnPINSealFailed`. The authenticator-adapter layer beneath
`fido2Ceremony` reports through the driver's own sentinels
(`webauthnclient.ErrAuthenticatorNotFound`, `ErrCTAPOperationFailed`,
`ErrPINRequired`, `ErrInvalidServerResponse`), which `ceremonyFailure` and
`newFIDO2Ceremony` wrap into the xkey-specific ones above so the operator sees
the flags that resolve each failure.

**Fail closed:** an SPKI mismatch, an unavailable authenticator, a server that
does not accept new accounts, an origin or RP-id mismatch, or an expired
ceremony session all refuse. Nothing falls back to a weaker credential.

Note that the relying party deliberately returns a uniform 401 for every
login failure except a missing or expired ceremony session ([`go-xkms/docs/webauthn/api.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/webauthn/api.md)),
so the client's error is often the more specific of the two — and the server log
is where the real reason is.

## Configuration

Which server, which account, and which authenticator backend. The last of these
is set where the authenticator runs
([`../virtual-authenticator/engineering.md`](../virtual-authenticator/engineering.md)),
not on the `auth` verbs — a headless login inherits whatever backend the running
`xkey fido2` daemon was started with.

`pkg/serverregistry` records the servers this xkey knows, keyed by URL:
`--server` is always the full URL given at registration, which `auth login`
looks up with `Lookup`.

## Persistence

Credentials live in the authenticator's store; session tokens in
`pkg/tokenstore`; server records in `pkg/serverregistry`.

## Test strategy

- **Cross-module end to end** — `test/xkmsd/logins` builds `xkey`
  and drives real registration and login against a running server. This is the
  suite that actually covers this feature.
- **Client unit** — `go-xkms/pkg/webauthn` client and `SoftwareAdapter` suites.
- **CLI** — `cmd/xkey/cmd/auth_test.go`, `auth_piv_test.go`,
  `auth_session_test.go`, `webauthn_ceremony_test.go`, `pin_input_test.go`.

## Observability

The relying party's audit records are the authoritative trail — a headless login
appears there like any other. On the client side, an enrolment that fails on an
SPKI mismatch is the one event worth surfacing loudly: it means the server did
not verify, and continuing would have created a credential somewhere unintended.
