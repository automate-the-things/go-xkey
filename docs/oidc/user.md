# OIDC — User Guide

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Log in to a standard OIDC provider

Register `http://localhost:8085/callback` as a redirect URI with the
provider first. The port is the `oidc.callback_port` config key; give a
different URI with `--redirect-url`. Some providers also require a client
secret (`--client-secret`).

```bash
xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID
```

This opens your browser, completes the PKCE authorization-code flow, and
stores the resulting session. `xkey oidc token` shows what was stored;
`xkey oidc logout` clears it.

If you'll use the same provider repeatedly, save it once and log in by name:

```bash
xkey oidc providers add --name google --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID \
  --scopes "openid,profile,email"
xkey oidc login --provider google
```

## Protect the session with a barrier

If you've run `xkey barrier init --strategy software`, your OIDC session
(access token, refresh token, ID token) is automatically encrypted at rest the
same way your OATH codes and FIDO2 credentials already are — nothing extra to
do at login time beyond supplying the barrier password when the command needs
it. A `tpm2` barrier made by `xkey barrier init` opens for `xkey oidc` only through an enrolled TPM
auto-unseal policy (`xkey tpm policy auto-unseal`, see
[seal/cli.md](../seal/cli.md#xkey-tpm-policy-auto-unseal)); the barrier
password does not open it. With the policy enrolled the command still asks for
a password, and any value will do:

```bash
xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID \
  --barrier-password-file ~/.xkey/barrier.pw
```

Without a barrier, xkey warns once ("store is unencrypted at rest; run
`xkey barrier init` to encrypt it") and stores the session in a plain file
— login still works, nothing is blocked, but the file is readable by
anything with your file-system permissions.

## Check and refresh your session

```bash
xkey oidc token              # summary; add --show-full to see the raw tokens
xkey oidc refresh             # rotate the access token using the stored refresh token
```

A session established with `--provider <name>` (a provider that skips
`.well-known` discovery) must be refreshed with `--provider <name>` too, so
`refresh` knows which manual endpoints to use. The same is true for a client
that has a secret: `refresh` reads the secret from the saved provider.

## Keep the session fresh automatically

```bash
# Blocks the terminal, refreshing every 14 minutes:
xkey oidc login --provider google --auto-refresh 840

# Same, but detached from the terminal:
xkey oidc login --provider google --auto-refresh 840 --background
xkey oidc status              # see it running
xkey oidc stop google          # stop it
```

With `--background` and a barrier, supply the barrier password
non-interactively — the detached process has no terminal to prompt on:

```bash
xkey oidc login --provider google --auto-refresh 840 --background \
  --barrier-password-file ~/.xkey/barrier.pw
```

(`XKEY_BARRIER_PASSWORD` in your environment also works, and is inherited by
the background process automatically. `--barrier-password-stdin` is no use
here either — the detached background process has no standard input to read
a piped value from. There is no `--barrier-password` value flag at all: a
value on the command line would be visible to anything that can list
processes on the machine.)

## Run a script on login or refresh

```bash
xkey oidc login --provider google --exec ./on-login.sh
```

The script receives a JSON payload on stdin and the same fields as
environment variables (`OIDC_ACCESS_TOKEN`, `OIDC_REFRESH_TOKEN`,
`OIDC_ID_TOKEN`, `OIDC_SUBJECT`, `OIDC_EMAIL`, …) — see
[cli.md](cli.md#xkey-oidc-login) for the full flag reference.

## AWS Console login

`xkey oidc aws` is a separate, DPoP-based flow for AWS Console native login;
it keeps its own session store (`--session-store`) holding the refresh token
and the DPoP private key. When the TPM holds the key, the session still holds
the refresh token. In place of the private key it holds the kind of the key, the
reference that finds it and the thumbprint of its public key. Every session also
holds the region, the profile, the access key ID and the expiry time of the
credentials from the login. It does not hold the secret access key or the session
token.
The store follows the identical barrier-or-fallback
behavior described above: barrier-encrypted when `xkey barrier init` has
been run, an unencrypted file with one warning otherwise, and an explicit
`--session-store <dir>` bypassing the barrier entirely. See
[cli.md](cli.md#xkey-oidc-aws).

By default the DPoP key is a software key. To make it in this machine's TPM,
which it cannot leave, enroll the Platform SRK once and log in with
`--dpop-key tpm`:

```bash
xkey oidc aws --region us-east-1 --dpop-key tpm
```

The login and the refresh use the TPM that `TPM_DEVICE_PATH` names, or
`/dev/tpmrm0` when it is not set. The value is a device path, the socket path of
a software TPM (`*.sock`) or an address `tcp://host:port`. The refresh, also in
the background, uses the value that was set for the login command that started it.
The enrollment with `xkey tpm srk enroll` uses the TPM that `--device` names, or
`/dev/tpmrm0` without that flag. The `xkey tpm` commands do not read
`TPM_DEVICE_PATH`. Enrollment, login and refresh must use the same TPM, so when
you set `TPM_DEVICE_PATH`, give the same value to `--device`.

`xkey oidc providers add --type aws` takes the same flag and saves the choice.
When the TPM is missing or has no Platform SRK, the login fails before the
browser opens. xkey does not use a software key instead. After a change of the
firmware, the Secure Boot state or the kernel, the TPM can refuse the key. The
session has then ended. The TPM also makes no new key until the Platform SRK is
enrolled again, so a new login with `--dpop-key tpm` fails until then. For the
setup and the steps after such a change, see
[The DPoP key in the TPM](cli.md#the-dpop-key-in-the-tpm).

## Using a specific directory instead of the barrier

```bash
xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID \
  --token-store /tmp/scratch/tokens
```

An explicit `--token-store <dir>` always writes an unencrypted store in that exact directory,
whether or not a barrier is initialized — useful for a throwaway or
scripted session you don't want mixed in with your normal one.

Give the same `--token-store` to `token`, `refresh`, `logout`, `status` and
`stop`. The saved providers (`oidc-providers.json`), `pids/` and `logs/` are
then in the parent directory (here `/tmp/scratch`), so `--provider` finds only a
provider that was added with the same `--token-store`.

## Server credentials in the GUI

With the xKey GUI connected to an xkmsd, the OIDC view's Providers tab shows a
**Server credentials** section above your local providers. These are logins
the server holds on its tenant barrier and refreshes itself; your local
providers below are untouched and keep working as before. When no server is
connected the section is not shown.

- **Add server credential** — pick a provider template (openai, anthropic,
  google, ...; or a custom provider with its issuer, client ID, scopes and
  device endpoint) and a scope: *Personal* (only you) or *Shared with the
  tenant*. The credential is pending until it has a login.
- **Device login** — for providers that support it (openai): the dialog shows
  the user code and the verification URL; approve it on any device. The GUI
  polls the server at the provider's interval until the credential is active,
  and stops when the login expires or you close the dialog.
- **Import login** — paste tokens (access token, optional refresh token and
  expiry), or the content of a codex `auth.json` (imported as an openai
  credential). Tick *Create the credential* to create it in the same step.
  The pasted secrets are cleared from the form as soon as you submit.
- **Refresh**, **Delete**, and **Copy token** — Copy token asks the server
  for a current access token when you click it and puts it on the clipboard,
  which clears itself after the configured timeout.

A credential whose status is *Re-login required* or *Expired* is marked in the
list: run a device login again, or import a new login. anthropic tokens are
imported and never refreshed, so they expire on their own date.

The same credentials are reachable from the CLI with `xkey oidc` while an
xkmsd is configured — see [cli.md](cli.md#server-mode-an-xkmsd-configured).

## Overview

xkey includes comprehensive support for OpenID Connect (OIDC) authentication with two distinct approaches:

1. **Standard OIDC** - Compatible with any OIDC-compliant identity provider (Google, Microsoft, Okta, Auth0, Keycloak)
2. **AWS Console Native Login** - Direct AWS authentication using DPoP (Demonstration of Proof-of-Possession)

All authorization flows use PKCE (Proof Key for Code Exchange) for secure public client authentication.

## Quick Start

### Standard OIDC (Any Provider)

```bash
# Add a provider (saves configuration for reuse)
xkey oidc providers add --name google \
  --issuer https://accounts.google.com \
  --client-id YOUR_CLIENT_ID \
  --scopes "openid,profile,email"

# Login using saved provider (simplest!)
xkey oidc login --provider google

# Or login with explicit flags
xkey oidc login --issuer https://accounts.google.com --client-id YOUR_CLIENT_ID

# View current token
xkey oidc token

# Refresh when expired
xkey oidc refresh

# Logout
xkey oidc logout
```

### AWS Console Native Login (DPoP)

```bash
# Direct AWS authentication (writes to ~/.aws/credentials)
xkey oidc aws --region us-east-1

# With specific profile
xkey oidc aws --region us-east-1 --profile production

# With auto-refresh in background
xkey oidc aws --region us-east-1 --auto-refresh 840 --background

# Or save as a provider for easy reuse
xkey oidc providers add --name aws-prod \
  --type aws \
  --region us-east-1 \
  --profile production \
  --auto-refresh 840 \
  --background

# Then simply:
xkey oidc login --provider aws-prod
```

---

## Standard OIDC Providers

### Testing with Mock Server

The easiest way to test OIDC is with [navikt/mock-oauth2-server](https://github.com/navikt/mock-oauth2-server):

```bash
# Start the mock OIDC server
docker run -p 8080:8080 ghcr.io/navikt/mock-oauth2-server:latest

# Verify it's running
curl http://localhost:8080/default/.well-known/openid-configuration

# Test xkey
xkey oidc login \
  --issuer http://localhost:8080/default \
  --client-id test-client
```

### Google

1. Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials)
2. Create OAuth client ID (Desktop app)
3. Add `http://localhost:8085/callback` to redirect URIs

```bash
xkey oidc providers add --name google \
  --issuer https://accounts.google.com \
  --client-id YOUR_CLIENT_ID.apps.googleusercontent.com \
  --scopes "openid,profile,email"

xkey oidc login --provider google
```

### Okta

1. Sign up at [developer.okta.com](https://developer.okta.com)
2. Create Native Application
3. Set redirect URI: `http://localhost:8085/callback`
4. Enable Refresh Token grant

```bash
xkey oidc providers add --name okta \
  --issuer https://dev-XXXXXX.okta.com \
  --client-id YOUR_CLIENT_ID \
  --scopes "openid,profile,email,offline_access"

xkey oidc login --provider okta
```

### Auth0

1. Sign up at [auth0.com](https://auth0.com)
2. Create Native application
3. Add `http://localhost:8085/callback` to Allowed Callback URLs

```bash
xkey oidc providers add --name auth0 \
  --issuer https://YOUR_TENANT.auth0.com \
  --client-id YOUR_CLIENT_ID \
  --scopes "openid,profile,email,offline_access"

xkey oidc login --provider auth0
```

---

## OIDC + AWS STS Integration

For exchanging OIDC tokens from third-party IdPs (Okta, Google, etc.) for AWS credentials via STS `AssumeRoleWithWebIdentity`:

### Setup

1. **Configure IdP as AWS OIDC Provider:**
   - AWS Console → IAM → Identity providers → Add provider
   - Provider type: OpenID Connect
   - Provider URL: Your IdP issuer
   - Audience: Your OAuth client ID

2. **Create IAM Role:**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "Federated": "arn:aws:iam::ACCOUNT:oidc-provider/dev-XXX.okta.com"
    },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "dev-XXX.okta.com:aud": "YOUR_CLIENT_ID"
      }
    }
  }]
}
```

3. **Use with xkey:** `--exec` runs `scripts/aws-oidc-login.sh`, which is in
   this repository but is not a release asset: run it from a checkout. It reads
   `OIDC_ID_TOKEN` and `OIDC_EMAIL`, which xkey sets in its environment, and
   `AWS_ROLE_ARN` (required), `AWS_REGION` (default `us-east-1`),
   `AWS_PROFILE_NAME` (default `oidc`), `SESSION_DURATION` (default `3600`) and
   `AWS_SHARED_CREDENTIALS_FILE`, which you set. It calls
   `aws sts assume-role-with-web-identity` (it needs the `aws` CLI and `jq`)
   and writes the credentials to the `[oidc]` profile of
   `~/.aws/credentials`.

```bash
export AWS_ROLE_ARN="arn:aws:iam::123456789012:role/OIDCRole"

xkey oidc login --provider okta \
  --exec ./scripts/aws-oidc-login.sh \
  --auto-refresh 2700
```

**Note:** For direct AWS Console authentication without STS, use `xkey oidc aws` instead.

---

## Quick Reference

### Direct AWS Login

```bash
# Basic
xkey oidc aws --region us-east-1

# With profile
xkey oidc aws --region us-east-1 --profile prod

# With background auto-refresh
xkey oidc aws --region us-east-1 --auto-refresh 840 --background

# Save as provider for reuse
xkey oidc providers add --name aws-prod --type aws --region us-east-1 --auto-refresh 840 --background
xkey oidc login --provider aws-prod
```

### Standard OIDC Login

```bash
# Using provider
xkey oidc login --provider google

# Explicit flags
xkey oidc login --issuer https://accounts.google.com --client-id ID

# With auto-refresh
xkey oidc login --provider okta --auto-refresh 1800 --background
```

### Provider Management

```bash
# Add standard OIDC
xkey oidc providers add --name google --issuer URL --client-id ID --scopes "openid,profile,email"

# Add AWS
xkey oidc providers add --name aws-prod --type aws --region us-east-1

# List
xkey oidc providers list

# Remove
xkey oidc providers remove google
```

### Background Refresh

```bash
# Start
xkey oidc login --provider NAME --auto-refresh 1800 --background

# Status
xkey oidc status

# Stop specific
xkey oidc stop NAME

# Stop all
xkey oidc stop --all

# View logs (AWS logins write to ~/.xkey/logs/aws-REGION.log)
tail -f ~/.xkey/logs/NAME.log
```

---
