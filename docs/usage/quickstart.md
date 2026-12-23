# Quick Start

> **Status: REFERENCE** · Last verified: 2026-12-23
> First run of xkey on a Linux desktop; the canonical references are the feature folders it links to ([seal](../seal/user.md), [oath](../oath/user.md), [virtual-authenticator](../virtual-authenticator/user.md)). Where they disagree, the feature folders win.

This guide takes a fresh install of xkey to a working OATH code and a running
FIDO2 virtual authenticator. Setting up an xkmsd server is a go-xkms task; the
last section shows how xkey connects to one.

## Prerequisites

- `xkey` binary on `$PATH`
- Linux with the `uhid` kernel module (for the FIDO2 authenticator)
- `sudo` rights, once, for the `/dev/uhid` setup

## The short version

```bash
xkey barrier init
echo JBSWY3DPEHPK3PXP | xkey oath add --name GitHub --issuer GitHub --secret-stdin
xkey oath generate GitHub
sudo xkey uhid setup          # then log out and back in
xkey fido2 --storage file
```

`JBSWY3DPEHPK3PXP` is a public example secret. Use the secret your service
gives you.

## Step 1: Initialize the barrier

The barrier encrypts xkey's data directory at rest. Run it once, before
`xkey tpm`, `xkey pin` or any store on a fresh data directory:

```bash
xkey barrier init
```

It picks the best available seal strategy (TPM 2.0 first; the
password-based `software` strategy is always available and prompts for a
password). `--strategy` forces one.

> **Deep dive**: [Seal and barrier](../seal/user.md)

## Step 2: Add an OATH credential and read a code

The secret is read from stdin (or `XKEY_OATH_SECRET`); there is no value flag
for it, because a command-line value is visible to other processes.

```bash
echo JBSWY3DPEHPK3PXP | xkey oath add --name GitHub --issuer GitHub --secret-stdin
xkey oath generate GitHub
```

> **Deep dive**: [OATH](../oath/user.md)

## Step 3: Allow access to /dev/uhid

A normal user cannot open `/dev/uhid`, so `xkey fido2` fails until it is set
up. `xkey uhid setup` must run as root: it loads the `uhid` module, installs
the udev rule `/etc/udev/rules.d/99-xkey-uhid.rules` (read and write for group
`input`) and adds the user who ran `sudo` to group `input`.

```bash
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
```

Log out and back in so that the new group membership applies.

## Step 4: Start the FIDO2 authenticator

```bash
xkey fido2 --storage file
```

The authenticator appears to the browser as a USB security key while the
command runs. `--storage` is `memory` (the default, lost on exit), `file` or
`barrier`. To set a PIN at startup, pass it on stdin with `--set-pin-stdin`
and read it without echo:

```bash
read -rs XKEY_PIN && printf '%s\n' "$XKEY_PIN" | xkey fido2 --storage file --set-pin-stdin; unset XKEY_PIN
```

> **Deep dive**: [Virtual authenticator](../virtual-authenticator/user.md) | [FIDO2 daemon flags](../virtual-authenticator/cli.md) | [xKey FIDO2](../fido2/architecture.md)

## Connect xkey to an xkmsd server

Setting up the server itself (barrier, PINs, mTLS, PIV and FIDO2 admin login)
is documented in go-xkms:
[xkmsd configuration](https://github.com/automate-the-things/go-xkms/blob/main/docs/xkmsd-configuration/user.md),
[PIN management](https://github.com/automate-the-things/go-xkms/blob/main/docs/pin-management/user.md),
[certificate authority](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/cli.md),
[PIV](https://github.com/automate-the-things/go-xkms/blob/main/docs/piv-smartcard/cli.md) and
[FIDO2](https://github.com/automate-the-things/go-xkms/blob/main/docs/fido2-ctap2/cli.md).

xkey reaches a server so that certificate and secret operations run against
the server's backends instead of locally. This is enabled by the global
`--xkmsd-url` flag — there is no `xkmsd` *backend* value.

**1. Point xkey at the server:**

```bash
# Unix socket
xkey ca info --xkmsd-url unix:///run/xkms/xkms.sock

# gRPC
xkey ca info --xkmsd-url grpc://localhost:9443

# gRPC over TLS
xkey ca info --xkmsd-url grpcs://xkms.example.com:8443
```

`--xkmsd-url` is a persistent root flag, so it applies to any subcommand. It
resolves in this order (`resolveXKMSdURL`, `cmd/xkey/cmd/xkmsd_client.go:325`):

1. the explicit `--xkmsd-url` flag
2. `XKMSD_URL` / `XKEY_XKMSD_URL`
3. the `xkmsd_url` config key
4. the `xkmsd.address` key of the unified xkey config

The auth token is `XKMSD_TOKEN` when set; otherwise xkey presents the login
`xkey auth login` stored for that server (an expired login fails with the
`xkey auth refresh` command to run). The CA bundle comes from `--tls-ca`, then
`XKMSD_TLS_CA`, then `xkmsd.tls_ca_file`.

A stored login is bound to the server's identity, not to the URL it was made
through: the SPKI SHA-256 thumbprint of the TLS certificate the server
presents, read from a handshake verified by the same trust as the call. The
server presents one certificate on REST, gRPC, QUIC and MCP, so a login made
over `https://` serves `grpcs://`, `quic://` and `mcps://` to that server too,
whatever the port. A different certificate is a different server, even on the
same host, and never receives the login. When the server's key changes (a
reissued certificate), log in again. A Unix socket carries no certificate:
there, `XKMSD_SERVER_NAME` (or `xkmsd.server_name`) names the server, and the
login whose host matches is used; a name matching logins to two different
servers is refused rather than guessed.

`xkey auth login --piv` needs no prior `xkey auth register`: an unregistered
server is reached by the `--server` URL and verified by the xKey trust store,
the system roots and `--tls-ca`.

**2. The commands that use server mode** are `xkey ca`, `xkey password`,
`xkey platform-store`, `xkey agent`, `xkey ssh`, `xkey tpm policy`,
`xkey trust` and `xkey fido2 provision-attestation`. `xkey agent start`
*requires* it — xkey never signs certificates locally:

```bash
xkey agent start --xkmsd-url unix:///run/xkms/xkms.sock
```

The global `--backend` flag selects which backend the *server* should use
(`software`, `tpm2`, `pkcs11`).

> **Note**: this is separate from the FIDO2 daemon's key backend.
> `xkey fido2 --backend` is a local flag that shadows the global one and accepts
> only `software`, `tpm2` or `phone`. The FIDO2 authenticator has no
> xkmsd-backed key mode — see [FIDO2 Daemon Configuration](../virtual-authenticator/cli.md).

> **Deep dive**: [xKey Overview](../README.md) | [xKey Phone Backend](../phone/architecture.md)

## What's Next

| Topic | Document |
|-------|----------|
| Configuration | [Configuration Reference](../configuration/README.md) |
| Backend selection | [Backend selection](../architecture/backend-selection.md) |
| Barrier encryption architecture | [Seal/Unseal Architecture](../seal/architecture.md) |
| CLI command reference | [CLI Overview](cli/README.md) |
| PIV slot management | [PIV Documentation](../piv/user.md) |
| Backup and restore | [Backup](backup.md) |
| xKey security key interface | [xKey Overview](../README.md) |
