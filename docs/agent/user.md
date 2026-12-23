# Network Agent — User Guide

> **Status: NORMATIVE** · Feature: `agent` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## What this is

The xKey network agent lets a remote machine use the xKey services running
on a master machine — PKCS#11, FIDO2, PIV, CCID, crypto, SSH — without the
remote machine ever holding key material. All operations are proxied over
an mTLS connection back to the master, which is the only place private keys
live.

## Enroll and start the server

Before you start, you need a server certificate, its key and the CA that
verifies connecting agents (`server.pem`, `server-key.pem` and `ca.pem`
below). The xkmsd certificate authority issues them; how to request them is
described in go-xkms, not here. xkey never signs certificates locally, so
the agent also needs a reachable xkmsd (`--xkmsd-url` or `XKMSD_URL`).

```
xkey agent start --xkmsd-url grpcs://kms.example.com:8443 \
    --tls-cert server.pem --tls-key server-key.pem --tls-ca ca.pem
```

Then generate a code for the remote device's operator to use. This can be
run from any machine and process with access to the same xKey data
directory the running `agent start` uses — a separate terminal, a script,
or later — since the code's hash is persisted to the enrollment store and
honored by whichever process the enrolling agent reaches:

```
xkey agent code --validity 30m
```

The code is redeemed by the master's own enrollment service, which has no
remote API: `xkey device enroll` on a remote device refuses `--code`. A
remote device enrolls against the xkmsd certificate authority instead, then
connects to the master:

```
xkey device enroll --server master.example.com:9443 --xkmsd-url grpcs://kms.example.com:8443
xkey device connect master.example.com:9443
```

If the remote device instead submits a request for manual approval, list
and approve it from the master:

```
xkey agent pending
xkey agent approve <request-id>
```

or reject it, deleting the request without ever signing its CSR:

```
xkey agent reject <request-id> --reason "not authorized"
```

## Check status

```
xkey agent status
```

Shows whether the server is running and lists every enrolled agent,
whether or not the server is currently running.

## Remove an agent

```
xkey agent remove <agent-id>
```

This is the only correct way to revoke a remote device's access. It
revokes the agent's certificate through the certificate authority, then
deletes the enrollment record — in that order, so a partially-completed
removal never leaves a certificate that still works. If the certificate
authority cannot be reached, the command fails and the agent stays
enrolled; retry once connectivity is restored. Deleting the enrollment
record any other way (editing the store directly, for example) would
leave the certificate valid and is not supported.

Removal works from the GUI or any later CLI session because enrollment records live on disk, not
in a running process's memory. The same is true of `agent code`, `agent
pending`, `agent approve`, and `agent reject`: every verb reads and writes
the same on-disk enrollment store.

## Server configuration

The xkey config file's `agent:` section has four keys:

```yaml
agent:
  listen_address: ":9443"
  tls_cert_file: /etc/xkey/server.pem
  tls_key_file: /etc/xkey/server-key.pem
  tls_ca_file: /etc/xkey/ca.pem
```

Each key can also be set in the environment as `XKEY_AGENT_<KEY>`
(`XKEY_AGENT_TLS_CERT_FILE`, for example), and a `xkey agent start` flag
overrides both. Everything else comes from flags or built-in defaults:

| Setting | Default | Set by |
|---|---|---|
| Listen address | `:9443` | `--listen`, then `agent.listen_address` |
| Server TLS certificate and key | none; required | `--tls-cert`, `--tls-key`, then `agent.tls_cert_file`, `agent.tls_key_file` |
| CA for client verification (enables mTLS and the revocation/enrollment checks) | none | `--tls-ca`, then `agent.tls_ca_file` |
| Certificate profile for issued agent certificates | `client` | `--cert-profile` |
| Validity of issued agent certificates | the CA's default | `--cert-validity-days` |
| Enrollment methods accepted by `agent start` | `one_time_code` | built in |
| Maximum enrolled agents | unlimited | built in |
| One-time code length | 8 characters | built in |
| One-time code validity | 15 minutes | `xkey agent code --validity` |
| Maximum gRPC message size, each direction | 4 MB | built in |
| Connection timeout | 120 seconds | built in |
| Maximum concurrent streams per connection | 100 | built in |

The xkmsd certificate authority is reached through `--xkmsd-url` and the
xkmsd settings described in the [CLI reference](cli.md).

Without a certificate and key the server does not start. Without a CA it
serves TLS 1.3 but asks for no client certificate, so any client can connect
and neither the enrollment nor the revocation check runs; `xkey agent start`
and `xkey agent status` then show `TLS: enabled (client certificates not
checked)`.

The client, `xkey device connect`, reads its files only from `--tls-cert`,
`--tls-key` and `--tls-ca`, which default to `agent-cert.pem`,
`agent-key.pem` and `ca-cert.pem` in the agent certificate directory that
`xkey device enroll` writes; it has no config key or environment variable.
A missing certificate, key or CA file fails the connection with `agent:
connection failed`, and the client connects only over TLS 1.3. The rest of
its configuration is described in the device-enrollment documentation.

## See also

- [CLI](cli.md) — every `xkey agent` verb, with flags
- [Architecture](architecture.md) — why a removed or revoked agent is
  rejected at connect time, and how codes and pending requests are
  persisted
