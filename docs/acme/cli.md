# ACME Client Namespace — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design: [architecture.md](architecture.md). Guide: [user.md](user.md). Code and tests: [engineering.md](engineering.md).

## Verbs

| Verb | Purpose | State |
|---|---|---|
| `account register\|update\|deactivate` | Create and manage the ACME account | Implemented (CLI, GUI) |
| `enroll` | Enroll the local TPM through `--challenge` `enroll-01`, `endorse-01` or `device-attest-01` (`--ip` required unless `device-attest-01`; `--common-name` required for `device-attest-01`); writes PEM to `--out-dir` or stdout: the issued certificate to the file of its role (`idevid.pem`, `ek.pem` or `attested.pem`), then `iak.pem` and `chain.pem`, written only when present (only `enroll-01` returns them) | Implemented (CLI, GUI) |
| `endorse` | Obtain an EK certificate for the local TPM through `endorse-01` (`--ip` required); writes the PEM certificate only, to `--out` or stdout | Implemented (CLI, GUI) |
| `renew` | Renew an issued certificate (`--cert`, `--domain`, `--challenge`, `--csr`, all required: the ACME client has no default challenge and cannot derive a CSR from the old certificate. The CSR must use the old certificate's key, and `--domain` and every name in the CSR must be names the old certificate has; `--authz-type` defaults to `dns`, `--http-addr` to `:80`, `--timeout` to 2m). Use `--challenge http-01`: `dns-01` is always refused because xkey has no DNS provider, and any other challenge has no solver. The default `:80` needs root or `CAP_NET_BIND_SERVICE`. Writes the PEM certificate only, to `--out` or stdout | Implemented (CLI, GUI) |
| `revoke` | Revoke an issued certificate (`--cert`, `--reason` RFC 5280 name or number, default `unspecified`) | Implemented (CLI, GUI) |

## Flags

Shared flags: `--directory` (ACME directory URL), `--account-key` (PEM
account key; never printed), `--trusted-root` (repeatable) and
`--system-roots`, and for a server that requires external account
binding, `--eab-kid` with `--eab-hmac-key-file` (a file holding the
base64url HMAC key). `enroll` and `endorse` share `--port` (default
`8080`), `--listen-host`, `--common-name`, `--timeout` (default 30s),
`--data-dir` and `--tpm-device` (a TPM device path; a software TPM
(swtpm) is named by its socket path or by `tcp://host:port`). `account register`
takes one `--contact`, `account update` a repeatable `--contact`.
`account deactivate` is irreversible and needs `--yes`.

No root is trusted by default: `--system-roots` defaults to false and the
client starts with an empty pool. Every verb needs `--trusted-root` (a
private CA's PEM root) or `--system-roots` (a public CA).

## Example: register an account

`--account-key` names a PEM private key that xkey reads and never
creates. Make one first; an `EC PRIVATE KEY`, `RSA PRIVATE KEY` or
PKCS#8 `PRIVATE KEY` block is accepted, and the key must be able to sign:

```
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out account.pem
chmod 0600 account.pem
xkey acme account register --directory https://ca.example.com/acme/directory \
    --account-key account.pem --trusted-root ca-root.pem \
    --contact mailto:you@example.com
```

`ca-root.pem` is the root certificate of the CA that serves the directory;
for a public CA, pass `--system-roots` instead. Use the same `--directory`,
`--account-key` and trust flags on every later verb.
