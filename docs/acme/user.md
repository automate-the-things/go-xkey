# ACME Client — User Guide

> **Status: NORMATIVE** · Feature: `acme` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Verbs and flags: [cli.md](cli.md). Design: [architecture.md](architecture.md). Code and tests: [engineering.md](engineering.md).

`xkey acme` gets certificates from an ACME server. It can enroll this
computer's TPM, and renew or revoke a certificate you already have. The desktop
app has the same functions in its ACME view.

## What you need

- The directory URL of the ACME server. It must be `https`.
- A server that supports TLS 1.3.
- The root certificate of the CA that serves that URL as a PEM file, or
  `--system-roots` for a public CA. xKey trusts no root by default.
- An account key, which you make yourself. xKey reads it and never creates it.
- For `enroll` and `endorse`: a server that offers the challenge you ask for,
  and a TPM prepared with `xkey tpm install`
  ([../seal/tpm.md](../seal/tpm.md)). `install` has no
  `--data-dir` flag: it takes the data directory from `XKEY_DATA_DIR`, then from
  `data_dir` in the configuration, else the default. `enroll` and `endorse` do
  the same when you give no `--data-dir`, and must use the directory that
  `install` used.

## 1. Register an account

**Registering accepts the server's terms of service for you, without a question.**
Read them first. `enroll`, `endorse` and `renew` also register the key when the
server does not know it yet.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out account.pem
chmod 0600 account.pem
xkey acme account register \
    --directory https://ca.example.com/acme/directory \
    --account-key account.pem --trusted-root ca-root.pem \
    --contact mailto:you@example.com
```

The command prints `account:` and `status:`, and `contact:` when the account has
one. You can run it again with the same key: you get the same account, and
`--contact` does not change it (use [`account update`](#5-change-or-close-the-account)). xKey keeps no account file, and the
server knows you by the key, so keep `account.pem` safe and pass the same
`--directory`, `--account-key` and trust flag to every command. If the server
requires external account binding, add `--eab-kid <id>` and
`--eab-hmac-key-file <file>`, a file that holds the base64url key; they work only together.

The examples below use a variable for these three flags:

```bash
ACME=(--directory https://ca.example.com/acme/directory
      --account-key account.pem --trusted-root ca-root.pem)
```

## 2. Enroll this computer's TPM

| Challenge | Needs | Certificate written |
|---|---|---|
| `enroll-01` | `--ip`, an EK certificate in the TPM | `idevid.pem` and `iak.pem`; `chain.pem` when the server returns a chain |
| `endorse-01` | `--ip` | `ek.pem` |
| `device-attest-01` | `--common-name` (no `--ip`), an IAK certificate (`enroll-01` stores it) | `attested.pem` |

```bash
xkey acme enroll "${ACME[@]}" --challenge enroll-01 --ip 192.0.2.10 --out-dir ./certs
```

`--ip` is the address of this computer. For `enroll-01` the server connects to
it: xKey listens on port 8080 (`--port`), so the firewall must let the server in.
`endorse-01` requires `--ip` too, but opens no port. `device-attest-01` needs no
`--ip` and opens no port.

Without `--out-dir` the certificates go to standard output. `--timeout`
defaults to 30 seconds. `--tpm-device` selects another TPM.

To get only a certificate for the endorsement key:

```bash
xkey acme endorse "${ACME[@]}" --ip 192.0.2.10 --out ek.pem
```

## 3. Renew a certificate

You supply the certificate request (`--csr`, PEM or DER). It must be made with
**the same key** as the old certificate, and may name only what the old
certificate names. `--domain` must be one of those names.

**`renew` writes the new certificate only, without the CA chain.** If
`server.pem` also holds the chain, writing over it loses the chain. Write to a new
file, then add the chain your server needs.

```bash
openssl req -new -key server.key -subj "/CN=www.example.com" \
    -addext "subjectAltName=DNS:www.example.com" -out server.csr
sudo xkey acme renew "${ACME[@]}" --cert server.pem --domain www.example.com \
    --challenge http-01 --csr server.csr --out server-new.pem
```

- Use `http-01`. `dns-01` is refused, because xKey has no DNS provider.
- xKey serves the challenge on port 80, which needs root or
  `CAP_NET_BIND_SERVICE`. `--http-addr` changes the address, for example when a
  proxy forwards port 80.
- The renewal has 2 minutes (`--timeout`). `--out` may name the
  old file if that file holds no chain: xKey writes a temporary file first and then replaces the old one.

There is no automatic renewal in this command; run it from a timer of your own.

## 4. Revoke a certificate

**Revoking cannot be undone.** Replace the certificate everywhere it is used
before you revoke it.

```bash
xkey acme revoke "${ACME[@]}" --cert server.pem --reason superseded
```

It prints `revoked certificate serial <hex> (reason 4)`. `--reason` takes an RFC
5280 name or number and defaults to `unspecified`.

## 5. Change or close the account

```bash
xkey acme account update "${ACME[@]}" --contact ops@example.com --contact you@example.com
```

`update` needs at least one `--contact` and adds `mailto:` when it is missing.

**Closing the account cannot be undone.** The key can no longer be used with this
server.

```bash
xkey acme account deactivate "${ACME[@]}" --yes
```

## When it fails

| Message | What to do |
|---|---|
| `acme: an external account binding needs both --eab-kid and --eab-hmac-key-file` | Give both flags or neither |
| `acme: account update needs at least one --contact` | Add `--contact` |
| `acme: account deactivation is irreversible; pass --yes to confirm` | Add `--yes` if you mean it |
| `acme: open tpm: tpm device <path> not found` | Check `--tpm-device` |
| A certificate or TLS error on the first request | Pass the right `--trusted-root`, or `--system-roots` for a public CA |
| `renewal does not match the certificate it renews` | Make the request with the old certificate's key and names, and give one of those names as `--domain` |
| `enroll` stops at its time limit | For `enroll-01`, check that the server can reach `--ip` on `--port`. Otherwise raise `--timeout` |
| `endorse` stops at its time limit | Raise `--timeout` |
