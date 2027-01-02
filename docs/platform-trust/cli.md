# Platform Trust — CLI

> **Status: NORMATIVE** · Feature: `platform-trust` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`, group `trust` (`cmd/xkey/cmd/trust.go`, plus `fetch` and
`import-platform` in `cmd/xkey/cmd/trust_fetch.go`).

## `xkey trust bootstrap`

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--method` | string slice | — | methods to try: `dane`, `noise`, `spki`, `direct` |
| `--timeout` | duration | `60s` | overall timeout, across fallbacks |

The command reads its settings from the `trust.bootstrap` section of the xkey
configuration file (`cmd/xkey/cmd/trust.go`, `buildBootstrapConfig`). This
example fetches the bundle with a pin. Put it in `~/.xkey/config.yaml`, or in
the file you give with `--config`, and run `xkey trust bootstrap`:

```yaml
trust:
  bootstrap:
    server_url: "https://kms.example.com:8443"
    method_order: [spki]
    spki:
      server_url: "https://kms.example.com:8443"
      pin_sha256: "3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f"
```

| Key under `trust.bootstrap` | Meaning |
|---|---|
| `server_url` | the server of the `dane`, `spki` and `direct` methods |
| `method_order` | the methods to try, in order; `--method` wins over it. Default: `dane`, `noise`, `spki`, `direct` |
| `per_method_timeout` | time limit of one method, for example `"10s"` |
| `dane.server_url`, `dane.hostname`, `dane.dns_server` | settings of `dane` |
| `noise.server_addr`, `noise.server_key` | `host:port` and hex public key of the Noise server |
| `spki.server_url`, `spki.pin_sha256` | settings of `spki`; the pin is the hex SHA-256 of the server's SPKI |
| `direct.server_url` | setting of `direct` |

- Every server URL that is set must start with `https://` and have a host name.
  Any other URL is refused with `ErrTrustServerURLNotHTTPS` before a connection
  is made. A server that redirects to an `http` address ends the command with
  `ErrTrustUnencryptedRedirect`. xkey sends no request to that address.
- A server that does not prove the identity in the settings ends the command
  with `ErrTrustServerIdentity`: a wrong SPKI pin, TLSA record or Noise key. No
  other method is tried and the store does not change. A malformed pin or key
  has the same result. Noise has no message for a wrong key, so each Noise
  handshake that fails after the connection is made counts as one.
- When a server cannot be reached or does not answer in time, the next method
  is tried.
- A method is on when its own `server_url` is set, or `server_addr` for
  `noise`. A method that is not on is skipped. When no method is on, the
  command fails with `ErrModeNotConfigured` (`trust bootstrap: mode not
  configured`).
- The `server_url` of a method must be the same as the shared `server_url`.
  A different one is refused with `ErrTrustServerURLConflict`.
- Put quotes around keys, pins and times. Without them, YAML can read a value
  that has only digits as a number, and a number is not converted to a text.
- A value of the wrong type is refused with `ErrTrustInvalidBootstrapSettings`.
  It stops only `trust bootstrap`; other commands still run.

The certificates go to the local trust store. That is the directory in
`trust.store_path`, or `trust` in the data directory when the key is not set.
A relative `trust.store_path` in the configuration file starts at the directory
of that file. In the environment (`XKEY_TRUST_STORE_PATH`) the path must be
absolute; a relative one is refused with `ErrTrustStorePathRelative`.
Every `trust` command, `xkey backup` and `xkey device sync` use the same store.

The methods are the same set as everywhere else in the stack, deliberately —
see [`go-xkms/docs/trust-bootstrap/cli.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/cli.md)
for what each one anchors on. `direct` trusts the public web PKI and verifies
nothing else.

Every fetched certificate is filed under `bootstrap-ca` with source
`platform:<host>`, the server of the method that succeeded (the Noise address
for `noise`, the host of `trust.bootstrap.server_url` for the others), exactly as `trust fetch` and the GUI's
trust-strap import file it. It is never auto-classified.

**Against a server.** With an xkmsd endpoint configured, the bundle is fetched
the same way and then imported into the server's trust-root store through
`TrustRootImport`, with the same `bootstrap-ca` purpose and `platform:<host>`
source; the local store is never written. The output is the same
`Certificates imported: N` line, plus
`Certificates skipped (already present): N` when the server already held some.

## `xkey trust fetch <url>` (SPKI-pinned direct fetch)

`xkey trust fetch` and `xkey trust import-platform` (below) go through a
**different, lower-level path than `trust bootstrap`**: `go-xkms/pkg/trust/fetcher`
(re-exported as `xkms.TrustFetcherFetch` in `go-xkms/sdk/go/trust.go`), a single-method
HTTPS client that only ever verifies by SPKI pin — it does not run the
DANE/Noise/SPKI/Direct dispatch chain `trust bootstrap` does
(`cmd/xkey/cmd/trust_fetch.go:159`, `executeTrustFetch`).

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--spki-pin` | string | — | **Required.** 64-char hex SHA-256 of the server's leaf certificate SPKI. Obtain out-of-band. |
| `--purpose` | string | `bootstrap-ca` | Certificate purpose recorded for every certificate added (`truststore.PurposeBootstrapCA`, `go-xkms/pkg/attestation/truststore/types.go`) |
| `--source` | string | `platform:<host:port>` of the URL | Recorded provenance string, overrides the default `platform:<host>` label |
| `--install-system` | bool | `false` | After adding to the xKey trust store, install any self-signed root certificates in the bundle to the OS trust store |
| `--timeout` | duration | `30s` (`xkms.TrustFetcherDefaultTimeout`) | HTTP transaction timeout |

(`cmd/xkey/cmd/trust_fetch.go:116`, `registerTrustFetchFlags` — both `fetch`
and `import-platform` share this exact flag set.)

```
xkey trust fetch https://kms.example.com:8443/v1/ca/bootstrap \
  --spki-pin 3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f \
  --install-system
```

Sample output:

```
Fetching CA bundle from https://kms.example.com:8443/v1/ca/bootstrap
Bundle fetched from https://kms.example.com:8443/v1/ca/bootstrap
  certificates: 2 (added: 2, skipped: 0)
  leaf SPKI:    3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f
  installed to OS trust store: xkey-9c41d7e2b05f3a68 (Platform Root CA)
```

`--spki-pin` is mandatory. Omitting it, or passing only whitespace, fails
before any network call:

```
$ xkey trust fetch https://kms.example.com:8443/v1/ca/bootstrap
Error: trust: invalid fetch arguments: --spki-pin is required (no trust-on-first-use path)
```

The URL's path is whatever the operator supplies — `fetch` does not assume
`/v1/ca/bootstrap`. That canonical bootstrap path is what `import-platform`
below builds for you.

**Against a server.** With an xkmsd endpoint configured, the bundle is still
fetched and pin-checked by xkey, then imported into the server's trust-root
store through `TrustRootImport` with the same purpose and source; the local
store is never opened. The output is the same `Bundle fetched from` block.
`--install-system` then installs each self-signed CA certificate in the bundle
the way `trust install` does against a server (below).

## `xkey trust import-platform <host:port>`

Fetches the platform's CA bundle over **SPKI-pinned TLS** and imports it. **No
trust on first use** — if the pin does not verify, nothing is stored.

The convenience wrapper: builds `https://<host:port>/v1/ca/bootstrap` (the
fetcher's `DefaultBundlePath`) and calls the exact same logic as `fetch`
(`cmd/xkey/cmd/trust_fetch.go:136`, `runTrustImportPlatform`). Same flags
as `fetch`, above — `--spki-pin` is required here too.

```
xkey trust import-platform kms.example.com:8443 \
  --spki-pin 3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f \
  --install-system
```

An `https://` or `http://` prefix and a trailing `/` on the argument are
stripped, so pasting the server's own URL works too:

```
xkey trust import-platform https://kms.example.com:8443/ --spki-pin 3a7b…
```

An empty argument fails before building a URL:

```
$ xkey trust import-platform "" --spki-pin 3a7b…
Error: trust: host:port argument is required
```

A downstream failure — bad pin, unreachable host, HTTP error — is wrapped a
second time under `trust: import-platform failed:`, so the full chain reads,
for example:

```
Error: trust: import-platform failed: trust: platform CA bundle fetch failed: Get "https://kms.example.com:8443/v1/ca/bootstrap": ...
```

## `xkey trust add` / `list` / `show` / `remove`

| Verb | Flags |
|---|---|
| `trust add <pem-file>` | `--purpose`, `--source` |
| `trust list` | — |
| `trust show <fingerprint>` | — |
| `trust remove <fingerprint>` | — |

```
xkey trust add platform-ca.pem --purpose bootstrap-ca --source file:platform-ca.pem
xkey trust list
xkey trust show 3fa1…
```

`add` reports both numbers -- `Certificates added: N` and, when the file held
certificates the store already had,
`Certificates skipped (already present): N`. A file holding no parseable
certificate is an error rather than a zero count, so "added: 0" always means
"already trusted" and never "nothing was read".

`--source` records where the certificate came from (`manual`, `url:…`,
`file:…`). It is the only provenance you will have later.

`trust add` reports both counts, so a zero is never ambiguous:

```
$ xkey trust add ca-chain.crt --purpose user-ca --source "file:ca-chain.crt"
Certificates added: 0
Certificates skipped (already present): 1
```

A file that yields no certificate at all — unparseable, empty, or holding only
non-certificate PEM blocks — is an error rather than a silent `added: 0`.

The store `trust add` writes is the same one `xkey auth` builds its TLS
configuration from, so adding a server's CA here is enough to let
`auth register` and `auth login` reach it. See
[`../headless-webauthn/cli.md`](../headless-webauthn/cli.md).

Everything after `add` is keyed by **fingerprint**, not by name.

**Against a server.** With an xkmsd endpoint configured, `add`, `list`, `show`
and `remove` work on the server's trust-root store (`TrustRootImport`,
`TrustRootList`, `TrustRootGet`, `TrustRootRemove`) instead of the local one,
with the same output.

## `xkey trust classify <fingerprint> --purpose <purpose>`

`--purpose` is **required**. The set:

| Purpose | Trusted for |
|---|---|
| `general` | ordinary TLS |
| `tpm-manufacturer` | anchoring TPM endorsement keys |
| `android-hardware` | anchoring Android hardware attestation |
| `user-ca` | user and client certificates |
| `bootstrap-ca` | the trust-bootstrap path |
| `idevid-issuer` | IDevID issuance |
| `image-signer` | anchoring the signer chains of platform images |
| `vm-vendor` | anchoring confidential-VM evidence (AMD SEV-SNP, Intel TDX) |
| `synced` | nothing — received from a paired device by sync, quarantined until reclassified |

```
xkey trust classify 3fa1… --purpose tpm-manufacturer
```

`general`, `user-ca`, and `bootstrap-ca` are the purposes that anchor a TLS
server chain, so `xkey auth register` and `xkey auth login` reach a server
issued by any of them with no pin and no `--tls-ca`. The attestation
purposes and `image-signer` are deliberately not TLS anchors, and `synced` anchors nothing:
promote a synced certificate with `classify` only once you have checked it
yourself.

**Purpose is enforcement.** A `general` certificate will not anchor a TPM
attestation. Reclassifying something broadly to make a verification pass removes
the guarantee that verification was providing — if an attestation is failing,
the question is whether the right anchor is present, not whether this one can be
made to count.

**Against a server.** With an xkmsd endpoint configured, `classify` changes
the server's trust-root store and never the local one. The server offers one
reclassification, quarantine: `--purpose synced` calls `TrustRootQuarantine`
and prints the purpose the server returns. Any other purpose is refused with
`trust: classify failed` before any call is made; to give a server root
another purpose, `xkey trust remove` it and `xkey trust add` it again with
`--purpose`. There is no fallback to the local store.

## `xkey trust install` / `uninstall <fingerprint>`

```
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust install 3fa1…
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust uninstall 3fa1…
```

Both need root (the command's own help says `sudo`). Both read the
local trust store, which xkey finds through its data directory; under `sudo`
that would be root's, so pass yours (`~/.xkey/data` unless `XKEY_HOME` or
`XKEY_DATA_DIR` is set). When your configuration sets `trust.store_path`, give
that file with `--config` instead, so that root reads the same store.

`install` writes into the **operating system trust store**. Every
application that uses that store trusts the certificate afterwards, not just
xkey. It does not write to the NSS database of a browser. `uninstall` reverses it, and removing xkey does not.

**Against a server.** With an xkmsd endpoint configured, `install` takes the
certificate from the server's trust-root store (`TrustRootGet`), checks that
its fingerprint is the one given, and installs it under the same
`xkey-<first 16 hex digits>` label. An unknown fingerprint fails with
`ErrTrustInstallFailed`, the error naming `TrustRootGet`. Only a root whose
purpose is `general`, `user-ca` or `bootstrap-ca` is installed; any other
purpose is refused with `ErrTrustInstallFailed`. No installed flag is recorded,
locally or on the server, and the local store is never opened. `uninstall`
removes the OS trust store entry under that label and reads neither store, so
it also cleans up a root the server no longer holds.

## A first-run sequence

Given a pin obtained out-of-band:

```
xkey trust import-platform kms.example.com:8443 --spki-pin <hex>
xkey trust list
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust install <fingerprint>
```

`import-platform` already files the bundle under `bootstrap-ca`; `trust classify` is only
needed to give a certificate a different purpose.

`import-platform --install-system` installs any self-signed root in the
bundle to the OS trust store as part of the fetch. It needs root too, and run
under `sudo` it stores the bundle in root's trust store, so the sequence above
fetches as you and installs by fingerprint.

## Exit codes

`0` on success. Non-zero for an SPKI mismatch, a DANE record that does not
validate, a Noise key mismatch, an unknown fingerprint, or a missing
`--purpose`. `fetch`/`import-platform` additionally exit non-zero for a
missing `--spki-pin`, an invalid `--purpose`, and (`import-platform` only) an
empty host:port argument.

`trust bootstrap` stops at a pin, DANE or Noise key mismatch and does not try
the next method. Do not retry with `--method direct`.

## `xkey ca`

`xkey ca` (`cmd/xkey/cmd/ca.go`) runs Certificate Authority operations on
the CA built into xkmsd. Every `xkey ca` verb is remote only: it has no
local backend, and with no server configured it fails with
`ErrXKMSdURLRequired`, wrapped in the verb's own error. The server is the first of
`--xkmsd-url`, `XKMSD_URL`, `XKEY_XKMSD_URL` and the `xkmsd.address` key
of the xkey config. The URL scheme picks the transport
(`unix://`, `http://`, `https://`, `grpc://`, `grpcs://`, `quic://`,
`mcp://`, `mcps://`), and `XKMSD_TOKEN` supplies a bearer token. Without it, the
`xkey auth login` stored for that server is used. A server
that cannot be reached fails the same way with `ErrXKMSdConnectFailed`.

Persistent flag on the whole group:

| Flag | Default | Meaning |
|---|---|---|
| `--tls-ca string` | empty (`XKMSD_TLS_CA`, then the `xkmsd.tls_ca_file` key) | TLS CA certificate file used to verify the xkmsd server on a TLS transport |

`issue`, `sign-csr`, `crl` and `bundle` write their PEM output to standard
output, or with `--output` to that file (mode `0600`, written atomically,
then `Written to <path>` on standard error). A file that cannot be written
fails with `ErrCAOutputWriteFailed`.

### `xkey ca info`

Prints the CA certificate's subject, issuer, serial number, validity
period and whether it is a CA. It takes no arguments or flags. A failure
is `ErrCAInfoFailed`.

```bash
xkey ca info
```

### `xkey ca issue`

Has the CA generate a key pair and issue a certificate for it. The output
is the certificate, then the chain, then the private key when the server
returns one, all PEM; the serial goes to standard error as
`Certificate issued: serial=<serial>`.

| Flag | Default | Meaning |
|---|---|---|
| `--profile string` | none (**required**) | Certificate profile: `server` (ServerAuth) or `client` (ClientAuth) |
| `--cn string` | none (**required**) | Common name of the subject |
| `--organization string` | empty | Organization of the subject |
| `--san string` | empty | Subject alternative names, comma-separated `TYPE:VALUE` pairs; `TYPE` is `DNS`, `IP` or `Email` (case-insensitive) |
| `--validity-days int` | `0` | Validity in days; `0` takes the CA's default |
| `--algorithm string` | empty: the CA's default | Key algorithm, passed to the server as given; the help names `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `rsa2048`, `rsa4096` and `ed25519` |
| `--output string` | standard output | Output file |

```bash
xkey ca issue --profile server --cn example.com \
  --san "DNS:*.example.com,IP:10.0.0.1" --validity-days 365 --output server.pem
```

Errors: no `--profile` is `ErrCAProfileRequired`, no `--cn` is
`ErrCACommonNameRequired`. A SAN entry without a `TYPE:` prefix, with an
empty value, with an unknown type or with an `IP:` value that is not an IP
address is `ErrCASANParseFailed`, inside `ErrCAIssueFailed`; so is a
refusal from the server.

### `xkey ca sign-csr`

Signs a PEM-encoded PKCS#10 CSR. The output is the certificate, then the
chain; the serial goes to standard error as `CSR signed: serial=<serial>`.

| Flag | Default | Meaning |
|---|---|---|
| `--csr string` | none (**required**) | PEM-encoded CSR file |
| `--profile string` | empty | Certificate profile (`server`, `client`) applied to the certificate |
| `--validity-days int` | `0` | Validity in days; `0` takes the CA's default |
| `--output string` | standard output | Output file |

```bash
xkey ca sign-csr --csr request.csr --profile server --output cert.pem
```

Errors: no `--csr` is `ErrCACSRRequired`; a CSR file that cannot be read
is `ErrCACSRReadFailed`; a refusal from the server is `ErrCASignCSRFailed`.

### `xkey ca revoke <serial>`

Revokes the certificate with that serial number. It takes exactly one
argument. On success it prints `Certificate <serial> revoked successfully`;
when the server reports no success it prints the server's message instead.

| Flag | Default | Meaning |
|---|---|---|
| `--reason string` | `unspecified` | Revocation reason (case-insensitive): `unspecified` (0), `key-compromise` (1), `ca-compromise` (2), `affiliation-changed` (3), `superseded` (4), `cessation-of-operation` (5) |

```bash
xkey ca revoke ABC123 --reason key-compromise
```

Errors: any other reason is `ErrCAInvalidReasonCode`, inside
`ErrCARevokeFailed`, before the server is contacted; a refusal from the
server is `ErrCARevokeFailed`.

### `xkey ca crl` (alias `gen-crl`)

Writes the CA's PEM-encoded Certificate Revocation List.

| Flag | Default | Meaning |
|---|---|---|
| `--output string` | standard output | Output file |

```bash
xkey ca crl --output crl.pem
```

A failure is `ErrCACRLFailed`.

### `xkey ca check-revocation <serial>`

Asks the CA whether the certificate with that serial number is revoked. It
takes exactly one argument and no flags. It prints
`Certificate <serial>: REVOKED (reason: <name>, code: <n>)` or
`Certificate <serial>: VALID (not revoked)`; both exit `0`.

```bash
xkey ca check-revocation ABC123
```

A failure is `ErrCACheckRevocationFailed`.

### `xkey ca bundle`

Writes the CA's PEM-encoded certificate chain, the trust bundle for
clients of services whose certificates this CA issues.

| Flag | Default | Meaning |
|---|---|---|
| `--output string` | standard output | Output file |

```bash
xkey ca bundle --output bundle.pem
```

A failure is `ErrCABundleFailed`.

## Parity coverage

The `go-xkms` parity runner covers `xkmsctl`. Bootstrap itself is covered by
`go-xkms/pkg/trust/bootstrap/*_test.go` and
`go-xkms/test/integration/bootstrap`; `fetch`/`import-platform` are covered by
`go-xkms/pkg/trust/fetcher/*_test.go` (the HTTP/TLS/pin layer) and
`cmd/xkey/cmd/trust_fetch_test.go` (the CLI flag and dispatch layer, over
an `httptest.Server`); the other `trust` verbs are covered by
`cmd/xkey/cmd/trust_test.go` and `cmd/xkey/cmd/trust_xkmsd_test.go`.
