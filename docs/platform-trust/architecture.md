# Platform Trust — Architecture

> **Status: NORMATIVE** · Feature: `platform-trust` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem

A desktop that has never spoken to the platform needs its CA bundle before it
can verify anything — and it needs to know *which* certificates it is trusting
and *for what*. A flat "trusted roots" pile answers the first question and not
the second: a TPM manufacturer root and a user CA are both "trusted", and
treating them interchangeably is how a device attestation gets accepted from
something that only proves it is a person.

## Shape chosen: bootstrap dispatch, then a classified local truststore

Two halves.

**Bootstrap** — `xkey trust bootstrap` runs the same dispatch library the rest
of the stack uses, `go-xkms/pkg/trust/bootstrap`
([`go-xkms/docs/trust-bootstrap/architecture.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/architecture.md)),
with `--method dane,noise,spki,direct`. Nothing is reimplemented here; xkey is a
client of that library, which is the architecture rule between the modules.

**A classified truststore** — every certificate xkey holds carries a **purpose**:

| Purpose | What it is trusted for |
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

`xkey trust classify <fingerprint> --purpose <purpose>` sets it, and
`--purpose` is a **required** flag on that verb. A certificate without a purpose
is not a universal trust anchor; it is an unclassified one.

**Local, or the server's.** The CLI keeps this store locally by default. With
an xkmsd endpoint configured, every `trust` verb that reads or writes it acts
on the server's trust-root store through xkmsd's `TrustRoot*` RPCs instead
(`openTrustRoots`, `cmd/xkey/cmd/trust.go`), with the same purposes, and never
falls back to the local store. On that path `classify` can only quarantine
(`--purpose synced`), and `install` accepts only a TLS-anchor purpose.

**Sync never chooses a purpose.** Certificates a paired device sends through
`remote.syncTrustStore`, `xkey device sync`, or CA sync are stored as `synced`
(`pkg/sync/service.go`, `QuarantineImportOptions`), never auto-classified: a
phone is a peer, not an authority over this host's roots. `synced` is absent
from the TLS anchor set (`tlsAnchorPurposes`, `go-xkms/pkg/attestation/truststore/import.go`)
and refused by the attestation verifier's pool builder
(`truststore.IsAnchorPurpose`), so it anchors nothing until the operator
reclassifies it.

**A fetched bundle never chooses a purpose either.** Every network bootstrap
path — `xkey trust bootstrap`, `xkey trust fetch`/`import-platform`, and the
GUI's trust-strap import (`TrustService.ImportFromTrustStrap`) — files what it
fetched under `bootstrap-ca`, sourced `platform:<host>`, through the one helper
`truststore.BootstrapImportOptions` (`go-xkms/pkg/attestation/truststore/import.go`). The
server chose the bundle; auto-classifying it would let the server choose an
attestation purpose too. Only `fetch`/`import-platform` take `--purpose`/
`--source` overrides.

**Restore puts back what was backed up.** `xkey backup restore` files each
certificate under the purpose, source and tags its archive recorded
(`recordedImportOptions`, `pkg/backup/service.go`), never
auto-classified — re-classifying would promote a `synced` certificate out of
quarantine. An archive entry with no recorded purpose, or one that is not a
trust-store purpose, refuses the whole trust-store restore before anything is
written (`backup.RecordedPurposeError`). `xkey backup create` fails rather than
write an entry whose metadata it cannot read.

**Auto-classification never trusts what a certificate's minter controls.** A
certificate added without `--purpose` (`xkey trust add`, the GUI's paste and
file import) is classified by `truststore.ClassifyCertificate`. It files a
certificate as `android-hardware` only when it is byte-identical to an
embedded Google Hardware Attestation Root — never because its issuer DN says
"Google" and "Attestation", and never because it carries the Android key
attestation extension (1.3.6.1.4.1.11129.2.1.17). A genuine attestation
extension sits on a device leaf, never on a root, and anyone can put that OID
on a certificate they mint. Another attestation root is filed explicitly:
`xkey trust classify <fingerprint> --purpose android-hardware`.

`xkey trust import-platform <host:port>` and `xkey trust fetch <url>` are the
shorthand for the whole flow against a platform instance: fetch the bundle
over SPKI-pinned TLS and (optionally) install it, with **no TOFU**. They do
**not** go through the bootstrap dispatch library above — they call a
separate, lower-level go-xkms package, `go-xkms/pkg/trust/fetcher`
(re-exported as `xkms.TrustFetcher*`), a single-method HTTPS client that only
ever verifies by SPKI pin. `go-xkms/pkg/trust/bootstrap` and `go-xkms/pkg/trust/fetcher` are
two independent packages: the former dispatches across DANE/Noise/SPKI/Direct
looking for the first method that verifies; the latter has exactly one
verification method and no fallback.

Rejected alternatives:

- **A flat trust store.** Rejected — see the problem statement. Purpose is what
  keeps an attestation anchor from being a login anchor.
- **Reimplementing bootstrap in xkey.** Rejected by the module rule: reusable
  logic lives in `go-xkms/pkg/*` and xkey consumes it through
  `go-xkms/sdk/go`.
- **Trust on first use.** Rejected for the platform import path specifically;
  the whole point of the pinned fetch is that nothing is trusted because it
  answered first.

## Component boundaries

| Piece | Where |
|---|---|
| Bootstrap dispatch | `go-xkms/pkg/trust/bootstrap` |
| SPKI-pinned direct fetch | `go-xkms/pkg/trust/fetcher` |
| Local truststore | `go-xkms/pkg/attestation/truststore` |
| OS trust store integration | `go-xkms/pkg/attestation/truststore` (`NewOSCertStore`) |
| CLI | `cmd/xkey/cmd/trust.go`, `cmd/xkey/cmd/trust_fetch.go` |
| Platform CA import | `xkey trust fetch`/`import-platform`, over SPKI-pinned TLS |
| Attestation anchors | `go-xkms/pkg/attestation/truststore` |

Capability row: **"Trust bootstrap + platform CA import (SPKI-pinned, no TOFU)"**
— `xkey trust bootstrap|fetch|import-platform`.

The platform relationship is **wire-only**: `xkey trust fetch`/
`import-platform` fetch `GET /v1/ca/bootstrap` (the fetcher's
`DefaultBundlePath` — go-xkms's own *unauthenticated* first-contact route,
served by whichever go-xkms-based server the operator points at, not
specifically go-trusted-platform) over SPKI-pinned TLS. There is no Go import
between xkey and any server it bootstraps trust from, in either direction.

## Data flow

```
xkey trust bootstrap --method dane,noise,spki --timeout 60s
   → settings from trust.bootstrap in the configuration file; server URLs must be https with a host name
   → go-xkms/pkg/trust/bootstrap.Fetch, once for each method  (first configured method that verifies; stops at an identity mismatch)
   ← CA bundle
   → go-xkms/pkg/attestation/truststore (or xkmsd's TrustRootImport): stored under bootstrap-ca, source platform:<host>

xkey trust classify <fingerprint> --purpose tpm-manufacturer
   → the certificate becomes an anchor for that purpose only

xkey trust install <fingerprint>
   → OS trust store: applications that use it now trust the certificate

xkey trust fetch https://kms.example.com:8443/v1/ca/bootstrap --spki-pin <hex>
xkey trust import-platform kms.example.com:8443 --spki-pin <hex>
   → go-xkms/pkg/trust/fetcher.Fetch (SPKI pin only, no dispatch, no fallback)
   → SPKI-pinned TLS → GET /v1/ca/bootstrap → store under bootstrap-ca (+ optional OS install with --install-system)
```

`import-platform` builds the URL from `<host:port>`; `fetch` takes any URL, so
it also reaches a non-canonical bundle endpoint an operator has configured.

## Trust boundaries

- **The anchor is out of band.** DANE needs a validating resolver; `spki` and
  `noise` need a value handed to you through a channel you already trust;
  `direct` trusts the public web PKI and nothing more. For that reason every
  server URL of `trust bootstrap` must be `https`; any other scheme is refused
  before a connection is made, and a redirect to `http` ends the command.
- **A mismatch is final.** A server that contradicts the pin, the TLSA record or
  the Noise key ends `trust bootstrap`. A weaker method must not vouch for it.
- **Purpose is enforcement, not a label.** A `general` certificate is not an
  attestation anchor. Classifying broadly to make something work is how
  attestation stops meaning anything.
- **`trust install` reaches outside xkey.** It writes into the OS trust
  store, so it affects every application that uses that store, not just xkey.
  `uninstall` is the reverse.
- **`import-platform` does not TOFU.** It verifies by pin before storing.
- **Fingerprints are the identity.** `remove`, `show`, `classify`, `install` and
  `uninstall` all take a fingerprint, not a name — names are attacker-chosen.

## What this feature deliberately does not do

- **It does not implement DANE, Noise or SPKI pinning** — go-truststrap does,
  through go-xkms's dispatch library.
- **It does not trust on first use** on the platform import path.
- **It does not decide purposes for you.** `classify --purpose` is required
  precisely so the choice is made.
- **It does not manage the platform's CA** — it consumes the bundle.
