# Platform Trust — User Guide

> **Status: NORMATIVE** · Feature: `platform-trust` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## What this is for

Getting the platform's CA bundle onto your machine, safely, and being explicit
about what each certificate is trusted *for*.

## Getting the bundle

With a SPKI pin for the platform instance — obtained out-of-band, never from
the connection you are about to make:

```
xkey trust import-platform kms.example.com:8443 \
  --spki-pin 3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f
```

`--spki-pin` is **required** — there is no shorter form that skips it. That
fetches the bundle over pinned TLS. **It does not trust on first use** — if
the pin does not verify, nothing is stored, and that is the feature working:

```
$ xkey trust import-platform kms.example.com:8443
Error: trust: import-platform failed: trust: invalid fetch arguments: --spki-pin is required (no trust-on-first-use path)
```

`import-platform` is a shorthand for `xkey trust fetch` against the canonical
`https://<host:port>/v1/ca/bootstrap` URL. Use `fetch` directly when the
bundle lives somewhere else:

```
xkey trust fetch https://kms.example.com:8443/v1/ca/bootstrap \
  --spki-pin 3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f
```

You can also keep the settings in the configuration file. Put this in
`~/.xkey/config.yaml` and run `xkey trust bootstrap`:

```yaml
trust:
  bootstrap:
    server_url: "https://kms.example.com:8443"
    method_order: [spki]
    spki:
      server_url: "https://kms.example.com:8443"
      pin_sha256: "3a7be5f1c0baf12c3d9e6a1b8f4c2d0e5a9b7c3f1e8d6a4b2c0f9e7d5c3b1a9f"
```

The server URL must start with `https://` and have a host name; any other URL is refused. `trust bootstrap` can
also use DANE, Noise or direct. [`cli.md`](cli.md) lists the keys of each method.

Where do you get the pin? See "Getting a SPKI pin", below — it is never a
value pasted from the page you are trying to verify.

## Getting a SPKI pin

The SPKI hash passed to `--spki-pin` MUST come from a channel that does not
depend on the very TLS connection it verifies. That rules out anything you
read from the site itself. Acceptable sources:

- A deployment manifest cryptographically bound to the node's identity at
  provisioning time (for example, HSM-attested).
- A signed deploy log written to persistent, authenticated storage.
- A value transcribed from the server's own console at first boot.
- A provisioning artifact an operator authored and delivered through a
  trusted secure-distribution channel.

A hash copied from an HTTP page, a chat message, or any other unauthenticated
source defeats the entire point of pinning — an attacker in front of you can
hand you *their* pin just as easily as the real one. If you cannot get the
hash this way, use `xkey trust add` (manual PEM import after a secure file
transfer) instead.

## Say what each certificate is for

```
xkey trust list
xkey trust classify <fingerprint> --purpose bootstrap-ca
```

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

A certificate a paired phone sent during sync shows up as `synced`. It is
stored so you can see it, not trusted: check it, then `xkey trust classify` it
if you want it to anchor anything.

`xkey trust add` without `--purpose` guesses, and the guess never makes a
certificate `android-hardware` unless it is one of the Google Hardware
Attestation Roots built into xkey. To trust another Android attestation root,
say so: `xkey trust classify <fingerprint> --purpose android-hardware`.

`xkey backup restore` puts every certificate back under the purpose it had
when it was backed up. A backup whose trust-store entry has no purpose, or one
this version does not know, is refused rather than guessed at — re-create it.

**This is enforcement, not filing.** A `general` certificate will not anchor a
TPM attestation. When an attestation fails, the fix is to add the right
manufacturer anchor — not to reclassify something you already have as
`tpm-manufacturer` so it passes. Doing that removes the exact guarantee
attestation was providing.

**Working against a server.** When xkey is pointed at an xkmsd endpoint, the
`trust` commands read and write the server's trust store, never your local
one. There, `classify` can only quarantine a certificate (`--purpose synced`);
to give a server certificate another purpose, `xkey trust remove` it and
`xkey trust add` it again with `--purpose`. `install` only accepts a
certificate classified `general`, `user-ca` or `bootstrap-ca`.

## Making the system trust it too

```
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust install <fingerprint>
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust uninstall <fingerprint>
```

Both need root. Under `sudo`, xkey would look for its trust store in root's
home, so both are given your data directory (`~/.xkey/data` unless you set
`XKEY_HOME` or `XKEY_DATA_DIR`). When your configuration sets `trust.store_path`,
give that file with `--config` instead. `install` writes into your **operating system trust store**.
After it, every application that uses that store trusts the certificate — not just
xkey. That is usually what you want, and it is worth knowing you did it:
removing xkey later does not undo it. `uninstall` does. `install` does not
write to the NSS database of a browser.

`xkey trust import-platform --install-system` runs the fetch and this install
step together, for any self-signed root certificate the bundle contains. It
also needs root, and under `sudo` the bundle is stored in root's trust store,
not yours: fetch as yourself, then install by fingerprint.

## Adding one by hand

```
xkey trust add platform-ca.pem --purpose bootstrap-ca --source file:platform-ca.pem
xkey trust show <fingerprint>
xkey trust remove <fingerprint>
```

`--source` records where it came from — `manual`, `url:…`, `file:…`. In six
months it is the only thing that will tell you why an anchor is there.

Everything after `add` uses the **fingerprint**, not a name. Names can be chosen
by whoever issued the certificate; fingerprints cannot.

## A first run

Given a pin obtained out-of-band:

```
xkey trust import-platform kms.example.com:8443 --spki-pin <hex>
xkey trust list
sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust install <fingerprint>
```

A fetched bundle — from `import-platform`, `fetch` or the GUI's trust-strap
import — is already filed as `bootstrap-ca`. Classify only to give it another purpose.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| SPKI pin mismatch | the server did not verify | **stop.** Confirm the pin out of band; do not switch to `--method direct` |
| `fetch`/`import-platform` refuses to run at all | `--spki-pin` was omitted or blank | pass it — there is no unpinned mode |
| `import-platform` error starts with `trust: import-platform failed:` | the underlying `fetch` failed | read past the prefix — the wrapped cause (bad pin, unreachable host, HTTP error) is the fix |
| `trust bootstrap` fails with `mode not configured` | none of the methods you asked for has settings in `trust.bootstrap` | add the settings, as in the example in "Getting the bundle", or use `import-platform` with a pin. A misspelt `--method` name is a different error (`trust: invalid bootstrap method`) |
| `trust bootstrap` fails with `trust: bootstrap server URL must start with https:// and a host name` | a server URL in `trust.bootstrap` is not `https`, or has no host name | use the full `https` URL of the server |
| `trust bootstrap` fails with `trust: bootstrap server did not prove the configured identity` | the pin, the TLSA record or the Noise key does not match the server, or the pin or key is malformed | **stop.** Confirm the value out of band; do not switch to `--method direct` |
| `trust bootstrap` fails with `trust: bootstrap server redirected to an unencrypted connection` | the server sends xkey to an `http` address | use the URL that serves the bundle over `https` |
| a command fails with `config: trust.store_path must be an absolute path` | `XKEY_TRUST_STORE_PATH` is a relative path | give the full path, or set `trust.store_path` in the configuration file |
| `trust bootstrap` fails with `trust: bootstrap method server URL differs from trust.bootstrap.server_url` | a method has another URL than the shared one | give both the same URL |
| `trust bootstrap` fails with `trust: invalid bootstrap settings` | a value in `trust.bootstrap` has the wrong type, for example a list or a number where a text belongs | correct the value the error names; put quotes around keys, pins and times |
| a TPM attestation is rejected | the manufacturer anchor is missing or misclassified | add the right anchor; do not reclassify an unrelated one |
| the browser still does not trust it | classified but not installed, or the browser does not use the operating system store | `sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust install <fingerprint>`; for the second case see [`../browser-trust-injection/user.md`](../browser-trust-injection/user.md) |
| a certificate is still trusted after removing xkey | `install` wrote to the system store | `sudo env XKEY_DATA_DIR="$HOME/.xkey/data" xkey trust uninstall <fingerprint>` before removing |
| `classify` refuses to run | `--purpose` is required | pass it deliberately |

## Where to go next

- What each bootstrap method anchors on: [`go-xkms/docs/trust-bootstrap/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/trust-bootstrap/user.md)
- The CA serving the bundle: [`go-xkms/docs/certificate-authority/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/user.md)
- What TPM anchors are used for: [`go-xkms/docs/tpm2/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm2/user.md)
- Launching a browser that already trusts what you just imported:
  [`../browser-trust-injection/user.md`](../browser-trust-injection/user.md)
- Logging in once the browser (or the CLI itself) trusts the server:
  [`../headless-webauthn/user.md`](../headless-webauthn/user.md)
