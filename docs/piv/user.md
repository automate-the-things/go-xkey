# PIV Certificate Management — User Guide

> **Status: NORMATIVE** · Feature: `piv` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`xkey piv` stores and manages X.509 certificates in NIST SP 800-73-4 PIV
slots, across a software file store, TPM2 NV storage, or a PKCS#11 hardware
token — pick the backend with `--backend`, independently of where
certificates are stored with `--piv-storage`.

## Standard slots

| Slot | Purpose |
|---|---|
| `9a` | PIV Authentication |
| `9c` | Digital Signature |
| `9d` | Key Management |
| `9e` | Card Authentication |
| `82`–`95` | Retired key-management slots (historical decryption keys) |
| `f9` | Attestation (YubiKey-compatible attestation certificate) |

## Generate a new key and certificate

The simplest path — a self-signed certificate you can start using
immediately. The default software backend keeps its keys in the barrier,
so initialize the barrier first, once. `xkey barrier init --strategy
software` asks for the password twice in the terminal, so run it on its own:

```
xkey barrier init --strategy software
```

Then generate the key:

```
xkey piv generate 9a       # asks for the barrier password
```

In scripts, use `--barrier-password-file`, `--barrier-password-stdin` or
`XKEY_BARRIER_PASSWORD`. `generate` replaces any key already in the slot.

`ca-signed` is not available from the CLI. To get a CA-signed certificate,
create a CSR, have your CA sign it, then import the certificate:

```
xkey piv generate 9a                              # key + self-signed certificate
xkey piv csr 9a --cn alice@example.com -o alice.csr
# have your CA sign alice.csr as alice.pem
xkey piv import 9a alice.pem
```

`import` checks that the new certificate is for the key in the slot, so a
certificate issued from the slot's own CSR imports as it is, also when the
slot has no certificate yet. Only when xKey can reach no key in the slot does
it compare with the certificate already there. If the key cannot be looked up
or read, `import` refuses the certificate and says why.

## Store a certificate you already have

```
xkey piv store 9a auth.pem
xkey piv show 9a
```

## Everyday operations

```
xkey piv list
xkey piv status
xkey piv export 9a --format pem --output /backup/9a.pem
xkey piv delete 9c
```

## Copy a certificate to another store

The certificate is copied; the private key stays in the original backend.

```
xkey piv export 9a --format pem --output /tmp/9a.pem
xkey piv --backend tpm2 store 9a /tmp/9a.pem
xkey piv --backend tpm2 status
```

TPM2 certificate storage, which `xkey piv --backend tpm2` selects unless
`--piv-storage` says otherwise (or `--piv-storage tpm2` on any backend), needs
a binary built with `-tags tpm2`; PKCS#11 storage (`--piv-storage pkcs11`, the
default for `--backend pkcs11`) needs `-tags pkcs11`. The release binaries
carry both; `make build` and `make build-cli` add `pkcs11` (unless
`WITH_PKCS11=0`) but not `tpm2`, so a source build for TPM2 needs the tag
added. Without the matching
tag the command fails immediately with a build-tag error (`piv: TPM2 support
requires the tpm2 build tag`) rather than a confusing runtime failure.
`xkey piv status` prints that error as its `Storage Status` line and exits 0.

PKCS#11 storage also needs the token's label, or every command that opens
the store fails with `ErrPIVPKCS11TokenRequired`. `xkey piv status` is the
exception: it prints the error as its `Storage Status` line and exits 0.

```
xkey piv --backend pkcs11 --pkcs11-token <label> list
```

In the desktop app, the PIV view works with the token you chose there. If
another token is connected, the app refuses the operation and names both
tokens. Connect the chosen token, or choose the connected one.

## Log in with a PIV certificate instead of WebAuthn

```
xkey auth login --server https://kms.example.com --piv --slot 9a --backend software
```

`--email` is not needed with `--piv`, and the server need not be
registered. `--backend` (`software` or `pkcs11`, default `software`) on
`auth login` always decides; `XKEY_PIV_BACKEND` has no effect there. The
software backend reads the barrier password from `--barrier-password-stdin`,
`--barrier-password-file` or `XKEY_BARRIER_PASSWORD`. The pkcs11 backend
needs the token label, which `auth login` has no flag for: set
`XKEY_PIV_PKCS11_TOKEN` or `piv.pkcs11_token` in the config file. Its PIN
comes only from `XKEY_PIV_PKCS11_PIN`.

## PIV on a paired phone

Certificates and keys can also live in a paired phone's hardware Keystore.
See [phone-hsm/user.md](../phone-hsm/user.md) and
[phone-hsm/cli.md](../phone-hsm/cli.md#piv-on-the-phone) for `piv
phone-list`, `piv phone-generate`, `piv phone-push-cert` and `piv
phone-pull-cert`.
