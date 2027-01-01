# PIV Certificate Management — CLI

> **Status: NORMATIVE** · Feature: `piv` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Parent command: `xkey piv` (`PIVCmd`, `cmd/xkey/cmd/piv.go:281`).

## Global (persistent) flags

Inherited by every `piv` subcommand (`list`, `show`, `store`, `delete`,
`export`, `status`, `import`, `generate`, `csr`).

| Flag | Default | Description |
|---|---|---|
| `--backend` | `software` | Key backend: `software`, `tpm2` (needs `-tags tpm2`), or `pkcs11` (needs `-tags pkcs11`) |
| `--piv-storage` | (matches backend) | Certificate storage override: `file`, `tpm2`, or `pkcs11` |
| `--storage-path` | `<xkey-home>/data/piv` (resolved through `featureDataDir`; see `resolvePIVStoragePath`) | Path for file storage |
| `--tpm-device` | `/dev/tpmrm0` | TPM device path |
| `--pkcs11-library` | `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library path |
| `--pkcs11-token` | | PKCS#11 token label |
| `--pkcs11-pin-stdin` | `false` | Read the PKCS#11 user PIN from standard input |
| `--pkcs11-so-pin-stdin` | `false` | Read the PKCS#11 Security Officer PIN from standard input |
| `--barrier-password-stdin`, `--barrier-password-file` | | The barrier password that opens the software backend's key store (or `XKEY_BARRIER_PASSWORD`) |

The `software` backend keeps its keys in xKey's key store, the barrier's
`keys/` namespace, encrypted at rest. This is the same store the GUI and the
password vault's key factors use. A key one `xkey piv generate` makes is
therefore the key a later `xkey piv csr`, `xkey cert request` or `xkey auth
login --piv` signs with. Run `xkey barrier init --strategy software` first:
without a barrier
there is no encrypted store, and the software backend refuses
(`ErrPIVSoftwareKeyStoreRequiresBarrier`) rather than make a key the next
command could not find. Generating into a slot replaces the slot's previous
key.

Storage defaults to match the key backend (software→file, tpm2→tpm2,
pkcs11→pkcs11); override with `--piv-storage`, e.g. TPM2 keys with
file-based certificate storage:

```
xkey piv --backend tpm2 --piv-storage file list
```

## Configuration sources

`--backend`, `--piv-storage`, `--storage-path`, `--tpm-device`,
`--pkcs11-library` and `--pkcs11-token` can also be set via the xkey config
file's `piv:` section or the matching `XKEY_PIV_*` environment variable
(`XKEY_PIV_BACKEND`, `XKEY_PIV_STORAGE`, `XKEY_PIV_STORAGE_PATH`,
`XKEY_PIV_TPM_DEVICE`, `XKEY_PIV_PKCS11_LIBRARY`, `XKEY_PIV_PKCS11_TOKEN`) —
`xkeyconfig.PIVConfig`, `pkg/config/config.go:99-113`. A flag wins over the
config/environment source, which wins over the backend-matched default;
`buildPIVConfig`, `cmd/xkey/cmd/piv.go:596-631`, resolves all six the same
way `resolveXKMSdURL` resolves the xkmsd endpoint
(`cmd/xkey/cmd/xkmsd_client.go:325-336`).

The PKCS#11 PIN and Security Officer PIN are **not** part of that config
section and have no generic environment binding: there is no `--pkcs11-pin`
value flag (a value on the command line is visible to every other process on
the host via `ps`, as for every other PIN in this CLI). They resolve only from
`--pkcs11-pin-stdin`/`XKEY_PIV_PKCS11_PIN` and
`--pkcs11-so-pin-stdin`/`XKEY_PIV_PKCS11_SO_PIN`, in that precedence order —
the same stdin-then-dedicated-env-var convention `pin_input.go` established
for the host PIN service's own PIN (`piv.go:58-71`). Commands outside the
`piv` command tree that also build PIV storage (`cert request`/`show`/
`export`, `device listen`, `provision`, `auth login --piv`) do not inherit
`piv`'s persistent flags, so `--piv-storage`, `--storage-path`,
`--pkcs11-*` and the rest reach them only through the config file or
environment. Two flags of the same name still reach their PIV settings,
because the lookup reads any changed flag of that name on the command
(`commandFlagChanged`, `xkmsd_client.go`): the root's persistent `--backend`
(`root.go`) sets the PIV backend on the `cert` verbs, `device listen` and
`provision`, and `device listen`'s own `--tpm-device` sets the PIV TPM
device. `auth login --piv` has its own `--backend` flag (default
`software`) that always decides; `XKEY_PIV_BACKEND` has no effect there.
The PKCS#11 PIN reaches all of them only through its environment variable,
never `--pkcs11-pin-stdin`, which they do not declare.

PKCS#11 storage requires a token label (`--pkcs11-token`); without one
every command that opens the store fails with `ErrPIVPKCS11TokenRequired`,
except `piv status`, which prints the error as its `Storage Status` line
and exits 0.

```bash
export XKEY_PIV_BACKEND=pkcs11
export XKEY_PIV_PKCS11_PIN=1234
xkey piv --pkcs11-token <label> list   # env-sourced backend and PIN
printf '1234' | xkey piv --backend pkcs11 --pkcs11-token <label> --pkcs11-pin-stdin list   # stdin PIN
```

## `xkey piv store <slot> <cert-file>`

Stores a certificate (PEM or DER, auto-detected) in a slot.

```
xkey piv store 9a /path/to/cert.pem
xkey piv store 9c /path/to/cert.der
xkey piv store 82 /path/to/old-cert.pem   # a retired key-management slot
```

## `xkey piv show <slot>`

```
xkey piv show 9a
```

## `xkey piv list` (alias `ls`)

```
xkey piv list
xkey piv --backend tpm2 list
```

## `xkey piv export <slot>`

| Flag | Default | Description |
|---|---|---|
| `--format` | `pem` | `pem` or `der` |
| `--output` | (stdout) | Output file path |

```
xkey piv export 9a --format pem --output /tmp/cert.pem
xkey piv export 9a --format der --output /tmp/cert.der
```

## `xkey piv delete <slot>` (aliases `rm`, `remove`)

| Flag | Default | Description |
|---|---|---|
| `--force` | `false` | Skip the confirmation prompt |

```
xkey piv delete 9a
xkey piv delete --force 9c
```

## `xkey piv status`

Shows the four primary slots (`9a`, `9c`, `9d`, `9e`) only; use `list` for
every occupied slot.

```
xkey piv status
xkey piv --backend tpm2 status
```

## `xkey piv csr <slot>`

Generates a CSR for a slot's existing key.

| Flag | Description |
|---|---|
| `--cn` | Common Name (required) |
| `--organization`, `--organizational-unit`, `--country`, `--province`, `--locality` | Subject fields |
| `--san`, `--san-dns`, `--san-ip`, `--san-uri` | Email, DNS, IP and URI Subject Alternative Names to put in the CSR; each can be repeated |
| `--output`/`-o` | Output file (default: stdout) |

```
xkey piv csr 9a --cn "alice@example.com" -o auth.csr
xkey piv csr 9a --cn "alice@example.com" --san alice@example.com --san-dns "*.example.com"
```

A value that does not fit its flag is refused before a key store is opened.
`--san-dns` takes DNS names only: labels of 1 to 63 letters, digits and
hyphens that neither start nor end with a hyphen, at most 253 characters in
total, with at most one leading `*.`. An IP address goes in `--san-ip`.

`csr` and `import` find the key of a slot in the same way. On a PKCS#11 token
the key the token has in the slot comes first; a key that is only named
`piv-<slot>` is used when the token finds none there. When two keys have the
same label, or two state the same slot, the command refuses instead of
choosing one.

## `xkey piv generate <slot>`

Generates a new key pair in a slot.

| Flag | Default | Description |
|---|---|---|
| `--algorithm`/`-a` | `ECCP256` | `ECCP256`, `ECCP384`, `Ed25519`, `RSA2048`, `RSA4096` |
| `--pin-policy` | `once` | `never`, `once`, `always` |
| `--touch-policy` | `never` | `never`, `cached`, `always` |
| `--force`/`-f` | `false` | Overwrite an existing key without confirmation |
| `--output-format` | `self-signed` | `self-signed`, `public-key`, `csr`, `ca-signed` |
| `--subject` | (slot name) | Certificate subject CN |
| `--organization`, `--country` | | Certificate subject fields |
| `--validity-days` | 0 (backend default) | Certificate validity |
| `--output`/`-o` | (stdout) | Output file for CSR or public key |

```
xkey piv generate 9a -a ECCP256 --output-format self-signed
xkey piv generate 9c --pin-policy always --touch-policy cached --output-format csr -o 9c.csr
```

`--output-format ca-signed` is not available from the CLI: nothing in xkey
sets the CA signing function, so it fails with `ErrPIVCASignFuncNotSet`
after the slot's key has already been replaced. Create a CSR with `xkey
piv csr`, have your CA sign it, then load the certificate with `xkey piv
import`. `--output-format public-key` also generates a new key in the
slot; it does not export the existing one.

## `xkey piv import <slot> <cert-file>`

| Flag | Default | Description |
|---|---|---|
| `--verify` | `true` | Compare the certificate's public key with that of the slot's key |
| `--force`/`-f` | `false` | Import even if verification fails |

The check compares against the slot's key, so a certificate issued from the
slot's own CSR imports without `--force`, also into a slot that has a key and
no certificate yet. A certificate for another key fails with
`ErrPIVCertKeyMismatch`.

Only when xKey can reach no key in the slot (none was generated, there is no
key store, or the backend is `tpm2`) does it compare against the certificate
already there; a slot with neither fails with `ErrPIVSlotKeyNotFound`. When
the key cannot be looked up or read, the import fails with
`ErrPIVVerificationFailed` and the cause. That includes a key store that holds
keys but has lost its barrier root key, and a PKCS#11 token that finds no key
in the slot: its answer can also stand for another failure.

The key store is the one under the data directory, which `XKEY_DATA_DIR`
moves. The check of a software key opens no TPM backend and no token.

```
xkey piv import 9a new-cert.pem
```

## `xkey cert show`

Prints the client certificate stored in a PIV slot: a
`Client Certificate - Slot <slot> (<name>)` header, then Subject, Issuer,
Serial Number, Not Before and Not After (RFC 3339), Key Algorithm and
Signature; DNS Names, Email, Key Usage and Ext Key Usage when present;
Is CA; and a Status line, `VALID (<n> days remaining)` or
`EXPIRED (expired <duration> ago)`. Like the other `cert` verbs it takes
its PIV settings from the config file or `XKEY_PIV_*`, plus the root's
`--backend`.

| Flag | Default | Meaning |
|---|---|---|
| `--slot string` | `9a` | PIV slot to read the certificate from: `9a`, `9c`, `9d`, `9e`, `f9` or a retired slot `82`–`95` (case-insensitive) |

```bash
xkey cert show --slot 9c
```

Errors: `ErrPIVInvalidSlot` for any other value; `ErrPIVStorageCreationFailed`
(`piv: storage creation failed`); `ErrCertNotFound`
(`cert: no certificate found in slot`).

## Phone-held PIV slots

`piv phone-list`, `piv phone-generate <slot>`, `piv phone-push-cert <slot>
<cert-file>`, `piv phone-pull-cert <slot>` operate on a paired phone's PIV
material, not this device's local storage. Each takes `--device` (paired
device name) and `--timeout` (default `1m0s`); `phone-generate` also takes
`--algorithm`/`-a` (default `ECDSA-P256`) and `phone-pull-cert` also takes
`--output` (default stdout). Documented in full in
[phone-hsm/cli.md](../phone-hsm/cli.md#piv-on-the-phone).

## mTLS login with a PIV certificate

`xkey auth login --server <url> --piv --slot <slot> --backend software|pkcs11`
authenticates over mTLS using a slot's certificate instead of WebAuthn; the
server need not be registered. The server is verified before the certificate
is used. The pkcs11 backend also needs the token
label from `XKEY_PIV_PKCS11_TOKEN` or `piv.pkcs11_token` in the config
file (`auth login` has no `--pkcs11-token`), and its PIN comes only from
`XKEY_PIV_PKCS11_PIN`; the software backend takes
`--barrier-password-stdin`, `--barrier-password-file` or
`XKEY_BARRIER_PASSWORD`. See `cmd/xkey/cmd/auth.go` and `auth_piv.go`; this is a
sibling command tree to `piv` and does not share its persistent flags — set
`--backend`/`--slot` again on `auth login` itself.

## Example workflows

```bash
# Set up PIV authentication (external CSR/signing tools)
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout auth.key -out auth.csr -subj "/CN=Alice"
openssl x509 -req -in auth.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -out auth.pem -days 730
xkey piv store 9a auth.pem
xkey piv show 9a

# Rotate a certificate
xkey piv export 9a --format pem --output /backup/9a.pem
xkey piv store 9a new-cert.pem

# Copy a certificate to another store (the private key stays in the original backend)
xkey piv export 9a --format pem --output /tmp/9a.pem
xkey piv --backend tpm2 store 9a /tmp/9a.pem
xkey piv --backend tpm2 status
```
