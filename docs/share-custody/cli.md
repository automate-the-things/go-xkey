# Share Custody — CLI

> **Status: NORMATIVE** · Feature: `share-custody` · Module: `go-xkey` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.

`xkey share` has three verbs: `request`, `list` and `delete`. The verbs that
claim a share, hand it in and move it to another xkey are planned and not
built. See [architecture.md](architecture.md) for what is kept and where.

## Common to every verb

Each verb opens the barrier of the data directory, which is `XKEY_DATA_DIR`,
else `data_dir` in the config file, else `data/` in the xKey home.

| Flag | Default | Meaning |
|---|---|---|
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input |
| `--barrier-password-file string` | none | Read the barrier password from the first line of this file |

Without a flag the password comes from `XKEY_BARRIER_PASSWORD`, else from a
prompt on a terminal. A `tpm2` barrier that the TPM opens by itself needs no
password ([seal/cli.md](../seal/cli.md)).

| Refusal | When |
|---|---|
| `ErrShareBarrierRequired` | The data directory has no barrier. Run `xkey barrier init` first |
| `ErrShareStoreOpen` | The barrier does not open, for example because the password is wrong |

## `xkey share request <name>`

Makes the two keys of a holder under `<name>`, and the two files that the
administrator of the server registers the holder with.

| Flag | Default | Meaning |
|---|---|---|
| `--csr-file string` | none (**required**) | File to write the certificate request to |
| `--encryption-key-file string` | none (**required**) | File to write the public envelope key to |
| `--key-backend string` | `tpm`, or `software` on a machine without a TPM | Where the certificate key is made: `tpm`, `piv`, `pkcs11` or `software` |
| `--piv-slot string` | `9a` | PIV slot for `--key-backend piv` |
| `--kem string` | `mlkem768-x25519`; `dhkem-p256` in a FIPS build | Suite of the envelope key: `dhkem-p256`, `dhkem-p384`, `dhkem-x25519` or `mlkem768-x25519`. A FIPS build takes `dhkem-p256` and `dhkem-p384` only |

```bash
xkey share request ops --csr-file ops.csr --encryption-key-file ops.pub
```

The command prints where each key is, the suite, and the flags for the
administrator.

### The two files

| File | What it is | Flag of `barrier officer register` |
|---|---|---|
| `--csr-file` | A PEM certificate request, signed by the certificate key, with `<name>` as its common name | `--csr-file` |
| `--encryption-key-file` | The raw public envelope key, in the encoding of its suite | `--encryption-key-file`, with the printed suite in `--encryption-kem` |

Neither file holds a private key. Both are created with mode `0600`. An
existing file is never replaced: the command fails and leaves it as it is.
When a step fails, the command removes the files and the keys that it made.

The administrator also names the holder. With `qrdb` the command is:

```bash
qrdb barrier officer register --username alice --csr-file ops.csr \
  --encryption-key-file ops.pub --encryption-kem mlkem768-x25519
```

Its other flags are in
[go-qrdb/docs/shamir-custody/cli.md](https://github.com/jeremyhahn/go-qrdb/blob/main/docs/shamir-custody/cli.md).

### Where the certificate key is made

| `--key-backend` | Place |
|---|---|
| `tpm` | The TPM of this machine: `TPM_DEVICE_PATH`, else `/dev/tpmrm0`. It needs the Platform SRK (`xkey tpm install`, then `xkey tpm srk enroll`) |
| `piv` | A free PIV slot of the backend that `piv.backend` names: `software` (the default), which keeps the key under the barrier, or `pkcs11`, which is a token with PIV slots |
| `pkcs11` | A PKCS#11 token without PIV slots |
| `software` | Under the barrier |

`software` is the default only on a machine without a TPM: `/dev/tpmrm0` does
not exist and `TPM_DEVICE_PATH` is not set.

A token is set with the `piv` settings, and `xkey share` has no flags for
them:

| Setting | Config key | Environment variable |
|---|---|---|
| PKCS#11 library | `piv.pkcs11_library` (default `/usr/lib/softhsm/libsofthsm2.so`) | `XKEY_PIV_PKCS11_LIBRARY` |
| Token label | `piv.pkcs11_token` | `XKEY_PIV_PKCS11_TOKEN` |
| User PIN | none | `XKEY_PIV_PKCS11_PIN` |

A token that keeps its keys in PIV slots needs `--key-backend piv`, with
`piv.backend` set to `pkcs11`. Type the PIN; the `read -rs` line waits for
typed input, so paste it on its own:

```bash
read -rs XKEY_PIV_PKCS11_PIN
```

```bash
export XKEY_PIV_PKCS11_PIN
export XKEY_PIV_BACKEND=pkcs11 XKEY_PIV_PKCS11_TOKEN=my-token
xkey share request ops --key-backend piv --piv-slot 9c \
  --csr-file ops.csr --encryption-key-file ops.pub
```

### Refusals

| Refusal | When |
|---|---|
| `ErrKeyBackendUnknown` | `--key-backend` has another value |
| `ErrShareTPMUnavailable` | The certificate key belongs in the TPM, and the TPM can make no key. The cause follows, for example `ErrTPMNoPlatformSRK`, or `ErrTPMBootStateChanged` when the firmware, the Secure Boot state or the kernel changed since the Platform SRK was enrolled |
| `ErrKeyBackendUnavailable` | The named place is not there. The cause follows: no library or token label is set, the token keeps its keys in PIV slots, `piv.backend` is `tpm2`, which holds no keys, or the binary was built without the `pkcs11` tag |
| `ErrPIVInvalidSlot` | `--piv-slot` is not a PIV slot |
| `ErrSharePIVSlotTaken` | The PIV slot holds a key. It is not replaced: name a free slot |
| `ErrKeysExist` | `<name>` has keys already. Use another name, or delete them with `xkey share delete` |
| `ErrInvalidHolding` | `<name>` is empty, is longer than 128 bytes, starts or ends with a space, or has an invisible character |
| `ErrShareRequestMake` | A file or a key could not be made. The cause follows: a file exists already, the suite is unknown, or a FIPS build refuses it. It also stands before `ErrSharePIVSlotTaken`, `ErrKeysExist` and `ErrInvalidHolding` |

## `xkey share list`

Alias: `ls`. Lists the shares by name, each with its server, scope, domain,
holder, index, suite and the time it was stored. The share and its envelope
are never shown. It has no flags of its own.

```bash
xkey share list
```

With no share it prints `No shares stored locally.` A name that has only the
keys of `xkey share request` is not in the list.

| Refusal | When |
|---|---|
| `ErrShareStoreList` | The store cannot be read, or a share in it cannot be read. The shares that can be read are printed, and the error names the others. `xkey share delete` removes a share that cannot be read |

## `xkey share delete <name>`

Alias: `rm`. Deletes the share and the keys that `xkey share request` made for
it. A name that has keys and no share yet can be deleted too. After that the
name can be used again.

| Flag | Default | Meaning |
|---|---|---|
| `--force`, `-f` | `false` | Delete without asking |

```bash
xkey share delete ops
```

The command names the server and the holder and asks first. Only `y` or `yes`
deletes. A server gives a share out once: the same share cannot be claimed
again, and without its keys no envelope that is sealed to them opens.

The share is deleted first, then the keys. The place that holds the
certificate key must be there: the TPM, or the token, which the `piv` settings
must name and which needs its PIN in `XKEY_PIV_PKCS11_PIN`. If the keys cannot
be removed, the command fails. Run it again when the place can be reached; it
then deletes the keys alone. A key in a PIV slot or on a token that was not
made for this name is never deleted.

| Refusal | When |
|---|---|
| `ErrShareStdinConflict` | `--barrier-password-stdin` without `--force`: the answer is read from standard input too |
| `ErrShareDeleteFailed` | There is no share and there are no keys of this name (`ErrHoldingNotFound`), no answer could be read, or the store failed |
| `ErrShareKeysRemain` | The keys could not be removed |

## See also

- [architecture.md](architecture.md) — what is kept, where, and what is planned
- [piv/cli.md](../piv/cli.md) — the `piv` settings
- [Generated command reference](../../skills/xkey-agent/reference/cli.md)
