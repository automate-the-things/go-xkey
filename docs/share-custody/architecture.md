# Share Custody — Architecture

> **Status: NORMATIVE** · Feature: `share-custody` · Module: `go-xkey` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.

## Scope

A server can split its unseal key or its recovery key into shares and give
each share to one person, the **holder**. xkey is the holder's device: it
makes the holder's keys and keeps the holder's share.

The ceremony belongs to go-qrdb: who is a holder, how the key is split, how a
share is given out and how a round counts the shares. It is normative in
[go-qrdb/docs/shamir-custody/](https://github.com/jeremyhahn/go-qrdb/tree/main/docs/shamir-custody/).
xkey keeps no state of a ceremony.

## What is built

| Part | State |
|---|---|
| Make the holder's keys and the registration files (`xkey share request`) | Built |
| List and delete what is kept (`xkey share list`, `xkey share delete`) | Built |
| Claim the share from the server (`claim`) | Planned |
| Hand the share in to a round (`submit`) | Planned |
| Move a share to another xkey (`export`, `import`) | Planned |
| A view in the window | Planned |

The store for shares exists, but no command puts a share into it until `claim`
is built. Until then `xkey share list` has nothing to show. The plan is
[plans/337.md](../plans/337.md).

## What a holder keeps

A **holding** is one share under a name that the user chooses. It has:

- the **sealed envelope**, as the server gave it out. go-qrdb seals the share
  to the holder's envelope key. An opened share is never stored, and bytes
  that are not a sealed envelope are refused with `ErrInvalidEnvelope`.
- what a list needs to name it: the server, the scope, the domain, the
  holder's user name, the index of the share, the suite of the envelope and
  the time it was stored.

The envelope is in no list, error or log.

## The two keys of a holder

`xkey share request` makes two keys for each name.

| Key | What it is for | Where the private key is |
|---|---|---|
| Certificate key (ECDSA P-256) | Signs the certificate request. The server's authority issues the holder's certificate for it | In the place that `--key-backend` names: the TPM, a PIV slot, a PKCS#11 token, or software under the barrier |
| Envelope key | The server seals the share to its public half | Under the barrier. On a machine with a working TPM, the TPM seals it first |

The certificate key is in the TPM by default, and in software only on a
machine that has no TPM. A named place that is not available is refused. xkey
never takes another place instead. A key in the TPM is kept in the TPM's key
store in the form that this TPM wrapped.

The suite of the envelope key is the hybrid `mlkem768-x25519` by default. Its
envelope stays closed unless ML-KEM-768 and X25519 are both broken. A FIPS
build offers the approved suites only. None of them is hybrid, so its default
is `dhkem-p256`.

The TPM binds the sealed envelope key to the name and the suite. Keys in the
TPM and the sealed envelope key are under the Platform SRK. The TPM refuses
them when the boot state is not the one that the Platform SRK was enrolled
with.

## Where the records are

All records are in the barrier of xkey's data directory
([seal/](../seal/)). An xkey without a barrier keeps none: each verb is refused
with `ErrShareBarrierRequired`.

| Prefix in the barrier | Record |
|---|---|
| `shares/` | The holdings |
| `share-keys/` | The keys of each name: where the certificate key is, both public keys, the private envelope key, and the private certificate key when it is a software key |

Each name has at most one holding and one pair of keys. A second one is
refused, and the first stays as it is.

`request` and `delete` each write an audit entry. The use of the certificate
key for the certificate request is recorded too.

## Transport surface

None. The three verbs work on this machine only and send nothing to a server.
The holder gives the two files of `xkey share request` to the administrator.

## Code

| Where | What |
|---|---|
| `pkg/sharecustody` | The holding, the store, the holder's keys, the TPM keys, the errors |
| `cmd/xkey/cmd/share.go` | `list` and `delete` |
| `cmd/xkey/cmd/share_request.go` | `request`, and the devices that hold certificate keys |

## See also

- [cli.md](cli.md) — the verbs, their flags and their refusals
- [seal/architecture.md](../seal/architecture.md) — the barrier
- [SPEC.md](../SPEC.md#features) — the requirements of the whole feature
