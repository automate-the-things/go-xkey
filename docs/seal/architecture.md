# Seal & Auto-Unseal — Architecture

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

Everything that keeps xKey's data at rest encrypted, and everything that
unlocks it again without (or with) a human. Two independent layers make up
"seal" in this codebase:

1. **The Barrier** (`go-xkms/sdk/go` `xkms.Barrier`, wrapped by
   `pkg/gui/services.BarrierService`) — AES-256-GCM transparent encryption
   that wraps the xKey data directory's storage backend. Every CLI command
   and the GUI that persists a secret (OATH credentials, FIDO2 keys, the
   OIDC token store, static passwords, PIV keys stored in software) writes
   through it once it is initialized. Sealed with one of seven strategies:
   TPM 2.0, PKCS#11, a software Argon2id-derived key, or one of four cloud
   KMS strategies (AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault).
2. **The sealed-blob store** (`pkg/gui/services.SealService`,
   `AutoUnsealService`) — a GUI-only, pre-barrier
   mechanism for sealing individual named secrets (a LUKS passphrase, the
   pre-barrier password master key, a user PIN) to a chosen backend, and
   for auto-unsealing a LUKS-encrypted volume at GUI startup. It predates
   the Barrier and is still wired into the first-run setup wizard
   ([setup-wizard/](../setup-wizard/)) for LUKS-storage installs; it is not the
   mechanism the CLI or headless daemons use.

This document also covers **barrier auto-unseal** — unsealing the Barrier itself without a password, driven by a
named TPM policy the TPM itself enforces, from both the GUI at startup and
every headless CLI command that needs the barrier unsealed. The named
policies themselves are the shared TPM policy service, normative in
[`go-xkms/docs/tpm-policies/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/tpm-policies/).

Out of scope: `xkey platform-store` (a *different* thing with a confusingly
similar name — a key-value secret store served by a remote **xkmsd**
server; see [docs/architecture/platform-store.md](../architecture/platform-store.md))
and LUKS2 container management itself ([luks/](../luks/)). The setup
wizard's own step ordering is normative in [setup-wizard/](../setup-wizard/);
this document does not repeat it.

## The Barrier

`xkms.Barrier` (`go-xkms/sdk/go`) implements `storage.Backend`: `Put`/`Get`/`Delete`
transparently encrypt/decrypt with a data encryption key (DEK) derived from
a root key. The root key is generated once (`xkey barrier init`), sealed
with the chosen strategy, and stored as the `barrier/root_key` entry of the
data directory's go-qrdb file engine. The entry is not a file below
`<data dir>`: the engine places each key under a hashed path and only claims
an empty directory (or one carrying its own format marker). Because of that,
`xkey barrier init` must run **before** any `xkey tpm` or `xkey pin` command
on a fresh data directory — those write TPM key-store state first and the
engine then refuses the non-empty directory. A data directory in any other format must be initialized again.
Unsealing (`xkey barrier unseal`, or a headless command's own unseal path)
loads that blob, unseals the root key via the recorded strategy, and derives
the DEK into memory; sealing (`xkey barrier seal`) zeroes the DEK. The
barrier always wraps *some* base backend — a plain filesystem directory, or
a LUKS-mounted one when LUKS storage is chosen — so "is the barrier
initialized" is the one question `barrier_store.go`'s
`resolveSecretStoreBackend`/`openBarrierBackend` ask on behalf of every
barrier-aware CLI command (`oath`, `backup`, `oath sync`, `fido2
--storage barrier`, `ssh`, the OIDC token store, AWS sessions, software PIV
keys and password vault key factors).

## Barrier Auto-Unseal: the decision order

Auto-unseal is an attribute of a **named TPM policy** (at most one per
scope). Enabling it (`xkey tpm policy auto-unseal <name>`, or the GUI) seals
the barrier's password in the TPM as the object `xkey-barrier-auto-unseal`,
in the system scope of xKey's TPM, bound to that policy and to nothing else.
At startup the TPM unseals it through a policy session — `PolicyAuthorizeNV`
over the policy's NV index, satisfied only by the PCR values the scope's
TPM-resident authority approved — so it is the TPM, not xKey, that checks
the platform state. Any barrier strategy that takes a password (`software`,
or `tpm2` with one) can auto-unseal this way.

Both the GUI (`pkg/gui/app.go`, at Wails startup) and every headless CLI
entry point (`xkey extension serve`, `xkey fido2` with `--storage barrier`,
`xkey oath`/`xkey backup`/`xkey oath sync` and the other barrier-aware
commands above, each against a tpm2-strategy barrier, and the explicit
`xkey barrier unseal --auto`) drive the same decision through `services.BarrierAutoUnsealService`:

| Step | Condition | Outcome |
|---|---|---|
| 1. Policy auto-unseal | A policy carries the auto-unseal mark and the TPM releases the password sealed under it | Barrier unseals with no password; logged as success |
| 2. Direct TPM unseal | A `tpm2` barrier created without a password | The TPM releases the root key on its own |
| 3. Password | Anything else | Password is required (flag, file, environment, or interactive prompt, depending on the command; in the GUI, the unseal dialog of the dashboard) |

Step 3 does not open a `tpm2` barrier in a headless command: only `xkey
barrier unseal` and the GUI accept the password for it. On a `software`
barrier only the GUI and `xkey barrier unseal --auto` try step 1; the other
commands go straight to the password.

Step 1 failing for any reason **other** than "no policy carries the mark"
is always a logged `Warn` naming the cause before falling through. The
important one is `services.ErrBarrierAutoUnsealRefused`: the TPM refused the
policy session because the PCRs no longer hold the approved values (the
platform's measured boot state changed) or the policy was revoked. An
intended change is approved before it happens, from a signed CoRIM on an
xkmsd with a reference signer: `xkey tpm policy update <name> --branch
<branch> --reference-values <file>`; no re-seal is needed. The local TPM has
no reference signer and refuses the update. Without an approved branch, the
operator unseals with the password, creates a new policy and enables
auto-unseal under it (see [cli.md](cli.md#examples)). `ErrBarrierAutoUnsealNotEnrolled` and
`ErrBarrierAutoUnsealPolicyMoved` report a mark with no password sealed
under it (the mark was set on the server API or moved); auto-unseal fails
closed until it is enabled again. See [engineering.md](engineering.md) for
the full error surface.

This auto-unseal is distinct from — and does not touch — the
`AutoUnsealService`'s LUKS-volume auto-unseal described below.

## Cloud KMS strategies: one composition path, two entry points

`xkmsd` (`go-xkms/pkg/embeddednode/node_seal_cloud.go`, for its node seal) and xkey
both build a cloud KMS
seal strategy (`aws_kms`/`gcp_kms`/`azure_kv`/`vault`) through the same
function, `go-xkms/pkg/seal.BuildCloudKMSStrategy` (re-exported as
`go-xkms/sdk/go.BuildCloudKMSStrategy`): given an already-constructed backend
(`AWSKMSBackend`, `GCPKMSBackend`, `AzureKVBackend`, or `VaultBackend`, all
implementing `types.KeyProvider`), it provisions the symmetric wrapping key
the barrier root key is sealed under — a fixed name (`go-xkms/sdk/go.SealKeyCN`),
created on first use and reused thereafter — and returns the matching
`CloudKMSStrategy`. Sharing this one function is what lets a barrier
initialized by `xkmsd` unseal under xkey and vice versa; xkmsd's node seal
calls it for the same four strategy IDs xkey does.

What differs between the two is how the backend itself gets built. xkmsd's
node seal builds it from `backends.<provider>` over its own key metadata
store; xkey builds it from its own barrier config:

- `cmd/xkey/cmd/barrier_cloudkms_<provider>.go` (one file per provider,
  gated by that provider's Go build tag — `awskms`, `gcpkms`, `azurekv`,
  `vault`, matching `go-xkms/pkg/backend/<provider>`'s own gating) constructs the
  backend from `pkg/config.BarrierCloudKMSConfig` (persisted by `xkey
  barrier init --strategy <id> --<provider>-...`, see cli.md) and registers
  itself into a small dispatch map (`cloudKMSStrategyBuilders`,
  `barrier_cloudkms.go`) keyed by `go-xkms/sdk/go.StrategyID`. A binary built
  without a provider's tag has no entry for that ID and reports a typed
  error naming the missing tag rather than a compile error or a silent
  fallback.
- `services.BarrierService` (used by both the GUI and, via
  `cmd/xkey/cmd/extension_serve.go`, the headless daemon) has no cloud
  backend wiring of its own either. `SetExternalStrategyFunc` injects a
  `func(strategyID string) (xkms.SealingStrategy, error)` the same way
  `SetTPMSealerFunc` injects a TPM2 sealer; `extension serve` builds the
  strategy via the dispatch map above and injects it before calling
  `Unseal`. `pkcs11` is injected the same way. Its token PIN is the pre-barrier secret that
  `xkey barrier init` sealed into the preseal store (`<data-dir>/preseal`)
  under the Platform SRK and the platform PCR policy, and
  `go-xkms/sdk/go.BuildPKCS11StrategyWithSealedPIN` releases it and logs in. That is
  the same path `xkmsd` takes for a PKCS#11 node seal. A barrier sealed with
  the go-xkms `shamir` strategy, which `xkey barrier init` does not offer, is
  refused (see cli.md), because no headless process can collect an operator
  share quorum.

Credentials follow the layer that owns the concept: an explicit credential
is a `*xkms.SecretValue` config field (`BarrierAWSKMSConfig.SecretAccessKey`,
`BarrierAzureKVConfig.ClientSecret`, `BarrierVaultConfig.Token`), resolved
through `go-xkms/sdk/go.NewSecretConfigProcessor`/`NewSecretResolverRegistry` — the
same go-qrdb secret-reference contract `xkmsd` resolves its own backend
credentials through (`go-xkms/pkg/server/secret_wiring.go`) — never a plain string.
xkey registers no resolvers of its own (it has no credential store), so a
field left `nil` is skipped (ambient credentials — the AWS SDK default
chain, GCP Application Default Credentials, Azure `DefaultAzureCredential`,
or Vault's `VAULT_TOKEN`, and the documented default for every provider),
while a field naming an explicit reference fails closed with
`go-xkms/sdk/go.ErrUnresolvedSecretURI` until a resolver for a scheme xkey can
serve is registered.

## Named TPM policies: one service, shared by the GUI and every CLI command

xKey does not keep a policy store of its own. Locally it runs the shared
TPM policy service (`go-xkms/pkg/tpm2/policy`, composed by go-xkms's
`compose.BuildTPMPolicyService`) in-process over its own TPM, in the system
scope, exactly as `xkmsd` does over its TPM — `localtpm.Open` (go-xkms
`go-xkms/pkg/localtpm`, the same implementation xkmsctl runs for its TPM
vault keys); the CLI reaches it through `localtpm.OpenHost`, which opens the
TPM and then the service. Its registry and the tenant object blobs (TPMBlob
entities) both live in **`<data dir>/tpm-policies`**, opened with the
storage engine the unified config selects; the system scope's own objects (its policy authority, its sealed
scope secrets, the auto-unseal password object) live in the TPM's key store
at `<data dir>/tpm`. The GUI's `ensureLocalTPMPolicies` and the CLI's
`openLocalTPMPolicies` open the same stores, so a policy created through
either surface is visible to the other and to every headless auto-unseal
caller.

The registry is deliberately **outside the barrier**: boot-time auto-unseal
reads it before the barrier is open, and the TPM resolves each policy's NV
index and approval from it when it unseals. Nothing in it is secret — PCR
selections and values, approvals signed by the TPM-resident authority, the
TPM Names of NV indices, and scope secrets sealed by the TPM under the
platform policy — and tampering with it cannot authorize anything the TPM
would not.

When xKey is connected to a server, `services.TPMPolicyService` runs the
same operations on the server through `transport.Client`'s `TPMPolicy*`
methods instead; the server records the objects it creates.

## Auto-unseal beyond the barrier: PlatformStore-based backends

The barrier PCR-policy auto-unseal above answers "can the barrier itself
unlock without a human." A broader question — "can *any* named secret
(a LUKS passphrase, a user PIN, an HSM PIN) be retrieved without a human at
boot" — is answered per sealing backend by the PlatformStore/PlatformSealer
machinery (`go-xkms/pkg/seal` in the root module; `pkg/gui/services.SealService`
for the GUI's local sealed-blob flavor of it, see below). Capability varies
by backend:

| Strategy | Auto-unseal | Password/PIN needed | Hardware-backed |
|---|:---:|:---:|:---:|
| TPM2 (named TPM policy) | Yes, while the TPM accepts the policy | No (falls through to manual otherwise) | Yes |
| PKCS#11/HSM | Partial — token must be present | PIN, cached in PlatformStore if stored | Yes |
| Cloud KMS (AWS/GCP/Azure/Vault) | Yes, when IAM/identity is configured | No (external auth) | Yes |
| Software (Argon2id/PBKDF2) | No | Always | No |

The static password store additionally defines two `AccessMode` values, but
only one is a reachable code path: **session** (`session_based` —
`TenantPasswordStoreManager.UnlockTenant` is called once, on a remote
`xkmsd` server, and subsequent operations for that tenant succeed until
`LockTenant`; go-xkms `go-xkms/pkg/staticpw/access.go`, `tenant_store_manager.go`).
**per-operation** (`pin_per_operation`) is a defined constant with no store
implementation behind it and is not reachable through `xkey`
or `xkmsd` today.

## The sealed-blob store (GUI only)

`pkg/gui/services.SealService` seals arbitrary named secrets (a user PIN, a
LUKS passphrase, a password master key) to a chosen backend through the SDK
client — the connected server's, or the embedded local one — and persists
each as an individual `{id}.sealed.json` file (in `<data dir>/sealed/`,
mode `0600`, or through the barrier once it is
open) that records its own `backend_id`. The sealed passphrase of the LUKS
volume is the exception: it stays in `sealed/` of the app's config directory,
because it is read before the volume is mounted. A blob's protection is:

- a **TPM policy** (tpm2 backend only): none, the built-in `platform`
  policy (the default), or a named policy — the TPM enforces it on every
  unseal; each tpm2 blob is sealed as its own object (`xkey-sealed-<id>`), so
  each keeps its own policy binding, and a blob sealed locally under a named
  policy is recorded against it, so the policy cannot be deleted while the
  blob exists. Deleting a blob removes its record first, then the object and
  its policy assignment. If the record cannot be read or removed, the object
  stays. If only the object cannot be removed, the error names it. When a new
  blob cannot be saved, both are removed again in the same order;
- plus an optional **password**: on the tpm2 backend the sealed object's
  TPM authorization value (with a policy, the policy's password branch,
  which still unseals after the PCRs change); on other backends a software
  check against an argon2id hash.

A record without a `backend_id` is rejected, never defaulted
(`ErrSealBlobBackendIDMissing`).

`AutoUnsealService` uses it to auto-unseal a LUKS-encrypted storage
volume: `Enable(passphrase, tpmPolicy, backend)` seals the volume
passphrase (the wizard uses the built-in `platform` policy);
`TryAutoUnseal()` (called at GUI startup) retrieves and uses it; `Reseal()`
re-seals under the same policy, which for the platform policy re-binds it to
the current platform PCR. Before the mount the embedded key store is in memory
only, because the stored one is on the volume. A passphrase sealed by the
`software` backend, or under a named TPM policy, therefore cannot be unsealed at
startup, and the app asks for it. The first-run setup wizard wires all of this
together; see [setup-wizard/](../setup-wizard/).

## Transport surface

No network-transport API surface. The Barrier and barrier auto-unseal are
local-only: reachable through the CLI (see [cli.md](cli.md)), and for the
GUI, through direct Go method calls on
`pkg/gui/services.BarrierService`/`BarrierAutoUnsealService` over Wails
bindings (`BarrierAutoUnsealService.GetAutoUnsealStatus`,
`EnableAutoUnseal(policyName, credential)`, `DisableAutoUnseal`). The named TPM
policies auto-unseal is bound to are the shared TPM policy service, whose
transports are documented in
[go-xkms/docs/tpm-policies/api.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/api.md). xKey serves neither the Barrier nor auto-unseal over REST, gRPC,
or any other transport, and neither needs an `xkmsd` server. With a server
configured (`--xkmsd-url`, `XKMSD_URL`, `XKEY_XKMSD_URL` or
`xkmsd.address`), though, `xkey tpm policy auto-unseal` is a client of it:
it connects to the server and sets or clears the auto-unseal mark on the
server's TPM policy, for the server's barrier, instead of the local one
(`openTPMPolicySession`, `cmd/xkey/cmd/tpm_policy.go`; see
[cli.md](cli.md)).

This is not to be confused with `xkey platform-store`
([docs/architecture/platform-store.md](../architecture/platform-store.md)),
a key-value store of sealed secrets served by an `xkmsd` process — that
command group does need a running `xkmsd` (chosen with `--xkmsd-url`, the
`XKMSD_URL` or `XKEY_XKMSD_URL` environment variable, or `xkmsd.address` in
the config file) and can
cross the network. Nothing in
this feature folder does.

## Rejected alternatives

- **Comparing PCRs in software before unsealing.** A check in xkey's own
  code is only as strong as the code path that runs it: any caller that
  skips the comparison, or a process that reads the snapshot and then
  unseals with an empty password, gets the credential without the platform
  state ever being proved to the TPM. Auto-unseal instead seals the barrier
  credential under the policy and has the TPM release it through a policy
  session, so the TPM checks the PCRs and the policy's approval and refuses
  when they do not hold, so the sealed credential is never released
  without it. A refused session does not stop a `tpm2` barrier from
  unsealing: the refusal is logged as a `Warn` and the CLI then tries a
  direct TPM unseal (step 2 above), which opens a barrier created without a
  password.
- **A separate xKey policy store.** The TPM would not enforce it, and it would duplicate the shared TPM policy model.

- **Auto-provisioning an unprovisioned TPM's SRK as a side effect of an
  unseal attempt.** The in-process TPM simulator used in tests starts every
  fresh instance with no Storage Root Key resident at its persistent
  handle; real hardware is provisioned once, out of band, with `xkey tpm
  provision`/`install`, and stays provisioned. Silently provisioning the
  TPM's owner hierarchy from a headless daemon's unseal path would be a
  security-relevant side effect (it creates persistent TPM objects) that only
  an explicit operator command should cause, so headless auto-unseal treats
  "no TPM, or an unprovisioned one" as a typed failure and the caller falls
  back to a manual unseal.
- **Threading the auto-unseal TPM connection's closer through one-shot CLI
  commands** (`xkey oath`, `xkey backup`, `xkey barrier unseal --auto`).
  These are single, short-lived processes; the connection is deliberately
  left open until the process exits rather than adding an explicit close
  path through several layers of call chain for no observable benefit. A
  long-running daemon (`xkey extension serve`) does thread it, to an
  explicit shutdown defer.
- **Moving `BarrierAutoUnsealService`/`TPMAccessor`/`BarrierService` out of
  `pkg/gui/services`.** No Wails build tag gates that package as a whole: it
  compiles into, and is imported directly by, the plain CLI binary, so it
  serves as the shared, non-GUI-coupled layer despite its path. Headless
  auto-unseal works from there; a move would change import paths without
  changing behaviour.

## See also

- [engineering.md](engineering.md) — exported surface, invariants, errors, tests
- [cli.md](cli.md) — every `xkey barrier` verb and flag, and `xkey tpm policy auto-unseal`
- [go-xkms/docs/tpm-policies/](https://github.com/automate-the-things/go-xkms/tree/main/docs/tpm-policies/) — the named TPM policy service (normative)
- [Transport surface](#transport-surface) — network-transport surface (none)
- [user.md](user.md) — task-oriented usage, including agent auto-unseal setup
- [xkey-agent skill](../../skills/xkey-agent/SKILL.md) — the agent-facing summary of this feature
- [setup-wizard/](../setup-wizard/) — first-run orchestration that wires `TPMPolicyService`/`BarrierAutoUnsealService`/`AutoUnsealService`/`BarrierService` together
