# Phone as HSM — Engineering Contract

> **Status: NORMATIVE** · Feature: `phone-hsm` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface — `pkg/pairing`

### Noise session

The pairing package defines no Noise session of its own. It takes
`*bootstrap.NoiseSession` from `go-xkms/sdk/go/bootstrap`
(`go-xkms/sdk/go/bootstrap/bootstrap.go:196`), a type alias of the one interactive
Noise XX session in `go-xkms/pkg/trust/bootstrap/noise_session.go:59`
(`Noise_XX_25519_ChaChaPoly_SHA256`, `NoiseXXProtocolName` at line 29).
`InlineExchange`, `NewMessageRouter` and `ShortAuthString` all take that
session.

### Protocol and bridges

The wire types live in `go-xkms/pkg/pairingproto`, one file per
concern: `protocol.go` (core), `protocol_attestation.go`, `protocol_piv.go`,
`protocol_oath.go`, `protocol_backup.go`, `protocol_sharing.go`,
`protocol_sync.go`, `protocol_device_enrollment.go`, `protocol_idevid.go`,
`protocol_local.go` and `protocol_remote.go`, with `attest_challenge.go`,
`verify_user.go`, `aoa.go`, `usb_transport.go`, `usb_transport_stub.go`,
`fragmentation.go`, `handshake_common.go`, `transport.go`, `constants.go` and
`errors.go` beside them.

This package serves them with one bridge per concern: `bridge.go` (core),
`bridge_attestation.go`, `bridge_piv.go`, `bridge_oath.go`,
`bridge_backup.go`, `bridge_sharing.go` and `bridge_sync.go`.

Supporting files in `pkg/pairing`: `device.go`, `device_naming.go`,
`attestation.go`, `application_policy.go`, `biometric_handler.go`,
`device_enrollment_evidence.go`, `device_enrollment_policy.go`, `exchange.go`,
`message_loop.go`, `noise_key_seal.go`, `sas.go`, `sharing_policy.go`,
`tcp_optin.go`, `tcp_transport.go` and `tpm_enroller.go`.

### Bridge collaborators are optional, and say so honestly

`remote.oathAdd`/`remote.oathGenerate`, `remote.pivListSlots`/`pivGetCert`, and
`remote.syncTrustStore`/`syncOATH`/`syncPasswords`/`syncAll` each delegate to a
real xkey service the CLI layer wires into `BridgeConfig` when it constructs
the `Bridge`, the same pattern `BridgeConfig.TPM` already established for TCG
enrollment:

| Method family | `BridgeConfig` field | Delegates to |
|---|---|---|
| `remote.oath*` | `OATHStore oath.Store` | `pkg/oath` (`Store.Add`/`Get`, `Generator`) |
| `remote.pivListSlots`, `remote.pivGetCert` | `PIVStorage PIVStorageProvider` | `xkms.PIVCertificateStorage` for the named backend |
| `remote.pivSign` | *(none — see below)* | `Client.Sign`, the same generic key-signing path `remote.sign` uses |
| `remote.sync*` | `SyncService *sync.Service` | `pkg/sync` (`ComputeLocalTrustStoreDelta`/`ApplyTrustStoreDelta` and the OATH, password and CA counterparts) |

`remote.pivSign` needs no PIV-specific collaborator: a PIV slot's private key
is stored under `KeyID == slot` in the same key backend every other key
lives in, so signing reaches it through `Client.Sign` exactly like
`remote.sign` does. Only certificate storage (list/get-cert) is PIV-specific,
because `Client` (the generic `transport.Client`) has no certificate-storage
verbs.

### Sync approval is a required collaborator, not an optional one

`remote.syncPasswords`, `remote.syncOATH` and `remote.syncAll` export this
host's password vault or OATH secrets to the phone; `remote.syncTrustStore`
(public certificates) and `remote.syncStatus` (metadata) do not and are not
gated by this. `BridgeConfig.SyncApproval pairing.SyncApprovalFunc`
(`bridge.go`) is consulted before any of the three run:

```go
type SyncApprovalFunc func(ctx context.Context, req *SyncApprovalRequest) error
```

A `nil` `SyncApproval` refuses all three with `ErrSyncApprovalRequired` —
unlike every other collaborator in the table above, "not configured" is
never silently equivalent to "unchecked". A configured function that
returns an error refuses with `ErrSyncNotApproved` wrapping it.
`AlwaysApproveSync` (`bridge.go`) is the explicit "already decided elsewhere"
escape hatch for a caller that has made this decision by some other means; it
exists so leaving `SyncApproval` nil is never mistaken for it.

`cmd/xkey/cmd/device_listen_handler.go`'s `newSessionSyncApproval` is the
CLI's implementation for `device listen`/`device relay`: one session-level
decision made at start time from `--allow-sync` and
`allowPhoneSyncExport`'s enterprise-policy resolution
(`device_pairing_policy_shared.go`), not a live per-request prompt — those
commands run as a foreground daemon with no UI thread to interrupt per
request. A GUI-driven bridge (none exists yet; the GUI does not currently
build a phone-initiated bridge at all) would want a live per-request prompt
instead and should implement its own `SyncApprovalFunc`.

Every field in the table above is optional. When one is `nil`, its methods answer with a
typed "not configured" sentinel (`ErrOATHNotConfigured`, `ErrPIVNotConfigured`,
`ErrSyncNotConfigured`, all mapped to JSON-RPC `ErrorCodeFeatureUnavailable`)
instead of a fabricated empty success — the same "unavailable here, not
broken" distinction `ErrTPMNotConfigured` already draws for a host with no
TPM. `remote.syncStatus` is the one exception: with no `SyncService` it
reports an empty status (nothing has been synced yet) rather than an error,
since that is a legitimate status, not a missing feature. For the three gated
sync methods the approval check runs first, so a missing or refusing
`SyncApproval` is reported before a missing `SyncService`.

**Sync writes are quarantined and audited.** `remote.syncTrustStore`
stores every certificate the phone sends under `truststore.PurposeSynced`,
which anchors neither TLS nor attestation; the phone cannot plant a trust
anchor. Each `remote.syncTrustStore`/`syncOATH`/`syncPasswords` write is
recorded as `audit.OpSyncApplied` against `BridgeConfig.DeviceID`/`DeviceName`
(`Bridge.auditSyncApplied`, `pkg/pairing/bridge_sync.go`), success or
failure, with the item counts; a failed audit write fails the call as
`ErrSyncFailed`. A refused `SyncApproval` decision for `syncOATH`/
`syncPasswords`/`syncAll` (see "Sync approval is a required collaborator"
above) is audited the same way, as its own entry, before the apply that
never runs.

`cmd/xkey/cmd/device_listen_handler.go`'s `buildBridgeConfigOverBarrier` is the
one place that wires all three (`buildListenBridgeConfig` calls it with no open
barrier), plus the audit identity — `AuditLogger` is
`audit.NewSlogLogger`, `DeviceID`/`DeviceName` the paired device's BLE address
and name: it opens the sync service through `openSyncService` and serves OATH
from the store the sync sources opened. When they opened none, it opens the
OATH store through `openBridgeOATHStore`, which calls `openOATHStore`, or
`openOATHStores` over a barrier the caller already opened for the same data
directory. It builds the PIV storage provider
from the same `createPIVStorage` construction `xkey piv` uses, so a
credential, certificate, or trust store entry the phone reaches through the
bridge is the same one those commands read and write. A collaborator that
fails to open there (no barrier password reachable, a missing PKCS#11
library, ...) is logged and left `nil` rather than aborting the daemon: the
host still pairs and serves every other method, with only that one method
family reporting itself unconfigured.

`cmd/xkey/cmd/fido2_phone_bridge.go`'s `connectXKMSdBridge` — the bridge
`xkey fido2` builds when it pairs the FIDO2 phone backend to xkmsd — calls
this exact same `buildBridgeConfigOverBarrier` through `newPhoneBridge`, passing
the `fido2` command's own `--barrier-password-stdin`/`--barrier-password-file`
flags and the barrier the daemon already opened, so a phone paired through
`xkey fido2` reaches the same OATH store, PIV storage and sync service as one
paired through `xkey device listen`. It passes no `SyncApproval`, so
`remote.syncOATH`, `remote.syncPasswords` and `remote.syncAll` are refused there
with `ErrSyncApprovalRequired`. There is exactly one place either
command wires these collaborators, and exactly one method that releases them:
`listenBridgeCollaborators.Close`, called when `device listen` or `device relay`
ends, from `phoneBackendWithBridge.Close`, and when building the bridge fails.

**`remote.createBackup` and `remote.restoreBackup` take a password**
(`bridge_backup.go`). Both params carry a required `password`,
and an empty one is refused with `-32602` `ErrorCodeInvalidParams` wrapping
`ErrBackupPasswordRequired`. The key is derived exactly as `xkey backup
create --password-stdin` and `xkey backup restore` derive it:
`backup.NewPasswordKey` on create, and on restore the KDF record stored in the
envelope (`EncryptedBackup.PasswordKey`, which calls
`backup.DerivePasswordKey`). A backup made on either side therefore opens on
the other with the same password. The byte copy of the password is wiped once
the key is derived; the wire value arrives as a Go string, which cannot be
zeroed. The password and its length are never logged.

`backup_data` in the create result and the restore params is the
JSON-encoded `backup.EncryptedBackup` envelope (AES-256-GCM plus its KDF
record). The archived stores come from `BridgeConfig.BackupTrustStore`,
`BackupOATH` and `BackupPasswords`. `buildBridgeConfigOverBarrier` fills them from
the stores `xkey device listen` already opens for sync. The live `remote.oath*`
handlers use that same OATH store instance, which the sync sources own and close.
A file-backed store reads its file only when it opens, so a second instance
would back up a stale copy and overwrite restored credentials on its next
write. The CA category is
read from xkmsd through the bridge client and is never restored locally,
because xkey keeps no CA store.

The phone chooses the backup password, so encryption does not protect the
secrets from the phone. A backup that includes a configured OATH or password
store therefore needs the same desktop export decision as `remote.sync*`
(`BridgeConfig.SyncApproval`, through `approveSync`). That decision comes
from `--allow-sync`, and a sealed enterprise policy overrides it. The check
runs before either store is read. When no approver is configured the call is
refused with `-32038` `ErrSyncApprovalRequired`. When the decision refuses
export, it is refused with `-32039` `ErrSyncNotApproved`. A backup of only the trust
store or the CA exports no secret and is not gated.

The handlers report errors as follows:
- a request that asks for no category is refused with `ErrorCodeInvalidParams`;
- when none of the requested categories is configured, the handler reports
  `ErrBackupNotConfigured` (`-32035`);
- a wrong password or a malformed envelope is refused with
  `ErrorCodeBackupRestore`, and nothing is written;
- a store that rejects an entry does not fail the restore. The result's
  `items` lists each category's `restored` and `skipped` counts and the
  per-entry `errors`, which name an entry by ID, never by its secret.
  `success` is true only when no entry was skipped.

A restored trust store is phone-supplied, so its certificates cross the same
quarantine boundary as synced ones. `quarantinedTrustStore` imports each one
with `xkeysync.QuarantineImportOptions()` (purpose `PurposeSynced`, source
`sync`), whatever purpose the archive records, and never as trusted. The
archive's recorded purposes are still validated before anything is written.
The trust-store item reports these certificates as `quarantined`, not
`restored`. They stay pending until the desktop reclassifies them, and
`trust_store` is not listed in `restored`.

A backup can outgrow one transport message. `MessageRouter.sendResponse`
refuses a response larger than `bootstrap.NoiseMaxMessageSize` before it is
encrypted, so no session nonce is spent. `TCPTransport` and `USBTransport`
refuse an oversized frame with `*pairingproto.MessageTooLargeError`. When a
response cannot be sent, the router answers the same request ID with an error
response, so the phone does not wait on a reply that never comes. A size refusal
maps to `-32040` `ErrorCodeMessageTooLarge`, whose message asks for fewer
categories. The limit is a cap: responses are not chunked.

**`remote.listBackups` is unimplemented.** A bridge-created backup is
returned to the phone, not kept on the laptop, and no method fetches a
laptop-side backup by ID. A list of local `xkey backup` files would therefore
name backups the phone cannot use. The handler returns
`ErrBackupNotConfigured`. It never fabricates success.

### USB transport — `go-xkms/pkg/api/transport/usb`

```go
func New(opts ...transport.Option) (*Transport, error)
func NewWithConfig(cfg *transport.Config) (*Transport, error)
func (t *Transport) WithNoiseConfig(cfg *NoiseConfig) *Transport

func (t *Transport) Connect(ctx context.Context) error
func (t *Transport) Close() error
func (t *Transport) Healthy(_ context.Context) bool
func (t *Transport) Conn() interface{}
func (t *Transport) Request(ctx context.Context, method string, req, resp interface{}) error
func (t *Transport) Config() *transport.Config

var ErrNotSupported = errors.New("operation not supported by this protocol")
```

`NoiseConfig` carries `LocalStaticPrivateKey`, `ExpectedRemoteStatic` and
`ExpectedDeviceFingerprint`. `Connect` **fails without touching the bus** when no
pairing keys are configured (`ErrNoiseNotConfigured`).

## Invariants

- **Noise XX, both ends authenticated.** Not NK. The initiator *verifies*
  `ExpectedRemoteStatic` cryptographically and *compares* the peer-supplied
  `ExpectedDeviceFingerprint` for equality — two different strengths, see
  "What the fingerprint proves" below.
- **The identity exchange runs on every connection.** The phone's stream
  responder always expects it, and it binds the device fingerprint into the
  Noise prologue.
- **Requests are serialised.** The transport holds a mutex across
  encrypt→send→receive→decrypt because a Noise cipherstate advances a monotonic
  nonce per message: concurrent senders would emit frames out of nonce order and
  the phone would reject them. **Do not remove that mutex to gain parallelism.**
- **`Connect` fails closed with no pairing keys**, before any bus access.
- **No streaming.** Every operation is a unary `Request`; USB AOA is
  request/response.
- **Only the store methods travel.** The USB transport sends the `Password*`
  and `SealStore*` methods to the phone as JSON-RPC requests, except
  `PasswordStoreSetAccessMode`; that method and every other
  server method it implements (TPM policy, trust roots, OIDC credentials,
  attestation endorsements and reference values, signing key bindings, tenant
  TPM, crypto policy, issued CA import, offline signing requests, release CoRIM
  signing) returns `ErrNotSupported`. No xkey command calls the store methods over
  USB today.
- **Private keys never cross the channel.** No protocol message can export one.
- **Secret results are wiped once encoded.** `RemoteDecryptResult`,
  `RemoteDeriveKeyResult`, `RemoteActivateCredentialResult`,
  `RemoteImportSharedKeyResult`, `RemoteSyncOATHResult`,
  `RemoteSyncPasswordsResult` and `RemoteSyncAllResult` implement
  `Destroy`, which `Bridge.HandleRequest` calls after marshalling the result,
  so the secret bytes the result carries are wiped. A decrypt, derive-key,
  activate-credential or import-shared-key handler that fails its audit write
  wipes the same bytes before returning. The message loop wipes the encoded
  result and the response frame as soon as the Noise session has encrypted
  them. The phone-initiated listeners do the same: `xkey device
  listen` wipes the bridge's encoded result once it is in the response frame
  (`encodeBridgeResponse`), and `TCPPairingServer` and `BLEPeripheral` wipe
  the decrypted request and the handler's response as soon as Noise has
  encrypted the response, on the error path too. A `PeripheralRequestHandler`
  therefore hands its returned slice to the transport and must not keep the
  request. The wire types stay `[]byte`, so the format is unchanged.
- **Wire compatibility with xkey-android is binding.** Any protocol change is
  made on both sides in the same change.

## The cipher suite is fixed, and not FIPS-approved

`NoiseXXProtocolName` (`go-xkms/pkg/trust/bootstrap/noise_session.go:29`) is a
constant: `Noise_XX_25519_ChaChaPoly_SHA256`. ChaChaPoly is not FIPS-approved,
there is **no AES-GCM alternative**: in FIPS mode go-xkms refuses to create
the session (`bootstrap.ErrNoiseFIPSUnsupported`), and `pkg/pairing/fips_test.go`
asserts that refusal and runs the Noise tests again with `fips140=off`. The suite
is also fixed in the Android compatibility tests, and the separate `Noise_NK`
bootstrap path delegates to `go-truststrap/pkg/noiseproto`.

Under the portfolio FIPS mandate this is an open gap requiring coordinated
cross-repo work. It is recorded here rather than glossed.

## Error semantics

`go-xkms/pkg/pairingproto/errors.go`; transport-side, `ErrNoiseNotConfigured`,
`ErrNotConnected`, `ErrDirtyState`, `ErrNotSupported`, `ErrRequestFailed`,
wrapped in `errs.Detail` with `transport.ErrConnectionFailed`,
`ErrInvalidRequest` or `ErrInvalidResponse`.

A failed send marks the transport disconnected — the next call returns
`ErrNotConnected` rather than retrying on a broken session, which is correct: a
Noise session cannot be resumed mid-nonce-sequence.

**Fail closed:** unconfigured keys, a handshake whose remote static or device
fingerprint does not match, a decrypt failure, or a JSON-RPC error from the
phone. None degrade to an unencrypted or unauthenticated path.

**What the fingerprint proves — and what it does not.** `DeviceFingerprint` is
the SHA-256 of the device's persistent **attested key**'s
`SubjectPublicKeyInfo` (`pairingproto.AttestedKeyFingerprint(chain[0])` in
`attestation.VerifyDeviceAttestation`, `pkg/attestation/device.go`).

1. **It is device-unique.** The attested key is generated inside **this**
   handset's TEE/StrongBox and certified by the chain. A trust anchor would
   not do: it is a vendor CA shared by every handset issued under it, so it
   identifies a vendor, not a device.

   Hashing the **SPKI** rather than the leaf DER is deliberate: re-attesting the
   same key reissues the leaf with a fresh serial and validity window, so an
   SPKI hash is stable across honest re-attestation and moves only on a genuine
   key rotation — which is exactly the event a pairing must be re-established
   for.

   The anchor the chain verified **under** is reported for display only
   (`Verified.TrustAnchor`, from the SDK's `xkms.VerifyAndroidDeviceKey`),
   never `chain[len-1]`: verification proves the leaf chains to some
   certificate in the pool and says nothing about what the peer appended after
   it. There is one pool (`verifier.BuildTrustPool(truststore.PurposeAndroidHardware)`
   in `attestation.LoadTrust`), and the anchor comes from the verification, not
   from a second root list that could disagree with it. "Configured" is broader
   than "embedded": the pool merges the local trust store's
   `PurposeAndroidHardware` certificates with the embedded roots, so a chain
   can verify under a root an operator installed with `xkey trust` and never
   appear in the embedded set at all. `findMatchingTrustRoot` is called with
   whatever root list its caller passes; the GUI passes the embedded roots
   alone, so there it is a display lookup that can return `nil` for a chain that
   verified perfectly well under an operator-installed root.

2. **It is re-attested live on every connection.** The identity ack compares
   the stored value against bytes **the peer sends**:

   ```go
   receivedFingerprint := ack[1:]                       // peer-supplied
   bytes.Equal(receivedFingerprint, cfg.ExpectedDeviceFingerprint)
   ```

   That comparison proves only continuity — it runs before the handshake, so
   there is nothing else it *could* be. It is not the last word: once the
   Noise session is up, the connection runs a **challenge-response
   re-attestation** (`attestation.VerifyReattestation`, purpose `reattest`),
   and the device must present its attestation chain **and** a fresh signature
   by the attested key over this session's challenge. See *Challenge-response
   attestation* below.

3. **It is derived from a verified attestation — on every path.**
   `performPairingAttestation` (`cmd/xkey/cmd/device_pair.go`) and
   `device attest-device` (`cmd/xkey/cmd/device_attest_device.go`) both call
   `attestation.AttestOverSession` with trust material they load before it
   asks for evidence. It refuses unless the chain verifies against those
   anchors AND the device signs this exchange's challenge with the key that
   chain certifies. Both therefore apply the same hardware bar, so the gate
   that establishes the binding is never weaker than the one that re-checks
   it.

   **What happens on a refusal is policy; what is recorded is not.** Whether
   pairing *aborts* on an unattestable device is a setting, defaulting to
   abort. Whether an **unverified claim may be written down** is not a setting
   and never becomes one. When policy allows an unattestable pairing to
   proceed, `newPairedDeviceRecord` writes the pairing half of the
   record — name, address, Noise keys, timestamp — and **nothing** about the
   device's hardware: no `SecurityLevel`, no `BootStateVerified`, no
   `DeviceBootHashHex`, no `DeviceFingerprint`, and no
   `LastDeviceAttestationTime`. Not zeroed versions of them; absent. The device
   reads as never attested because it has not been, the CLI says so in as many
   words, and the first `device attest-device` is what fills them in.

   The setting resolves across two planes, in ONE function both pairing
   surfaces call — `attestation.AllowUnattestablePairing` (see *Two pairing
   surfaces, one gate* below):

   | Plane | Where | Key |
   |---|---|---|
   | User | `devices.yaml` | `attestation_policy.allow_unattestable_devices` |
   | Enterprise / SO | the `policy:` section | `pairing_allow_unattestable_devices`, gated by `lock_pairing_attestation_policy` |

   **The enterprise plane is consulted only once it can be trusted, and is
   then honoured in both directions.** `allowUnattestablePairing` takes a
   `config.VerifiedPolicy`, never a raw `*config.Config`, and
   `resolvePairingPolicy` is the only thing that produces one:

   | Config directory | SO PIN supplied | What the pairing sees | Lock honoured |
   |---|---|---|---|
   | Unsealed (personal mode) | — | the section, state `unsealed` | both directions: it is the user's own file, no different from `devices.yaml` |
   | Sealed, verifies | yes | the section, state `sealed-verified` | both directions: it carries the SO's authority |
   | Sealed | no | `nil` — the plane exists but is unknown | **refuse**, whatever `devices.yaml` says |
   | Sealed, does not verify | yes | nothing: `ErrPairingPolicyRefused` | the pairing does not run |

   An edit to a sealed `xkey.yaml` such as

   ```yaml
   policy:
     lock_pairing_attestation_policy: true
     pairing_allow_unattestable_devices: true
   ```

   cannot pair an unattestable device over a `devices.yaml` that refuses: it
   is refused outright when the SO PIN is supplied and ignored when it is not.
   A sealed policy that verifies is obeyed in the permissive direction too, so
   a deployment can legitimately lock the setting **open** (a fleet that pairs
   development handsets).

   The SO PIN is never demanded: an ordinary pairing has no SO at the
   keyboard, and the price of not supplying it is the fail-closed answer.
   When it is wanted it comes from `--so-pin-stdin` or `XKEY_SO_PIN`, in that
   precedence (`soPINUsage`, `cmd/xkey/cmd/pin_input.go`); there is no
   `--so-pin` value flag. Where an SO PIN might live for a command with no
   operator is not decided.

   **Every absent value means refuse.** Both policy fields are designed so
   that the zero value is the safe one — "not locked, not allowed" — and a
   `nil` policy is refuse by construction, so a partial `policy:` block that
   omits a key, a default and a zero all agree.

   Because of `PolicyCanonicalJSON`, adding fields to `PolicySection` changes
   the canonical encoding, so an enterprise deployment must **re-seal** its
   policy after upgrading to a build with a different field set. An unsealed
   upgrade reads as tampered — the correct direction to fail, but a step
   someone has to take.

   **The boot state must be claimed, not merely not contradicted.** The SDK's
   key-attestation contract is *"if a `RootOfTrust` is present, it must say
   verified"*, so an extension carrying **none** passes it — a trusted,
   nonce-matching StrongBox chain that claims nothing about its boot chain.
   For a phone-as-HSM pairing that claim *is* the product.

   `android.RequireAttestedBootState` enforces the missing half, and refuses
   unless the extension carries a `RootOfTrust`, the bootloader is **locked**,
   and the state is **verified**. It is a separate function in
   `go-xkms/pkg/attestation/android/device.go`, not part of `VerifyKeyAttestation`,
   because absence-versus-refusal is a device-key policy: the "verify what is
   claimed" contract of `VerifyKeyAttestation` is deliberate and other callers
   depend on it. `attestation.VerifyAndroidDeviceKey`
   (`go-xkms/pkg/attestation/android_device.go`, SDK `xkms.VerifyAndroidDeviceKey`)
   applies it with the rest of the hardware bar, on every path that
   goes through `attestation.VerifyDeviceAttestation`.

   **`RequireAttestedKeyOrigin` requires the TEE's own claim that the key was
   generated in place, not merely held there.** Everything above this
   point — the chain, the security level, the boot state, and (below) the live
   challenge signature — is equally consistent with a device attestation key
   generated elsewhere and **imported** into the TEE: the chain still
   certifies it, the security level still reads `strongbox`, and the
   signature still verifies. Only the TEE-enforced `Origin` claim inside the
   attestation extension rules that out.

   `android.RequireAttestedKeyOrigin` (`go-xkms/pkg/attestation/android/device.go`) refuses
   unless the leaf's `TeeEnforced` authorization list claims `Origin ==
   GENERATED` **and** its `Purpose` set includes `SIGN` — the one operation
   this protocol performs with the key. It reads `TeeEnforced` exclusively,
   never `SoftwareEnforced`: a software-enforced claim is the calling
   application's word, the same reason `RequireAttestedBootState` above does
   not trust a software-enforced boot claim either. `go-xkms/pkg/attestation/android`
   parses both fields out of the extension's ASN.1 (`Origin` tag 702,
   `Purpose` tag 1) and defaults an **unclaimed** origin to `OriginUnknown`
   rather than the bare zero value — zero is also `OriginGenerated`'s value,
   so an attestation that never asserts an origin at all must not read as
   asserting `GENERATED`. An authorization list making neither claim — an
   absent extension, or evidence from a device with no TEE at all — therefore
   fails closed exactly as a wrong value would.

   **`RequireAttestedApplication` requires the attestation to name an
   allow-listed application build.** Everything above says the key
   lives in a locked, verified-boot handset's secure hardware and was
   generated there; none of it says *which application* asked for it. Without
   this check any app on any genuine handset — or a repackaged xkey-android
   signed with someone else's key — produces evidence that passes. The
   `attestationApplicationId` (`softwareEnforced` tag 709) is written by the
   Keystore daemon, not by the calling app, and carries the package name and
   the SHA-256 digest of each signing certificate.

   `android.RequireAttestedApplication` (`go-xkms/pkg/attestation/android/device.go`)
   matches it through the `android.ApplicationMatcher` interface, which
   `pairing.ApplicationPolicy.Match` (`pkg/pairing/application_policy.go`)
   implements
   — the one implementation, also used by `EnrollmentPolicy.Evaluate` for LDevID
   enrollment. A package matches only by exact name **and** one of the
   entry's signing digests; an entry with no digests is honoured only when
   `allow_unpinned_signatures` is set. Refusals wrap
   `pairing.ErrApplicationDenied` (wrong package, wrong signer, or no
   application named) under `android.ErrApplicationRefused` and
   `ErrDeviceAttestVerifyFailed`.

   The allow-list travels in `xkms.AndroidDeviceTrust.Applications`, so every path
   that judges a device — `device pair`, `device attest-device`, the reconnect
   proof in `device_session.go`, the backend's `NewLiveAttestor`, and the GUI's
   Pair, Connect and Attest — applies it through `VerifyDeviceAttestation`.
   Both surfaces read it from `devices.yaml`:

   ```yaml
   attestation_policy:
     allowed_applications:
       - package_name: com.automatethethings.xkey
         signing_digests:
           - <hex SHA-256 of the release signing certificate>
     allow_unpinned_signatures: false
   ```

   **There is no built-in default.** The official package name,
   `com.automatethethings.xkey`, is documented above and pinned as
   `attesttest.AppPackage` for tests, but no release signing digest is
   defined in this repository — the release keystore lives outside version
   control — so an empty allow-list refuses every device:
   `attestation.LoadTrust` returns `pairing.ErrApplicationPolicyUnconfigured`
   before any phone is asked for evidence, and the error text names exactly
   what to configure (`allowed_applications`: `package_name` and
   `signing_digests`). That error wraps the library's
   `xkms.ErrAndroidNilApplicationMatcher`, which is the one contract for an
   unconfigured policy: `errors.Is` against it matches on every path,
   including a trust with no matcher at all, which pairing, re-attestation
   and `userverify.Verify` all refuse with that sentinel. A `devices.yaml` that exists but cannot be parsed
   refuses too, rather than reading as "no policy". A debug build's package
   name carries a `.debug` suffix and is a **different** package that is not
   allow-listed by adding the release name — an operator who wants to pair a
   debug build lists it explicitly.

   A device that fails any of those is **unattestable**, which is a policy
   question with the policy answer above — not a silent admission.

   **The enterprise/SO plane can lock the allow-list too.** The same
   mechanism that locks `allow_unattestable_devices` extends to the
   application allow-list, because an enterprise that wants to control which
   xkey-android build may hold a device key cannot be overridden by a user
   editing `devices.yaml`:

   | Plane | Where | Key |
   |---|---|---|
   | User | `devices.yaml` | `attestation_policy.allowed_applications`, `attestation_policy.allow_unpinned_signatures` |
   | Enterprise / SO | the `policy:` section | `pairing_allowed_applications`, `pairing_allow_unpinned_signatures`, gated by `lock_pairing_application_policy` |

   ```yaml
   policy:
     lock_pairing_application_policy: true
     pairing_allowed_applications:
       - package_name: com.automatethethings.xkey
         signing_digests:
           - <hex SHA-256 of the release signing certificate>
   ```

   `attestation.ResolveApplicationPolicy` (`pkg/attestation/policy.go`) is
   the one function both `loadPairingAttestationTrust` (CLI) and
   `PhoneService.loadAttestationTrust` (GUI) call to combine the two planes,
   but it is deliberately a PURE function: it takes an already-resolved
   `*config.PolicySection` (nil, or genuinely verified) and never resolves
   verification itself. While `lock_pairing_application_policy` is set on a
   verified section, the enterprise allow-list is used **outright** — never
   merged with `devices.yaml`'s entries, since merging would let a user widen
   a locked deployment by appending an entry the SO never approved. While it
   is unset on a verified section, the user's own `devices.yaml` governs,
   same as an unset `lock_pairing_attestation_policy` leaves
   `allow_unattestable_devices` to the user.

   **A sealed section that has not verified must refuse outright, and must
   NEVER fall back to `devices.yaml`.** This is deliberately a STRICTER rule
   than `AllowUnattestablePairing`'s own resolution, and the asymmetry is the
   point. An unverified enterprise plane there degrades safely to the
   ordinary strict pairing path — attestation is still required, only the
   *unattestable-device* escape hatch is refused — so nothing is lost by
   treating "unverified" as "no". Here there is no such safe default to
   degrade to: SOME allow-list must be consulted for the check to mean
   anything, and if the deployment's real intent is unknown, using the one
   supplied by `devices.yaml` — a file anyone with a shell on the machine can
   edit, without ever producing the SO PIN — is exactly the bypass locking the
   allow-list exists to prevent. So each surface's own wrapper around
   `ResolveApplicationPolicy` refuses with
   `attestation.ErrApplicationPolicyUnverifiable` the moment it detects a
   sealed config directory whose section it could not verify, and calls
   `ResolveApplicationPolicy` at all ONLY once it has either confirmed there
   is no sealed plane (personal mode) or has a genuinely verified section in
   hand:

   - **CLI.** `resolveEnterpriseApplicationPolicy`
     (`cmd/xkey/cmd/device_pairing_policy_shared.go` -- not ble-gated, so
     that `loadPairingAttestationTrust` and its helpers reach
     `xkey device relay` too, without needing BLE support
     compiled in) checks `config.IsEnterpriseMode` first. Unsealed: `devices.yaml` governs,
     no PIN needed, nothing to verify. Sealed: it reads `XKEY_SO_PIN` alone —
     never `--so-pin-stdin`, which only a live operator can answer, since a
     re-attestation runs unattended on a reconnect with no SO at the keyboard
     (`device attest-device`, the reconnect proof in `device_session.go`, and
     the backend's `NewLiveAttestor` all reach `loadPairingAttestationTrust`
     with no `*cobra.Command` in hand) — and calls
     `config.LoadVerifiedPolicy` with it. No PIN, a wrong PIN, or no loaded
     config at all while sealed: `LoadVerifiedPolicy` fails (or the missing-
     config case is treated the same way), and the wrapper returns
     `ErrApplicationPolicyUnverifiable` wrapping the underlying cause —
     `loadPairingAttestationTrust` propagates it and refuses the whole trust
     load, so pairing and re-attestation both stop before a phone is ever
     asked for evidence.

     There is **no cryptographic mechanism to verify the sealed section
     without the SO PIN**: `ComputePolicyHMAC`/`VerifyPolicyHMAC`
     (`pkg/config/policy_integrity.go`) derive the HMAC key from the SO PIN
     via Argon2id every time, by design, and the on-disk record's
     `TPMNVIndex` field is unused reserved space, not an active alternate
     path. `XKEY_SO_PIN` in the environment is therefore the CLI's only way to
     satisfy an unattended re-attestation against a locked deployment; an
     operator who wants that must provision it the same way any other
     service secret reaches an unattended process.

   - **GUI.** `PhoneService` tracks two things, not one cached section:
     `SetEnterpriseSealed(bool)`, set once at startup from
     `config.IsEnterpriseMode` before any pairing or re-attestation can run,
     and `SetPolicy(*config.PolicySection)`, called ONLY by
     `applyVerifiedEnterprisePolicy` once SO login has actually verified the
     section — never with `config.DefaultPolicy()` as a startup placeholder,
     unlike `AppService`, `PINService`, `TrustService`, `AuditService`,
     `SealService` and `APIExplorerService`'s own `SetPolicy`, which the GUI
     DOES install with that placeholder for their own lower-stakes UX
     switches. `ResolvedApplicationPolicy` reads both: a verified `policy`
     resolves through `ResolveApplicationPolicy` as above; no verified policy
     but `enterpriseSealed` true refuses with
     `ErrApplicationPolicyUnverifiable`; neither set (personal mode) falls
     through to `devices.yaml`. So before an SO has ever logged in on a
     sealed deployment, phone pairing and re-attestation are refused
     outright, not merely left ungated.

   **Two pairing surfaces, one gate.** The desktop GUI pairs
   phones too, through `PhoneService.Pair` in `pkg/gui/services`, and that
   path applies the same gate as the CLI: without it an unattestable device
   would pair from the GUI unnoticed, and a record carrying no fingerprint
   leaves the reconnect fingerprint check inert. `Pair` splits into
   the BLE half and `pairOverTransport`, and the latter runs, in order:
   handshake, `pairing.confirm`, `attestation.AttestOverSession` with purpose
   `pair` against the GUI's trust store, the policy, and only then the record.
   The decision, the record projection (`attestation.ApplyVerifiedAttestation`,
   shared with the CLI's `recordDeviceAttestation` rather than duplicated
   field for field — see *The paired-device record* below) and the policy
   resolution are the CLI's; what is the GUI's is which trust store to open
   and what the frontend is told (an `EventAttestationResult`). A GUI pairing supplies no
   SO PIN, so in a sealed deployment the enterprise plane is not consulted and
   the shared decision refuses; locking the setting open is proved through
   `xkey device pair` with the SO PIN. A refusal is
   `ErrPhonePairAttestationRefused`, joined with the cause, and writes
   nothing. No trust store configured, or an `xkey.yaml` that exists but
   cannot be read, both **refuse** rather than admit — absent authorization
   material must never be less restrictive than the policy it implements.
   Both surfaces are tested against the same in-memory phone,
   `attesttest.Phone`: a real Noise XX responder with a persistent attested
   key that derives its own channel binding and lays out its own transcript.

   `SecurityLevel`, boot state and the boot hash come from the parsed
   extension of the **verified** leaf, never from the RPC result's sibling
   JSON fields, which nothing binds to the certificates — a device must not
   be recorded as having a verified boot state on its own say-so. A verified
   chain carrying no `RootOfTrust` is refused by `RequireAttestedBootState`
   (above) and writes nothing, on re-attestation as on pairing; the record
   is never written with an empty or favourable boot claim.

   The `Nonce` echoed in the RPC result is deliberately **not** checked: it is
   an unsigned field the peer controls, so matching it would prove only that
   the peer can copy. Freshness rests on the challenge signature (below).

## Request generation matching

`Request` and `Response` (`go-xkms/pkg/pairingproto/protocol.go` in the root module,
re-exported to xkey by `go-xkms/sdk/go/pairingproto`) each carry a
top-level `Generation uint64` field, JSON tag `generation`, beside `id`:

```go
type Request struct {
	JSONRPC    string      `json:"jsonrpc"`
	ID         uint64      `json:"id"`
	Generation uint64      `json:"generation"`
	Method     string      `json:"method"`
	Params     interface{} `json:"params,omitempty"`
}

type Response struct {
	JSONRPC    string          `json:"jsonrpc"`
	ID         uint64          `json:"id"`
	Generation uint64          `json:"generation"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      *RPCError       `json:"error,omitempty"`
}
```

`MessageRouter.SendRequest` assigns `Generation` from a per-connection
`atomic.Uint64` counter (`generationCounter`, distinct from the
package-level `requestIDCounter` that assigns `id`) immediately before
registering the pending route; it is never reused for the life of one
connection, even across different `id` values. `routeResponse` requires
**both** `id` and `generation` to match the pending entry before delivering:
a response whose `id` matches but whose `generation` does not, or whose
`generation` is the wire zero value (valid generations start at 1, so a
peer that omits the field cannot accidentally match), is dropped and logged
at `Warn` exactly like the unknown-id and full-channel drops.

`generation` is not a secret. Its only job is disambiguating one attempt from
another that happens to reuse the same `id`; the Noise channel already
authenticates the peer, so there is nothing to gain from hiding it. Every
Go-side responder echoes the answered request's `generation` verbatim,
including on error responses: `Bridge.HandleRequest` (`bridge.go`), `xkey
device listen`'s `listenRequestHandler`
(`cmd/xkey/cmd/device_listen_handler.go`), and the phone-role test fakes
(`test/integration/phone`, `pkg/attestation/attesttest`,
`pkg/phone/phone_happy_path_test.go`'s `mockPhoneResponder`).

`attestation.AttestOverSession` (`pkg/attestation/device.go`) runs outside the
`MessageRouter`: it sends `local.attestDevice`
and reads the answer directly, before any router starts on the connection.
No router assigns its generation, so it stamps the fixed
`attestRequestGeneration` (`math.MaxUint64`), the top of the generation
space: a router later started on the same connection counts up from 1 and
never reaches it, so the value is not reused within the connection. It
applies the router's rule by hand. A response whose `id` or `generation`
does not match the request is refused with a `ResponseMismatchError`
(carrying both pairs) wrapped in `ErrDeviceAttestFailed`, before its RPC
error or result is read, since an answer to another request is not this
exchange's.

### What generation matching covers

`pending` is keyed by `id`, so without a generation a late answer to an
abandoned request (cancelled or timed out after the bytes may have reached the
peer) could be delivered to whichever later request reuses that `id` -- the
wrong result (or signature) returned to the wrong caller. Generation matching
closes that at the point of delivery, for **every** reused `id`, abandoned or
normally completed:

- A late or duplicate answer to an abandoned request carries that request's
  stale generation. If the `id` has been reused by a live request,
  `routeResponse` (`pkg/pairing/message_loop.go`) finds a pending entry but
  the generations differ, so the stale answer is dropped and the live request
  is unaffected.
- If the `id` has not been reused, the pending entry does not exist
  (`finalize` deleted it when the abandoned request exited), so the late
  answer is dropped as an unknown `id`.

No per-`id` tombstone is kept beside it, so abandoned requests never force a
reconnect. The **duplicate-ID-while-in-flight** refusal
(`pairingproto.ErrDuplicateRequestID`, checked against `pending` before a
second registration for the same live `id`) is a separate guard: it prevents
a second concurrent `SendRequest` call from silently overwriting -- and
thereby orphaning -- a still-in-flight request's route, which generation
matching does not address (both requests would still each get a distinct
generation; the problem is the map entry itself being overwritten, not which
generation a response carries).

The wire protocol has no compatibility path (the project carries no
backward-compatibility code): a peer that omits `generation` answers with the
zero value, which never matches a real pending entry's assigned generation, so
every response from such a peer is dropped. The Go side and
`jeremyhahn/xkey-android` must agree on it, per *Wire compatibility with
xkey-android is binding* earlier in this document.

## Challenge-response attestation

Under protocol version 2 a device proves two separate things, and neither is
worth much without the other:

| Claim | Evidence | What it would be alone |
|---|---|---|
| This key lives in that handset's secure hardware | the attestation chain, verified to a trusted Android hardware root at TEE-or-better on a locked, verified boot state | a public document; anyone who watched one pairing can replay it |
| The party on **this** connection holds it, right now | a live ECDSA-P256 signature by the attested key over a transcript carrying this exchange's nonce | possession of a key nobody vouched for |

The device's attestation key (the **DAK**) is **persistent**: generated once,
attested once, and never regenerated for a pairing. That is what makes the
fingerprint a stable identity, and it is why freshness cannot come from the
certificate. Android Keystore fixes the attestation challenge at key
*generation* (`setAttestationChallenge`) and offers no way to re-attest an
existing key, so a per-pairing challenge forces a per-pairing key — a stable
identity and an embedded-challenge freshness proof are mutually exclusive on
that platform. Protocol version 2 therefore takes freshness from a live
signature, not the certificate, and keeps both.

**The transcript** (`pairingproto.BuildAttestTranscript`), fixed-width except for the
length-prefixed purpose:

```
"xkey-attest-transcript-v1" || len8(purpose) || purpose
                            || nonce(32) || channelBinding(32) || fingerprint(32)
```

signed as `SHA256withECDSA`, ASN.1 DER, algorithm `ES256`. Each field earns its
place: the **domain** separates this signature from any other use of the key;
the **purpose** (`pair` / `reattest`) stops a signature gathered during pairing
from satisfying a reconnect; the **nonce** is the verifier's fresh random
challenge; the **channel binding** ties the answer to the connection it was
produced on; the **fingerprint** makes the signature commit to the identity
being claimed.

**The channel binding** is the anti-relay term
(`pairingproto.ComputeAttestChannelBinding`): `SHA-256` over the two Noise static
public keys in **initiator-then-responder** order plus the length-prefixed
prologue. Without it, an attacker completing its own Noise session with the
desktop could forward the desktop's challenge to a genuine phone on a second
session and pass that phone's answer off as its own; with it, the phone signs
the binding of the session it is actually speaking on. The Noise **handshake
hash** would be strictly stronger — it commits to the ephemerals too, making
the value unique per session rather than per key pair — and is not used because
`noiseproto.Session` keeps its `*noise.HandshakeState` unexported (filed
upstream on go-truststrap) and because depending on a hand-written Kotlin Noise
implementation agreeing byte-for-byte with flynn/noise at one point in the
transcript is an interop hazard on a value that must match exactly. Both
derivations rest on the same thing — key possession, proved by the XX
handshake — so the residual gap is two concurrent sessions between the same
pair of keys, where the fresh nonce is what keeps a signature from moving.

**The genesis challenge.** The DAK's certificate carries the challenge it was
*generated* under, which version 2 never compares against a live nonce. It
is checked for what it can say: it must begin with
`xkey-device-attestation-v1`, so a chain minted for an unrelated Android
attestation cannot be presented to this protocol. Trailing bytes are reserved,
so a prover may append install-unique material without a version bump.

**Downgrade is a refusal, not a fallback.** A version 2 challenge answered with
anything but a version 2 response is `ErrAttestProtocolDowngrade`. The pairing
record carries `attestation_protocol_version`, which only ever moves up
(`recordDeviceAttestation`), so a device bound under challenge-response cannot
shed the liveness proof by claiming it cannot produce one — otherwise the
protocol version would be chosen at connect time by the party being checked.
A record with no challenge-response binding is refused outright, with no
weaker fallback mode: `DeviceBinding.Validate` rejects any
`ProtocolVersion` below 2 with `ErrDeviceAttestationVersionUnsupported`, and
the device must be re-paired.

**Rotation.** The fingerprint changes only when the device regenerates its DAK.
`device attest-device` refuses fail-closed on a change
(`DeviceBinding.ValidateAttestedKeyMatch` → `ErrDeviceIdentityChanged`) rather than silently
rebinding: it *revalidates* an existing binding, and a peer holding the paired
Noise key plus a valid attestation of its own device would otherwise turn the
operator's revalidation into a rebind. Legitimate rotation is an explicit
re-pair.

The stored value is the hash of a **public** key, so it is not a shared secret,
and the identity ack is a continuity check. It is not the strongest thing the
connection establishes.

The other check that is proven rather than echoed is `ExpectedRemoteStatic`,
the peer's pinned Noise static public key: `noiseproto.Session` returns
`ErrStaticKeyMismatch` when the key presented in the handshake is not the
pinned one, so completing the handshake proves the peer holds the
corresponding private key. Note its limit, since overstating it would repeat
the error this section exists to correct: it proves **possession of the key
paired earlier**, not the identity of a handset — nothing about that key is
established to be hardware-bound, so a key copied off the phone is
indistinguishable there. The challenge-response step is what supplies the
hardware-bound half, on a key the chain vouches for.

Everything below concerns whether the check is APPLIED, which is independent of
what the check proves.

**A malformed stored fingerprint also fails closed.** `DecodeDeviceFingerprint`
distinguishes three states, and the distinction is the point:

| stored value | result |
|---|---|
| empty | `(nil, nil)` — no fingerprint policy configured, the legitimate first-pairing case |
| valid hex, exactly `DeviceFingerprintSize` bytes | the decoded fingerprint |
| anything else | `*InvalidDeviceFingerprintError`, and **no bytes** — never `(nil, nil)` |

Returning `nil` for a malformed value would hand the handshake the same "no
expected fingerprint" signal an unconfigured device gives it, silently omitting
the comparison instead of failing it. Corrupted authorization material must
never be less restrictive than the policy it corrupts.

Be precise about the size of that downgrade. `ExpectedRemoteStatic` is enforced
by Noise independently of the fingerprint, so dropping the fingerprint check
does **not** open the handshake to any device: it removes one of two checks,
leaving the pinned Noise key. The downgrade is from *pinned key plus matching
peer-asserted continuity data* to *pinned key alone*. Silently dropping a
configured check is worth refusing on its own terms — it does not need to be
the larger thing to justify failing closed.

Length is checked **before** decoding: the device always presents exactly
`DeviceFingerprintSize` bytes, so a wrong-length record can never match, and
refusing it here reports the stored record as unusable instead of letting the
handshake report a "mismatch" and accuse the device. It also bounds the work —
a corrupted config carrying a megabyte of valid hex is refused without
allocating half its size.

`InvalidDeviceFingerprintError` retains only a bounded prefix of the offending
value plus its true length, so holding the error does not hold the megabyte.
Its `Error` and `Unwrap` are nil-safe: the type is exported, so a downstream
package can construct one by hand, and an error that panics while being logged
converts a handled failure into an outage.

## Live attestation on a phone-initiated connection

Everything in the previous section is the laptop-as-INITIATOR case: this
host dials out (`PhoneKeyBackend.Connect`, `openDeviceSession`) and drives
`AttestOverSession`/`enforceReattestation` itself. `xkey device listen`
(BLE peripheral) and `xkey device relay` (TCP) are the opposite direction —
the phone dials in. That direction serves the full `remote.*` bridge, and
`ExpectedRemoteStatic` alone proves only that the peer holds the key paired
earlier (see above), never that it is hardware-bound, so a copied Noise key
would be sufficient without a liveness check.

Both `phone.TCPPairingConfig` and `phone.BLEPeripheralConfig` carry a
required `LiveAttest pairingproto.LiveAttestFunc`. Immediately after the Noise
handshake completes and before any request reaches `RequestHandler`, the
responder runs it: derives `pairingproto.AttestChannelBinding(session)`, builds a
`pairingproto.RPCExchange` from `pairing.InlineExchange` (raw send/receive
primitives — `tcpSend`/`tcpReceive` for TCP, `sendMessage`/
`receiveMessageTimeout` for BLE — since the responder has no independent
request-driving loop of its own at this point), and calls the verifier. A
`nil` `LiveAttest` refuses the connection outright
(`ErrLiveAttestationUnavailable`), matching `PhoneKeyBackend.proveLiveness`'s
own fail-closed contract on the initiator side; a verifier that returns an
error closes the connection before `RequestHandler` ever runs.

`cmd/xkey/cmd/device_session_shared.go`'s `newLiveAttestor` — the same
constructor `newPairedDeviceBackendConfig` uses for the initiator side — is the verifier both
`device listen` and `device relay` wire in. The wire content is
`local.attestDevice`: the responder is, for this one exchange, the
requester, exactly as for the other `local.*`
methods; the phone answers it the same way it answers an initiator-driven
reattestation.

`device relay` also pins the Noise handshake itself:
`TCPPairingConfig.ExpectedRemoteStatic` (mirroring
`BLEPeripheralConfig.ExpectedRemoteStatic`, and rejected at construction by
the same too-short/too-long check as `ErrPeripheralInvalidPin` —
`ErrTCPServerInvalidPin`) is set to the target paired device's stored Noise
static public key, so an unrelated initiator's handshake fails
(`ErrStaticKeyMismatch`) before the connection reaches the live-attestation
step at all.

## This host's device attestation (`remote.attestDevice`)

This section is about the attestation *this host* gives the phone, not the
phone's own attestation above (that one does carry `BootStateVerified`).

When the phone sends `remote.attestDevice`, `pairing.LaptopAttestor`
(`pkg/pairing/attestation.go`) answers with a TPM2 quote or with an error;
there is no other kind of device attestation. The quote result has `Format`
`tpm2` and `SecurityLevel` `hardware`, and carries the quoted PCRs, the quote
signature, the IAK and EK certificates the TPM has, and a boot hash over the
PCRs. `bootStateVerified` is not set: xkey has no reference PCR values to
compare the quote with, so it does not claim a verified boot state.

| Attestor result | When | JSON-RPC answer |
|---|---|---|
| TPM2 quote | The TPM opened and the mode is not `software` | Result |
| `ErrAttestationNoEvidence` / `pairingproto.ErrTPMNotConfigured` | Mode `software`, or no TPM device node on the host | -32010 |
| `ErrTPM2Required` | Mode `tpm2` and no usable TPM | -32010 |
| `pairingproto.ErrTPMUnavailable` | A TPM device node is present but the TPM would not open | -32009 |
| `ErrAttestationGenerationFailed` | The TPM2 quote failed | -32009 |
| `ErrInvalidAttestationNonce` | The request's nonce is not 32 bytes | -32602 |

The mapping is `attestDeviceErrorToRPC`
(`cmd/xkey/cmd/device_listen_handler.go`); its messages are fixed text, and
the cause is logged on this host.

## On-demand user verification

`local.verifyUser` is the desktop asking the phone to verify its user **now**
and prove it did, so the FIDO2 authenticator can mint a `pinUvAuthToken`
(CTAP 2.1 §6.5.5.7, `getPinUvAuthTokenUsingUvWithPermissions`). It is a
desktop-to-phone request on an established Noise session. The wire definition
is `go-xkms/pkg/pairingproto/verify_user.go`; the byte-exact values are pinned by
`go-xkms/pkg/pairingproto/attest_vectors_test.go`.

**The user-verification key (UVK).** The proof is a signature by a dedicated
key, never the DAK: the DAK signs without a prompt, which reconnect liveness
needs, and one key cannot do both. The phone MUST generate the UVK in Android
Keystore as:

| Property | Value |
|---|---|
| Algorithm | EC P-256, `PURPOSE_SIGN`, digest SHA-256 |
| User authentication | `setUserAuthenticationRequired(true)` with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG \| AUTH_DEVICE_CREDENTIAL)`: a timeout of 0, so every signature needs a fresh strong biometric or the device credential (PIN, pattern or password) |
| Attestation challenge | begins with `xkey-user-verification-v1`; trailing bytes are reserved for the prover |
| Hardware | TEE or StrongBox (StrongBox when available) |

The UVK is persistent but not an identity: Keystore can invalidate it, when a
new biometric is enrolled or the screen lock is removed, and the phone then
generates a new one. Because the desktop verifies the chain on every
use and persists nothing, a regenerated UVK needs no re-pairing.

**Request** (`LocalVerifyUserParams`):

| Field | Type | Value |
|---|---|---|
| `protocolVersion` | int | `2` |
| `nonce` | bytes (base64) | 32 fresh random bytes from the desktop |
| `rpName` | string, required | the relying party the token is for, 1 to 64 bytes of UTF-8 with no control character (`ValidateVerifyUserRPName`); bound into the transcript |

`rpName` is the CTAP `rpId` of the token request. A request whose permissions
are not RP-scoped carries no `rpId`; the desktop then names itself, `xkey`
(`phone.VerifyUserAuthenticatorName`). The 64-byte bound on `rpName` is the
length WebAuthn L2 §5.4.1 lets an authenticator truncate an RP name to; the
control-character rule keeps the name one line, so it cannot forge more of the
prompt. A name that breaks either rule is refused on both sides with
`ErrVerifyUserRPName` (`go-xkms/pkg/pairingproto/verify_user.go:91`), an RPC error on
the phone.

It carries no purpose and no channel binding, for the reason given for
`local.attestDevice` above: the purpose is fixed by the method, and each side
derives the binding from its own session.

**Transcript** (`BuildVerifyUserTranscript`). The version 2
transcript with the purpose `verify-user` and the UVK's fingerprint, followed
by SHA-256 of the RP name:

```
"xkey-attest-transcript-v1" || 0x0b || "verify-user"
                            || nonce(32) || channelBinding(32) || SHA-256(UVK SPKI)(32)
                            || SHA-256(rpName)(32)
```

The RP name is bound as WebAuthn L2 §6.1 binds the RP into authenticator data
through `rpIdHash`: a fixed-length hash, so the transcript needs no length
prefix, and a signature the user gave for one RP does not verify for another.
The vector for the RP name `example.com` is in `attest_vectors_test.go`
(SHA-256 `a47b57ba…aa141c`).

`channelBinding` is `pairingproto.ComputeAttestChannelBinding` over this
session. The phone shows the user-authentication prompt naming `rpName` (a
`BiometricPrompt` allowing `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, with a
`CryptoObject` wrapping the UVK `Signature`) and signs the transcript as
`SHA256withECDSA`, ASN.1 DER.

**Result** (`LocalVerifyUserResult`):

| Field | Type | Value |
|---|---|---|
| `protocolVersion` | int | `2` |
| `certificateChain` | array of bytes (base64 DER) | the UVK's attestation chain, leaf first |
| `signature` | bytes (base64) | the UVK's signature over the transcript |
| `signatureAlgorithm` | string | `ES256` |

A cancelled prompt, a lockout or a missing UVK is an RPC error, never a result.
Each refusal has its own code, which `pairingproto.MapVerifyUserRPCError`
maps to a typed error and `PhoneKeyBackend.VerifyUser` returns:

| Refusal | Code | Typed error |
|---|---|---|
| The user cancelled the prompt | `-32001` `ErrorCodeUserCancelled` | `ErrUserCancelled` |
| No strong biometric and no device credential enrolled | `-32041` `ErrorCodeVerifyUserNotEnrolled` | `ErrUserVerificationNotEnrolled` |
| User authentication locked out | `-32042` `ErrorCodeVerifyUserLockout` | `ErrUserVerificationLockout` |
| The phone is not paired with this desktop | `-32043` `ErrorCodeNotPaired` | `ErrNotPaired` |

**Desktop verification.** The desktop mints nothing unless every check passes,
in this order. Steps 2 to 7 are the library decision `userverify.Verify`
(`go-xkms/pkg/attestation/userverify/userverify.go:120`, re-exported by
`go-xkms/sdk/go/userverify`); step 1 is the exchange, `attestation.NewUserVerifier`
(`pkg/attestation/verify_user.go:51`).

1. The response echoes the request's `id` and `generation`, and carries no
   RPC error.
2. `protocolVersion` is 2; anything else is `ErrAttestProtocolDowngrade`.
3. The chain verifies to a trusted Android hardware root with the DAK's
   policy, `VerifyAndroidDeviceKey`: TEE or StrongBox, locked and verified
   boot, generated origin, signing purpose, an allowed application. Every
   certificate of the presented and the verified chain, the anchor included,
   is checked against Google's attestation certificate revocation status list
   (`go-xkms/docs/references/android-key-attestation.md` §Certificate revocation status
   list; `CheckRevocation`, `go-xkms/pkg/attestation/android/revocation.go:303`). A
   `REVOKED` or `SUSPENDED` entry is `ErrAndroidCertificateRevoked`. The list
   comes from `phone.attestation_status_file` when set, else is fetched from
   `phone.attestation_status_url` (default Google's
   `https://android.googleapis.com/attestation/status`) and cached for the
   freshness the response allows (RFC 9111 §4.2); `attestation.RevocationSource`
   (`pkg/attestation/revocation.go:34`) resolves it. The check fails
   closed: no source is `ErrNoAndroidRevocationSource`
   (`go-xkms/pkg/attestation/android_device.go:86`), and a list that cannot be read or
   fetched fresh is `ErrAndroidStatusListUnavailable`; there is no fail-open
   setting.
4. The leaf's attestation challenge begins with `xkey-user-verification-v1`
   (`VerifyUserVerificationGenesisChallenge`), so a DAK chain cannot stand in
   for a UVK.
5. The leaf's `teeEnforced` list requires a fresh user authentication on every
   use: `userAuthType` (tag 504) is `1` (device credential), `2` (biometric)
   or `3` (either), and `0` or any other bit is
   `ErrAndroidKeyUserAuthTypeNotUserVerification`
   (`go-xkms/pkg/attestation/android/device.go:179`); `authTimeout`
   (tag 505) and `allowWhileOnBody` (tag 506) are absent, and `noAuthRequired`
   (tag 503) is absent from both lists.
6. The transcript is rebuilt (`BuildVerifyUserTranscript`) from the nonce and
   RP name the desktop sent, the binding it derived and the fingerprint of the
   verified leaf, and the signature verifies
   under the leaf as ES256 on P-256 (`VerifyAttestChallengeSignature`).
7. The challenge is answered once: a nonce is consumed by its first
   verification, and one that has outlived the prompt's timeout is refused.

**Learning the key, and the version rule.** The UVK chain travels in every
result and is verified every time, so the desktop learns the key on first use
and keeps nothing. The pairing record does not change and
`attestation_protocol_version` stays 2. A later revision that pins the UVK
fingerprint in the pairing record changes the record and must bump that
version, with the same only-moves-up rule.

**Minting the token.** `PhoneKeyBackend` implements
`keybackend.UserVerifier`: its `VerifyUser` runs `local.verifyUser` over the
connected session through `PhoneKeyBackendConfig.VerifyUser`, which
`newPairedDeviceBackendConfig` (`cmd/xkey/cmd/device_session.go`) sets to
`attestation.NewUserVerifier` over the pairing attestation trust. A backend
without that function refuses with `ErrUserVerifierUnavailable`. When the key
backend is a `UserVerifier`, `getInfo` reports `uv` and `pinUvAuthToken`, and
clientPIN subcommand `0x06` calls `VerifyUser` with the request's `rpId`
before it mints the token (`go-xkms/pkg/fido2/authenticator/cmd_clientpin.go:919`). A refusal spends one `uvRetries`
and answers `CTAP2_ERR_UV_INVALID`, or `CTAP2_ERR_UV_BLOCKED` once the retries
are spent; a cancelled request spends none.

**Trust and revocation.** The chain is built from the presented certificates
with the pool from `attestation.LoadTrust` as anchors: the embedded Google
Hardware Attestation roots and the trust store's `PurposeAndroidHardware`
certificates (`go-xkms/pkg/attestation/android/extension.go:918`,
`go-xkms/pkg/attestation/truststore/classify.go:46`); no intermediate is pinned. Every
chain certificate is then checked against the revocation status list, as step
3 describes.

Status: shipped on the desktop. The wire definition (`go-xkms/pkg/pairingproto/verify_user.go:106`),
the verifier (`go-xkms/pkg/attestation/userverify/userverify.go:120`, through
`go-xkms/sdk/go/userverify`), its exchange (`pkg/attestation/verify_user.go:51`), the phone backend
(`pkg/phone/phone.go:840`) and the authenticator path
(`go-xkms/pkg/fido2/authenticator/cmd_clientpin.go:919`) are in place, tested end
to end against the `attesttest` phone (`device_session_verify_user_test.go`);
the authenticator accepts UV tokens when its key backend is a
`UserVerifier`.
The UVK accepts biometric or device credential (`userAuthType` 1, 2 or 3), and
the request names the RP, bound into the transcript. The desktop
persists nothing about the UVK. The phone side lives in xkey-android.

## Configuration

Pairing keys and the expected device fingerprint, from a completed pairing.
Transport selection is USB AOA, TCP relay (`tcp_transport.go`) or BLE.
`transport.Config.Timeout` maps to the USB operation timeout. The relay
server's bind address is `phone.relay_listen_address` in the unified config
(`pkg/config`, validated as `host:port`; `XKEY_PHONE_RELAY_LISTEN_ADDRESS`),
resolved by `xkey device relay` as flag (`--listen`) over configuration over
the built-in default, `127.0.0.1:8444` — loopback only. Reachable from the network
needs an explicit non-loopback address. TCP is off by default: `xkey device relay`
binds nothing and returns an error unless `--enable-tcp` or
`phone.tcp_transport_enabled` turns it on.

Device-side policy: `device_enrollment_policy.go`, `sharing_policy.go`.

## Persistence

The pairing — both static public keys and the device fingerprint — is persisted
on both sides. Everything else is session state and does not survive a
disconnect.

### The paired-device record — one owned type

`pairing.PairedDevice` (`pkg/pairing/device.go`) is the **one** record
type for a paired device, and it is what the CLI's `devices.yaml` and the
GUI's mirror of that same file both read and write.
`cmd.PairedDevice` (`cmd/xkey/cmd/device.go`) and `services.phoneConfigDevice`
(`pkg/gui/services/phone_service.go`) are type aliases to
`pairing.PairedDevice`, not separate definitions, so the CLI and GUI cannot
drift apart — a drift that drops `attestation_protocol_version` makes a
CLI-paired challenge-response device reconnect through the GUI as if it had
never been attested. Every persisted field carries both a `yaml` and a `json` tag; the
`yaml` tags are byte-compatible with the CLI record
(`cmd/xkey/cmd/device_record_roundtrip_test.go`) and content-identical to the
GUI record (`pkg/gui/services/phone_record_roundtrip_test.go`).

Two fields exist only because the GUI populates them —
`PairedDeviceAttestationSnapshot` (`LastAttestation`, the last successful
attestation result, kept for auto-refresh and "pin as policy" without a fresh
BLE round trip) and `PairedDeviceAttestationPolicy` (`AttestationPolicy`, a
per-device baseline the GUI pins later attestations against) — and `IsBackend`
marks a device usable as a key backend. The CLI does not set any of the
three; it round-trips them unchanged, so a CLI-driven save (pairing,
re-attestation) preserves what the GUI set.

The GUI's Wails-facing view model (`services.PairedDevice`, JSON only — never
the persisted YAML shape) is a pure projection, `services.deviceView(d
pairing.PairedDevice, connected bool) PairedDevice`, never a parallel
definition. `pkg/gui/services/device_view_fieldset_test.go` reflects both
types' field sets and fails if a field is added to either one without an
explicit decision recorded for it — either a projection into the view or an
entry on the reviewed persisted-only allowlist — which is a general
mechanism, not a pin on today's field list.

`attestation.DeviceBindingFor(d pairing.PairedDevice) DeviceBinding` and
`attestation.ApplyVerifiedAttestation(d *pairing.PairedDevice, result
*Result)` (`pkg/attestation/device.go`) build a device's `DeviceBinding`
and record a verified attestation result on it. They live in
`pkg/attestation` rather than as methods on `pairing.PairedDevice` because
`pkg/attestation` already imports `pkg/pairing` to build `DeviceBinding`'s
contents; the reverse import would cycle. Neither function reads
or writes `LocalNoisePrivateKey`, sealed or not — the binding is built
from the public identity fields only.

### `LocalNoisePrivateKey` custody — sealed, never plaintext

The field holds one of two forms, told apart by a prefix and nothing else:

```go
const NoiseKeySealedPrefix = "xkey-noise-sealed-v1:"  // pkg/pairing/noise_key_seal.go

func IsSealedNoiseKey(stored string) bool
func SealLocalNoiseKey(barrier NoiseKeyBarrier, priv []byte) (string, error)
func UnsealLocalNoiseKey(barrier NoiseKeyBarrier, stored string) (*secure.Buffer, error)

type NoiseKeyBarrier interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}
```

- **Sealed** (a barrier on this host): `NoiseKeySealedPrefix` + base64 of the private scalar
  encrypted under the barrier's master key. `*xkms.Barrier` (`go-xkms/sdk/go`; go-qrdb's
  `StorageBarrier`) satisfies `NoiseKeyBarrier` directly — the same two
  methods its own `Put`/`Get` call to encrypt a KV entry at rest, so a key
  sealed this way is protected exactly like every other secret this stack
  keeps under the barrier, without going through the KV-store surface (the
  private scalar stays embedded in the `devices.yaml` record rather than
  becoming its own storage entry).
- **No barrier** (no barrier on this host): raw base64 of the private
  scalar, no prefix.

`UnsealLocalNoiseKey` picks which form it expects from barrier presence
alone, not from the stored value: a non-nil barrier means the record must be
sealed, a nil barrier means it must be plaintext. A record in the
other form is refused with `ErrNoiseKeyFormMismatch` — there is no migration
between the two forms; the operator re-pairs the device
so a fresh record is written in the form that matches this host's current
barrier state. The unsealed material never exists as a Go string:
`SealLocalNoiseKey` takes the raw scalar as `[]byte` (lent by
`bootstrap.WithNoisePrivateKey` straight from the `bootstrap.NoiseStaticKey`'s go-enclave
`MemoryEnclave`, valid only for that borrow) and `UnsealLocalNoiseKey`
returns a `go-xkms/sdk/go/secure.Buffer`, mlocked and wiped on `Destroy`.

#### The barrier-absent case degrades, it does not refuse

`SealLocalNoiseKey`/`UnsealLocalNoiseKey` above are about one *value*: given a
barrier or not, seal or read accordingly, refuse a sealed value with no
barrier. What a **whole host** does when it has never run `xkey barrier init`
is a policy question one level up, decided per surface:

- **No barrier initialized on this host at all**: never refused. `Pair`
  writes the plaintext form and logs `slog.Warn` once, pointing at
  `xkey barrier init`; `Connect`/`device listen`/`device relay`/`device attest-device`
  read a (necessarily plaintext) record the same way; the three CLI commands log
  the same warning.
- **A barrier exists but cannot currently be opened** (sealed — an app lock
  — or the CLI wasn't given a working password): still refused
  (`ErrPhoneBarrierRequired` / `ErrDeviceBarrierUnsealFailed`, or
  `ErrDeviceBarrierPasswordRequired` when no password was given). The operator
  chose to protect this key by initializing a barrier; a locked one is not
  consent to fall back to plaintext.

The GUI's `PhoneService.resolveNoiseKeyBarrier()` and the CLI's
`openDeviceBarrier` are what draw this line, each returning a three-way
result — open, none-configured, or exists-but-unavailable — rather than the
two-way "have a barrier or don't" that `SealLocalNoiseKey` itself sees:

```go
// pkg/gui/services/phone_service.go
func (s *PhoneService) resolveNoiseKeyBarrier() (barrier pairing.NoiseKeyBarrier, noBarrierConfigured bool)
func (s *PhoneService) sealOrWarnLocalNoiseKey(deviceName string, priv []byte) (string, error)

// cmd/xkey/cmd/device_barrier_shared.go -- no build tag:
// `xkey device relay` needs it too, and neither function touches Bluetooth.
func openDeviceBarrier(cmd *cobra.Command) (pairing.NoiseKeyBarrier, func(), error)
func sealOrWarnLocalNoiseKey(logger *slog.Logger, deviceName string, barrier pairing.NoiseKeyBarrier, priv []byte) (string, error)
```

`resolveNoiseKeyBarrier` tells "none configured" apart from
"exists but sealed" using `BarrierService.rootKeyAbsent()` (no root key
on disk, regardless of seal state; a failed lookup does not count as absent) and
`IsUnsealed()` (the barrier is currently open) together — `GetBarrier()` alone cannot: `BarrierService`
keeps its underlying `*xkms.Barrier` object across a `Seal()` call so a later
`Unseal()` can reuse it, so `GetBarrier()` stays non-nil for a sealed barrier
too. `noiseKeyBarrier()` (the read-only accessor `Connect` uses) checks
`IsUnsealed()` for the same reason, even though it does not need to
distinguish *why* a barrier is unavailable the way `resolveNoiseKeyBarrier`
does. On the CLI, `openDeviceBarrier` checks for the root key with
`barrierRootKeyExists`, then unseals the barrier.

**Custody per surface:**

| Surface | Where | Barrier source | No barrier configured | Exists but sealed |
|---|---|---|---|---|
| GUI `Pair`/`Connect` | `pkg/gui/services/phone_service.go` | `PhoneService.SetBarrierService`, re-resolved on every use so an app lock/unlock is honoured | plaintext; `Pair` logs one `slog.Warn` | `Pair` refuses (`ErrPhoneBarrierRequired`); `Connect` refuses a sealed record (`ErrPhoneMissingKeys`) |
| CLI `device pair`, `device listen`, `device relay`, `device attest-device` | `cmd/xkey/cmd/device_barrier_shared.go` (`openDeviceBarrier`) | `--barrier-password-stdin`/`--barrier-password-file` flags, then `XKEY_BARRIER_PASSWORD`; resolved before the devices file is even read | plaintext + one `slog.Warn` | refuses (`ErrDeviceBarrierPasswordRequired` with no password, else `ErrDeviceBarrierUnsealFailed`) |
| Every other device-backed command (OATH sync, backup, sharing, re-attest, phone enrollment, FIDO2 phone backend) | `cmd/xkey/cmd/device_session_shared.go` (`unsealDeviceLocalKey`, behind `openDeviceSession`/`newPairedDeviceBackendConfig`) | `XKEY_BARRIER_PASSWORD` only, opened and closed around the one unseal; the FIDO2 phone backend uses the barrier `xkey fido2` opened, when there is one | unaffected — a plaintext record needs no barrier | refuses (only reached for an already-sealed record, which always needs a barrier) |

**No migration.** A device's record stays in whichever form it was written
in until the operator re-pairs it. There is no reseal-on-use: a
plaintext record on a host that later gets a barrier initialized is not
transparently upgraded to the sealed form by `Connect`, `device listen`, or
`device attest-device` — those return `ErrNoiseKeyFormMismatch`
(surfaced as `ErrPhoneMissingKeys` on the GUI side) once the barrier is
open, telling the operator to re-pair. Re-pairing (`xkey device pair` /
the GUI pairing flow) always writes the form that matches the barrier state
at pairing time, via `sealOrWarnLocalNoiseKey`.

## Test strategy

- **Unit** — `pkg/pairing` per-protocol suites.
- **Transport** — `go-xkms/pkg/api/transport/usb/transport_test.go`.
- **Android compatibility** — the compat suites that fix the cipher suite; these
  are what make a unilateral protocol change fail loudly.
- **Command flow** — `cmd/xkey/cmd/device_pair_flow_test.go` (build tag
  `ble`) drives `runDevicePair` itself against an `attesttest.Phone` on a
  memory transport, through the command's seams (`pairingSeams`: transport,
  devices file, attestation trust, barrier). It proves the wiring the helper tests
  cannot: under the default policy a failed attestation returns before the
  devices file is written; with the user plane opted in, the record is saved
  with the Noise identity and no attestation claim; a verified attestation
  is recorded with the phone's own fingerprint.
- **End to end** — [docs/testing/phone-handset.md](../testing/phone-handset.md) is the manual procedure on a real phone. [docs/testing/phone-e2e.md](../testing/phone-e2e.md) covers the TCP and emulator tests.

## Observability

The USB transport logs under `component=sdk_usb_transport` and reports a
successful connect. The events worth surfacing are the handshake outcome and a
fingerprint mismatch — the second is a security event, not a connectivity
problem, and it looks like a connection failure if nothing distinguishes it.
