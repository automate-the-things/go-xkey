# Virtual FIDO2 Authenticator — Engineering Contract

> **Status: NORMATIVE** · Feature: `virtual-authenticator` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### `go-xkms/pkg/fido2/uhid`

Linux UHID device creation and the HID report wire format:
`uhid_linux.go` (real), `uhid_stub.go` (non-Linux builds), `types.go`,
`serialize.go`, `errors.go`.

### `go-xkms/pkg/fido2/authenticator`

The CTAP2 implementation. One file per command:

| Command | File |
|---|---|
| `authenticatorMakeCredential` | `cmd_makecredential.go` |
| `authenticatorGetAssertion` | `cmd_getassertion.go` |
| `authenticatorGetInfo` | `cmd_getinfo.go` |
| `authenticatorClientPIN` | `cmd_clientpin.go` |
| `authenticatorCredentialManagement` | `cmd_credmgmt.go` |
| `authenticatorConfig` | `cmd_config.go` |
| `authenticatorReset` | `cmd_reset.go` |
| `authenticatorLargeBlobs` | `cmd_largeblobs.go` |
| `authenticatorGetNextAssertion` | `cmd_getassertion.go` |
| `authenticatorSelection` | `authenticator.go`, `selection_presence.go` |

Supporting: `authenticator.go`, `authdata.go`, `crypto.go`, `config.go`,
`types.go`, `errors.go`, `hid_adapter.go`, `pin_protocol.go`,
`pin_protocol_v1.go`, `pin_protocol_v2.go`, `pin_verifier.go`,
`pin_mismatch.go`, `policy.go`, `token.go`, `so_pin.go`, `attestation.go`,
`user_presence.go`, `user_presence_auto.go`, `user_presence_interactive.go`,
`selection_presence.go`, `hid_dispatcher.go`, `drain_unix.go`,
`drain_windows.go`, `rp_policy.go`, `rp_policy_backend.go`,
`rp_policy_entity.go`, `rp_policy_memory.go`, `rp_policy_update.go`, `doc.go`.

Extensions: `ext_hmac_secret.go`, `ext_deviceconfig.go`.

Storage seams: `storage.go` (the `StatefulCredentialStorage`
interface), `cmd_reset.go` (the `ListableStorage` / `ClearableStorage`
interfaces), `storage_memory.go`
(`NewMemoryStorage`, the `--storage memory` default), `storage_backend.go`
(`BackendStorage`, adapting any `xkms.StorageBackend` — file or
barrier — to credential storage; this is the one type both the GUI and the
standalone daemon construct, so there is no separate DAO-backed store to
diverge from it), and `dao_rp_policy_store.go` (RP policy storage; unrelated
to credentials).

Key material: `key_manager.go`, `key_wrapper.go`, `keybackend/`.

PIN state lives on the authenticator as `state.PINHash` with a fixed
`PINHashSize` (`cmd_clientpin.go:89`), and `key_manager.go:465` carries a
`PINSyncPending` path that re-initializes the user PIN when a sync was deferred.

### `go-xkms/pkg/fido2/authenticator` — exported Go surface

Constructor: `authenticator.go:264` `NewAuthenticator(config *Config) (*Authenticator, error)`.
Returns `ErrUserPresenceHandlerRequired` (`user_presence.go:28`) when
`config.UserPresenceHandler` is nil.

#### `Config` fields (`config.go:338`)

| Field | Type | Effect |
|---|---|---|
| `AAGUID` | `[16]byte` | attestation GUID reported in `getInfo` |
| `SupportedAlgorithms` | `[]int` | COSE algorithms advertised/accepted (default `[ES256]`) |
| `MaxCredentials` | `int` | cap on stored credentials (default 100) |
| `MaxResidentCredentials` | `int` | cap on discoverable credentials, must not exceed `MaxCredentials` (default 25) |
| `PINMinLength` | `int` | minimum PIN length (default 4, the CTAP2 floor) |
| `PINMaxRetries` | `int` | PIN attempts before lockout (default 8) |
| `EnablePIN` | `bool` | enables PIN-based user verification (default true) |
| `EnableResidentKey` | `bool` | enables discoverable credentials (default true) |
| `EnableCredentialManagement` | `bool` | enables `authenticatorCredentialManagement` (default true) |
| `EnableHMACSecret` | `bool` | enables the `hmac-secret` extension (default true) |
| `AlwaysUV` | `bool` | forces UV on every operation regardless of RP request (default false) |
| `UserPresenceHandler` | `UserPresenceHandler` | required — no default; see the constructor error above |
| `TokenInitWindow` | `time.Duration` | trust-on-first-use window for establishing the SO PIN; `0` selects `DefaultTokenInitWindow` and it cannot be disabled |
| `UserPresenceTimeout` | `time.Duration` | timeout for an interactive presence/verification request (default 30s) |
| `RequireUserPresence` | `bool` | require a touch even after a verified PIN, like hardware keys (default false) |
| `EnableUserIntentCheck` | `bool` | prompts for presence before returning `ErrPINRequired`, so a user can decline and fall through to another key (default false) |
| `KeyBackend` | `keybackend.FIDO2KeyBackend` | pluggable key backend; nil uses the `crypto.go` path, which generates and signs credential keys in process (`GenerateCredentialKey`, `Sign`) |
| `AttestationFormat` | `string` | `none`, `packed`, or `tpm`; an unprovisioned or uncertified attestation key falls back to `none` (default `none`) |
| `Storage` | `CredentialStorage` | required; must be set before `Validate()` |
| `Logger` | `*slog.Logger` | structured logging for CTAP2 commands; nil disables it |
| `OnCredentialCreated` | `func(cred *StoredCredential)` | callback after `MakeCredential` stores a new credential |
| `OnAssertionCompleted` | `func(rpID string)` | callback after a successful `GetAssertion`; used by AutoFill to suppress refiring |
| `UnifiedPIN` | `bool` | propagates the host PIN service's user PIN to this authenticator's CTAP2 PIN hash on set/change/verify |
| `PolicyIntegrityProvider` | `PolicyIntegrityProvider` | HMAC-signs and verifies the policy fields the Security Officer controls (`PolicyFields`) |
| `RPPolicyStore` | `RPPolicyStore` | per-RP policy storage |
| `Transports` | `[]string` | transports advertised in `getInfo` |
| `EnableEnterpriseAttestation` | `bool` | enables enterprise attestation |
| `EnableLargeBlobs` | `bool` | enables the `authenticatorLargeBlobs` command |
| `MaxLargeBlobArray` | `int` | max size of the large-blob array |
| `FirmwareVersion` | `uint32` | reported in `getInfo` key `0x0E`; encoded `major*10000 + minor*100 + patch` (default 0, not reported) |

#### Exported `*Authenticator` methods

| Method | Location | Purpose |
|---|---|---|
| `Close` | `authenticator.go:703` | releases authenticator resources |
| `ProcessCBOR` | `authenticator.go:532` | dispatches one raw CTAP2 CBOR command |
| `ProcessCBORWithContext` | `authenticator.go:559` | same, with cancellation/deadline; holds `cmdMu` for the whole call |
| `MakeCredential` | `cmd_makecredential.go:1497` | in-process `authenticatorMakeCredential` |
| `HandleMakeCredential` | `cmd_makecredential.go:194` | handles one raw CBOR `authenticatorMakeCredential` request |
| `GetAssertion` | `cmd_getassertion.go:1472` | in-process `authenticatorGetAssertion` |
| `ClearAssertionState` | `cmd_getassertion.go:1309` | drops `getNextAssertion` enumeration state |
| `SetPINVerifier` | `authenticator.go:386` | installs a `PINVerifier` |
| `SetAuditLogger` | `authenticator.go:408` | installs the `AuditLogger` for credential creation and the first PIN |
| `SetFIDO2PINHash` | `authenticator.go:417` | sets the CTAP2 PIN hash directly (unified-PIN path) |
| `SyncPINHash` | `authenticator.go:443` | re-syncs the PIN hash after a deferred change |
| `SetInitialPIN` | `cmd_clientpin.go:521` | in-process counterpart of `setPIN`; refuses with `ErrPINAlreadySet` if one exists |
| `IsPINSet` | `authenticator.go:919` | reports whether a user PIN is configured |
| `PINRetries` | `authenticator.go:954` | remaining PIN attempts |
| `GetPinUvAuthToken` | `cmd_clientpin.go:1651` | returns the current `pinUvAuthToken` |
| `VerifyPinUvAuthToken` | `cmd_clientpin.go:1748` | verifies a token's HMAC over `clientDataHash` |
| `AuthorizePinUvAuthToken` | `cmd_clientpin.go:1774` | checks and consumes a token for a permission/RP |
| `CanAuthorizePinUvAuthToken` | `cmd_clientpin.go:1807` | checks without consuming |
| `IsTokenInitialized` | `token.go:111` | reports whether the SO PIN has been established |
| `TokenFlags` | `token.go:119` | PKCS#11-style `CKF_TOKEN_INITIALIZED` / `CKF_SO_PIN_*` view |
| `InitializeToken` | `token.go:176` | establishes the SO PIN (`xkey fido2 init-token`) |
| `ChangeSOPIN` | `token.go:219` | replaces the SO PIN, proving the current one (`xkey fido2 change-so-pin`) |
| `UnlockSO` | `token.go:254` | authenticates the Security Officer for the current process |
| `AttestationCSR` | `attestation.go:172` | generates the attestation key and its CSR (`xkey fido2 provision-attestation`) |
| `InstallAttestationCertificate` | `attestation.go:212` | installs the CA-issued chain onto the device |
| `GetKeyManager` | `authenticator.go:462` | returns the `KeyManager` |
| `PolicyManager` | `authenticator.go:468` | returns the `PolicyManager` |
| `RPPolicyStore` | `authenticator.go:474` | returns the configured `RPPolicyStore` |
| `Storage` | `authenticator.go:960` | returns the configured `CredentialStorage` |
| `Config` | `authenticator.go:748` | returns the effective `*Config` |
| `GetState` / `State` | `authenticator.go:435`, `authenticator.go:905` | returns the live `*AuthenticatorState` |
| `AAGUID` | `authenticator.go:912` | returns the configured AAGUID |
| `SetOnCredentialCreated` | `authenticator.go:731` | installs the credential-created callback |
| `SetOnAssertionCompleted` | `authenticator.go:741` | installs the assertion-completed callback |
| `SetEnableUserIntentCheck` | `authenticator.go:756` | toggles `EnableUserIntentCheck` at runtime |
| `SetRequireUserPresence` | `authenticator.go:763` | toggles `RequireUserPresence` at runtime |
| `SetAlwaysUV` | `authenticator.go:770` | toggles `AlwaysUV` at runtime |
| `SetUserPresenceHandler` | `authenticator.go:782` | swaps the presence handler, returns the previous one |
| `UserPresenceHandler` | `authenticator.go:791` | returns the current presence handler |
| `HasMatchingCredentials` | `authenticator.go:834` | inspects a raw command for matching credentials without executing it |
| `NeedsPINBeforeTouch` | `authenticator.go:878` | reports whether a command needs the PIN before requesting presence |

#### Storage and key-backend interfaces

| Interface | Location | Contract |
|---|---|---|
| `CredentialStorage` | `config.go:77` | `Store`/`Load`/`LoadByRPID`/`Delete`/`Count`/`CountDiscoverable` |
| `CredentialIndexer` | `config.go:107` | optional in-memory credProtect index for fast existence checks |
| `StatefulCredentialStorage` | `storage.go:48` | `CredentialStorage` plus `SaveState`/`LoadState`/`Close` |
| `ListableStorage` | `cmd_reset.go:212` | optional `ListAll() ([][]byte, error)` |
| `ClearableStorage` | `cmd_reset.go:204` | optional `Clear() error` |
| `RPPolicyStore` | `rp_policy.go:54` | `SetPolicy`/`UpdatePolicy`/`GetPolicy`/`DeletePolicy`/`ListPolicies` |
| `KeyHandle` | `go-xkms/pkg/fido2/authenticator/keybackend/keybackend.go:71` | opaque key reference: `CredentialID`/`Algorithm`/`BackendID` |
| `FIDO2KeyBackend` | `go-xkms/pkg/fido2/authenticator/keybackend/keybackend.go:116` | `Type`/`Capabilities`/`HandlesUserVerificationFor`/`HandlesUserPresenceFor`/`GenerateCredentialKey`/`Sign`/`LoadKey`/`DeleteKey`/`ExportPrivateKey`/`ImportPrivateKey`/`Close` |
| `FIDO2AttestingKeyBackend` | `go-xkms/pkg/fido2/authenticator/keybackend/keybackend.go:167` | `FIDO2KeyBackend` plus `GenerateAttestationKey`/`GetAttestationStatement`/`AttestationCertificateChain` |
| `UserVerifier` | `go-xkms/pkg/fido2/authenticator/keybackend/keybackend.go:185` | optional `VerifyUser`: verifies the user on demand |

Concrete implementations: `BackendStorage` (`storage_backend.go`, over any
`xkms.StorageBackend`), `MemoryStorage` (`storage_memory.go`),
`MemoryRPPolicyStore` (`rp_policy_memory.go`), `BackendRPPolicyStore`
(`rp_policy_backend.go`), `DAORPPolicyStore` (`dao_rp_policy_store.go`).

#### Exported error sentinels

The table below groups the package's sentinels by defining file with
representative names. `errorToStatus` (below) is the map from
sentinel to CTAP2 status byte for every one of them.

| File | Count | Representative sentinels |
|---|---|---|
| `errors.go` | 33 | `ErrInvalidCommand`, `ErrInvalidParameter`, `ErrCredentialNotFound`, `ErrOperationDenied`, `ErrPINRequired`, `ErrPINInvalid`, `ErrPINBlocked`, `ErrUserPresenceRequired`, `ErrUserVerificationRequired`, `ErrCredentialExcluded` |
| `storage.go` | 7 | `ErrStorageClosed`, `ErrCredentialExists`, `ErrStateNotFound`, `ErrInvalidCredentialID`, `ErrInvalidRPIDEmpty` |
| `rp_policy.go` | 5 | `ErrRPPolicyNotFound`, `ErrRPPolicyInvalidRPID`, `ErrRPPolicyNil`, `ErrRPPolicyStoreClosed`, `ErrRPBlocked` |
| `so_pin.go` | 7 | `ErrSOPINRequired`, `ErrSOPINInvalid`, `ErrSOPINBlocked`, `ErrSOPINAuthBlocked`, `ErrSOPINNotSet`, `ErrSOPINPolicyViolation`, `ErrSOPINAlreadySet` |
| `token.go` | 2 | `ErrTokenUninitialized`, `ErrTokenInitWindowClosed` |
| `key_manager.go` | 9 | `ErrKeyManagerAlreadyInitialized`, `ErrKeyManagerLocked` |
| `user_presence.go` | 6 | `ErrUserPresenceHandlerRequired`, `ErrUserPresenceDenied`, `ErrUserPresenceTimeout` |
| `cmd_clientpin.go` | 6 | ClientPIN subcommand errors (e.g. `ErrPINNotSet`, `ErrUnsupportedPINProtocol`) |
| `cmd_config.go` | 7 | `authenticatorConfig` subcommand errors |
| `cmd_credmgmt.go` | 6 | `ErrCredMgmtNotEnabled`, `ErrNoEnumerationInProgress` and related |
| `cmd_getassertion.go` | 8 | GetAssertion request-validation errors |
| `cmd_makecredential.go` | 10 | MakeCredential request-validation errors |
| `cmd_largeblobs.go` | 10 | `ErrLargeBlobs*` family |
| `ext_hmac_secret.go` | 4 | `ErrHMACSecretUserPresenceRequired`, `ErrHMACSecretInvalidInput`, `ErrHMACSecretSaltAuthMismatch`, `ErrHMACSecretInvalidSalt` |
| `ext_deviceconfig.go` | 3 | `deviceConfig` extension errors |
| `pin_protocol.go` / `pin_protocol_v1.go` | 9 | PIN protocol negotiation errors |
| `key_wrapper.go` | 7 | key-wrap/unwrap errors |
| `hid_adapter.go` | 6 | CTAPHID transport errors |
| `attestation.go` | 2 | `ErrAttestationCertNotIssuedForKey`, `ErrAttestationChainInvalid` |
| `authenticator.go` | 5 | top-level construction/processing errors |
| `authdata.go` | 9 | authenticator-data errors |
| `crypto.go` | 10 | crypto errors |
| `config.go` | 10 | config-validation errors |
| `rp_policy_update.go` | 2 | policy-update errors |

#### CTAP2 status mapping

`errorToStatus` (`authenticator.go:984`, called from `errorResponseFromError`,
`authenticator.go:978`) maps every sentinel above to one of the exported
`Status*` byte constants (`authenticator.go:47` onward) via `errors.Is`, with
`StatusOtherError` (`0x7F`) as the default for anything unmapped. Groups:

| Status | Sentinels mapped to it |
|---|---|
| `StatusPINRequired` | `ErrPINRequired`, `ErrSOPINRequired`, `ErrKeyManagerLocked` |
| `StatusPINInvalid` | `ErrPINInvalid`, `ErrSOPINInvalid` |
| `StatusPINBlocked` | `ErrPINBlocked`, `ErrSOPINBlocked` |
| `StatusPINNotSet` | `ErrPINNotSet`, `ErrSOPINNotSet` |
| `StatusPINPolicyViolation` | `ErrPINPolicyViolation`, `ErrSOPINPolicyViolation` |
| `StatusPINAuthInvalid` / `StatusPINAuthBlocked` | `ErrPINAuthInvalid` (wrapped by `ErrHMACSecretSaltAuthMismatch`) / `ErrPINAuthBlocked`, `ErrSOPINAuthBlocked` |
| `StatusNotAllowed` | `ErrSOPINAlreadySet`, `ErrKeyManagerAlreadyInitialized`, `ErrTokenUninitialized`, `ErrTokenInitWindowClosed` |
| `StatusOperationDenied` | `ErrOperationDenied`, `ErrRPBlocked`, `ErrAttestationUnavailable`, `ErrEnterpriseAttestationNotEntitled`, `ErrUserPresenceDenied` |
| `StatusUnsupportedOption` | `ErrAttestationOverrideUnsupported`, `ErrUnsupportedOption` (wrapped by `ErrHMACSecretUserPresenceRequired`) |
| `StatusIntegrityFailure` | `ErrPolicyTamperLocked`, `ErrPolicyTampered`, `ErrLargeBlobsChecksumInvalid` |
| `StatusNoCredentials` | `ErrCredentialNotFound`, `ErrNoCredentials`, `ErrNoEnumerationInProgress` |
| `StatusUserActionTimeout` / `StatusKeepaliveCancel` | `ErrUserPresenceTimeout` / `context.Canceled` |
| `StatusUPRequired` / `StatusUVBlocked` | `ErrUserPresenceRequired` / `ErrUserVerificationRequired`, `ErrUVBlocked` |
| `StatusUVInvalid` | `ErrUVInvalid` |
| `StatusCredentialExcluded` | `ErrCredentialExcluded` |
| `StatusUnsupportedExtension` | `ErrUnsupportedExtension` |
| `StatusMissingParameter` | `ErrMissingClientDataHash`, `ErrMissingRP`, `ErrMissingRPID`, `ErrMissingUser`, `ErrMissingUserID`, `ErrMissingPubKeyCredParams`, `ErrMissingCredentialID`, `ErrMissingRPIDHash`, `ErrMissingUserInfo`, `ErrLargeBlobsMissingPinUvAuthProtocol` |
| `StatusInvalidCommand` | `ErrInvalidCommand`, `ErrCommandNotSupported`, `ErrCredMgmtNotEnabled` |
| `StatusInvalidSubcommand` | `ErrInvalidSubcommand` |
| `StatusInvalidCBOR` | `ErrCBORDecodingFailed` |
| `StatusInvalidParameter` | `ErrInvalidParameter` (wrapped by `ErrHMACSecretInvalidInput` and `ErrHMACSecretInvalidSalt`), `ErrUnsupportedPINProtocol`, `ErrLargeBlobsGetSetConflict`, `ErrLargeBlobsMissingOffset`, `ErrLargeBlobsMissingLength`, `ErrLargeBlobsSetExceedsLength`, `ErrLargeBlobsInvalidOffset` |
| `StatusInvalidLength` | `ErrLargeBlobsInvalidLength` |
| `StatusKeyStoreFull` | `ErrResidentKeyLimitReached`, `ErrCredentialLimitReached` |
| `StatusLimitExceeded` / `StatusUnsupportedAlgorithm` | `ErrLimitExceeded` / `ErrUnsupportedCryptoAlgorithm`, `ErrNoSupportedAlgorithm` |
| `StatusLargeBlobStorageFull` / `StatusInvalidSeq` | `ErrLargeBlobsStorageFull` / `ErrLargeBlobsInvalidSeq` |
| `StatusOtherError` (default) | `ErrStorageClosed`, `ErrStorageError`, and anything not explicitly matched |

## Configuration — `xkey fido2` flags

Defaults are the `defaultFIDO2*` constants in `cmd/xkey/cmd/fido2.go`.

| Flag | Default | Meaning |
|---|---|---|
| `--storage` | `memory` | `memory`, `file`, or `barrier` |
| `--storage-path` | `~/.xkey/data/fido2` | path for file storage and the authenticator profile, resolved through the shared xkey data-directory chain (`resolveFIDO2StoragePath`, `fido2.go`; honors `XKEY_HOME`/`XKEY_DATA_DIR`) rather than the process's working directory |
| `--barrier-password-stdin` | `false` | read the barrier password for encrypted storage from standard input |
| `--barrier-password-file` | `""` | read it from a file's first line |
| `--name` | `xKey (go-xkms)` | device name the OS sees |
| `--serial` | `""` | device serial; generated when empty |
| `--pin` | `true` | enable PIN support |
| `--set-pin-stdin` | `false` | read the initial PIN to establish from standard input (needs `--pin`; refused if a PIN is already set) |
| `--pin-stdin` | `false` | read the user PIN, the Platform SRK auth for `--backend tpm2`, from standard input (`srkUserPINSource`, `pin_input.go`; else `--pin-file`, then `XKEY_PIN`, then a terminal prompt) |
| `--pin-file` | `""` | read that PIN from a file's first line |
| `--interactive` | `false` | ask for the touch at the terminal instead of over the IPC socket |
| `--require-touch` | `true` | require a touch even after a verified PIN |
| `--timeout` | `30s` | timeout for a user-presence request |
| `--backend` | `software` | `software`, `tpm2`, or `phone` |
| `--tpm-device` | `/dev/tpmrm0` | TPM device path, or a software TPM (swtpm) by its socket path (`*.sock`) or its address `tcp://host:port` |
| `--attestation` | `none` in `--help`; `packed` in effect when nothing sets it (the `fido2.attestation` config default, `pkg/config/config.go`, which `buildFIDO2Config` installs as the viper default) | `none`, `packed`, or `tpm` |
| `--phone-device` | `""` | specific paired phone; default is the default phone |
| `--password-store` | `~/.xkey/data/staticpw` | static password store path — the same store `xkey password` uses (`passwordStoreFeature`, `password.go`); resolved through the shared xkey data-directory chain, never the working directory |
| `--socket` | derived from `XKEY_HOME`, else `$XDG_RUNTIME_DIR/xkey/xkey.sock` | IPC socket; the root command's persistent flag (`root.go`), not a `fido2` flag |
| `--default-password` | `""` | password name typed on a bare touch |
| `--notify-command` | `""` | custom notification command, used with `--notify dialog` and `passive` only |
| `--notify` | `dialog` | `dialog`, `passive`, `log`, or `none` |
| `--unified-pin` | `true` | bound to `fido2.unified_pin` and stored in `FIDO2Config.UnifiedPIN`, but `newFIDO2Device` does not pass it to `authenticator.Config`: it has no effect in this daemon |
| `--cdp` | `false` | Chrome DevTools virtual-authenticator bridge |
| `--cdp-host` | `localhost` | DevTools host |
| `--cdp-port` | `9222` | DevTools debugging port |

**`--storage memory` is the default**, which means credentials do not survive a
restart. That is a safe default for a first run and the wrong one for daily
use. Choosing `file` is not enough on its own: the credential record is
persisted, but signing goes only through the key backend's `LoadKey`, and the
key backend's own key store decides what survives:

| `--backend` | `--storage` | Key store (`fido2.go`) | After a restart |
|---|---|---|---|
| `software` | `memory` | `xkms.NewMemoryBackend()` | records and keys gone |
| `software` | `file` | `xkms.NewMemoryBackend()` (`createFIDO2SoftwareKeyBackend`) | records kept, keys gone: a request with an allow list drops the record, a discoverable request fails at `LoadKey` |
| `software` | `barrier` | the barrier store under `keys/` (`createFIDO2XKMSSoftwareKeyBackend`) | records and keys kept |
| `tpm2` | `memory` | key blobs in `xkms.NewMemoryBackend()` (`createFIDO2TPM2KeyBackend`) | records and keys gone |
| `tpm2` | `file` | key blobs in `xkms.NewMemoryBackend()` | records kept, keys gone |
| `tpm2` | `barrier` | key blobs in the barrier (`openFIDO2TPMKeyStorage`) | records and keys kept, on the same TPM |
| `phone` | `file`, `barrier` | the paired phone | records and keys kept |

With `--cdp` the browser makes the passkeys, and the next start gives it back
the stored ones: `file` and `barrier` storage keep them with every backend,
`memory` does not. `persistCapturedCredential` saves a passkey when it is made
and its sign count after each sign-in, and never lowers the count; a failed
save is logged as an error. The bridge's authenticator reports presence and
user verification without asking, so the two invariants below on user presence
and user verification hold for the uhid device only.

With `barrier`, `newFIDO2Device` opens the barrier once per start
(`openFIDO2Barrier`) and gives the same backend to the credential records and
to the key store, so the password source is read once. With `--backend phone`
and the bridge to xkmsd on, the bridge's OATH store uses that backend too when
it is in the same directory (`openBridgeOATHStore`). A pairing sealed under a
barrier that is not open yet, as with `file` or `memory` storage, gets that
barrier opened with the same password source (`openPairingBarrier`,
`fido2_device.go`); it stays open for the bridge's OATH store when that is in
the same directory, and is closed otherwise.

No code re-imports a stored key into the backend; the adapter's
`ImportPrivateKey` returns not supported.

## Invariants

- **The device is a real CTAP2 authenticator**, not an emulation of a specific
  vendor's. `--attestation` reports what it is.
- **User presence is required, and the handler that collects it is named,
  never defaulted.** `NewAuthenticator` returns
  `ErrUserPresenceHandlerRequired` without one. The daemon installs a
  `SocketHandler` (answered by a dialog or `xkey touch`) or, under
  `--interactive`, an `InteractiveHandler`; a programmatic device passes
  `NewAutoGrantHandler()` explicitly at its construction site.
  `--require-touch` defaults true and only ever narrows the request: off, a
  verified PIN stands in for the touch, and a ceremony with no PIN still asks.
- **A touch counts only once its audit record is written.** Both handlers write
  to one audit logger over the daemon's log, whatever its level
  (`presence.NewAuditedHandler` around the `InteractiveHandler`,
  `SocketHandler.SetAuditLogger`). When the record of an approval cannot be
  written, the touch is refused, and a further record says so. The
  authenticator uses the same logger.
- **User verification is performed, never asserted.** The UV flag is set when
  the ceremony carried a verified PIN or the key backend verified a human
  itself; `getInfo` reports `uv=false` where a PIN is the verification method
  so a browser collects it. No flag or setting reports verification the
  authenticator did not do. A verification inside a key operation never mints
  a `pinUvAuthToken`. Subcommand `0x06` mints one only when the key backend
  implements `keybackend.UserVerifier`, as `phone` does, and only after
  `VerifyUser` succeeded; any other backend is refused
  (see
  [`fido2/engineering.md`](../fido2/engineering.md#minting-a-pinuvauthtoken-pin-only)).
- **The relying party cannot distinguish backends.** `software`, `tpm2` and
  `phone` present identically over CTAP2, so the strength claim is the
  operator's to make honestly.
- **Credential storage and key material are separate seams.** `BackendStorage`
  holds credential records; `keybackend` holds key material. Do not merge them.
- **Key material never transits the ordinary Go heap through the wrapper.**
  `KeyWrapper` has no method that takes or returns a plaintext slice:
  `WrapFrom(src *secure.Buffer)` reads from protected memory the caller owns
  and `UnwrapInto(wrapped, dst)` writes into a destination the caller
  sized before any borrow. Protected-buffer borrows must not nest, so a
  wrap of one protected key under another goes through `wrapFromProtected`,
  which releases the key borrow before the plaintext borrow is taken. The
  invariants and the deadlock rule are spelled out in
  [`fido2/engineering.md`](../fido2/engineering.md#key-material-handling-in-memory).
- **Passkeys that end with the process are announced.** `newFIDO2Device` logs
  one warning per start (`warnFIDO2SessionOnlyPasskeys`, `fido2.go`) when the
  backend and storage lose them on exit: `memory` storage, the default, with
  every backend, and `file` storage with `software` or `tpm2`, except under
  `--cdp`. Its `setup` field is an `xkey barrier init` command that works in
  the present state of the xkey home (`planFIDO2Barrier`), with the path in
  single quotes so that it can be copied from the escaped log line; its
  `remedy` field names the start options. go-qrdb takes only an empty directory
  or its own, and the daemon fills the default data directory on its first
  start, so the barrier then gets an xkey home of its own,
  `<home>/passkeys`, and the `environment` field has the variables that select
  it and leave the daemon's data directory and socket unchanged. The app logs
  its own
  warning (`reportPasskeyLifetime`, `pkg/gui/app.go`) when its key store has
  no unsealed barrier, and also with an unsealed one when
  `state.storage_engine` is `memory`, because the barrier's data is then in
  memory too; that covers every passkey made in the app, also one whose key is
  in a cloud KMS or on a PKCS#11 token. When the config that names the engine
  cannot be loaded, it logs that it cannot tell whether passkeys outlast it.
  The app warns in its log only.
- **One daemon owns a `file` or `barrier` store.** Two of them could set a
  signature counter back. `newFIDO2Device` takes a lock before it opens the
  store, because opening one writes to it, and holds it until `Close`
  (`lockConfiguredFIDO2Store`, `fido2_store_lock.go`); a second daemon stops
  with `ErrFIDO2StoreInUse`. The locked file is
  `<store directory>.fido2-daemon.lock`, beside the directory, because
  go-qrdb takes a new directory only when it is empty. When the daemon cannot
  write there, for example because the store is a mount point, the file is
  `.fido2-daemon.lock` in a directory that holds a store already, and a new
  store is refused. The system drops the lock when the process ends, also
  after a kill. The app, `xkey extension serve` and the offline token verbs do
  not take it.
- **go-qrdb's seal barrier is the only at-rest encryption in this stack; xkey
  adds no per-credential wrap of its own on top of it.** `--storage
  barrier` and the GUI's barrier-backed branch construct `BackendStorage`
  over the barrier's `xkms.StorageBackend`, so credential JSON is encrypted
  by the barrier exactly like every other barrier-routed store. `--storage
  file` and the GUI's pre-`barrier init` fallback construct the same
  `BackendStorage` over a plain file backend instead — a `0600` file with no
  encryption of its own, which is a legitimate configuration, not a bug.
  Both plain-file construction sites (`createFIDO2Storage`'s
  `FIDO2StorageTypeFile` case in `cmd/xkey/cmd/fido2.go`, and the
  no-barrier branch of `initializeDataDir` in `pkg/gui/app.go`) log one
  `slog.Warn` naming the exposure and pointing at `xkey barrier init` every
  time the store is opened — never a refusal, never a silent fallback. The
  daemon's warning also names the start options without which it never writes
  to the barrier, and says that passkeys already on disk stay as they are: no
  command moves them.
  `--storage memory` never touches disk and is exempt. `BackendStorage`
  itself (`storage_backend.go`) carries no logger and emits no warning of its
  own; the warning is deliberately at the two call sites that know whether a
  barrier is present, not inside the shared storage type. `xkey fido2
  status`'s `EncryptedAtRest` field (`fido2_status.go`) reports this
  per-store: `true` for `barrier`, `false` for `file` and `memory`.
- **CTAP2 is one command at a time per channel, and the authenticator itself
  enforces it, not just the transport.** `Authenticator.cmdMu`
  (`authenticator.go`) is held for the whole of `ProcessCBORWithContext` —
  including any user-presence wait the command performs — so a second command
  cannot begin until the first has fully returned. Without it, `checkPinUvAuthTokenLocked` and
  `consumePinUvAuthToken` (`cmd_clientpin.go`) are two acquisitions of `mu`
  with a possible user-presence prompt between them, so two concurrent
  commands could spend one `pinUvAuthToken`. `cmdMu` closes the window by construction
  instead of narrowing it, which also makes the `cmdCtx.Store`/`defer
  Store(nil)` single-command assumption true. The accepted trade: a command
  blocked on user presence blocks every other queued command for the whole
  wait, not just its own critical section — matching how a real CTAP
  authenticator behaves, since it never processes a second command while
  waiting on the first's touch. Every `requestUserPresence` call site releases
  `mu` before it blocks, so `cmdMu` is the only lock held across the wait — see
  `ProcessCBORWithContext`'s doc comment. The HID adapter's own per-channel
  serialization above `cmdMu` is unaffected and still applies.
- **PIN state is `state.PINHash` with a fixed size** — treat it as the
  authenticator's own credential, distinct from the barrier or the OS.
- **A first PIN has one establishment path.** The CTAP `setPIN` subcommand
  (after its wire-level `pinUvAuthParam` proof) and the in-process
  `Authenticator.SetInitialPIN` (the `--set-pin-stdin` seeding) both end in
  `establishPINLocked` (`cmd_clientpin.go`): minimum length, retry-counter
  reset, outstanding `pinUvAuthToken` invalidation, the audit record, then
  persistence. Neither
  replaces an existing PIN — `SetInitialPIN` refuses with `ErrPINAlreadySet`,
  and the daemon surfaces that as `ErrFIDO2PINAlreadySet` — so a restart with
  `--set-pin-stdin` against a persistent store cannot silently rewrite the PIN or
  reset its retry counter. There is no testing-only PIN setter.
- **A first SO PIN has one establishment path too.** The CTAP
  `authenticatorConfig` vendor subcommand `setSOPIN` and the in-process
  `Authenticator.InitializeToken` (which `xkey fido2 init-token` calls) are the
  same method: `handleVendorSetSOPIN` passes straight through to it. It refuses
  an initialized token with `ErrKeyManagerAlreadyInitialized` under the state
  lock, so establishment never replaces. `Authenticator.ChangeSOPIN`
  (`xkey fido2 change-so-pin`, vendor `changeSOPIN`) is the only successor path
  and proves the current PIN by authenticated decryption of the wrapped Admin
  Key, spending a persisted retry on failure. `authenticatorReset` is the only
  way back to uninitialized.
- **`state.SOPINManager.IsSet` is the single source of truth for "initialized".**
  Initialization *is* establishing the SO PIN; a second boolean would only be a
  second thing to disagree. `Authenticator.TokenFlags` derives the PKCS#11
  `CKF_TOKEN_INITIALIZED` / `CKF_SO_PIN_*` view from it, and renders an
  uninitialized token as `uninitialized` rather than as an empty flag set — "no
  flags" and "no Security Officer required" must never read alike.
- **The SO PIN is never stored in the device's own password store.** That store
  is unlocked by the user PIN, and the SO PIN's job is to reset a forgotten user
  PIN; keeping one inside the other makes the recovery credential recoverable
  only by the credential it recovers. It is entered at the prompt and
  held nowhere else.
- **CTAP 2.1 §6.9's bounds on first initialization are real over a transport and
  vacuous on the offline CLI path.** `poweredUpAt` is set in
  `NewAuthenticator`, so a command that constructs the authenticator opens the
  window itself, and the presence prompt asks the operator who just typed the
  PIN. `xkey fido2 init-token` therefore names the control that does apply —
  file permissions on the state directory — instead of reporting a bound that
  cannot fire. Its presence handler is still explicit and interactive, never an
  auto-grant, so a denial refuses.

## Error semantics

`go-xkms/pkg/fido2/authenticator/errors.go` and `go-xkms/pkg/fido2/uhid/errors.go`. CTAP2 status
codes are returned to the consumer, so failures surface as `CTAP2_ERR_*` in a
browser's console rather than as Go errors.

**Fail closed:** no user presence within `--timeout`, wrong PIN, PIN retries
exhausted, an unavailable backend (TPM absent, phone unpaired), or a credential
not present. None of them fall back to a weaker path — in particular, a `tpm2`
backend that cannot reach its TPM does not silently become `software`.

## Persistence

- **`memory`** — nothing survives the process. `storage_memory.go`.
- **`file`** — under `--storage-path` (default `~/.xkey/data/fido2`,
  resolved through the shared xkey data-directory chain).
  `BackendStorage` over a plain `xkms.StorageBackend`; plaintext at rest
  (see the at-rest invariant above).
- **`barrier`** — the same `BackendStorage` over the barrier's
  `xkms.StorageBackend` instead; encrypted. With the password-based strategy
  the barrier password unseals it. With the `tpm2` strategy the TPM unseals it
  (`openBarrier` in `barrier_store.go`): first through an enrolled
  TPM auto-unseal policy, otherwise directly. A barrier made by
  `xkey barrier init` has the password typed at init bound to the sealed
  object, so the direct unseal needs that password. A barrier without a
  password opens with the TPM alone. When the TPM unseals the barrier without
  the password that was given, by the policy or directly, the log has the
  warning `the given barrier password was not used: the TPM unsealed the
  barrier without it` (`warnUnusedBarrierPassword`,
  `cmd/xkey/cmd/barrier_store.go`). `FIDO2Config.Validate` does not ask for a password.
  `openFIDO2Barrier` fails with `ErrFIDO2BarrierPasswordRequired` when the
  barrier needs a password and none is configured.

Credential records go through `storage_backend.go`'s `BackendStorage`; key
material through `keybackend` to software, TPM or phone. RP policies are
`dao_rp_policy_store.go`.

## Test strategy

- **Unit** — per-command suites in `go-xkms/pkg/fido2/authenticator`, plus PIN protocol,
  extensions, key wrapping, `BackendStorage`, and the RP policy DAO store.
- **UHID** — `go-xkms/pkg/fido2/uhid` serialization and device tests; the stub build is
  compiled on non-Linux.
- **Browser end to end** — Playwright specs in `test/integration/webauthn`,
  and `go-xkms/test/integration/webauthn-browser`. The specs in
  `test/integration/webauthn` use virtual authenticators that Chrome makes
  itself, not xkey's CDP bridge. Go tests in `pkg/cdp`,
  `cmd/xkey/cmd/fido2_cdp_test.go` and `cmd/xkey/cmd/fido2_cdp_close_test.go`
  cover the bridge.
- **Cross-module** — `test/xkmsd/logins` drives xkey against a
  real relying party.
- **Daemon end to end** — `test/integration/fido2` starts `xkey fido2` and
  registers and signs through its virtual device (needs `/dev/uhid` and
  `fido2-token` from libfido2 1.15.0 or later). Its `TestCTAPHIDClient_*` tests
  check the test client itself and need no device. The `fido2-uhid` CI job
  builds the libfido2 release pinned in `scripts/tool-pins.sh` and runs
  `TestFIDO2_RegisterAndSign`, `TestFIDO2_MakeCredential` and
  `TestFIDO2_GetAssertion`, on github.com only. It fails when one of them is
  skipped.

## Observability

`--notify` selects how the user-presence prompt reaches a human: `dialog`
(interactive), `passive` (desktop notification), `log`, or `none`.
**`--notify none` combined with `--require-touch=true` produces an
authenticator that waits silently for a touch nobody was asked for** — the
symptom is a browser that hangs until the timeout. `--notify-command` replaces
the `dialog` and `passive` notifications with a custom command.
