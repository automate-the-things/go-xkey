# PKCS#11 — Engineering Contract

> **Status: NORMATIVE** · Feature: `pkcs11` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### Package `pkg/pkcs11`

- `EmbeddedTransport` — in-process `xkms.PKCS11Transport` implementation.
  `NewEmbeddedTransport()` fails with `ErrServiceNotInitialized` unless
  `xkms.IsInitialized()`. Implements all 21 `PKCS11Transport` operations
  (`service.go`): `GenerateKey`, `Sign`, `Verify`, `Encrypt`, `EncryptAsym`,
  `Decrypt`, `DeriveKey`, `DeriveKeyECDH`, `WrapKeyByID`, `UnwrapKeyByID`,
  `ExportKeyMaterial`, `GetImportParameters`, `ImportKey`,
  `ListPIVSlots`, `GetPIVCertificate`, `GeneratePIVKey`,
  `StorePIVCertificate`, `DeletePIVCertificate`, `ImportPIVCertificate`,
  `ExportPIVCertificate`, `GeneratePIVCSR`; plus no-op `Connect`/`Close`.
- `IPCTransport` — Unix-socket `xkms.PKCS11Transport` implementation.
  `NewIPCTransport(socketPath string) *IPCTransport` (empty path falls
  back to `ipc.DefaultSocketPath()`: `XKEY_IPC_SOCKET`, then the
  `XKEY_HOME`-derived instance socket, then the XDG runtime default).
  `SocketPath() string`. Implements every operation `EmbeddedTransport`
  does, each as one IPC action (see [api.md](api.md#ipc-wire-protocol-unix-domain-socket));
  `Connect` round-trips `barrier_status` (`ipc_transport.go`).
- Typed errors (`errors.go`): package sentinels (`ErrServiceNotInitialized`,
  `ErrBackendNotFound`, `ErrKeyNotFound`, `ErrNilRequest`,
  `ErrKeyGenerationFailed`, `ErrSigningFailed`, `ErrVerifyFailed`,
  `ErrEncryptionFailed`, `ErrDecryptionFailed`, `ErrDerivationFailed`,
  `ErrWrappingFailed`, `ErrExportFailed`, `ErrImportFailed`,
  `ErrGetImportParamsFailed`, `ErrImportKeyFailed`,
  `ErrIPCConnectionFailed`, `ErrIPCRequestCanceled`) plus two composable
  error types: `DetailError{Err, Detail}` (appends text after a wrapped
  sentinel) and `SentinelCauseError{Sentinel, Cause}` (`Unwrap() []error` —
  both match `errors.Is`).

### Package `pkg/gui/services` (PKCS#11 surface)

- `PKCS11Service` — Wails-bound module/slot/token manager
  (`pkcs11_service.go`). `NewPKCS11Service() *PKCS11Service` wraps a fresh
  `xkms.NewPKCS11Manager()`. See [api.md](api.md) for every method.
- `PKCS11IPCHandler` — server side of the IPC wire protocol
  (`pkcs11_ipc_handler.go`). `NewPKCS11IPCHandler(transport
  *pkcs11.EmbeddedTransport, logger *slog.Logger, isSealed func() bool,
  piv ...*PIVService) *PKCS11IPCHandler`; implements `ipc.PKCS11Handler`.
  With `piv`, a PIV request that names no backend is for the backend chosen
  there (see [api.md](api.md#ipc-wire-protocol-unix-domain-socket)).
- `PKCS11ConnectHook func(moduleID, libraryPath string, slotID uint,
  userPIN, soPin, tokenLabel string)` / `PKCS11DisconnectHook
  func(moduleID string, slotID uint)` — fired by `PKCS11Service.Connect` /
  `.Disconnect` so a caller (the GUI app wiring) can register/unregister
  the connected token as an `xkms` backend for PIV key generation.
- `SlotBackendMetadataKey` (`"slot_id"`) — the metadata field that names the
  slot of a registry backend: on the entry of each slot with a token, and on
  a configured module whose configuration names a slot.
- Errors: `ErrPKCS11ServiceNotInitialized`, `ErrPKCS11ModuleRequired`,
  `ErrPKCS11LabelRequired`, `ErrPKCS11SOPINRequired`,
  `ErrPKCS11UserPINRequired`, `ErrPKCS11NoSlotsAvailable`,
  `ErrPKCS11SlotNotFound`, `ErrPKCS11ConfigPersistFailed`.

## Root types consumed, not redefined

`xkms.PKCS11Manager` (`go-xkms/sdk/go/pkcs11_manager.go`) is a type alias for
`pkcs11manager.Manager` (root `go-xkms/pkg/pkcs11/manager`), and
`xkms.PKCS11Transport` (same file) is a type alias for
`pkcs11module.PKCS11Transport` (root `go-xkms/pkg/pkcs11/module`). Neither type is
redeclared in xkey — `PKCS11Service.SetManager` /
`.GetManager` and the two transports' compile-time assertions
(`var _ xkms.PKCS11Transport = (*EmbeddedTransport)(nil)`, same for
`IPCTransport`) all reference the root aliases directly.

## Invariants

- `EmbeddedTransport` requires `xkms.IsInitialized()` at construction
  time; it never lazily initializes the service.
- `EmbeddedTransport` holds no key logic of its own. Each of the thirteen
  key operations (`GenerateKey` through `ImportKey`) is one `callService`
  call (`service.go`): refuse a nil request with `ErrNilRequest`, look up
  the singleton with `xkms.Get()`, and call the matching `XKMSService`
  method (`go-xkms/pkg/xkms/servicer_*.go`) with the request unchanged. So a
  request means the same in-process, over IPC and over every server
  transport. Failures map one way for all of them (`serviceError`): a
  missing key or backend is `ErrKeyNotFound` / `ErrBackendNotFound`; an
  uninitialized service is the operation's sentinel plus
  `ErrServiceNotInitialized`; anything else is the operation's sentinel
  (`ErrKeyGenerationFailed`, `ErrSigningFailed`, …). Every error carries
  the service error. Because key generation goes to the service,
  `C_GenerateKey` generates secret keys (`Algorithm: "Symmetric"`,
  AES-128/192/256) as well as RSA, ECDSA and Ed25519 keys, and export goes
  through the service's refusal of sensitive and non-exportable keys. The PIV operations call the `go-xkms/sdk/go` PIV
  functions directly, except `GeneratePIVCSR`: `pivslot.Signer` and
  `pivslot.CreateCSR` (`pkg/pivslot`) find the key of the slot and make the
  request, as they do for the CLI and the desktop app.
- `EmbeddedTransport.WrapKeyByID`/`UnwrapKeyByID` (`service.go`) are the
  in-process routes for the PKCS#11 `C_WrapKey`/`C_UnwrapKey` primitives,
  through `XKMSService.WrapKeyByID`/`UnwrapKeyByID`
  (`go-xkms/pkg/xkms/servicer_key.go`). That implementation encrypts the
  target key material directly under the caller-designated wrapping key
  (`wrapKeyMaterial`/`unwrapKeyMaterial`, `go-xkms/pkg/xkms/servicer_wrapkey.go`).
  It is deliberately independent of the key-IMPORT ceremony
  (`xkms.ExportKey`/`WrapKey`/`GetImportParameters`), which serves an
  unrelated feature (bringing externally generated material into a
  backend) and always wraps under a freshly generated ephemeral key pair
  — never the caller's own wrapping key — so it can never produce or
  consume a `C_WrapKey`/`C_UnwrapKey` blob.
- `EmbeddedTransport.Sign`/`Verify` (`service.go`) carry no signing rules
  of their own: each is one call to the xkms service's `Sign`/`Verify`
  (`go-xkms/pkg/xkms/servicer_crypto.go`), so a request means the same in-process,
  over IPC and over every server transport. `data_is_digest` signs the
  bytes as the digest `hash` names (wrong length refused); otherwise the
  data is hashed with `hash` (default SHA-256). `padding` selects RSA
  PKCS#1 v1.5 (default) or PSS with `salt_length` (0 = auto, -1 = hash
  length). Ed25519 signs the message, so `data_is_digest` on an Ed25519
  key fails with `xkms.ServiceErrEd25519DigestInput` (use `pre_hash` for
  Ed25519ph). A missing key or backend is reported as `ErrKeyNotFound` /
  `ErrBackendNotFound`; every other failure as `ErrSigningFailed` /
  `ErrVerifyFailed`, with the service error attached.
- `EmbeddedTransport.Encrypt`/`EncryptAsym`/`Decrypt` (`service.go`) are
  likewise one call each to the xkms service's `Encrypt`/`EncryptAsym`/
  `Decrypt`, so every request field reaches the cipher: the AES mode
  (`ecb`, `cbc`, `cbc-pad`, default GCM), IV, nonce, additional data and tag size;
  the OAEP hash and label; and on decrypt the RSA padding (`oaep`, or
  PKCS#1 v1.5 only where the service allows legacy key wrap). Errors map
  as for `Sign`, under `ErrEncryptionFailed` / `ErrDecryptionFailed`.
- `IPCTransport.Close` and `EmbeddedTransport.Close`/`Connect` are no-ops
  by contract: the embedded transport has no connection to hold, and the
  IPC transport opens and closes a fresh socket connection per request
  (`sendMessage`), so there is nothing persistent to tear down.
- `IPCTransport` bounds dialing and each request with
  `defaultIPCTimeout` (10 s), except `generate_key` and `generate_piv_key`,
  which wait `keyGenerationTimeout` (3 min): on-card RSA-4096 generation on
  a YubiKey or smart-card HSM commonly takes a minute or more, and giving
  up early would leave a generated key the caller never received
  (`operationTimeout`, `ipc_transport.go`). Neither is configurable;
  `IPCTransport` has no constructor options. The server bounds only the
  read of the request, never the handler, so a long generation completes.
- Every `IPCTransport` operation honours its caller's context: a context
  that has already ended sends nothing, and one that ends mid-request
  abandons the connection; both fail with `ErrIPCRequestCanceled`, the
  context's error attached. The server runs each handler under a request
  context that ends when the client hangs up or the server stops
  (`requestContext`, `pkg/ipc/server.go`), and `PKCS11IPCHandler`
  passes it to `EmbeddedTransport`.
- Every `IPCTransport` method rejects a nil request with `ErrNilRequest`
  before dialing, and wraps every failure in its operation's sentinel
  (`ErrSigningFailed`, `ErrWrappingFailed`, ...; `ipc.ErrPKCS11Operation`
  for `GenerateKey` and the PIV operations) with the transport cause
  attached — `ErrIPCConnectionFailed` when no GUI is answering. An `ok`
  response without the operation's result is an error, never a nil success.
- The IPC path never releases more than `EmbeddedTransport` does: each
  `PKCS11IPCHandler` method is one call to the matching embedded method,
  except `sign` and `get_piv_certificate` for the backend chosen on the PIV
  page, which return only a signature or a certificate. So
  `export_key_material` refuses a non-exportable key exactly as the
  in-process call does.
- The only xkey caller that picks a transport, `xkey usb device start`,
  picks it from the local app access setting and never falls back: off
  means `NewEmbeddedTransport`, which fails with `ErrServiceNotInitialized`
  because `start` never initializes the xkms service, so no keys are
  opened in that process; on means `IPCTransport` plus a `Connect`
  probe, and a failed probe is `ErrUSBDeviceGUINotListening`
  (`usbDevicePKCS11Transport`, `cmd/xkey/cmd/usb_device.go`). The GUI's
  socket, and so the IPC transport, exists only while the setting is on
  and xKey is unlocked ([../gui/architecture.md](../gui/architecture.md)).
- `PKCS11IPCHandler` calls `checkBarrier()` (which calls the injected
  `isSealed` callback) before every operation except
  `HandlePKCS11BarrierStatus`; a sealed barrier fails the request with
  `ipc.ErrBarrierSealed` before the embedded transport is touched. Embedded
  failures return wrapped in `ipc.ErrPKCS11Operation` and are logged; the
  socket peer sees only the sanitized `ipc: handler returned error`, or the
  fixed message of a PIV refusal (`publicErrors` in `pkg/ipc/server.go`).
- `PKCS11Service.Connect` refuses a YubiKey library
  (`isYubiKeyLibraryPath`) with an empty `soPin`
  (`ErrPKCS11SOPINRequired`) — YubiKey PIV rejects certificate writes
  under `CKU_USER` without the management key supplied as the SO PIN.
- `PKCS11Service.RegisterModuleFromConfig` never calls `persistModule` —
  only `RegisterModule` (the interactive, user-initiated path) writes to
  config — so restoring modules at startup cannot re-trigger its own
  persistence write.

## Configuration

| Source | Key / variable | Read by |
|---|---|---|
| Environment | `XKEY_IPC_SOCKET` | `ipc.DefaultSocketPath` (`ipc.EnvSocketPath`), through `pkcs11.NewIPCTransport` — overrides the default socket path when the constructor argument is empty |
| GUI settings | `local_app_access_enabled` (`$XDG_CONFIG_HOME/xkey/gui.json`, default off) | `xkey usb device start` — selects `IPCTransport` when on; when off it asks for `EmbeddedTransport`, which fails with `ErrServiceNotInitialized` because `start` never initializes the xkms service; the GUI opens its socket only when on |
| Environment | `SOFTHSM2_CONF` | `PKCS11Service.ensureSoftHSM2Config` — if already set, xkey does not write a SoftHSM2 config of its own; nor does it when `/etc/softhsm2.conf`, `/etc/softhsm/softhsm2.conf` or `~/.config/softhsm2/softhsm2.conf` exists |
| Config file | `backends.local[].category == "pkcs11"`, `backends.local[].pkcs11.library_path`, `backends.local[].pkcs11.slot_id` | `PKCS11Service.persistModule` (write, without `slot_id`), `AdminService.ConfigureBackend` (write) / `App.restorePKCS11Modules` and the GUI's backend registry (`pkg/gui/app.go`) and `Config.KeyBackendConfigs` (`pkg/config/key_backends.go`) (read; the first does not use `slot_id`) — `pkg/config.LocalBackendConfig` / `PKCS11BackendConfig` |
| CLI flags | `--pkcs11-library`, `--pkcs11-token`, `--pkcs11-pin-stdin`, `--pkcs11-so-pin-stdin` (on `xkey piv`) | `buildPIVConfig` (`cmd/xkey/cmd/piv.go`) — see [cli.md](cli.md) |
| CLI flags | `--pkcs11-library`, `--pkcs11-token` (on `xkey password vault enroll`, `vault recover` and `password unlock`) | `vaultPKCS11Token` (`cmd/xkey/cmd/password_vault_keyfactor.go`) |
| CLI flags | `--pkcs11-library`, `--pkcs11-token` (on `xkey barrier init`) | `initBarrierPKCS11` (`cmd/xkey/cmd/barrier_pkcs11.go`) |
| Config file | `piv.pkcs11_library`, `piv.pkcs11_token` | `buildPIVConfig` — the fallback when the matching `xkey piv` flag is not set; also read by `xkey auth login --piv --backend pkcs11` |
| Environment | `XKEY_PIV_PKCS11_PIN`, `XKEY_PIV_PKCS11_SO_PIN` | `resolvePIVPKCS11Secret` (`cmd/xkey/cmd/piv.go`) — the token's user and SO PIN when the matching `-stdin` flag is not given |
| Config file | `barrier.pkcs11.library`, `barrier.pkcs11.token` | `xkey barrier init --strategy pkcs11` (write, `initBarrierPKCS11`) and the `pkcs11` barrier strategy (read) — `pkg/config.BarrierPKCS11Config`; the token PIN is never stored here |

The `piv.*` keys the CLI also reads are in [cli.md](cli.md). There is no
top-level `pkcs11:` config-file
section — the GUI's persisted state is the `backends.local[]`
module-registration entry above.

## Known gaps

None: every `PKCS11Transport` operation is complete on both transports.

## Tests

- `pkg/pkcs11/ipc_transport_test.go` — socket-path resolution
  (explicit, env var, default), `Connect` (found/not-found/success),
  `Sign`/`ListPIVSlots`/`GetPIVCertificate` wire shapes, PEM defaulting
  without mutating the caller's request, and for every operation: the
  action sent, nil-request rejection, server error and missing-result
  handling, plus malformed responses; the timeout each action gets, and
  against a slow server a signature timing out while a key generation
  completes under its longer timeout; a context canceled mid-request or
  expiring before the operation's timeout returning `ErrIPCRequestCanceled`.
- `pkg/ipc/pkcs11_types_test.go`, `pkcs11_server_test.go` — every
  action's validation (missing request, missing required field), JSON
  round trip, dispatch to its handler method, and sanitized handler errors;
  the request context live while the client waits, and canceled when the
  client hangs up or the server shuts down.
- `pkg/gui/services/pkcs11_ipc_roundtrip_test.go` — every operation
  end to end through a real socket in a temporary directory against the
  real handler and `EmbeddedTransport`: generate/sign/verify, AES-256 keys
  generated with the module's `CKM_AES_KEY_GEN` request (a non-AES size and
  DSA refused), encrypt and
  decrypt (GCM with additional data and a truncated tag, CBC and CBC-PAD
  under the caller's IV, CBC refusing additional data), RSA-OAEP with a
  label decrypted back (a wrong label refused) and PKCS#1 v1.5 decrypt
  refused, HKDF and ECDH derivation, AES key wrap/unwrap with
  export equality, non-exportable key refusal, import parameters for a key
  pair and a secret key, an unknown template and a corrupt import, PIV failures without a card, a canceled key generation
  never dispatched; and for every operation the sealed barrier, no GUI
  answering, a canceled context never dialing, and server-side validation.
- `pkg/pkcs11/service_sign_test.go` — RSA PKCS#1 v1.5, RSA-PSS (auto
  and hash-length salt) and ECDSA each signed as raw data and as a SHA-384
  digest, every signature checked with the standard library verifier and
  with `Verify`; Ed25519 raw signing, and its refusal of a digest on sign
  and verify; a wrong-length digest and PSS on an ECDSA key refused.
- `pkg/pkcs11/service_test.go`,
  `service_derivekey_test.go`, `service_exportkeymaterial_test.go` —
  `ErrNilRequest` from every delegated operation, `DeriveKey` (SP800-108 vs.
  HKDF dispatch, stored-key vs. raw-material base keys, non-exportable
  keys, unknown algorithm / two base keys / inapplicable parameter /
  missing base key / nil request / uninitialized service), and
  `ExportKeyMaterial` (canonical algorithm-family reporting, unexportable
  key refusal, bad requests).
- `pkg/pkcs11/service_embeddedtransport_test.go` — `GenerateKey`
  for RSA, ECDSA, Ed25519 and an AES-256 key that then encrypts and
  decrypts, a non-AES size and an unknown algorithm refused with
  `ErrKeyGenerationFailed`, and a sensitive secret key refused by
  `ExportKeyMaterial`; `WrapKeyByID`/`UnwrapKeyByID` round trips under
  RFC 3394 AES Key Wrap and RSA-OAEP-SHA-256 (wrapped blob differs from the
  plaintext, unwrapped material matches the original via
  `ExportKeyMaterial`), and their error paths (nil request, an unknown
  target, wrapping or unwrapping key as `ErrKeyNotFound`, an unsupported
  algorithm as `ErrWrappingFailed`, the service cause reachable through
  `errors.Is`/`errors.As`).
- `pkg/gui/services/pkcs11_service_test.go`,
  `pkcs11_service_coverage_test.go`, `pkcs11_service_yubikey_test.go` —
  construction, validation errors, module/slot/token/connection CRUD
  (success and manager-error paths for each), the YubiKey SO-PIN
  requirement, and `TestConnection`'s tested-module cache reuse.
- `pkg/gui/services/pkcs11_ipc_handler_test.go` — every handler
  method's barrier-sealed rejection, nil-transport and nil-request
  rejection, and wrapping of embedded failures, plus the
  `ipc.PKCS11Handler` interface-compliance check.
- `pkg/gui/services/pkcs11_ipc_xkeysigner_test.go` — the fixed PIV refusals
  reach the client, and a TLS handshake with a PIV slot key over IPC.
- `pkg/gui/services/pkcs11_service_slotregistry_test.go`,
  `pkcs11_service_softhsm_test.go` — slot backends registered, updated when a
  token is initialized and removed when the module is unregistered; an
  invalid library.
- `pkg/gui/services/pkcs11_slotmodel_test.go` — `GetSlotOccupancy`,
  `HasSlotModel`, and `Close` unregistering each module.
- `pkg/pkcs11/errors_test.go` — `DetailError` and `SentinelCauseError`
  composition.

## See also

- [Architecture](architecture.md) — why there are two transports and a
  separate GUI manager
- [CLI](cli.md) — `--backend pkcs11` / `--pkcs11-*` flags, by command
- [API](api.md) — GUI bindings and the IPC wire protocol
