# xKey Architecture

> **Status: REFERENCE** · Last verified: 2026-12-27
> Application-level overview (layers, config, enterprise auth gate); [setup-wizard](../setup-wizard/) is normative for setup flows.

xKey is the desktop GUI and CLI application for go-xkms, built with Wails (Go backend) and Svelte (frontend). It provides hardware security key management, FIDO2 authentication, OATH tokens, and enterprise policy enforcement.

## Layer Architecture

```
+------------------------------------------------------+
|                  Frontend (Svelte)                    |
|   Login Gate | Setup Wizard | Admin Shell | User App  |
+------------------------------------------------------+
                        |
                   Wails Bindings
                        |
+------------------------------------------------------+
|               GUI Services Layer                      |
|  AuthService | SetupWizardService | PINService | ...  |
+------------------------------------------------------+
                        |
+------------------------------------------------------+
|              Config / Policy Layer                    |
|  Unified Config | Policy Integrity                    |
+------------------------------------------------------+
                        |
+------------------------------------------------------+
|            go-xkms SDK (go-xkms/sdk/go)              |
|  Transport abstraction (gRPC, REST, QUIC, embedded)   |
+------------------------------------------------------+
                        |
+------------------------------------------------------+
|              go-xkms Core Library                    |
|  Backends | Storage | Crypto | TPM2 | PKCS#11        |
+------------------------------------------------------+
```

The GUI services layer is the boundary between the Wails frontend and the go-xkms library. Reusable logic belongs in `go-xkms/pkg/` or `go-xkms/sdk/go/`, never in go-xkey. The xkey layer is strictly for GUI services, Wails bindings, and UI-specific glue.

Two small xkey packages serve both CLI and GUI:

- `pkg/serverid` identifies a server by its TLS identity, the SPKI SHA-256
  thumbprint of the leaf certificate it presents, the same on every
  transport. `Of(cert *x509.Certificate) string` computes it,
  `Probe(ctx, rawURL, cfg) (string, error)` connects and reads it, and fails
  with `*ProbeError` or `ErrNoTLS`. xkey keys stored logins by it.
- `pkg/shellquote` quotes a value for a generated POSIX shell script:
  `SingleQuote(s string) string`.

## Unified Configuration

The GUI reads `~/.config/xkey/xkey.yaml` (`ConfigPath`, `pkg/config/load.go:79`) through `config.Load()`. The CLI resolves the xKey home first (`xhome.Resolve`, called in `cmd/xkey/cmd/root.go`) and reads, in order of precedence, the `--config` file (`LoadFromPath`), the home's `config.yaml` (`LoadFromHome`, see [xhome.md](xhome.md)), and only without a home `config.Load()` (`initConfig`, `root.go`). Code that changes a config and saves it, such as the setup wizard, loads it with `LoadForEdit`, `LoadFromPathForEdit` or `LoadFromHomeForEdit`, which leave out the environment. The two files hold the same schema; they are one file only when the xKey home's `config.yaml` and `~/.config/xkey/xkey.yaml` are the same path. GUI bootstrap state needed before the barrier opens stays in `gui.json` (`pkg/gui/config.go:288`).

```
~/.config/xkey/
  xkey.yaml            # GUI config (all sections)
  xkey_policy.hmac     # Policy integrity tag (enterprise mode)
```

### Load Order

`config.Load()` (`pkg/config/load.go:91`):

1. `~/.config/xkey/xkey.yaml` (user config)
2. `/etc/xkey/xkey.yaml` (system fallback)
3. `DefaultConfig()` (built-in defaults)

`LoadFromHome` follows the same order with the home's `config.yaml` in place of the first file. Only the first file found is read. Environment variables with the `XKEY_` prefix override any loaded value (`envPrefix`, `load.go:37`; `newViperInstance`, `:220`); Viper handles merging.

A file that exists but cannot be loaded is an error, also when it is a symbolic link with a missing target; the next file is not tried. CLI commands then refuse to run, and the desktop app opens no store until the file is repaired.

See [app-configuration.md](../configuration/app-configuration.md) for the field reference.

## Enterprise Mode Detection

Enterprise mode uses state-driven inference rather than a config flag (`IsEnterpriseMode`, `pkg/config/policy_integrity.go:73`):

```
HMAC file exists?
    |
   yes --> Enterprise mode (auth gate required)
    |
    no --> Personal mode (barrier unseal sufficient)
```

This design allows the application to load policy without requiring the SO PIN at startup. Tamper detection is deferred to SO login, when the PIN is available to derive the verification key.

## Authentication Gate

```
                    +--------+
                    | locked |
                    +--------+
                   /          \
          User PIN              SO PIN
            /                      \
     +------+                +----------+
     | user |                | so_admin |
     +------+                +----------+
         \                      /
          \      Logout        /
           \                  /
            +------+  +------+
            | locked |
            +--------+
```

### Personal Mode Flow

```
App Start -> Barrier Unseal -> SetModeUser() -> Main App
```

No login gate. Barrier unseal (password or TPM auto-unseal) is the only authentication.

### Enterprise Mode Flow

```
App Start -> Login Gate -> [User PIN | SO PIN] -> [User App | Admin Shell]
```

SO login triggers HMAC verification. The result is cached in an atomic bool for the session.

### Session State

`AuthService` (`pkg/gui/services/auth_service.go`) uses `sync/atomic` for lock-free state management:

- `mode` (`atomic.Value`): current `AuthMode` (locked, user, so_admin)
- `policyVerified` (`atomic.Bool`): HMAC verified this session
- `tamperDetected` (`atomic.Bool`): HMAC mismatch detected

Its bound methods are `LoginUser`, `LoginSO`, `Logout`, `SetModeUser`, `GetMode`, `IsEnterpriseMode`, `IsPolicyVerified`, `IsTamperDetected`, `SetVerifiedPolicyHandler` and `SetContext`.

## Policy Integrity

The HMAC tamper detection chain:

```
SO PIN + random salt
    |
    v
Argon2id (memory-hard stretching)
    |
    v
HKDF-SHA256 (domain separation: "xkey-policy-integrity")
    |
    v
32-byte HMAC key
    |
    v
HMAC-SHA256(key, canonical_json(PolicySection))
    |
    v
Tag stored in xkey_policy.hmac
```

Verification occurs on SO login. `WritePolicyHMAC` (`pkg/config/policy_integrity.go:316`) draws a fresh salt on each policy write, preventing salt reuse across policy revisions.

See [enterprise-mode.md](../configuration/enterprise-mode.md) for full details.

## Admin vs User UI Separation

The frontend routes to different app shells based on `AuthMode`:

| AuthMode | App Shell | Capabilities |
|----------|-----------|-------------|
| `so_admin` | Admin shell | Policy editor, PIN management, TPM provisioning, HMAC re-signing |
| `user` | User app | Filtered navigation based on policy `user_can_*` fields |
| `locked` | Login gate | PIN entry only |

The SO can switch to user mode for testing. Logout always returns to `locked`.

## Setup Workflows

Step counts are the progress steps each apply method emits (`setupTotalSteps`, `soProvisioningTotalSteps` and `userOnboardingTotalSteps` in `pkg/gui/services/setup_wizard_service.go`); the [setup-wizard](../setup-wizard/) feature folder is normative.

### Personal Setup (9 steps)

Standard first-run wizard for standalone use. Configures storage, PINs, TPM, password protection, auto-unseal, and saves the config, with `setup_complete=true` only when the barrier initialized and no step reported an error. A step that ends in a warning does not prevent it.

### Enterprise Setup (Two Phases)

**Phase A: SO Provisioning (7 steps)**

The SO provisions TPM keys and the platform key store (when a TPM is present), sets the SO PIN, initializes the barrier and the data directory, writes the security policy, and writes the policy HMAC, in that order. A failed step stops the run before the policy is written. Setup is intentionally left incomplete (`setup_complete=false`).

**Phase B: User Onboarding (4 steps)**

The user verifies SO PIN, sets their User PIN, initializes/unseals barrier, opens the data directory, and marks `setup_complete=true` only when no step failed.

### Startup State Router

`GetStartupState()` produces a `StartupState` struct (`setup_wizard_service.go`) that the frontend uses to determine the initial view:

```go
type StartupState struct {
    SetupComplete        bool   // true = show login or main app
    EnterpriseMode       bool   // HMAC file exists
    EnterpriseWizardMode string // "" | "so_provisioning" | "user_onboarding"
    SOPINSet             bool
    UserPINSet           bool
    PolicyVerified       bool
}
```

## Key Packages

| Package | Path | Responsibility |
|---------|------|---------------|
| `config` | `pkg/config/` | Unified config, policy, HMAC |
| `services` | `pkg/gui/services/` | GUI service layer (auth, setup, PIN, TPM, etc.) |
| `events` | `pkg/gui/events/` | Frontend event system |
| `authenticator` | `go-xkms/pkg/fido2/authenticator/` | CTAP2 authenticator implementation |
| `uhid` | `go-xkms/pkg/fido2/uhid/` | Linux UHID virtual USB HID interface |
| `virtualdevice` | `go-xkms/pkg/fido2/virtualdevice/` | Native virtual device |
