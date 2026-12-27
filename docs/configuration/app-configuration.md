# xKey Unified Configuration

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `xkey.yaml` schema, defaults and loader, from `pkg/config`; cross-cutting, no feature folder.

xKey uses a single YAML configuration file that merges all subsystem settings (CLI, GUI, FIDO2, TPM, policy, etc.) into one location. The schema is the `Config` struct in `pkg/config/config.go`; defaults are `DefaultConfig()` in the same file.

## File Locations

The CLI and the desktop app read different files:

| Used by | Order |
|---|---|
| CLI | `--config <file>`; `$XKEY_HOME/config.yaml` or `~/.xkey/config.yaml`; `/etc/xkey/xkey.yaml`; built-in defaults |
| Desktop app | `~/.config/xkey/xkey.yaml`; `/etc/xkey/xkey.yaml`; built-in defaults |

One exception: `xkey fido2` and `xkey extension serve` read their `fido2.*`
keys from the `--config` file when the flag is given, otherwise with `Load()`,
the desktop app's order (`selectedConfig` in `cmd/xkey/cmd/fido2.go`). Without
`--config` they take `fido2.*` from `~/.config/xkey/xkey.yaml`, else
`/etc/xkey/xkey.yaml`. The `XKEY_FIDO2_*` variables apply in both cases. A
`fido2:` section in the home's `config.yaml` has no effect on them.

The CLI loads its file with `LoadFromHome` (`pkg/config/load.go`), the desktop
app with `Load()`. If no file exists, the built-in defaults are loaded and the
`XKEY_` environment overrides are still applied and validated on top of them,
exactly as they would be over a file. This is a valid first-run state: the
active configuration is defaults plus environment, never a file-less
`DefaultConfig()` that ignores the environment. A `--config` file that does not
exist is an error before the command runs.

`xkey config init` writes a default file to the `--config` path or, without
it, to the desktop app's path, `~/.config/xkey/xkey.yaml`. `xkey barrier
init`, when it saves cloud KMS or PKCS#11 settings, writes to the file the CLI
reads: the `--config` file when the flag is given, otherwise the home's
`config.yaml`. Only `barrier.cloud_kms` and `barrier.pkcs11` change, and a
value that comes only from an `XKEY_` variable is not saved, so later commands
need that variable too. If the home has no `config.yaml`, the new file starts
from `/etc/xkey/xkey.yaml` or the defaults. A file that cannot be loaded is an
error and is left as it was. The desktop app's file is written only when
`--config` names it (`saveBarrierConfig`, `cmd/xkey/cmd/barrier_init.go`). `xkey config show`
prints the values the CLI loaded, in the CLI's order above; only its header
names a path, the `--config` file or else `~/.config/xkey/xkey.yaml`, which
need not be the file the values came from (`cmd/xkey/cmd/config.go`,
`runConfigShow`). `xkey config path` lists `~/.config/xkey/xkey.yaml` and
`/etc/xkey/xkey.yaml`, and the `--config` file when one is given. To create a
file the CLI reads:

```bash
xkey config init
mkdir -p -m 700 ~/.xkey
install -m 600 ~/.config/xkey/xkey.yaml ~/.xkey/config.yaml
xkey --config ~/.xkey/config.yaml config show
```

## Partial Sections Merge Over Defaults

A file does not have to be complete. Each section is merged over
`DefaultConfig()` **key by key**: a key the file sets wins, and a key the
file omits keeps its default — whether or not the file names the key's
section. The loader decodes onto a `DefaultConfig()`-initialised struct, so
this holds for every section and every nesting depth.

```yaml
policy:
  min_pin_length: 8     # set: 8
                        # omitted: require_user_pin, require_so_pin,
                        # require_encrypted_storage stay true;
                        # pin_max_attempts stays 5
```

Three consequences worth knowing:

- **An explicit zero value is honoured.** `require_user_pin: false` or
  `pin_max_attempts: 0` is a deliberate setting and is not replaced by the
  default. Omission means "default"; writing the value means "this value".
- **Lists replace, they do not append.** `allowed_backends: [tpm2]` yields
  exactly `[tpm2]`, not the default list with `tpm2` added.
- **The `Require*` policy gates cannot be switched off by omission.**
  Tightening one policy value never silently relaxes the rest of the
  section. Turning a gate off takes an explicit `false`, which is
  visible in the file and, in enterprise mode, covered by the policy HMAC.

## Environment Variable Overrides

Every scalar key, and every list of scalars, can be set by an environment
variable with the `XKEY_` prefix: the key path in upper case with `_` for
`.` and for `-` (so `tpm.platform-pcrs` is `XKEY_TPM_PLATFORM_PCRS`).
The environment wins over the file, and the file wins over the default. An
empty variable is the same as an absent one. Lists split on commas.

```bash
XKEY_LOG_LEVEL=debug
XKEY_PIV_BACKEND=tpm2
XKEY_TPM_DEVICE=/dev/tpmrm0
XKEY_DEVICE_SCAN_TIMEOUT=60s
XKEY_FIDO2_STORAGE=file
XKEY_TPM_PLATFORM_PCRS=0,2,4,7
```

A variable has an effect only when some code reads its key: the variable for
a key that the sections below name as read by no code (such as
`XKEY_BACKEND_DEFAULT`, `XKEY_GUI_THEME` or `XKEY_TRUST_ROOTS`) is loaded,
checked against any rule under [Validation Rules](#validation-rules), and
changes nothing. Nothing enforces `policy.allowed_backends`
either: `Validate()` has no rule for it and no code restricts backends by it;
the desktop app only displays it. It is part of the sealed policy, though
(`PolicyCanonicalJSON`, `pkg/config/policy.go`), so on a sealed install
setting `XKEY_POLICY_ALLOWED_BACKENDS` to a value other than the sealed one
makes the policy seal check fail.

A value from the environment is validated exactly like one from the file.

Five keys cannot be set from the environment, because one variable cannot
express a map or a list of objects: `backends.local`, `backends.remote`,
`backends.defaults`, `fido2.extensions`, and
`policy.pairing_allowed_applications`. A variable set for one of the first
four fails the load with `ErrConfigLoadFailed` rather than being ignored
(`registerConfigKeys`, `pkg/config/load.go`).

## Config Sections

```yaml
policy:                  # SO-controlled security policy (see enterprise-mode.md)
backend:                 # Cryptographic backend selection
backends:                # Local and remote backend registry entries
fido2:                   # FIDO2/WebAuthn authenticator settings
piv:                     # PIV module backend and storage
oath:                    # OATH TOTP/HOTP module
phone:                   # Phone-as-a-token backend
xkmsd:                   # xkmsd server connection
oidc:                    # Local OAuth2 callback listener for OIDC and AWS login
agent:                   # Agent server bind address and TLS files
tpm:                     # Direct TPM access parameters
password_protection:     # Password-store protection settings
trust:                   # Root certificates and system trust
attestation:             # Attestation authority settings
log:                     # Logging configuration
gui:                     # Desktop application settings
state:                   # Runtime state persisted across restarts
barrier:                 # Cloud KMS and PKCS#11 barrier strategy settings
device:                  # Paired-device commands
```

### backend

```yaml
backend:
  default: "software"       # software | tpm2 | pkcs11 | phone
  tpm2:
    device: ""
    hash: ""
```

Loaded, but no code reads it: `backend.default` and `backend.tpm2.*`.
`Validate()` checks only that `backend.default` is one of `software`,
`tpm2`, `pkcs11` or `phone`.
The CLI's `--backend` flag is a separate setting, not this key.

### backends

```yaml
backends:
  defaults: {}              # capability -> backend ID
  local:                    # default: one entry, the software backend
    - id: "software"
      category: "software"
      name: "Local software"
      # tpm2: {device}, pkcs11: {library_path, slot_id}, seal_strategy
  remote: []                # id, name, address, protocol, tls_enabled, spki_pin, auto_connect
```

Of a `local[]` entry with `category: tpm2`, `tpm2.device` names the TPM
device in the `tpm2` backend configuration the desktop app and the
`xkey password` and `xkey ssh` commands start their local xkms key store with
(`Config.KeyBackendConfigs`). A software TPM (swtpm) is named here by its
socket path (`*.sock`) or its device path; this key store does not open a
`tcp://host:port` address. An old simulator key (`backend.tpm2.simulator`,
`backends.local[i].tpm2.simulator`, `tpm.simulator` or
`XKEY_BACKEND_TPM2_SIMULATOR`) is ignored with a warning that names it.

Of `remote[]`, the desktop app uses only `id`, `name`, `address` and
`protocol`. `local[].seal_strategy` and `remote[].tls_enabled`, `spki_pin`
and `auto_connect` are loaded, but no code reads them: setting them does not
turn on TLS, pin a key or connect on start.

### fido2

```yaml
fido2:
  storage: ""               # Storage backend for credentials (empty = the command's default)
  storage_path: ""          # Custom storage path (empty = default)
  attestation: "packed"     # Attestation format
  device_name: ""           # Device name reported to relying parties (empty = the command's default)
  rpid_hash: false
  always_uv: false          # Require user verification for all operations
  resident_key: false       # Default resident key preference
  conformance_mode: false
  extensions: {}            # Extension enable/disable map
```

`attestation` is the only FIDO2 key with a built-in default
(`DefaultConfig()`). `xkey fido2` reads `storage`, `storage_path`,
`device_name` and `attestation`, and `xkey extension serve` reads
`attestation`, from the `--config` file or else the desktop app's file (see
[File Locations](#file-locations)).

Loaded, but no code reads it: `rpid_hash`, `always_uv`, `resident_key`,
`conformance_mode` and `extensions`.

### piv

```yaml
piv:
  backend: "software"       # software | tpm2 | pkcs11
  storage: ""               # file | tpm2 | pkcs11
  storage_path: ""
  tpm_device: "/dev/tpmrm0"
  pkcs11_library: "/usr/lib/softhsm/libsofthsm2.so"
  pkcs11_token: ""
```

### oath

```yaml
oath:
  storage: ""
  storage_path: ""
  algorithm: ""             # HMAC algorithm (SHA1, SHA256, SHA512)
  digits: 0                 # OTP digit count (6 or 8)
  period: 0                 # TOTP period in seconds
```

Loaded, but no code reads it: every `oath.*` key.

### phone

```yaml
phone:
  backend: ""
  server_address: ""
  server_protocol: ""
  relay_listen_address: "127.0.0.1:8444"  # xkey device relay binds this (host:port); --listen overrides
  tcp_transport_enabled: false  # TCP pairing transport and xkey device relay; off by default, --enable-tcp also enables
  tpm_enrollment: false     # Offer TCG-CSR-IDEVID enrollment of this host's TPM over the phone bridge
  server_tls_enabled: false
  device_filter: ""
  attestation_policy: ""
  attestation_status_url: ""   # Android attestation revocation status list; empty = https://android.googleapis.com/attestation/status
  attestation_status_file: ""  # Local copy of the status list; when set it is used instead of the URL
```

`tcp_transport_enabled` must be a boolean; a string is accepted only when it
parses as one, and any other value fails the load (`pkg/config/tcp_transport.go`).

Every Android attestation chain xkey verifies (pairing, reconnect,
on-demand user verification, `device attest`, phone enrollment) is checked against the
attestation certificate revocation status list (`RevocationSource`,
`pkg/attestation/revocation.go:34`). `attestation_status_file` names a local copy, for a host that cannot
reach the published list; otherwise the list is fetched from
`attestation_status_url` and cached for the freshness the response allows
(RFC 9111 §4.2). Revocation fails closed: an unreadable file, an unreachable
URL or a stale list refuses the chain, and there is no setting that skips the
check. `attestation_status_url` must be an absolute `http` or `https` URL.

Loaded, but no code reads it: `phone.backend`, `phone.server_address`,
`phone.server_protocol`, `phone.server_tls_enabled`, `phone.device_filter` and
`phone.attestation_policy`.

`tcp_transport_enabled` (env `XKEY_PHONE_TCP_TRANSPORT_ENABLED`) turns on the
TCP pairing transport. While it is false, `xkey device relay` and
`cmd/e2eprobe` refuse before binding or dialling unless `--enable-tcp` is
given (see [phone/architecture.md](../phone/architecture.md#tcp-is-off-by-default)). The
relay reads the key from the configuration the CLI loaded (see
[File Locations](#file-locations)); under `sudo` without `--config` it reads
the configuration of the invoking user's home, and the key counts as off when
that cannot be read (`deviceAccountPhoneConfig`,
`cmd/xkey/cmd/device_tcp_optin.go`). The probe has no `--config` flag and reads
the configuration of the active xKey home (`XKEY_HOME`). It also refuses, flag
or not, when that configuration cannot be loaded.
A sealed enterprise policy can refuse TCP despite the key and the flag (see
[enterprise-mode.md](enterprise-mode.md#phone-pairing-and-sync)).

### xkmsd

```yaml
xkmsd:
  address: ""
  protocol: ""
  tls_enabled: false
  tls_skip_verify: false
  tls_ca_file: ""
  tls_cert_file: ""
  tls_key_file: ""
  server_name: ""           # Names the server on a transport without TLS (Unix socket)
```

Loaded, but no code reads it: `xkmsd.protocol`, `xkmsd.tls_enabled`,
`xkmsd.tls_skip_verify`, `xkmsd.tls_cert_file` and `xkmsd.tls_key_file`. The
phone bridge looks up `xkmsd.protocol`, `xkmsd.tls_cert_file` and
`xkmsd.tls_key_file` in the CLI's global viper (`cmd/xkey/cmd/dial_xkmsd.go:88`),
which a config file does not fill.

### oidc

```yaml
oidc:
  callback_host: "localhost"   # "localhost" = both loopback families; an address = that address; "" = every interface
  callback_port: 8085          # Port of the default redirect URL (1-65535)
```

`xkey oidc login` sends the browser to `http://localhost:<callback_port>/callback`
(`http://<callback_host>:<callback_port>/callback` for an address other than
`localhost` or `""`) and `xkey oidc aws` to
`http://127.0.0.1:<callback_port>/oauth/callback`. `xkey oidc login` listens
on `callback_host` at that port (the loopback pair for `localhost`).
`xkey oidc aws` serves `127.0.0.1:<callback_port>` for `localhost` or
`127.0.0.1`, every interface for `""`, and refuses any other callback host
before opening the browser, because AWS's redirect host is fixed at
`127.0.0.1`. `--callback-host` and `--callback-port` override the section per
command. The desktop GUI's OIDC login reads the same section (it has no
flags) and binds the same way.

### agent

```yaml
agent:
  listen_address: ":9443"   # xkey agent start binds this (host:port; ":port" = every interface)
  tls_cert_file: ""         # server certificate (PEM); required to start
  tls_key_file: ""          # server private key (PEM); required to start
  tls_ca_file: ""           # CA that agent client certificates must chain to; unset = none requested
```

Each key is also read from `XKEY_AGENT_LISTEN_ADDRESS`,
`XKEY_AGENT_TLS_CERT_FILE`, `XKEY_AGENT_TLS_KEY_FILE` and
`XKEY_AGENT_TLS_CA_FILE`. `--listen`, `--tls-cert`, `--tls-key` and
`--tls-ca` on `xkey agent start` override the section for one run. Without
a certificate and key the agent server does not start; without a CA it
serves TLS 1.3 without checking client certificates. See
[agent/user.md](../agent/user.md#server-configuration).

### tpm

```yaml
tpm:
  device: "/dev/tpmrm0"
  srk_handle: 0
  ek_handle: 0
  # platform-pcrs: [...]     # optional PCR index list; unset = xkms.DefaultPlatformPCRs
```

`platform-pcrs` (env `XKEY_TPM_PLATFORM_PCRS`, a comma list) is the board's
sealing PCR set, which the go-xkms SDK reads from the same key
(`TPMConfig.PlatformPCRs`, `pkg/config/config.go`). Leave it unset for the
go-xkms default. `Validate()` refuses a resettable PCR (16 or 23), an index
outside 0-23, a duplicate, and an explicit empty list.

Loaded, but no code reads it: `tpm.srk_handle` and `tpm.ek_handle`.

### password_protection

```yaml
password_protection:
  enabled: false
  mode: ""
```

Loaded, but no code reads it: every `password_protection.*` key.

### trust

```yaml
trust:
  roots: []                 # Additional root certificate paths
  system_trust: false       # Include system trust store
  # store_path: ""          # the CLI's trust store directory; unset = trust/ in the xKey data directory
  # bootstrap:              # settings of xkey trust bootstrap; all unset by default
  #   method_order: []      # dane | noise | spki | direct
  #   per_method_timeout: "10s"
  #   server_url: ""
  #   dane: {server_url, hostname, dns_server}
  #   noise: {server_addr, server_key}
  #   spki: {server_url, pin_sha256}
  #   direct: {server_url}
```

A relative `store_path` in a config file starts from the directory of that
file. In `XKEY_TRUST_STORE_PATH` the path must be absolute. `xkey trust
bootstrap` checks the `bootstrap` settings, not `Validate()`: a fault there
stops only that command. See
[platform-trust/cli.md](../platform-trust/cli.md#xkey-trust-bootstrap) for each key.

Loaded, but no code reads it: `trust.roots` and `trust.system_trust`.

### attestation

```yaml
attestation:
  mode: ""                  # Attestation mode
  ca_cert: ""               # CA certificate path
  ca_key: ""                # CA private key path
```

Loaded, but no code reads it: every `attestation.*` key.

### log

```yaml
log:
  level: "info"             # debug | info | warn | error
  file: ""                  # Log file path (empty = stderr)
```

### gui

```yaml
gui:
  theme: "system"           # system | light | dark
  auto_tray: true
  start_minimized: false
  notifications: true
  clipboard_timeout: 30     # Seconds (0 = no auto-clear)
  window_width: 1024        # Must be > 0
  window_height: 768        # Must be > 0
  remember_position: false
  window_x: 0
  window_y: 0
  fido2_authenticator_enabled: true
  server:
    address: ""
    protocol: ""
    tls_enabled: false
    tls_skip_verify: false
    tls_ca_file: ""
    auto_connect: false
  auto_unseal:
    enabled: false
    blob_id: ""
    policy_type: ""
    policy_name: ""
    backend: ""
```

Loaded, but no code reads it: every `gui.*` key in this file. `Validate()`
range-checks `clipboard_timeout`, `window_width` and `window_height` (see
[Validation Rules](#validation-rules)). The desktop app keeps
its settings in `gui.json` in its config directory, `~/.config/xkey/` on Linux
(`pkg/gui/config.go:283`).

### state

```yaml
state:
  setup_complete: false
  storage_type: ""          # luks | barrier   (at-rest: LUKS volume vs plain dir)
  storage_engine: "file"    # file | pebble | memory  (go-qrdb storage engine)
  barrier_initialized: false
  barrier_strategy: ""      # Seal strategy ID the barrier uses (e.g. tpm2, passphrase)
  mode: ""                  # personal | enterprise
```

`storage_engine` selects the go-qrdb storage engine of the desktop app's
local stores (`storageEngineKind` in `pkg/gui/app.go`). The CLI reads it only
for the TPM policy registry (`openEngineStore` in
`cmd/xkey/cmd/barrier_auto_unseal.go`) and the SSH store
(`xkeySSHStorageEngineKind` in `ssh.go`); it opens its other stores (barrier,
FIDO2, auth, OIDC tokens) with the file engine whatever the key says
(`createBarrier`, `createFIDO2Storage`, `openServerRegistry`,
`openOIDCTokenStore`).

Loaded, but no code reads it: `state.storage_type` and `state.mode`.
`Validate()` checks only that `state.mode` is `personal` or `enterprise`.
`state.setup_complete` and `state.barrier_initialized` are only written, by the
desktop app's setup wizard (`pkg/gui/services/setup_wizard_service.go`);
no code reads them back.

- `file` (default) — one flat file per key under the data directory
  (`<dir>/<key>`). It is the default on-disk layout, so using it needs **no
  data migration**.
- `pebble` — an embedded PebbleDB (LSM-tree) database directory.
- `memory` — ephemeral, non-durable; for testing only.

All engines are reached through the go-qrdb SDK; the barrier still encrypts on
top of whichever engine is selected.

### barrier

```yaml
barrier:
  cloud_kms:
    aws_kms:  {region, access_key_id, secret_access_key, session_token, endpoint, key_id}
    gcp_kms:  {project_id, location_id, key_ring_id, credentials_file}
    azure_kv: {vault_url, tenant_id, client_id, client_secret, allow_local_vault_url}
    vault:    {address, token, namespace, mount_path}
  pkcs11:
    library: ""
    token: ""
```

Provider settings for barrier seal strategies (`pkg/config/barrier_cloud.go`,
`barrier_pkcs11.go`); see [seal](../seal/) for how the barrier uses them.

### device

```yaml
device:
  trust_new_devices: false  # Accept a device with no stored expected key; mirrors --trust-new-devices
  scan_timeout: 30s         # Must be > 0
```

## Validation Rules

`Config.Validate()` (`pkg/config/config.go`) enforces:

- `log.level` must be one of: trace, debug, info, warn, error (`trace` logs
  as `info`, `parseLogLevel` in `cmd/xkey/cmd/root.go`)
- `gui.clipboard_timeout` must be >= 0
- `gui.window_width` and `gui.window_height` must be > 0
- `oidc.callback_port` must be 1-65535
- `device.scan_timeout` must be > 0
- `agent.listen_address` and `phone.relay_listen_address` (when set) must be `host:port` with a port of 1-65535
- `backend.default` must be one of: software, tpm2, pkcs11, phone
- `piv.backend` must be one of: software, tpm2, pkcs11; `piv.storage` one of: file, tpm2, pkcs11
- `policy.api_explorer_sandbox_policy` must be an allowed value
- `tpm.platform-pcrs`, when set, must be a valid PCR set (see [tpm](#tpm))
- every `backends.local` and `backends.remote` entry needs an `id`, unique
  across both lists
- a `backends.local` `category` must be one of: software, tpm2, pkcs11, xkms,
  phone; a `pkcs11` entry with a `pkcs11` block needs a `library_path`
- a `backends.remote` entry needs an `address`; its `protocol`, when set, must
  be one of: rest, grpc, quic, unix, mcp
- every `backends.defaults` value must name a configured backend `id`
- `state.mode` must be one of: personal, enterprise
- `state.storage_engine` must be one of: file, pebble, memory

Each enum rule applies only when the key is set. Validation runs on load
(`unmarshalAndValidate`, `load.go`) and on save (`save.go:39`).

## Atomic Writes

Both `Save()` and `WritePolicyHMAC()` write through `fsutil.WriteFileAtomic`
(`go-xkms/sdk/go/fsutil/fsutil.go`):

1. Refuse a target that is a symlink or not a regular file
2. Write to a temporary file in the same directory
3. `fsync` the temporary file
4. `chmod 0600` the temporary file
5. `rename` (atomic on POSIX) to the target path
6. `fsync` the directory

`Save()` creates the directory with mode 0700 first. On failure the
temporary file is removed.

This prevents partial writes from corrupting the config on crash or power loss.

## Programmatic Usage

```go
import "github.com/automate-the-things/go-xkey/pkg/config"

// Load from default paths with env overlay
cfg, err := config.Load()

// Load from a specific path (ErrConfigNotFound when the file is missing)
cfg, err := config.LoadFromPath("/path/to/xkey.yaml")

// Load the config.yaml of an xKey home, else the system file, else defaults.
// LoadFromHomeGuarded calls its hook before falling back to the system file.
cfg, err := config.LoadFromHome(home)
cfg, err := config.LoadFromHomeGuarded(home, stillMounted)

// Save to default path
err := config.Save(cfg)

// Save to a specific path
err := config.SaveToPath(cfg, "/path/to/xkey.yaml")

// Read the policy section with its verification state. Fails closed with
// ErrPolicyUnverifiable when the directory is sealed and the section cannot
// be authenticated under soPIN (see enterprise-mode.md).
policy, err := config.LoadVerifiedPolicy(cfg, config.ConfigDir(), soPIN)
```
