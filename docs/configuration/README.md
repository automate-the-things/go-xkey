# xkey Configuration Guide

> **Status: REFERENCE** · Last verified: 2026-12-27
> Index of where xkey is configured; per-feature flags live in the normative feature folders linked below.

xkey takes its settings from three places, highest precedence first:

1. **Command-line flags.** A flag that names a config key overrides it, such
   as `--log-level` → `log.level` and `--log-file` → `log.file`
   (`initLogging`, `cmd/xkey/cmd/root.go:298-321`), or `xkey fido2 --storage`
   → `fido2.storage` (bound in `init`, `cmd/xkey/cmd/fido2.go`).
2. **`XKEY_` environment variables**, one per scalar or list-of-scalars
   config key; a variable for `backends.local`, `backends.remote`,
   `backends.defaults` or `fido2.extensions` fails the load. A variable has an
   effect only when some code reads its key; app-configuration.md names the
   keys that no code reads.
3. **The config file**, merged key by key over the built-in defaults. The
   CLI reads `$XKEY_HOME/config.yaml` (or `~/.xkey/config.yaml`), the desktop
   app `~/.config/xkey/xkey.yaml`; both fall back to `/etc/xkey/xkey.yaml`.
   `--config` names a different file (`root.go:222`). The exception is
   `fido2.*` for `xkey fido2`, `xkey provision` and `xkey extension serve`:
   without `--config` they read it from the desktop app's file (else
   `/etc/xkey/xkey.yaml`), never from the home's `config.yaml`. `xkey config init` and
   `path` work on the desktop app's file unless `--config` is given (`init`
   then overwrites the `--config` file, which must already exist and load, and
   needs `--force`; `path` lists it first); `xkey config show` prints the values
   the CLI loaded, and only its header names the desktop app's file when no
   `--config` is given; see
   [app-configuration.md](app-configuration.md#file-locations).

The file schema, defaults, environment mapping and validation rules are in
[app-configuration.md](app-configuration.md).

## Global Flags

Every command accepts these (`cmd/xkey/cmd/root.go:222-244`):

| Flag | Default | Description |
|------|---------|-------------|
| `--config` | `$XKEY_HOME/config.yaml` or `~/.xkey/config.yaml` | Config file path (the help text names `~/.config/xkey/xkey.yaml`, the desktop app's file) |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error`; user presence audit records are written at every level |
| `--log-file` | stderr | Log output file |
| `--xkmsd-url` | | xkmsd server URL; enables server mode for the commands [listed below](#connecting-to-an-xkmsd-server) |
| `--backend` | | xkmsd backend to use (`software`, `tpm2`, `pkcs11`) |
| `--socket` | derived | IPC socket of the xkey instance to talk to |

## Where Each Area Is Configured

| Area | Normative documentation |
|------|-------------------------|
| `xkey.yaml` keys, defaults, `XKEY_` variables | [app-configuration.md](app-configuration.md) |
| Home and data directory (`XKEY_HOME`, `XKEY_DATA_DIR`, `--data-dir`) | [architecture/xhome.md](../architecture/xhome.md) |
| FIDO2 daemon flags: storage, PIN, interactive mode, key backend, attestation | [virtual-authenticator/cli.md](../virtual-authenticator/cli.md), [fido2/cli.md](../fido2/cli.md) |
| SO PIN, retry limits, CTAP vendor commands | [fido2/engineering.md](../fido2/engineering.md) |
| Barrier and TPM auto-unseal | [seal](../seal/) |
| LUKS2 container (`xkey luks2 seal`, `unseal`, `lock`, `migrate`, `wipe`, `import-data`) and wipe standards | [luks/cli.md](../luks/cli.md) |
| SSH agent | [ssh/cli.md](../ssh/cli.md) |
| OIDC and AWS login, token and session stores | [oidc](../oidc/) |
| Enterprise policy and its HMAC | [enterprise-mode.md](enterprise-mode.md), [enterprise-setup.md](enterprise-setup.md) |
| First-run setup | [setup-wizard](../setup-wizard/) |
| Deployment | [deployment.md](deployment.md) |
| Upgrades | [upgrade.md](upgrade.md) |
| Backup and restore (`xkey backup`) | [backup.md](backup.md) |

## Connecting to an xkmsd server

The global `--xkmsd-url` flag sends certificate and secret operations to an
xkmsd server instead of running them locally. There is no `xkmsd` backend
value. Setting up the server is a go-xkms task:
[xkmsd configuration](https://github.com/automate-the-things/go-xkms/blob/main/docs/xkmsd-configuration/user.md),
[PIN management](https://github.com/automate-the-things/go-xkms/blob/main/docs/pin-management/user.md),
[certificate authority](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/cli.md),
[PIV](https://github.com/automate-the-things/go-xkms/blob/main/docs/piv-smartcard/cli.md) and
[FIDO2](https://github.com/automate-the-things/go-xkms/blob/main/docs/fido2-ctap2/cli.md).

```bash
xkey ca info --xkmsd-url unix:///run/xkms/xkms.sock      # Unix socket
xkey ca info --xkmsd-url grpc://localhost:9443           # gRPC
xkey ca info --xkmsd-url grpcs://xkms.example.com:8443   # gRPC over TLS
```

The URL resolves in this order (`resolveXKMSdURL`,
`cmd/xkey/cmd/xkmsd_client.go:325`):

1. the `--xkmsd-url` flag
2. `XKMSD_URL`, then `XKEY_XKMSD_URL`
3. the `xkmsd.address` key of the unified xkey config

The chain also reads the `xkmsd_url` key of the CLI's global viper
(`xkmsd_client.go:330`), but that key is bound only to `--xkmsd-url`
(`cmd/xkey/cmd/root.go:251`), so a config file cannot set it: `xkmsd_url` in
`config.yaml` has no effect. Name the server in a config file with
`xkmsd.address`.

The auth token is `XKMSD_TOKEN` when set; otherwise xkey presents the login
`xkey auth login` stored for that server, and an expired login fails naming the
`xkey auth refresh` command to run. The CA bundle comes from `--tls-ca`, then
`XKMSD_TLS_CA`, then `xkmsd.tls_ca_file`.

A stored login is bound to the server's identity, not to the URL: the SPKI
SHA-256 thumbprint of the TLS certificate the server presents, read from a
handshake verified by the same trust as the call. The server presents one
certificate on REST, gRPC, QUIC and MCP, so a login made over `https://` serves
`grpcs://`, `quic://` and `mcps://` to that server too, on any port. A
different certificate is a different server, even on the same host, and never
receives the login; after the server's key changes, log in again. The login
lookup does not probe a `unix://` server (the CLI's Unix transport is gRPC
over TLS, but the identity probe returns `serverid.ErrNoTLS` for `unix://`):
there `XKMSD_SERVER_NAME` (or `xkmsd.server_name`) names the server and the
login whose host matches is used. A name that matches
logins to two different servers is refused. `xkey auth login --piv` needs no
prior `xkey auth register`: the server is reached by its `--server` URL and
verified by the xKey trust store, the system roots and `--tls-ca`.

The commands that use server mode include `xkey ca`, `xkey password`,
`xkey platform-store`, `xkey agent`, `xkey ssh`, `xkey tpm policy`,
`xkey tpm authority rotate`, `xkey trust`, `xkey fido2 provision-attestation`,
`xkey device enroll`, `xkey device enroll-phone`,
`xkey key ota-image` (server only: the OTA image keys live in the daemon)
and `xkey oidc` (on the server's OIDC credentials unless `--local` is
given). `xkey device share`, `xkey device listen` and `xkey fido2` with the
phone backend do not use this URL; see
[phone/engineering.md](../phone/engineering.md). `xkey agent start`
requires server mode: xkey never signs certificates locally. The global `--backend`
picks the backend the server uses (`software`, `tpm2`, `pkcs11`). It is not
the FIDO2 daemon's key backend: `xkey fido2 --backend` is a local flag that
shadows it and takes `software`, `tpm2` or `phone`; the FIDO2 authenticator has
no xkmsd-backed key mode ([virtual-authenticator/cli.md](../virtual-authenticator/cli.md)).

## FIDO2 Credential Storage

`xkey fido2 --storage` selects where the PIN and the credential records live
(the `--storage` flag in `cmd/xkey/cmd/fido2.go`):

| Value | Description |
|-------|-------------|
| `memory` | Default (`defaultFIDO2StorageType` in `fido2.go`); credentials are lost on exit |
| `file` | Keeps the PIN and the credential records, but not the signing keys of the `software` and `tpm2` backends; `--storage-path` overrides the directory (default `<data dir>/fido2`) |
| `barrier` | Persistent and barrier-encrypted; keeps the signing keys of the `software` and `tpm2` backends |

```bash
sudo HOME="$HOME" xkey fido2 --storage file
```

The default `--storage-path` is under the xKey data directory, which comes
from `XKEY_DATA_DIR`, else the xKey home
(`XKEY_HOME`, else the directory of the binary when it holds a `.xkey-home`
file, else `$HOME/.xkey`). Where `sudo` resets `HOME` to root's, a
bare `sudo xkey fido2 --storage file` keeps the store under root's home
(`/root/.xkey/data/fido2`), not yours: pass your own `HOME`, as above, or give
`--storage-path`.

The LUKS2 commands are registered under `xkey luks2`
(`seal.go:90`, `unseal.go:66`, `lock.go:58`, `migrate.go:102`, `wipe.go:89`,
`import_data.go:85`); their flags and defaults are in
[luks/cli.md](../luks/cli.md).
