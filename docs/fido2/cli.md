# FIDO2 Daemon and GUI Device Host — CLI

> **Status: NORMATIVE** · Feature: `fido2` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. This page covers the verbs this folder owns: `xkey touch`,
`xkey unlock`, `xkey fido2 status` and `xkey fido2 provision-attestation`.

`--socket` on every verb below is the root command's persistent flag
(`socketFlagName`, `cmd/xkey/cmd/root.go`), also set by the environment
variable `XKEY_IPC_SOCKET`; no config file key sets it. Left empty it is
derived from `XKEY_HOME`, else `$XDG_RUNTIME_DIR/xkey/xkey.sock`, else a
per-user fallback (`$TMPDIR` or `~/Library/Caches` on macOS, `~/.xkey/run`
elsewhere); the directory must be mode 0700 and owned by you.

The daemon itself (`xkey fido2`, or its explicit alias `xkey fido2 start`,
which accepts the same flags), the full `xkey fido2` flag reference (`--storage`, `--backend`,
`--require-touch`, `--pin`, `--notify`, `--cdp`, …), `xkey fido2 policy` /
`profile` / `init-token` / `change-so-pin`, and `xkey uhid` are documented in
[`virtual-authenticator/cli.md`](../virtual-authenticator/cli.md). `xkey auth
register` / `login` are [`headless-webauthn/cli.md`](../headless-webauthn/cli.md).

## Commands

`xkey fido2` (alias `xkey fido`, `fido2Cmd` in `fido2.go`) and its subcommands:

| Command | Source | Documented in |
|---------|--------|---------------|
| `xkey fido2`, `xkey fido2 start` | `fido2.go`, `fido2_status.go:48` | [virtual-authenticator/cli.md](../virtual-authenticator/cli.md) |
| `xkey fido2 status` | `fido2_status.go:63` | [below](#xkey-fido2-status) |
| `xkey fido2 policy`, `profile` | `fido2_policy.go:62`, `:123` | [virtual-authenticator/cli.md](../virtual-authenticator/cli.md) |
| `xkey fido2 init-token`, `change-so-pin` | `fido2_init_token.go:90`, `:125` | [virtual-authenticator/cli.md](../virtual-authenticator/cli.md) |
| `xkey fido2 provision-attestation` | `fido2_provision_attestation.go:142` | [below](#xkey-fido2-provision-attestation) |
| `xkey touch` | `touch.go:32` | [below](#xkey-touch) |
| `xkey unlock` | `unlock.go:64` | [below](#xkey-unlock) |

`--backend` accepts only `software` (the default, `defaultFIDO2Backend`),
`tpm2` and `phone`; anything else fails with `ErrFIDO2InvalidBackend`
(`cmd/xkey/cmd/fido2.go`). Credentials are kept in memory unless
`--storage file` or `--storage barrier` is given (`defaultFIDO2StorageType`,
`fido2.go`). `--require-touch` defaults to `true`; `--interactive` and
`--notify` (default `dialog`) are declared in the same file.

`xkey fido2` registers no SO PIN flags. The host PIN service's SO and User
PINs are managed by `xkey pin`: `set-so`, `set-user` (`pin_set.go:32`, `:61`),
`change-so`, `change-user` (`pin_change.go:23`, `:41`), `verify`
(`pin_verify.go:30`), `status` (`pin_status.go:54`) and `reset-lockout`
(`pin_reset.go:25`).

## `xkey touch`

Approves a pending user-presence request over IPC, or types a stored
password via the virtual keyboard (`touch.go`).

| Flag | Default | Notes |
|---|---|---|
| `--password` | `""` | Name of a stored password to type instead of approving presence |
| `--socket` | auto-detect | IPC socket path |

Behavior: with no pending WebAuthn request and no `--password`, it types the
daemon's `--default-password` if one is configured, otherwise reports "No
pending request". A daemon that is not running fails with
`ErrTouchDaemonNotRunning` rather than a generic connection error; any other
IPC failure is `ErrTouchFailed`.

The daemon writes a record of the touch to its log before it approves the
request, at every `--log-level`. If it cannot write the record, it refuses the
touch: the request fails and `xkey touch` ends with `ErrTouchFailed`.

```bash
xkey touch
xkey touch --password "DatabaseProd"
xkey touch --socket "$XDG_RUNTIME_DIR/xkey/xkey.sock"
```

## `xkey unlock`

Unlocks a running `xkey extension serve` by sending its user PIN over IPC
(`unlock.go`); that handler implements the unlock request
(`extension_serve.go`, `HandleUnlock`). The `xkey fido2` daemon has no app
lock: its IPC handler answers touch, type-password and status only, so it
rejects an unlock request with "handler does not implement UnlockHandler"
(`pkg/ipc/server.go`). Unlock the desktop app in its own window.

The PIN is supplied the same two ways as every PIN-accepting command in
xkey, resolved by `resolvePINInput`
(`cmd/xkey/cmd/pin_input.go`), in precedence order — there
is no `--pin` value flag, because a value on the command line is visible to
every other process on the host via `ps`:

| Source | Notes |
|---|---|
| `--pin-stdin` | Read the PIN from standard input (preferred) |
| `XKEY_PIN` | Environment variable |

| Flag | Default | Notes |
|---|---|---|
| `--socket` | auto-detect | IPC socket path |

```bash
printf '%s' "$PIN" | xkey unlock --pin-stdin
XKEY_PIN="$PIN" xkey unlock
```

On success the command names the subsystems it released — for example
`Unlocked: app lock, barrier` — and re-confirms that state against the
daemon's own status query rather than trusting the unlock response alone.
It exits non-zero when:

- no PIN was supplied (`ErrUnlockMissingPIN`), or `--pin-stdin` was given and
  standard input is empty (`ErrPINInputStdinEmpty`) or cannot be read
  (`ErrPINInputStdinRead`);
- no daemon is listening (`ErrUnlockDaemonNotRunning`);
- the daemon rejects the PIN, or the unlock or the status query after it fails
  for another reason (`ErrUnlockFailed`);
- the unlock opened some subsystems but left others locked
  (`ErrUnlockIncomplete`, naming both sets);
- the daemon still reports itself locked after a reported-successful unlock
  (`ErrUnlockStillLocked`) — reporting success here would let every
  automated flow that follows proceed on a false premise.

A wrong PIN over this verb spends one of a budget of 8 attempts, counted
independently of and in addition to any retry counter the PIN backend keeps
itself. The rejection reports attempts remaining; at zero the daemon refuses
outright, without evaluating the PIN, until a Security Officer runs `xkey pin
reset-lockout` or `xkey pin set-user` against the daemon's data directory.

## `xkey fido2 status`

Reports whether the daemon is up and what it is storing (`fido2_status.go`).

| Flag | Default | Notes |
|---|---|---|
| `--socket` | auto-detect | IPC socket path |

```console
$ xkey fido2 status
FIDO2 daemon: running (daemon_ready)
Socket:       /run/user/1000/xkey/xkey.sock
Store:        file
Store path:   /var/lib/xkey
Store prefix: xkey/
At rest:      NOT encrypted — credential records, including passkey
              private keys, are readable with your file permissions
```

`Store path` and `Store prefix` are printed for `file` and `barrier` storage.
Under `--storage barrier` the path is the xkey data directory, whatever
`--storage-path` says. Under `--storage memory` both are omitted. A daemon that does not report its store
prints `Store: unknown (daemon did not report it)` instead of all three lines. Under
`--storage barrier` the last line reads `At rest: encrypted by the barrier`;
under `--storage memory` it reads `At rest: nothing stored — credentials are
lost when the daemon exits`. Exits non-zero when no daemon is listening
(`ErrFIDO2StatusDaemonNotRunning`) or the status query fails
(`ErrFIDO2StatusFailed`).

## `xkey fido2 provision-attestation`

Provisions the device's attestation identity so registrations stop reporting
`fmt: none` and start carrying a WebAuthn Level 2 packed statement with an
x5c chain. This is a Security Officer operation: the SO PIN gates
provisioning the identity, not using it. The command reads it from standard
input with `--so-pin-stdin`, else from `XKEY_SO_PIN`, and else prompts for it
on the terminal (`Enter SO PIN: `).

Before you run it:

1. Point it at the daemon's store: it has no `--storage` flag and reads
   `fido2.storage` and `fido2.storage_path`, so set `XKEY_FIDO2_STORAGE=file`
   (or `barrier`, and `XKEY_FIDO2_STORAGE_PATH` if the daemon uses one) or
   the config keys, and run it as the same user as the daemon. On the default
   `memory` storage it refuses (`ErrAttestProvisionVolatileStorage`). With
   `barrier` storage, export `XKEY_BARRIER_PASSWORD`: the command has no
   barrier password flag and does not prompt for it.
2. Stop the daemon.
3. Set the SO PIN once with `xkey fido2 init-token`; on a device without one
   it refuses (`ErrAttestProvisionSOPINNotSet`).
4. Have the xkmsd endpoint and credentials ready; the command reaches the CA
   through the CLI's xkmsd endpoint resolver.

| Flag | Default | Notes |
|---|---|---|
| `--rotate` | `false` | Replace an existing identity (invalidates every statement issued under the old key) |
| `--profile` | `""` | CA certificate profile to issue under (default: the CA's own default) |
| `--validity-days` | `0` | Certificate validity in days (default: the CA's own default) |
| `--socket` | auto-detect | IPC socket used only for the daemon-liveness check |
| `--tls-ca` | `""` | CA bundle used to verify TLS transports to xkmsd |
| `--so-pin-stdin` | `false` | Read the SO PIN from standard input |

```bash
xkey fido2 provision-attestation
xkey fido2 provision-attestation --profile attestation --validity-days 730
xkey fido2 provision-attestation --rotate
```

The device generates its attestation key and a PKCS#10 request on-device;
only the request is sent to the xkms enterprise CA, and the issued chain is
installed back onto the device — the private key never leaves it. The
daemon owns the device state while it runs, so `provision-attestation`
refuses while `xkey fido2 status` reports one listening
(`ErrFIDO2DaemonRunning`) or when that check fails
(`ErrFIDO2DaemonCheckFailed`), and refuses on
`memory` storage (`ErrAttestProvisionVolatileStorage`), where a
provisioned identity cannot survive the process exiting. The daemon
presents the installed identity only when its attestation format is
`packed`. That is the format in effect when nothing sets one, although
`--help` shows `none`. If `--attestation`, `XKEY_FIDO2_ATTESTATION` or
`fido2.attestation` names another format, set it back to `packed`. The
daemon reads `fido2.attestation` from the `--config` file. Without that flag it
reads `~/.config/xkey/xkey.yaml`, else `/etc/xkey/xkey.yaml`, never the home's
`config.yaml`.
The command says so when the current setting would leave the identity
unused.

An unreachable CA (`ErrAttestProvisionCAUnreachable`) leaves the device
exactly as it was: the CA is reached before the device generates a key. A
request the CA refuses (`ErrAttestProvisionCARefused`) comes later: the device
has already generated its new attestation key, which stays without a
certificate until a later run succeeds. With `--rotate` a failure at this point
puts the old identity back, and the command says that the device keeps it. If
the old identity cannot be written back
(`ErrAttestProvisionRestoreFailed`), the device may have no attestation
certificate: correct the cause and run the command with `--rotate` again.

The other failures it names: an identity already present without `--rotate`
(`ErrAttestProvisionAlreadyProvisioned`), a device with no SO PIN
(`ErrAttestProvisionSOPINNotSet`), a wrong SO PIN
(`ErrAttestProvisionSOAuthFailed`), device state that cannot be opened or
read (`ErrAttestProvisionDeviceOpenFailed`,
`ErrAttestProvisionStateReadFailed`), and failures of the on-device steps
(`ErrAttestProvisionKeyFailed`, `ErrAttestProvisionCSRMissing`,
`ErrAttestProvisionInstallFailed`, `ErrAttestProvisionVerifyFailed`,
`ErrAttestProvisionResponseInvalid`).

## Exit codes

`0` on success. Non-zero on any of the sentinel errors above, or when the
IPC socket cannot be reached at all.
