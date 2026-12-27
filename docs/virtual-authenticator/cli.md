# Virtual FIDO2 Authenticator — CLI

> **Status: NORMATIVE** · Feature: `virtual-authenticator` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Groups: `fido2` (the daemon, token lifecycle, and per-RP
policy) and `uhid` (device setup). Sources: `cmd/xkey/cmd/fido2.go`,
`fido2_init_token.go`, `fido2_provision_attestation.go`, `fido2_policy.go`,
`fido2_status.go`, `uhid.go`, `uhid_setup.go`.

## `xkey fido2` — run the authenticator

Starting it creates a UHID device that the OS presents as a USB security key.
Browsers and every other WebAuthn consumer then see it as hardware.
`xkey fido2 start` does the same and takes the same flags.

```
xkey fido2 --storage barrier --pin --require-touch
```

`--storage barrier` needs `xkey barrier init --strategy software` first and
the barrier password (see below).

### Storage

| Flag | Default | Notes |
|---|---|---|
| `--storage` | `memory` | `memory`, `file`, `barrier`; `barrier` needs `xkey barrier init --strategy software` first and a barrier password |
| `--storage-path` | `~/.xkey/data/fido2` | for `file`; resolved through the shared xkey data-directory chain (`XKEY_HOME`/`XKEY_DATA_DIR`), never the working directory |
| `--barrier-password-stdin` | `false` | read the barrier password from standard input, for `barrier` and for a sealed phone pairing |
| `--barrier-password-file` | `""` | first line of a file, for the same two; without `--barrier-password-stdin`, `XKEY_BARRIER_PASSWORD` is read, which also wins over this flag when set |

A phone pairing made while a barrier was in the xkey home is sealed under that
barrier. `--backend phone` then needs the barrier password with every
`--storage`, also with `file` and `memory`.

`xkey barrier init` honours `--data-dir` and `XKEY_DATA_DIR`, but `--storage barrier` does not: it opens the barrier in the data
directory under `XKEY_HOME` (`~/.xkey/data` by default). Initialise the
barrier there, or `xkey fido2` finds none. `xkey barrier init` takes only an
empty directory or its own, and the daemon puts files of its own in
`~/.xkey/data` on its first start, with every storage. After that, give the
barrier an xkey home of its own, as the `setup` and `environment` fields of the
daemon's warnings do.

**One daemon owns a store.** A second `xkey fido2` on the same `file` or
`barrier` store does not start: it stops with `fido2: another daemon uses this
passkey store` and the directory. Stop the first daemon, or give the second
its own `--storage-path` or, for `barrier`, its own `XKEY_HOME`. `memory` has
nothing to share. The daemon locks a file beside the store's directory,
`<directory>.fido2-daemon.lock`, so a new store needs a parent directory the
daemon can write to. The desktop app, `xkey extension serve` and the offline token
commands do not take this lock: do not use them on the passkeys of a store
while a daemon runs on it.

**The default is `memory`, and credentials do not survive a restart.** That is
fine for a first look and wrong for daily use.

**`--storage barrier` keeps passkeys usable after a restart with every
backend** (`tpm2` passkeys need the same TPM). `--storage file` does so only
with `--backend phone` or with `--cdp`: otherwise it keeps the PIN and the
credential records, but the `software` and `tpm2` backends then hold their
signing keys in memory, so they are lost when the daemon stops and a site no
longer finds a usable credential. Pick a working combination before you
register anything you care about.

When the passkeys will not outlast the daemon, it logs one warning at start,
`passkeys last for this session only: they stop working when this process
stops`. The `setup` field is the command to run once, `xkey barrier init
--strategy software --data-dir '<directory>'`, and `remedy` names the start
options to use after it: `--storage barrier --barrier-password-file FILE`. When
the default data directory cannot take a barrier, the directory is
`~/.xkey/passkeys/data`, and an `environment` field has the variables to start
the daemon with from then on: `XKEY_HOME='<home>/.xkey/passkeys'`, and
`XKEY_DATA_DIR` and `XKEY_IPC_SOCKET` with the values the daemon uses now, so
that its other files and its socket stay where they are. Both fields can be
copied from the log line as they stand. If a path has a quote or a backslash,
take the decoded value of the field instead, for example with `jq -r .setup`
from a JSON log. A phone pairing is in the xkey home too: with `--backend
phone`, run `xkey device pair` once with the variables set.

**`file` is plaintext at rest; `barrier` is the only encrypted option.**
go-qrdb's seal barrier is the one at-rest encryption xkey has — there is no
separate per-credential wrap. Every time `--storage file` opens its store the
daemon logs one warning naming the exposure, the `setup` command and the start
options that encrypt new passkeys, `--storage barrier --barrier-password-file
FILE`; `xkey barrier init` alone changes nothing for the daemon. Passkeys
already in the file store stay there as they are, and no command moves them to
the barrier: register them again. The warning is a disclosure, not a refusal,
since a plaintext store is a legitimate choice for a host that has no barrier
password to manage.
`--storage memory` never writes to disk and never carries the warning.

### Where the keys live

| Flag | Default | Notes |
|---|---|---|
| `--backend` | `software` | `software`, `tpm2`, `phone`. `tpm2`: run `xkey tpm install` first. `phone`: run `xkey device pair` first |
| `--tpm-device` | `/dev/tpmrm0` | for `tpm2`: a TPM device path, or a software TPM (swtpm) by its socket path (`*.sock`) or its address `tcp://host:port` |
| `--phone-device` | `""` | a specific paired phone; default is your default phone |
| `--attestation` | `none` in `--help`; `packed` in effect when nothing sets it | `none`, `packed`, `tpm`; `tpm` requires `--backend tpm2` |

A relying party cannot tell these apart over CTAP2. If you tell someone your
credentials are hardware-backed, `--backend` is the flag that makes that true.

### Configuration sources

Of every `xkey fido2` flag, only four are also settable outside the command
line, because only these four are declared on `xkeyconfig.FIDO2Config`
(`pkg/config/config.go`): `--storage`, `--storage-path`, `--name` and
`--attestation`. Every other flag on this page (`--backend`, `--tpm-device`,
`--pin`, `--interactive`, `--notify*`, `--cdp*`, the phone and password
settings, …) is CLI-only. `buildFIDO2Config`
(`cmd/xkey/cmd/fido2.go`) resolves the four in flag-beats-
environment-beats-config-file order. The config file here is the `--config`
file or, without that flag, the desktop app's, `~/.config/xkey/xkey.yaml`, else
`/etc/xkey/xkey.yaml` (`selectedConfig`). `$XKEY_HOME/config.yaml` and
`~/.xkey/config.yaml` do not set these four. A config file that cannot be
loaded stops the command:

| Flag | Config key | Environment variable |
|---|---|---|
| `--storage` | `fido2.storage` | `XKEY_FIDO2_STORAGE` |
| `--storage-path` | `fido2.storage_path` | `XKEY_FIDO2_STORAGE_PATH` |
| `--name` | `fido2.device_name` | `XKEY_FIDO2_DEVICE_NAME` |
| `--attestation` | `fido2.attestation` | `XKEY_FIDO2_ATTESTATION` |

**The effective default for `--attestation` is `packed`, not the `none`
its own flag declares.** `xkeyconfig.DefaultConfig()` bakes in
`FIDO2.Attestation: "packed"` (`pkg/config/config.go`), and
`buildFIDO2Config` installs that as the flag's own default whenever no flag,
environment variable or config file names one. The three call sites that
read `FIDO2.Attestation` from the unified config (`cmd/xkey/cmd/fido2.go`,
`extension_serve.go`, `pkg/gui/app.go`) all agree on `packed`. The same
mechanism resolves `--storage`/`--storage-path`/`--name`, which have no baked
override -- `xkeyconfig.DefaultConfig().FIDO2.Storage`/`.DeviceName` are
empty precisely so an unconfigured `xkey fido2` keeps behaving as this page's
"The default is `memory`" says, and only an explicit
`XKEY_FIDO2_STORAGE`/config-file/flag value changes it.

### Presence and PIN

| Flag | Default | Notes |
|---|---|---|
| `--pin` | `true` | enable PIN support |
| `--set-pin-stdin` | `false` | read the initial PIN to establish from standard input (needs `--pin`; refused if a PIN is already set) |
| `--pin-stdin` | `false` | read the user PIN, the Platform SRK auth for `--backend tpm2`, from standard input; else `--pin-file`, then `XKEY_PIN`, then a prompt when standard input is a terminal (an empty answer means no PIN) |
| `--pin-file` | `""` | read that PIN from a file's first line |
| `--require-touch` | `true` | **require a touch even after a verified PIN** |
| `--unified-pin` | `true` | accepted and stored, but not passed to the authenticator: it has no effect in this daemon, whose CTAP2 PIN is its own. For the GUI's shared PIN see [the setup-wizard doc on the one governing PIN backend](../setup-wizard/engineering.md#shared-governing-pin-strategy) |
| `--timeout` | `30s` | how long to wait for presence |

`--set-pin-stdin` is a first-PIN operation. It runs the authenticator's
`SetInitialPIN`, the in-process counterpart of the CTAP `setPIN` ceremony,
and refuses to start when the store already holds a PIN:

```
fido2: --set-pin-stdin refused: a PIN is already configured in this store; drop --set-pin-stdin or change the PIN through the FIDO2 client
```

With `--storage memory` every start is a first start. With `--storage file`
or `--storage barrier`, pass `--set-pin-stdin` once; on later starts drop it, and
change the PIN through any FIDO2 client (`changePIN`), which proves the
current PIN before replacing it.

`--require-touch=false` is what makes this usable by an agent or a CI job,
where there is no human to touch anything but the job can send the PIN with
the ceremony. On a workstation it removes the deliberate act that proves you
are there. Use it where you mean it. There is no flag that reports user
verification the authenticator did not perform; a ceremony with no PIN still
waits for a touch, which `xkey touch` can supply.

### Identity and notifications

| Flag | Default |
|---|---|
| `--name` | `xKey (go-xkms)` — the device name the OS shows |
| `--serial` | generated when empty |
| `--notify` | `dialog` — `dialog`, `passive`, `log`, `none` |
| `--notify-command` | `""` — custom command, replaces the `dialog` and `passive` notifications; `log` and `none` ignore it |
| `--socket` | derived from `XKEY_HOME`, else `$XDG_RUNTIME_DIR/xkey/xkey.sock` (a root flag shared by every command) |
| `--interactive` | `false` |

`--notify-command` is split into argv and run exactly as given — never
through a shell. Request data (operation, RP ID, RP name, user name) reaches
it only via the `XKEY_OPERATION`/`XKEY_RP_ID`/`XKEY_RP_NAME`/`XKEY_USER_NAME`
environment variables, since RP name and user name come from the calling web
page: `--notify-command 'sh -c "notify-send xkey \"$XKEY_RP_ID\""'`.

**`--notify none` with `--require-touch=true` is the configuration that looks
broken**: the authenticator waits for a touch nobody was prompted for, and the
browser hangs until the timeout.

### Password typing on touch

| Flag | Default |
|---|---|
| `--password-store` | `~/.xkey/data/staticpw` — the same store `xkey password` uses |
| `--default-password` | `""` — password name typed on a bare touch |

### Browser testing without the bus

| Flag | Default |
|---|---|
| `--cdp` | `false` — Chrome DevTools virtual-authenticator bridge |
| `--cdp-host` | `localhost` |
| `--cdp-port` | `9222` |

Anything that can reach that debugging port can drive the authenticator. With
`--cdp` the browser holds the keys and nobody is asked for a touch or a PIN —
see [`user.md`](user.md#testing-in-a-browser-without-the-device).

## `xkey fido2 status`

```
xkey fido2 status
```

Asks the running daemon over IPC (`--socket`) whether it is up, and prints its
socket, its credential store (type, path and prefix) and whether the stored
credentials are encrypted at rest (`fido2_status.go`). It exits non-zero when
no daemon is listening (`ErrFIDO2StatusDaemonNotRunning`) or the query fails
(`ErrFIDO2StatusFailed`). The output and its variants are in
[fido2/cli.md](../fido2/cli.md#xkey-fido2-status).

## The token lifecycle — `init-token`, `change-so-pin`, and `provision-attestation`

The authenticator has two credentials with different jobs. The **user PIN**
authorises ceremonies; the **Security Officer PIN** authorises administration —
provisioning the attestation identity, replacing the attestation key, resetting
a forgotten user PIN, writing per-relying-party policy. These are xKey's
`C_InitToken` and `C_SetPIN` as SO (PKCS#11 v3.0 §5.6).

A device is **uninitialized** until it has an SO PIN, and an uninitialized
device refuses every SO-gated operation. "No Security Officer PIN" is a
refusal, never a waiver.

| Verb | Purpose | Requires |
|---|---|---|
| `fido2 init-token` | Establish the SO PIN. Runs once. | nothing — the token has no SO yet |
| `fido2 change-so-pin` | Replace the SO PIN. | the current SO PIN |
| `fido2 provision-attestation` | Provision (or rotate) the device's FIDO2 attestation identity. | the SO PIN |

```
xkey fido2 init-token
xkey fido2 change-so-pin
xkey fido2 provision-attestation
```

None of the three has a `--storage` flag: they open the store that
`fido2.storage` and `fido2.storage_path` name, so set `XKEY_FIDO2_STORAGE=file`
(or `barrier`, and `XKEY_FIDO2_STORAGE_PATH` if the daemon uses one) or the
config keys, and run them as the same user as the daemon. Before
`provision-attestation`, also run `init-token` once and have the xkmsd
endpoint and credentials ready that the command submits its signing request
to. With `barrier` storage, export `XKEY_BARRIER_PASSWORD` first: the three
commands have no barrier password flag and do not prompt for it, and without
it they cannot open the store.

`init-token`, `change-so-pin` and `provision-attestation` write the persisted
device state `fido2.storage` and `fido2.storage_path` name — the same state
the daemon reads — so all three refuse while the daemon is
running (it owns that state and would overwrite the change) and on `memory`
storage (nothing would survive the process). `--socket` names the socket used
for the liveness check; `init-token` and `change-so-pin` have no other flags,
because the storage comes from configuration, not from a flag the daemon would
not see. `provision-attestation` adds the CA request flags listed below.

`init-token` establishes and never replaces: a device that already has an SO
PIN is refused, before you are asked to choose one. After initialization the SO
PIN changes only through `change-so-pin`, which proves the current PIN and
spends a persisted retry when it is wrong; `authenticatorReset` is the only way
back to uninitialized.

**`xkey pin set-so` is a different subject.** It sets the *host* PIN service's
SO PIN, a separate credential under the data directory. Changing one does not
change the other.

### `provision-attestation`

Provisions or rotates the device's FIDO2 attestation identity through the
xkms enterprise CA: the device generates an attestation key on-device, the
command submits the resulting CSR, and the issued chain is installed back
onto the device. This is SO-gated — it reads the SO PIN from standard input
with `--so-pin-stdin`, else from `XKEY_SO_PIN`, else from a prompt — and, like
`init-token`/`change-so-pin`, refuses while the daemon is running.

| Flag | Default | Notes |
|---|---|---|
| `--rotate` | `false` | replace an existing attestation identity (invalidates statements issued under the old key) |
| `--profile` | `""` | CA certificate profile to issue under (default: the CA's own default) |
| `--validity-days` | `0` | certificate validity in days (default: the CA's own default) |
| `--socket` | `""` | FIDO2 daemon IPC socket path used for the liveness check (default: auto-detect) |
| `--tls-ca` | `""` | CA bundle used to verify TLS transports to xkmsd |
| `--so-pin-stdin` | `false` | read the SO PIN from standard input |

```
xkey fido2 provision-attestation
xkey fido2 provision-attestation --profile attestation --validity-days 730
xkey fido2 provision-attestation --rotate
```

Leave `fido2.attestation` at `packed`, its default (start the daemon with
`--attestation packed`, set `XKEY_FIDO2_ATTESTATION=packed`, or set it in the
`--config` file or, without that flag, in `~/.config/xkey/xkey.yaml`, else
`/etc/xkey/xkey.yaml`; the home's `config.yaml` does not set it) so the daemon
presents the installed
identity once provisioning finishes; the command reports when that setting
would leave it unused.

### What actually authorises the first one

The first SO PIN cannot be authenticated against anything — there is no
Security Officer yet. Over CTAP that window is bounded the way CTAP 2.1 §6.9
bounds `authenticatorReset`: only within ten seconds of power-up, and only with
user presence. **Neither bound constrains a local operator here**, because the
command starts the authenticator itself and the presence prompt asks the same
person who just typed the PIN. The control that applies is the file permissions
on the device's state directory, and `init-token` says so rather than implying
a check that did not fire.

Record the SO PIN somewhere outside the device. It is not kept in xKey's
password store — that store is unlocked by the *user* PIN, and the SO PIN is
what recovers a forgotten user PIN — so nothing can show it to you again.

## `xkey uhid` — device setup

| Verb | Purpose |
|---|---|
| `uhid setup` (hidden; no flags) | Configure `/dev/uhid` permissions (requires root: run it with `sudo`, or the GUI runs it through its polkit/pkexec helper) |

```
sudo xkey uhid setup      # loads uhid, installs the udev rule, adds you to group input
```

It refuses to run without root. Log out and back in afterwards, so the new
group applies.

## `xkey fido2 policy` / `xkey fido2 profile` — per-relying-party policy

| Verb | Flags | Purpose |
|---|---|---|
| `fido2 policy list` | — | List relying-party policies |
| `fido2 policy set` | `--rpid` (required), `--attestation` (`''`, `none`, `indirect`, `direct`, `enterprise`), `--blocked` (bool, default `false`), `--enterprise` (bool, default `false`), `--up` (`true`, `false`, `''`), `--uv` (`''`, `required`, `preferred`, `discouraged`) | Create or update a policy |
| `fido2 policy get` | `--rpid` (required) | Show a policy |
| `fido2 policy delete` | `--rpid` (required) | Remove a policy |
| `fido2 profile set` | `--enterprise-attestation` (bool, default `false`), `--transports` (comma-separated: `usb`, `nfc`, `ble`, `internal`, `hybrid`) | Set the device profile |
| `fido2 profile show` (alias `get`) | — | Show the persisted device profile |

`policy set` applies only the flags given on the command line. A flag left
unset keeps the stored value; an explicit zero (`--blocked=false`, `--uv ""`)
takes effect. Blocking a relying party therefore survives later writes that
do not mention `--blocked`.

The `policy` commands have no `--storage` flag: they open the store that
`fido2.storage` and `fido2.storage_path` name. With the default, `memory`, a
policy is gone when the command ends. Set `XKEY_FIDO2_STORAGE=file` first (and
`XKEY_FIDO2_STORAGE_PATH` if you use one) to keep it.

```
xkey fido2 policy list
xkey fido2 policy set --rpid example.com --uv required --enterprise
xkey fido2 policy get --rpid example.com
xkey fido2 policy delete --rpid example.com
xkey fido2 profile set --transports usb,internal
xkey fido2 profile show
```

## A working starting point

Run `xkey barrier init --strategy software` once first, on its own (it asks
for the password twice in the terminal), then:

```
xkey fido2 \
    --storage barrier --barrier-password-file ~/.config/xkey/barrier-password \
    --backend software --attestation packed \
    --pin --require-touch \
    --notify dialog
```

Encrypted storage that keeps both the credential records and the `software`
backend's signing keys across restarts, attestation, a PIN, a touch, and a
prompt the human actually sees. Add `--set-pin-stdin` (with the PIN piped in)
on the first start only; once the store holds a PIN the daemon refuses it.

`--backend tpm2 --attestation tpm` keeps the keys in the TPM, but it needs
`xkey tpm install` first, takes a Platform SRK PIN you enrolled with
`xkey tpm srk enroll` from `--pin-stdin`, `--pin-file` or `XKEY_PIN` (use
`--pin-file` or `XKEY_PIN` when standard input carries `--set-pin-stdin`),
and keeps its keys across a restart only with `--storage barrier`.

For an agent or CI, the same but with `--require-touch=false` and
`--notify none`, and the PIN sent with each ceremony — because there is nobody
there, which is the point.

## Exit codes

`0` on clean shutdown. Non-zero if the UHID device cannot be created (usually
permissions on `/dev/uhid`), the backend is unavailable, or storage cannot be
opened: `78` when the TPM rejects the Platform SRK PIN, `1` for every other
error.

## Parity coverage

The multiprotocol parity runner in `go-xkms` covers `xkmsctl`, not `xkey`.
Coverage here is the `go-xkms/pkg/fido2/authenticator` unit suites, the Playwright
browser specs via the CDP bridge,
`go-xkms/test/integration/webauthn-browser`, and this repository's
`test/xkmsd/logins` and `test/integration/fido2` (`make integration-test-fido2`). That suite starts
`xkey fido2`, registers a credential through its virtual device, signs with it
and checks the signature with the registered public key, with the `software`
backend and no PIN. These tests need `/dev/uhid` and `fido2-token`.
