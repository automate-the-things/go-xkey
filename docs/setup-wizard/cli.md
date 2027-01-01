# Host PINs — CLI

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Guide: [user.md](user.md). Design: [architecture.md](architecture.md). Code and tests: [engineering.md](engineering.md).

`xkey pin` manages the two PINs of this xKey installation: the user PIN and the
Security Officer (SO) PIN. They are not the PINs of the FIDO2 authenticator,
which `xkey fido2` manages ([../virtual-authenticator/cli.md](../virtual-authenticator/cli.md)).

## First run without the desktop app

```bash
xkey pin set-so        # new SO PIN, twice
xkey pin set-user      # SO PIN, then the new user PIN twice
xkey pin status
xkey pin verify        # exit code 0 when the user PIN is right
```

If you want the data directory encrypted, run `xkey barrier init` before these
commands; see [../seal/user.md](../seal/user.md).

This is the order for a `software` store. For `tpm2`, see
[Strategies](#strategies).

## Verbs

| Verb | Purpose | Lines read when input is not a terminal |
|---|---|---|
| `set-so` | Set the SO PIN. If one is set, replaces it | First time: new, new. Later: current, new, new |
| `set-user` | Set the first user PIN; needs the SO PIN | SO PIN, new, new |
| `change-so` | Change the SO PIN | current, new, new |
| `change-user` | Change the user PIN | current, new, new |
| `verify` | Check a PIN. `--type user` (default) or `--type so` | the PIN |
| `status` | Show which PINs are set, the strategy and the lockout state | none |
| `reset-lockout` | Reset the lockout; asks for the SO PIN | SO PIN |

At a terminal each verb prompts without echo and asks for a new PIN twice. In a
script it reads one PIN per line from standard input. These verbs have
no `--pin-stdin` or `--pin-file` flag and do not read `XKEY_PIN` or
`XKEY_SO_PIN`:

```bash
read -rs CURRENT
```

```bash
read -rs NEW
```

```bash
printf '%s\n%s\n%s\n' "$CURRENT" "$NEW" "$NEW" | xkey pin change-user
unset CURRENT NEW
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | `XKEY_DATA_DIR`, else `data_dir` from the config, else `data` in the xKey home (`XKEY_HOME`, else the folder of the `xkey` binary when it holds a `.xkey-home` file, else `~/.xkey`, else `/etc/xkey`) | Data directory; the PIN state is in its `pin` folder |
| `--tpm-device` | `TPM_DEVICE_PATH`, else `/dev/tpmrm0` | The TPM for a `tpm2` store: a device path, a software TPM's `.sock` path, or `tcp://host:port` |

`status` also takes:

| Flag | Default | Meaning |
|---|---|---|
| `--json` | `false` | Print JSON |
| `--source` | `auto` | `auto` asks a running daemon first, and reads the disk when none answers or it does not support the request; `daemon` or `disk` uses only that one |
| `--socket` (global flag) | `XKEY_IPC_SOCKET`, else the default daemon socket | The daemon to ask |

## Strategies

The strategy says what checks the PINs. xKey chooses it once, hardware first,
the first time it opens the PIN store, and records it in
`<data-dir>/pin/strategy`. It takes `tpm2` only when the Platform SRK is enrolled
and its PIN was confirmed in the same session; otherwise it records `software`.
Enrolling the Platform SRK later does not change the record.
`xkey pin status` shows the strategy. If the recorded one is not available, for
example because the TPM cannot be reached, xKey refuses and does not use another.

**`software`.** Both PINs are used, each at least 6 characters.

- `set-user` works once. When a user PIN exists it stops with
  `pin: PIN already set, use Change instead`; use `change-user`, which needs the
  current user PIN.
- No `xkey pin` verb replaces a forgotten user PIN with the help of the SO PIN.

**`tpm2`.** The user PIN is the authorization of the Platform SRK in the TPM.

- The PIN is set with `xkey tpm srk enroll`
  ([../seal/tpm.md](../seal/tpm.md)), not with `set-user`.
- `change-user` and `verify` work on that PIN.
- There is no SO PIN in this store: `set-so`, `change-so`, `verify --type so`
  and `set-user` fail.
- `reset-lockout` passes the value you type to the TPM as its lockout
  authorization: the value set with `xkey tpm install --auth`.

## Status

`xkey pin status` ends with the source of its answer: the daemon and its
socket, or the data directory. When there is no PIN store it prints
`PIN store:        not found` and still exits 0. A new installation and a wrong
data directory look the same, so check the path it prints. When the xKey home
itself does not exist, `status` stops with an error that contains
`resolve_data_dir`. The JSON fields are
`store_present`, `initialized`, `so_pin_set`, `user_pin_set`, `strategy`,
`failed_attempts`, `max_attempts`, `is_locked` and `recovery_seconds`, plus
`source`, `source_location` and `source_reason`. `source_reason` is left out
when the daemon answered.

Scripts should test the exit code of `verify`: it prints `User PIN: VALID` or
`User PIN: INVALID`, and `INVALID` exits non-zero. It also prints `INVALID` when
no PIN is set; the error then says `pin: PIN not set`.

## Errors

| Message contains | What to do |
|---|---|
| `SO PIN must be set first, run 'xkey pin set-so'` | Run `set-so`. On a `tpm2` store use `xkey tpm srk enroll` instead |
| `PIN must be at least 6 characters` | Choose a longer PIN |
| `PIN already set, use Change instead` | Use `change-user` |
| `PINs do not match` | The two entries of the new PIN differ |
| `PIN cannot be empty` | A line is empty or missing on standard input |
| `current PIN verification failed` | The current PIN is wrong |
| `no PIN state directory at <dir>` | Nothing is set up there, or `--data-dir` is wrong. Only `set-so` and `set-user` create the directory |
| `invalid PIN type, must be 'so' or 'user'` | Correct `verify --type` |
| `--source daemon requested but the daemon cannot answer` | Start the daemon, or use `--source disk` |
