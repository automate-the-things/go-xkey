# SSH — CLI

> **Status: NORMATIVE** · Feature: `ssh` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Parent command: `xkey ssh` (`SSHCmd`, `cmd/xkey/cmd/ssh.go`).

Persistent flags on `xkey ssh` (inherited by every subcommand):

| Flag | Default | Description |
|---|---|---|
| `--server` | *(empty)* | Remote xkmsd URL, e.g. `grpcs://host:9443`, `quic://host:8444`, `unix:///path/xkms.sock` |
| `--tls-ca` | *(empty)* | TLS CA certificate file used to verify the server |
| `--local` | `false` | Use the local SSH store even when an xkmsd is configured |
| `--barrier-password-stdin` | `false` | Read the barrier password from standard input, when the local store is in a barrier that needs one |
| `--barrier-password-file` | *(empty)* | Read the barrier password from a file (first line) |

`connect` and `console` define their own `--local`, which shadows this
one: on those verbs it selects the operator's local ssh-agent/`~/.ssh`
identities (see below).

SSH switches between server and local the way `xkey oidc` does. Without
`--server`, a configured xkmsd (`--xkmsd-url`, `XKMSD_URL`,
`XKEY_XKMSD_URL`, or `xkmsd.address` in the config file; any scheme) makes every
command server-backed, unless `--local` is given; with no xkmsd configured
the command uses the local embedded store (see
[engineering.md](engineering.md#configuration)). A server call presents
`XKMSD_TOKEN`, or else the login `xkey auth login` stored for that server
(bound to its TLS identity, so one login serves every transport), on every
transport, plus the `XKMSD_TLS_CERT` / `XKMSD_TLS_KEY` client
credential on TLS transports.

The GUI follows the server connection: while xKey is connected to an
xkmsd, the SSH key view lists, generates and deletes keys on the server
(the server picks its backend; choosing a local backend explicitly is
refused, and a server whose SSH API cannot be reached fails closed); when
the connection goes, it returns to the local store.

Once `xkey barrier init` has run, the local store is in the barrier, and
every command that uses this store opens the barrier, whether the app is
locked or unlocked (`xkeySSHBackend`, `ssh.go`). A `tpm2` barrier needs the
TPM. It needs a password only when it was made with one and no TPM
auto-unseal policy opens it. For every other barrier the password is always
read. The password comes from
`--barrier-password-stdin`, `--barrier-password-file`,
`XKEY_BARRIER_PASSWORD` or a prompt on a terminal, in this order, and is
read once per command. A needed password that is missing, or one that does not
open the barrier, fails with `ErrBarrierStoreOpenFailed`; the command never
falls back to a plain store. When the TPM opens the barrier without the
password you gave, the command logs a warning.
Without a barrier no password is read.

With a server, `keys`, `host-keys` and `authorized-keys` do not open the
local store. `profile` and `sessions` always do. So does `console`, and
`connect` with a target, with or without `--server`: they look the target up
in the saved profiles, and a store that cannot be opened is an error. Only
`connect --ssh-config-alias <alias>` without a target opens no store.

`--barrier-password-stdin` is refused
(`SSHStdinConflictError`) where the command reads standard input itself:
`console`, `connect`, and `keys import` of an encrypted key off a terminal.
This holds for every kind of barrier, without a barrier, and with a server.
Use `--barrier-password-file` or `XKEY_BARRIER_PASSWORD` there.

## `xkey ssh keys`

| Command | Purpose |
|---|---|
| `generate` | Generate a new SSH key |
| `import [file]` | Import a PEM-encoded private key |
| `list` (`ls`) | List keys. Each line ends with `place:` and the backend that the key's record names, or `unknown` when it names none |
| `get` | Show metadata for one key |
| `delete` (`rm`, `remove`) | Delete a key |
| `export` | Print the `authorized_keys`-format public half |

Shared flags (`generate`, `import`, `list`, `get`, `delete`, `export`):
`--scope` (default `user`), `--owner` (default `$USER`, then `$LOGNAME`,
then `default`). `list` has no default for either: it lists every scope
and owner unless you set them. `connect` and `console` look a key up under
owner `local` on the local store, so give `--owner local` to a key you
mean to use with them.

| Flag | Applies to | Default | Description |
|---|---|---|---|
| `--name` | `generate`, `get`, `delete`, `export` | *(required)* | Key name |
| `--name` | `import` | *(file name without its extension)* | Key name |
| `--type` | `generate` | `ed25519` | `ed25519`, `rsa`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521` |
| `--bits` | `generate` | `0` (server default; `4096` for `rsa`) | RSA key size |
| `--comment` | `generate`, `import` | *(empty)* | Free-form key comment |
| `--backend` | `generate` | *(empty — the server's default; on the local store, a software key)* | Crypto backend, e.g. `software`, `tpm2`, `pkcs11`. With an xkmsd (`--server` or a configured one), a backend of the server. Without one, a key backend of this machine, which needs an initialized barrier (`ErrSSHKeyBackendRequiresBarrier`); one that is unknown or did not start here fails with `SSHKeyBackendError` |

```bash
xkey ssh keys generate --name laptop --type ed25519 --owner local
xkey ssh keys generate --name hw --type ecdsa-p256 --backend tpm2 --server grpcs://kms.example.com:9443
xkey ssh keys import ~/.ssh/id_ed25519 --name imported --owner local
xkey ssh keys list
xkey ssh keys get --name laptop --owner local
xkey ssh keys export --name laptop --owner local | ssh deploy@web1 'cat >> ~/.ssh/authorized_keys'
xkey ssh keys delete --name laptop --owner local
```

`--backend` also generates a hardware key on this machine, once the barrier
is initialized. `tpm2` has no ed25519, so pair `--backend tpm2` with
`--type ecdsa-p256`. For a PKCS#11 token, set `piv.pkcs11_token` (label) and
`piv.pkcs11_library` in the config file, and give the user PIN in
`XKEY_PIV_PKCS11_PIN`; `xkey ssh` has no `--pkcs11-*` flags.

`import` reads an encrypted PEM's passphrase without echo from a TTY, or
from stdin otherwise (see `sshPassphraseProvider`, `ssh.go`).

## `xkey ssh host-keys` (alias `known-hosts`)

| Command | Purpose |
|---|---|
| `add` | Pin a host key |
| `list` (`ls`) | List pinned host keys |
| `remove` (`rm`, `delete`) | Remove a pin |

Shared flags: `--scope` (default `user`), `--owner` (default `$USER`, then
`$LOGNAME`, then `default`). `list` has no default for either: it lists
every scope and owner unless you set them. `connect` and `console` read
pins under owner `local`, unless `--key-owner` or a profile names another,
so pass `--owner local` to `add` and `remove`.
They also always read this machine's pin store, while `add` and `remove`,
like every `host-keys` verb, act on the xkmsd when one is configured: pass
`--local` to change the pins that `connect` and `console` use.

| Flag | Applies to | Default | Description |
|---|---|---|---|
| `--host` | `add`, `remove` | *(required)* | Target host |
| `--key` | `add` | *(empty)* | Host key as an `authorized_keys`-format line (required unless `--file`) |
| `--file` | `add` | *(empty)* | Read the host key from a file instead of `--key` |
| `--source` | `add` | *(empty)* | Provenance tag (e.g. `manual`, `cert`) |

```bash
xkey ssh host-keys add --host bastion.example.com --key "ssh-ed25519 AAAA..." --owner local
xkey ssh host-keys add --host bastion.example.com --file bastion_host_key.pub --owner local
xkey ssh host-keys list
xkey ssh host-keys remove --host bastion.example.com --owner local
xkey ssh host-keys add --host bastion.example.com --file bastion_host_key.pub --owner local --local  # with an xkmsd configured
```

**One of `--key`/`--file` is required** (`--key` wins when both are
given) — `add` refuses to pin from a fingerprint alone
(`ErrSSHMissingHostKey`).

## `xkey ssh authorized-keys` (alias `authorized`)

| Command | Purpose |
|---|---|
| `add [line]` | Add an `authorized_keys` line under `--name` |
| `list` (`ls`) | List entries |
| `remove` (`rm`, `delete`) | Remove an entry by `--name` |

Shared flags: `--scope` (default `user`), `--owner` (default `$USER`, then
`$LOGNAME`, then `default`). `list` has no default for either: it lists
every scope and owner unless you set them. `--name` is required on `add`
and `remove`.

```bash
xkey ssh authorized-keys add "ssh-ed25519 AAAA... ci-runner" --name ci-runner
xkey ssh authorized-keys list
xkey ssh authorized-keys remove --name ci-runner
```

## `xkey ssh profile`

| Command | Purpose |
|---|---|
| `add` | Create a profile |
| `list` (`ls`) | List profiles (`--folder` to scope) |
| `get [name]` | Show a profile |
| `remove [name]` (`rm`, `delete`) | Delete a profile |
| `mv [name]` | Move a profile to a different folder |

Flags of `add`:

| Flag | Default | Description |
|---|---|---|
| `--name` | *(required)* | Profile name |
| `--folder` | *(empty)* | Folder path, e.g. `work/prod` |
| `--host` | *(required without `--ssh-config-alias`)* | Target host. With `--ssh-config-alias` too, `connect` uses the alias and `console` uses this host. The same value as `--ssh-config-alias` is refused (`ErrSSHProfileHostIsAlias`): leave `--host` out instead. For a profile of an older version that still has such a host, `console` uses the alias |
| `--port` | `22` | Target port |
| `--user` | *(empty)* | Remote user |
| `--key` | *(empty)* | xkey-managed key name |
| `--key-scope` | `user` | Key scope |
| `--key-owner` | *(empty — none for a server profile, so the server uses the caller; `local` with `--key-source local`)* | Key owner |
| `--key-source` | *(empty — xkey-managed)* | `""` or `local` |
| `--ssh-config-alias` | *(empty)* | `ssh_config(5)` `Host` alias (implies `--key-source local`). It must differ from `--host` |
| `--identity` | *(empty)* | Identity file path or `agent:<SHA256-fingerprint>` (implies `--key-source local`) |
| `--persist-session` | `false` | Record embedded-console sessions from this profile in the persistent session store |
| `--notes` | *(empty)* | Free-form notes |

`list` additionally takes `--folder` (limit to a folder and its
subfolders); `mv` requires `--folder` (destination, `ErrSSHProfileMoveFolder`
if empty).

```bash
xkey ssh profile add --name prod-web --folder work/prod --host web1 --port 2222 --user deploy --key laptop
xkey ssh profile add --name bastion2 --host bastion2.example.com --ssh-config-alias prod-bastion
xkey ssh profile list --folder work
xkey ssh profile get prod-web
xkey ssh profile mv prod-web --folder work/staging
xkey ssh profile remove prod-web
```

## `xkey ssh connect [profile|user@host]`

Opens an SSH session in the **current terminal** using the system `ssh`
binary.

| Flag | Default | Description |
|---|---|---|
| `--key` | *(from profile)* | xkey-managed key name to authenticate with |
| `--key-scope` | `user` | Key scope |
| `--key-owner` | *(empty — none sent to an xkmsd server, which resolves it to the caller, also for a profile saved with owner `local` but no `--key-source local` (pass `--key-owner local` per call to reach that owner); `local` for the local store (no server configured), `--local`, `--identity` or `--ssh-config-alias`)* | Key owner |
| `--port` | `0` (→ the profile's port, else `22` with an xkey key; without a profile, plain passthrough leaves it to `ssh`) | Target port |
| `--user` | *(empty)* | Remote user; wins over the user in `user@host` and over the profile's user |
| `--known-hosts-policy` | `barrier` | Where a managed-key `connect` records new pins: `barrier` (xkey's store), `system` (only `~/.ssh/known_hosts`), `both`. Any other value is refused (`ErrSSHKnownHostsPolicy`) |
| `--local` | `false` | Authenticate via the operator's own ssh-agent/`~/.ssh` identities — plain passthrough `ssh` |
| `--ssh-config-alias` | *(empty)* | `ssh_config(5)` `Host` alias (implies `--local`) |
| `--identity` | *(empty)* | Identity file path or `agent:<SHA256-fingerprint>` (implies `--local`). A file is passed to `ssh` as `-i`; `agent:` adds no option, so the agent offers its keys as usual |

```bash
xkey ssh connect prod-web
xkey ssh connect deploy@web1 --key laptop
xkey ssh connect prod-web --known-hosts-policy both
xkey ssh connect --local --ssh-config-alias prod-bastion
xkey ssh connect deploy@web1 --identity agent:SHA256:pNYoqv...
xkey ssh connect deploy@web1
```

With no `--key` and no profile key, `connect` falls through to a plain
passthrough (the system agent or an interactive password prompt
authenticates). See [architecture.md](architecture.md#shape-chosen-three-ways-to-reach-a-host-chosen-by-key-source).

## `xkey ssh console [profile|user@host]`

Opens an interactive SSH PTY **in-process** (no `ssh` subprocess), through
the same capability the embedded GUI console uses. Against an xkmsd server
the PTY still runs in this process: it signs with the server-held key
through `Keys().Signer` (no owner sent unless `--key-owner` gives one) and
verifies the host against this machine's pin store under `local` (or the
given owner), like `connect`. A server-held RSA key signs as
`rsa-sha2-256` or `rsa-sha2-512`: the signer passes the algorithm the
handshake negotiates to the server, which signs with it, so the console
works against OpenSSH 8.8 and later and FIPS targets that refuse `ssh-rsa`
(SHA-1).

| Flag | Default | Description |
|---|---|---|
| `--key` | *(from profile)* | xkey-managed key name |
| `--key-scope` | `user` | Key scope |
| `--key-owner` | *(empty — none sent to an xkmsd server, which resolves it to the caller, also for a profile saved with owner `local` but no `--key-source local` (pass `--key-owner local` per call to reach that owner); `local` for the local store (no server configured), `--local`, `--identity` or no key)* | Key owner |
| `--port` | `0` (→ the port of the profile or its alias, else `22`) | Target port |
| `--user` | *(empty)* | Remote user |
| `--local` | `false` | Authenticate via the operator's own ssh-agent/`~/.ssh` identities |
| `--identity` | *(empty)* | Identity file path or `agent:<SHA256-fingerprint>` (implies `--local`) |

The console sends no host-key policy, so an unpinned host fails the
handshake with no prompt. Connect once with `xkey ssh connect --key
<name>`, or pin the host with `xkey ssh host-keys add --owner local` (and
`--local` when an xkmsd is configured), first. Only a `connect` with an
xkey key records a pin: with no key, `--local`, `--identity` or
`--ssh-config-alias` it runs plain `ssh`, and `--known-hosts-policy system`
skips xkey's store. The `--local` and `--identity` examples below therefore
need a `host-keys add` first.

For a profile saved with `--ssh-config-alias`, `connect` runs `ssh <alias>`.
What `console` does depends on the profile:

- **Only an alias** (added without `--host`): `console` takes the host name,
  port and user from the local ssh configuration. `--port` and `--user` on the
  command line win. An alias not found there is an error; it is never used as a
  host name. The port saved in the profile is not used: when the configuration
  names no port for the alias, the port is `22`. When the configuration names no
  user for the alias, `console` uses the profile's user, or else your login name.
- **A host equal to the alias**: `profile add` refuses this, but a profile made
  by an older version may still have it. `console` treats it like a profile with
  only an alias.
- **A host that differs from the alias**: `console` connects to that host and
  does not use the alias.

```bash
xkey ssh console prod-web
xkey ssh console deploy@web1 --key laptop
xkey ssh console deploy@web1 --local
xkey ssh console deploy@web1 --identity agent:SHA256:pNYoqv...
```

With no `--key` and no profile key, `console` also falls back to
`--local`, matching the GUI's embedded console. Terminal size/type are
read from the local TTY (`$TERM`, default `xterm-256color`); `SIGWINCH` is
forwarded to resize the remote PTY.

## `xkey ssh local`

Read-only discovery of the operator's existing OpenSSH tooling. Backed by
`pkg/sshlocal` — the same package the GUI's local-source toggle
calls.

| Command | Purpose |
|---|---|
| `hosts` (`ls`) | List `Host` aliases resolved from `ssh_config(5)` |
| `keys` | List keys visible via the system ssh-agent and `~/.ssh` |

```bash
xkey ssh local hosts
xkey ssh local keys
```

## `xkey ssh sessions` (alias `session`)

Manages persistent embedded-console session records the GUI restores as
tabs after a reload/restart.

| Command | Purpose |
|---|---|
| `list` (`ls`) | List persistent sessions (ID, title, origin, last connected) |
| `remove [id]` (`rm`, `delete`) | Delete a persistent session record |

```bash
xkey ssh sessions list
xkey ssh sessions remove <id>
```

## See also

- [Architecture](architecture.md) — the shared store, transport
  selection, and key-source resolution these verbs build on
- [API](api.md) — the GUI equivalents of this surface
- [User Guide](user.md) — task-oriented usage
