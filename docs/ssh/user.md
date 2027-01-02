# SSH — User Guide

> **Status: NORMATIVE** · Feature: `ssh` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

> **Before you start:** once `xkey barrier init` has run, the local SSH
> store is in the barrier, and the CLI opens the barrier to use it,
> even while the app is unlocked. This can need the barrier password. See
> [If SSH commands ask for the barrier password](#if-ssh-commands-ask-for-the-barrier-password).

## Generate a key and use it

```bash
xkey ssh keys generate --name laptop --type ed25519 --owner local
xkey ssh keys list
xkey ssh keys export --name laptop --owner local | ssh deploy@web1 'cat >> ~/.ssh/authorized_keys'
```

`connect` and `console` look a key up under owner `local` when you work
against the local store and give no `--key-owner`, while the `keys` verbs default `--owner` to
`$USER`. Pass `--owner local` to `generate`, `import`, `get`, `export` and
`delete` so that `connect --key laptop` finds the key.

`--backend` picks a backend of the xkmsd (`--server` or a configured one),
or, without an xkmsd, a key backend of this machine. The local ones need an
initialized barrier (`xkey barrier init`). `tpm2` has no ed25519, so add
`--type ecdsa-p256` with `--backend tpm2`. See
[`../pkcs11/user.md`](../pkcs11/user.md) for the PKCS#11 case.

The CLI and the app share one store, but the app reads only scope `user`,
owner `local`. Keys made in the app show in `xkey ssh keys list`. A CLI key
shows in the app only if you made it with `--owner local`.

## Save a profile and connect

```bash
xkey ssh profile add --name prod-web --host web1 --user deploy --key laptop
xkey ssh connect prod-web
```

`connect` opens the session in your current terminal, using the native
`ssh` client — the first time you connect to an unpinned host you'll see
the usual OpenSSH fingerprint prompt; accepting it pins the host key into
xkey's store for next time.

For a one-time connection without saving a profile:

```bash
xkey ssh connect deploy@web1 --key laptop
```

## Prefer an in-app terminal instead

```bash
xkey ssh console prod-web
```

Runs the same session in-process rather than spawning `ssh` — no
subprocess, same key, same host-key pins. The console never asks about an
unknown host: it fails instead. Connect once with `xkey ssh connect --key
<name>`, or pin the host with `xkey ssh host-keys add --owner local`, first.
Only a `connect` with an xkey key records a pin: `connect` with no key,
`--local`, `--identity` or `--ssh-config-alias` runs plain `ssh`, and
`--known-hosts-policy system` skips xkey's store. So before `console --local`
or `console --identity`, pin the host with `host-keys add`. With an xkmsd
configured, `host-keys add` writes to the server while `console` reads this
machine's pins, so add `--local` too. In the desktop app this is the
**embedded console** tab in the SSH application; check **Persistent
session** (or add `--persist-session` to a profile) to have the tab
survive a reload or app restart — it comes back disconnected, with
Reconnect one click away. List or clean up saved sessions with:

```bash
xkey ssh sessions list
xkey ssh sessions remove <id>
```

## Connect with your own SSH setup instead of an xkey key

If you'd rather use your existing `ssh_config`/`ssh-agent` setup for a
particular connection, xkey gets out of the way entirely — no in-process
agent, no known_hosts override, no added options:

```bash
xkey ssh local hosts                                    # see what ssh_config already knows
xkey ssh local keys                                     # see what your agent/~/.ssh offer
xkey ssh connect --local --ssh-config-alias prod-bastion # plain `ssh prod-bastion`
xkey ssh connect deploy@web1 --identity ~/.ssh/id_ed25519
xkey ssh connect deploy@web1 --identity agent:SHA256:pNYoqv...
```

A profile can be pinned to this mode permanently:

```bash
xkey ssh profile add --name bastion --host bastion.example.com --ssh-config-alias prod-bastion
```

With such a profile, `xkey ssh connect` uses the alias. `xkey ssh console`
connects to the profile's `--host` and does not use the alias.

Connecting with **no key at all** (`xkey ssh connect deploy@web1`) also
falls back to this plain passthrough — the system agent or a password
prompt authenticates, exactly like typing `ssh` yourself.

## Manage host-key pins

```bash
xkey ssh host-keys add --host bastion.example.com --key "ssh-ed25519 AAAA..." --owner local
xkey ssh host-keys list
xkey ssh host-keys remove --host bastion.example.com --owner local
```

`connect` and `console` read pins under owner `local`, unless `--key-owner`
or a profile names another, while `host-keys add` and `remove` default `--owner` to `$USER`, so pass `--owner local`.
`connect` and `console` always read the pins on this machine, but with an
xkmsd configured `host-keys add` and `remove` act on the server: pass
`--local` as well to change the pins that `connect` and `console` use.

A pin must be created from the **full public key** (`--key` or `--file`)
— a fingerprint alone is not accepted. Choose `--known-hosts-policy` on
`connect` to control where a managed-key `connect` records a new pin:
`barrier` records it in xkey's store, `system` only in
`~/.ssh/known_hosts`, and `both` in both.

In the window, **SSH > Host Keys** lists the pins on this machine that
`connect`, `console` and the window use, with the host, key type and
fingerprint of each:

- To remove a pin, press **Remove** in its row and confirm. The next
  connection to that host then follows your host-key checking setting: `ask`
  shows you the key again, `accept-new` accepts it without a question, and
  `yes` refuses the connection. With the known-hosts setting `system` or
  `both`, an entry in `~/.ssh/known_hosts` is still trusted.
- A system-terminal session that is still running can bring the pin back, so
  close the connections to that host first.
- The window adds no pin by hand: it pins a key when you accept it while
  connecting.

## Manage authorized_keys entries

```bash
xkey ssh authorized-keys add "ssh-ed25519 AAAA... ci-runner" --name ci-runner
xkey ssh authorized-keys list
```

In the window, **SSH > Authorized Keys** lists the entries on this machine with
the name, key type and fingerprint of each. They are the entries of owner
`local`, which the command line reaches with `--owner local`.

- To add one, press **Add Key**, give it a name, paste one public key line and
  press **Add**. If the key is refused, the dialog shows why and keeps what you
  typed.
- To remove one, press **Remove** in its row and confirm. This changes only
  what xkey stores, not the `authorized_keys` file of any server.

If a list cannot be read, for example because the barrier is sealed, the window
shows the error and a **Retry** button.

## Work against a remote xkmsd instead of your local store

Every `keys`/`host-keys`/`authorized-keys`/`connect`/`console` command
accepts `--server`. A managed-key `connect` and `console` still read host-key
pins from this machine's store:

```bash
xkey ssh keys list --server grpcs://kms.example.com:9443 --tls-ca ca.crt
```

Without `--server`, a configured xkmsd (`--xkmsd-url`, `XKMSD_URL`,
`XKEY_XKMSD_URL`, or
`xkmsd.address` in your config file; any scheme) has the same effect unless you pass
`--local`; with no xkmsd configured, commands use your local store. On
`connect` and `console`, `--local` instead means "authenticate with my own
agent/`~/.ssh` keys" (see above).

## If SSH commands ask for the barrier password

Once `xkey barrier init` has run, your keys, pins and profiles are in the
barrier, and the CLI opens it itself, even while the app is unlocked. It
needs the barrier password for this, except when the TPM opens a `tpm2`
barrier alone: the barrier has no password, or a TPM auto-unseal policy opens
it. On a terminal the CLI asks for a password it needs. In a script, set
`XKEY_BARRIER_PASSWORD` or use one of the two flags:

```bash
xkey ssh keys list --barrier-password-file ~/barrier-password
xkey ssh keys list --barrier-password-stdin < ~/barrier-password
```

`connect` and `console` read standard input for the session,
so they refuse `--barrier-password-stdin`; use the file or the variable.
`keys import` of an encrypted key refuses it too when standard input is not a
terminal, because it reads the key's passphrase there.
`connect` with a target and `console` open the barrier with `--server` too,
because saved profiles and host-key pins are local. With a server, `keys`,
`host-keys` and `authorized-keys` do not open it. See [`../seal/user.md`](../seal/user.md).

## See also

- [CLI](cli.md) — every verb and flag
- [Architecture](architecture.md) — why some things (barrier unlock,
  local passthrough) work the way they do
- Root SSH docs (backend-native key generation, the console protocol,
  agent-only signing sessions for `git commit -S`):
  [`go-xkms/docs/ssh-keys/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/ssh-keys/),
  [`go-xkms/docs/ssh-sessions/`](https://github.com/automate-the-things/go-xkms/tree/main/docs/ssh-sessions/),
  [`go-xkms/docs/ssh-agent-sessions/user.md`](https://github.com/automate-the-things/go-xkms/blob/main/docs/ssh-agent-sessions/user.md)
