# Secret Service — CLI

> **Status: NORMATIVE** · Feature: `secret-service` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`, verb `secret-service` (`cmd/xkey/cmd/secret_service.go`).
Requires an already-initialized barrier — run `xkey barrier init` first (see
[`../seal/cli.md`](../seal/cli.md)); this command never initializes one.

## `xkey secret-service`

Runs the daemon in the foreground until `SIGINT`/`SIGTERM`, then shuts down
cleanly (releases the D-Bus name, closes every session). There is no
separate `stop`/`status` pair: the daemon owns no shared state a second
process needs to inspect, the same shape as `xkey extension serve`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--bus` | string | `session` | D-Bus bus to own `org.freedesktop.secrets` on: `session` or `system` |
| `--data-dir` | string | `~/.xkey/data` | Barrier storage directory (same resolution as `xkey barrier`) |
| `--strategy` | string | the strategy the barrier was initialized with | Barrier seal strategy override: `software`, `tpm2`, `pkcs11`, `aws_kms`, `gcp_kms`, `azure_kv`, `vault` |
| `--tpm-device` | string | `$TPM_DEVICE_PATH` or `/dev/tpmrm0` | TPM device path, with `--strategy tpm2` or when the barrier was initialized with `tpm2`; a software TPM (swtpm) is named by its socket path (`*.sock`), its address `tcp://host:port`, or its device path |
| `--barrier-password-stdin` | bool | `false` | Read the barrier password from standard input, once, at startup. After a client locks the store, it cannot be unlocked again without a restart; use `--barrier-password-file` with a regular file or `XKEY_BARRIER_PASSWORD` for that |
| `--barrier-password-file` | string | — | Path to a file containing the barrier password |

Password resolution order:
`--barrier-password-stdin`, then `--barrier-password-file`, then
`XKEY_BARRIER_PASSWORD`. At startup nothing else is tried. When a client's
`Unlock` opens a `Prompt` and none of those yields a password, the daemon
falls back to `readBarrierPassword`: an interactive `term.ReadPassword`
prompt when standard input is a terminal, otherwise the first line of piped
standard input. A password file that cannot be read, or an empty standard
input with `--barrier-password-stdin`, makes the `Unlock` fail without a
prompt.

Under FIPS 140 mode (`GODEBUG=fips140=on`, `GODEBUG=fips140=only` or a
`GOFIPS140` build),
`OpenSession` offers only the `plain` session algorithm (see
[api.md](api.md)).

```
# Run on the session bus, unsealing interactively on first client Unlock
xkey secret-service

# Run with the barrier already unsealed at startup (piped password).
# /dev/stdin is read once: after a client locks the store, the daemon
# cannot unlock it again without a restart. A regular file or
# XKEY_BARRIER_PASSWORD keeps working for later unlocks.
xkey secret-service --barrier-password-file /dev/stdin <<< "mypassword"

# Run on the system bus (requires a matching D-Bus policy file installed
# separately — this command does not install one)
xkey secret-service --bus system

# Point at a non-default barrier data directory
xkey secret-service --data-dir /secure/xkey
```

Startup output:

```
Secret Service daemon started
  Bus:    session
  Name:   org.freedesktop.secrets
  Sealed: false
```

On `SIGINT`/`SIGTERM` it prints `Shutting down Secret Service daemon...`
and exits. It first waits for changes of the store that are still in progress,
for 10 seconds at most. If a change takes longer, the command returns an error.
Such a change can be lost, because the command then closes the store and ends.
Each record in the store stays whole: it is the old one or the new one, never a
part of one. The deletion of a collection needs several writes, and only some of
them may be done: some items of it can still be stored. The collection is then
listed again, with these items, after the daemon starts again and is unlocked.
The bus name stays taken until that change is over, and is freed at the latest
when the process ends.

`Sealed: true` at startup is not an error — no password was configured up
front, or it was wrong (a warning is logged, not fatal); every collection
then reports `Locked` until a client's `Unlock` round-trip succeeds.

## Verifying it is running

Any Secret Service client works, for example:

```
# GNOME/freedesktop secret-tool (see the integration test for the full
# store/lookup/clear round trip this exercises)
secret-tool store --label="My token" service myservice username me
secret-tool lookup service myservice username me

# git's libsecret credential helper
git config --global credential.helper libsecret
git push   # prompts once, then reuses the stored credential
```

Both require a session bus reachable at `$DBUS_SESSION_BUS_ADDRESS` — true
on any normal desktop session; use `dbus-run-session -- xkey secret-service`
to test under a private bus. The end-to-end tests are in
`test/integration/secretservice_test.go`; they must run under
`dbus-run-session`, and no Makefile target wraps them that way today.
