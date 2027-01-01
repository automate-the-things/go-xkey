# Network Agent — CLI

> **Status: NORMATIVE** · Feature: `agent` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Binary: `xkey`. Parent command: `xkey agent` (server-side, master-only —
enrolling and connecting from the agent side is `xkey device enroll` /
`xkey device connect`, documented separately).

Every verb needs a reachable xkmsd certificate authority except `stop` and
`status`. The authority is resolved from the global `--xkmsd-url` flag,
then the `XKMSD_URL` / `XKEY_XKMSD_URL` environment variables, then
`xkmsd.address` in the xkey config (a config file has no `xkmsd_url` key:
that key is bound only to the flag, `cmd/xkey/cmd/root.go:251`); its TLS
trust bundle comes from `XKMSD_TLS_CA` (or `xkmsd.tls_ca_file`). A verb
that cannot reach the authority fails before it reads or writes an enrollment
record, but it may already have created the empty store directories. Every verb
exits non-zero on failure.

State lives under the xKey data directory: the run-state file of a running
server at `agent/server.state.json`, and the enrollment store (agents, code
hashes, pending requests) under `agent/enrollments/`.

## `xkey agent start`

Starts the agent server in the foreground and serves until `SIGINT` or
`SIGTERM`. Fails closed when no xkmsd certificate authority is reachable.
Records its PID and bound address in the run-state file so `status` and
`stop` can find it, and removes the file on shutdown. A second `agent
start` against the same data directory fails with an already-running
error.

```
xkey agent start --xkmsd-url unix:///var/run/xkmsd.sock \
    --tls-cert server.pem --tls-key server-key.pem --tls-ca ca.pem
xkey agent start --xkmsd-url grpcs://xkms.example.com:8443 --listen :9443 \
    --tls-cert server.pem --tls-key server-key.pem --tls-ca ca.pem
xkey agent start --tls-cert server.pem --tls-key server-key.pem --tls-ca ca.pem
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--listen` | string | `agent.listen_address`, else `:9443` | Listen address as `host:port` |
| `--tls-cert` | string | `agent.tls_cert_file` | Server TLS certificate file; required |
| `--tls-key` | string | `agent.tls_key_file` | Server TLS private key file; required |
| `--tls-ca` | string | `agent.tls_ca_file` | CA certificate file used to verify connecting agents. Not the xkmsd trust bundle (that is `XKMSD_TLS_CA`) |
| `--cert-profile` | string | `client` | xkmsd CA profile used to sign enrolling agent CSRs |
| `--cert-validity-days` | int | `0` | Validity of issued agent certificates; `0` uses the CA default |

Transport security follows the files given:

- Each flag overrides its `agent.*` key, which the config file or
  `XKEY_AGENT_TLS_CERT_FILE`, `XKEY_AGENT_TLS_KEY_FILE` and
  `XKEY_AGENT_TLS_CA_FILE` set.
- The certificate and key are required: the server listens only on TLS 1.3.
  If either is missing, `agent start` fails with `agent: failed to start server`
  (`agent: a TLS certificate and key are required`) before it claims the
  run-state file, and nothing listens.
- `--tls-ca` on top of them turns on mTLS: every connection must present a
  client certificate that chains to that CA, and is then checked against
  the enrollment store and the CA's revocation state before it is accepted
  — see [architecture.md](architecture.md). Without `--tls-ca` no client
  certificate is requested, so neither check runs.

Output:

```
Agent server started
  PID:    4242
  Listen: [::]:9443
  TLS:    enabled (mTLS)
```

The `TLS:` line reads `enabled (mTLS)` when a CA file is set and
`enabled (client certificates not checked)` when it is not. On shutdown the command prints
`Shutting down agent server...`.

## `xkey agent stop`

```
xkey agent stop
```

Reads the run-state file, checks that the recorded process is still a live
agent server, sends `SIGTERM`, and waits up to 10 seconds before escalating
to `SIGKILL`. The run-state file is removed once the process is gone.
Exits non-zero with `agent: no agent server is running` when nothing is
running; it never claims to have stopped a server it did not stop.

```
Agent server stopped
  PID:    4242
  Listen: [::]:9443
  Signal: SIGTERM
```

## `xkey agent status`

```
xkey agent status
```

Reports whether the server process is running (PID, listen address, TLS
mode, start time) followed by every enrolled agent from the on-disk store,
whether or not the server is running. A run-state file left by a crashed
server (the process is gone or its PID was reused) is reported as not
running and removed.

```
Agent server: not running

No enrolled agents
```

Each enrolled agent is printed with `ID`, `Name`, `Status`, `Enrolled`,
`Last Seen` and, when known, `Address`.

## `xkey agent code`

Generates a one-time enrollment code.

```
xkey agent code
xkey agent code --validity 30m
xkey agent code --json
```

Flags: `--validity` (duration; `0` uses the configured default, 15
minutes), `--cert-profile` (default `client`), `--cert-validity-days`
(default `0`), `--json`.

Only the code's hash is persisted through the enrollment store — the same
on-disk store `agent status` and `agent remove` already share with a
running `agent start` process — but no command or network call redeems one, so
a code generated here cannot be used by a remote device. The code is single-use
and expires after its validity period. See [architecture.md](architecture.md)
for how single-use consumption stays atomic across processes.

Human output:

```
Enrollment code generated
  Code:       a1b2c3d4
  Expires at: 2026-09-23T15:30:00Z
```

`--json` output is `services.EnrollmentCodeInfo`:

```json
{ "code": "a1b2c3d4", "expires_at": "2026-09-23T15:30:00Z" }
```

## `xkey agent pending`

Lists enrollment requests submitted for admin approval that have not yet
been approved or rejected (records whose status is `pending`). Requests,
including their CSR, are persisted through the enrollment store, so every
process sharing the store sees the same list. No command or network call
submits a request, so the list stays empty in normal use.

```
xkey agent pending
xkey agent pending --json
```

Flags: `--cert-profile`, `--cert-validity-days`, `--json`.

Human output when empty:

```
No pending enrollment requests
```

Human output with entries:

```
Pending Enrollment Requests (1):

  ID:           06adeb21d10812d7
  Fingerprint:  63a76e219a9420d3...
  Requested at: 2026-09-23T15:00:00Z
  Status:       pending
```

`--json` output is a `[]services.PendingEnrollmentInfo` array (`id`,
`fingerprint`, `requested_at`, `status`).

## `xkey agent approve <request-id>`

Approves a pending enrollment request: signs its CSR with the xkmsd
certificate authority, records the new agent (with its certificate
serial number, so it can be revoked later), deletes the pending request,
and prints the issued certificate.

```
xkey agent approve 3f9c2a1b8e7d4f60
xkey agent approve 3f9c2a1b8e7d4f60 --json
```

Flags: `--cert-profile`, `--cert-validity-days`, `--json`.

The certificate and CA certificate are printed for the administrator to
deliver to the enrolling agent out of band; xkey never transmits them
anywhere on the approver's behalf.

```
Enrollment approved
  Request ID: 3f9c2a1b8e7d4f60

Certificate:
-----BEGIN CERTIFICATE-----
...
CA certificate:
-----BEGIN CERTIFICATE-----
...
```

`--json` output is `services.EnrollmentApprovalResult` (`request_id`,
`certificate_pem`, `ca_certificate_pem`). The two PEM fields are byte
slices, so JSON carries them base64-encoded.

## `xkey agent reject <request-id>`

Rejects a pending enrollment request: deletes it from the enrollment store
without signing its CSR. The app has no view for pending requests; its service
binding exposes the same operation.

```
xkey agent reject 3f9c2a1b8e7d4f60
xkey agent reject 3f9c2a1b8e7d4f60 --reason "not authorized"
xkey agent reject 3f9c2a1b8e7d4f60 --json
```

Flags: `--reason` (recorded in the log and event for this rejection; not
persisted, since the request it would describe no longer exists once
rejection completes), `--cert-profile`, `--cert-validity-days`, `--json`.

Human output:

```
Enrollment rejected: 3f9c2a1b8e7d4f60
```

`--json` output: `{"request_id": "...", "status": "rejected"}`.

## `xkey agent remove <agent-id>`

Revokes the agent's certificate through the xkmsd certificate authority,
then deletes its enrollment record. If revocation fails, the command fails
and the record is left in place — retry once the CA is reachable again.

```
xkey agent remove <agent-id>
xkey agent remove <agent-id> --json
```

The agent ID is the full `ID` that `xkey agent status` prints: the
64-character SHA-256 fingerprint of the agent's public key, not a request ID.

Flags: `--cert-profile`, `--cert-validity-days`, `--json`.

`AgentInfo` records are persisted to the on-disk `FileStore`, so removal
(and the revocation it performs) sees the same enrollment the running
`agent start` daemon does, exactly like every other verb on this page.

Human output:

```
Agent removed: <agent-id>
```

`--json` output: `{"agent_id": "...", "status": "removed"}`.

## See also

- [Architecture](architecture.md) — the connection-time model and how
  codes, pending requests, and agent records are persisted
- [User Guide](user.md) — end-to-end enrollment and removal walkthroughs
