# Network Agent — Architecture

> **Status: NORMATIVE** · Feature: `agent` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## The problem

The xKey network agent is the trust layer for letting a remote machine use a
master machine's keys without ever holding key material itself. Only that layer
exists: the gRPC server registers no services, so no PKCS#11, FIDO2, PIV, CCID,
crypto or SSH operation is proxied. For that guarantee to hold, the master's
agent server must be able to tell, on every connection, exactly which remote
machines it has agreed to trust, and to stop trusting one the moment an
administrator says so. Two properties have to hold together for that to be true:

- a certificate that chains to the trusted CA is **necessary** to connect,
  but is not **sufficient** — it must also belong to an agent this master
  still has an active enrollment record for, and must not have been revoked;
- removing an agent has to mean the certificate stops working, not just that
  a row disappears from a list.

The threat the two checks close is a machine the master no longer trusts
that still connects. Chain validation alone admits any certificate the CA
ever issued, so an agent an administrator removed, or whose certificate was
revoked, would keep full access until the certificate expires. When `tls_ca_file`
is set, the agent server (`pkg/agent/server.go`) therefore checks every
connection against the enrollment store and the CA's revocation state; with a
certificate and key but no `tls_ca_file` it serves TLS without asking for a
client certificate, so neither check runs; without a certificate and key it
does not start (`ErrTLSCertificateRequired`). The GUI's removal path
(`pkg/gui/services/agent_service.go`) revokes the certificate through
`CAService.RevokeCertificate` as well as deleting the store record, so a
removed agent fails both checks.

## Shape chosen: two independent, fail-closed checks at connect time

`Server.buildTLSConfig` configures `tls.RequireAndVerifyClientCert` when
`tls_ca_file` is set (alongside `tls_cert_file` and `tls_key_file`), so Go's
TLS stack verifies the certificate chains to a trusted CA before anything
else runs. On top of that, `tls.Config`'s `VerifyConnection` hook
(`Server.verifyConnection`) runs `EnrollmentService.VerifyAgentCertificate`
against the verified leaf, which enforces two checks that chain validity
alone cannot:

1. **Enrollment lookup.** The leaf's public key is fingerprinted the same way
   enrollment computed `AgentInfo.ID` (SHA-256 of the SubjectPublicKeyInfo),
   and the store is queried for that ID. A removed agent has no record, so
   this check alone rejects it — independent of what the CA's revocation
   list says, which matters if revocation itself was never confirmed.
2. **Revocation check.** The leaf's serial number (`big.Int.Text(16)`, the
   same encoding xkmsd's CA API uses) is checked against the CA through
   `CAService.IsRevoked`, a direct RPC rather than a fetched-and-parsed CRL —
   this feature has no CRL parser of its own and does not add one.

Both checks have to pass. Either one failing rejects the connection. If the
revocation check itself cannot be completed (the CA is unreachable, for
example), the connection is rejected — a rejection is never downgraded to
"assume not revoked."

The hook is `VerifyConnection` rather than `VerifyPeerCertificate` because
Go runs `VerifyConnection` on every handshake, including a resumed session,
whereas `VerifyPeerCertificate` is skipped on resumption. The server also
requires TLS 1.3 and disables session tickets, so it issues no ticket and
resumes no session; Go's TLS server accepts no early (0-RTT) data, and
refuses a ClientHello that offers it. Every connection therefore makes a full
TLS 1.3 handshake, and `VerifyConnection` runs on each one. The client (`Client.buildTLSConfig`) keeps no session cache, so
it offers neither a session to resume nor early data.

**Why not just check the CRL locally?** xkms's CA already exposes
`IsRevoked(serialNumber)` as a direct call (`GET /api/v1/ca/revoked/{serial}`
over the REST transport, mirrored on every other transport). Fetching and
parsing a CRL to answer the same question would be new parsing logic for
no operational benefit — the RPC is already synchronous and the CA is
already a required dependency for enrollment.

## Shape chosen: revoke, then delete

`EnrollmentService.RemoveAgent(id)` is the single place removal happens:

1. look up the agent's record, which carries `CertificateSerial` — the
   serial number of the certificate the CA issued during enrollment;
2. call `CAService.RevokeCertificate(serial)` with a cessation-of-operation
   reason;
3. only on success, delete the store record.

If revocation fails, the function returns the error and the record is left
in place. An agent is never "removed" while its certificate is still valid:
that combination is exactly what would let a removed agent keep connecting.
Retrying `RemoveAgent` is safe and is the documented recovery path when the
CA was briefly unreachable.

`EnrollWithCode` and `ApproveEnrollment` parse the issued certificate
(`certificateSerialHex`) and store its serial in `AgentInfo.CertificateSerial`
beside the fingerprint. `RemoveAgent` refuses a record with no serial
(`ErrCertificateSerialMissing`) rather than leave an unrevocable certificate
unaccounted for; re-enroll the agent.

## Shape chosen: one service layer, two callers

`RemoveAgent`, `GenerateOneTimeCode`, `ListPending`, `ApproveEnrollment`, and
`RejectEnrollment` all live on `agent.EnrollmentService` — the
business-logic layer.
`pkg/gui/services.AgentService` is a thin Wails-facing wrapper around
it; the CLI (`xkey agent code|pending|approve|reject|remove`) builds the
identical `*services.AgentService`, wired to the same on-disk `FileStore`
and the same `CAService` client `xkey agent start` uses, and calls the same
methods. Neither the GUI nor the CLI re-implements revocation, persistence,
or store-lookup logic; both call through the one shared layer, satisfying
this repository's rule that a public interface (GUI binding or CLI command)
never reaches past a service layer into business logic directly.

## Shape chosen: codes and pending requests are persisted, not held in memory

`agent start` is a separate, long-running process, so records that a later
`xkey agent` command creates must be visible to it. No RPC redeems a code or
submits a request. `EnrollmentStore` persists all three record types, each
under its own namespace so they can never be confused for one another
(`FileStore`'s `agents/`, `codes/`, `pending/` subdirectories; `DAOStore`'s
`agents`, `codes`, `pending` DAO namespaces):

- **One-time codes** are stored by the hex-encoded SHA-256 hash of the code
  value (`hashCode`), never the plaintext code, so a compromised store
  leaks no redeemable code. `GenerateOneTimeCode` writes the
  hash and expiry; the plaintext code is returned to the caller and
  discarded.
- **Pending requests**, including their CSR, are stored by request ID and
  deleted on approval or rejection — there is no lingering "rejected"
  state to query later; `RejectEnrollment`'s reason is logged and emitted
  as an event at rejection time, not persisted.

**Single-use consumption is atomic across processes, not just within one.**
`EnrollmentStore.ConsumeCode` is the one place a code's validity is
checked and it is single-use is enforced, and the contract is that at most
one caller — in this process or a separate one sharing the same store —
observes success for a given code. `FileStore.ConsumeCode` gets this for
free from the filesystem: it reads the code file, then removes it: exactly
one caller's `os.Remove` for a given path succeeds; every other caller,
whether racing at the same instant or arriving after the winner, sees the
file already gone and reports the code invalid, identical to a code that
never existed. No lock file, `flock`, or additional coordination primitive
is needed — the guarantee comes from POSIX unlink semantics, which already
hold across every process on the same filesystem. `MemoryStore.ConsumeCode`
gets the same guarantee from its own mutex, sufficient since a `MemoryStore`
is never shared across processes by construction. `DAOStore.ConsumeCode` is
Get-then-Delete rather than a true compare-and-delete, since the underlying
go-qrdb `GenericDAO` exposes no atomic primitive for it yet — `DAOStore` is
the clustered/embedded backend, not the default CLI/GUI path, and nothing
outside the tests constructs one, so this is a documented gap rather than a
blocking one.

Why hash the code rather than store it in plaintext? A one-time code
carries enough entropy (`generateSecureCode`) that hashing needs no salt to
resist guessing, and a single hash-equality check is exactly as strong a
gate as a plaintext comparison; what the hash adds is that the store's
on-disk (or DAO-backed) representation never contains a value an attacker
with read access to the store could redeem directly.

## Shape chosen: the connected-agent table is keyed on identity and bounded

`Server.ConnectedAgents` reports the connected agents that have made an RPC.
The server registers no gRPC services, so today the table stays empty.
The table behind it is bounded three ways, so no network peer can grow it by
reconnecting (`pkg/agent/server.go`):

1. **Keyed on the authenticated agent ID.** `peerAgentID`
   derives the ID from the verified client certificate the same way
   enrollment does, so every connection from one agent shares one entry.
   A peer without a verified certificate (a server started without
   `tls_ca_file`) is tracked per connection under its address.
2. **Released on disconnect.** A gRPC stats handler, `connTracker`,
   tags each connection; `recordActivity`
   binds the tag to the entry on the first RPC, and
   `connectionClosed` drops the entry when the last
   connection holding it ends.
3. **Capped.** At `maxConnectedAgents` (1024) entries,
   `recordActivity` evicts entries idle for longer than `agentIdleTimeout`
   (10 minutes); if none are idle the new activity is not
   tracked and a warning is logged. Tracking is observational only, so an
   untracked peer is not refused.

## Rejected alternative: check revocation only, skip the store lookup

Checking only `IsRevoked` and trusting chain validity plus revocation status
would still leave one gap: a removed agent whose revocation call happened to
fail (or was skipped by an operational error) would keep connecting forever,
because nothing else in that model ever re-checks enrollment. Requiring the
independent store lookup means a removed record — the state that unarguably
should have been revoked — is rejected even if the revocation side of the
bookkeeping is somehow wrong. Defense in depth here costs one store lookup per
connection.

## See also

- [Engineering Contract](engineering.md) — exported surface, invariants, errors
- [CLI](cli.md) — `xkey agent` verbs
- [API](api.md) — service-layer surface reused by GUI and CLI
- [User Guide](user.md) — task-oriented usage
