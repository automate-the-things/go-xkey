# Network Agent — Engineering Contract

> **Status: NORMATIVE** · Feature: `agent` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

Package `pkg/agent`:

- `Server` — the master-side mTLS/gRPC listener. `NewServer(cfg, enrollment, logger)`,
  `Start()`, `Stop()`, `ConnectedAgents()`, `IsRunning()`, `Addr()`. `Start`
  creates the gRPC server and its listener but registers no gRPC services.
- `Client` / `SSHProxy` — agent-side connection, and a local SSH agent socket
  type. Nothing outside the tests constructs an `SSHProxy`.
- `EnrollmentService` — the business-logic layer for enrollment,
  revocation-gated connection verification, and removal.
  `NewEnrollmentService(cfg, ca, store, logger)`.
- `CAService` — the certificate authority contract `EnrollmentService`
  drives. Implemented in this codebase by `XKMSdCA` (`xkmsd_ca.go`), which
  reaches the real xkmsd CA over the SDK transport; `xkey` holds no CA key
  of its own. The CLI connects a client for it per command; the GUI's
  `AgentService` binds one to the connected server client on
  `EventServerConnected` and drops it on disconnect.
  `NewXKMSdCA(client, profile, validityDays)` takes the certificate profile
  (`CertProfileDefault`, `"client"`) and validity (0 = the CA's default);
  each call is bounded by `CAOperationTimeout`. `SignCSR` returns the leaf
  certificate followed by its chain. A revocation that the CA refuses
  surfaces as `ErrCARevokeFailed` with a `*CARefusalError` cause.
- `EnrollmentStore` — persistence for enrolled agent records, one-time
  enrollment codes, and pending admin-approval requests.
  `FileStore` (JSON files under `agents/`, `codes/`, `pending/`
  subdirectories, `0600`), `MemoryStore` (tests), `DAOStore`
  (go-qrdb-backed, matching DAO namespaces). Nothing outside the tests
  constructs a `DAOStore`.
- `AgentInfo` — the enrolled-agent domain type.
- `Config` / `ClientConfig` — server- and client-side configuration.

## `CAService`

```go
type CAService interface {
    SignCSR(csrPEM []byte) (certPEM []byte, err error)
    GetCACertificate() ([]byte, error)
    RevokeCertificate(serialNumber string) error

    // IsRevoked reports whether the certificate identified by its serial
    // number has been revoked. Callers must fail closed on error: an
    // indeterminate revocation status is never treated as "not revoked".
    IsRevoked(serialNumber string) (bool, error)
}
```

`serialNumber` is `big.Int.Text(16)` — hex, no leading zero padding, no
`0x` prefix — matching what xkmsd's CA API returns from `SignCSR` and
accepts on `RevokeCertificate` / `IsRevoked`. Every implementation of
`CAService` in this codebase or its tests must implement `IsRevoked`; there
is no default or degraded mode.

## `AgentInfo`

```go
type AgentInfo struct {
    ID                     string    // SHA-256 fingerprint of the public key
    Name                   string
    Address                string
    CertificateFingerprint string    // same value as ID, kept for the JSON shape
    CertificateSerial      string    // serial of the issued certificate
    EnrolledAt             time.Time
    LastSeen               time.Time
    Status                 string
}
```

`CertificateSerial` is populated by `EnrollWithCode` and `ApproveEnrollment`
immediately after `CAService.SignCSR` returns, by parsing the leading
PEM-encoded certificate in the response (`certificateSerialHex`). A record
with an empty `CertificateSerial` cannot be revoked and `RemoveAgent`
refuses to delete it (see Errors below) rather than leaving an
un-revocable certificate unaccounted for.

## `EnrollmentStore`

```go
type EnrollmentStore interface {
    SaveAgent(agent *AgentInfo) error
    GetAgent(id string) (*AgentInfo, error)
    ListAgents() ([]*AgentInfo, error)
    DeleteAgent(id string) error

    // SaveCode persists a one-time code by the hex-encoded SHA-256 hash
    // of the code value. The plaintext code is never passed to the store.
    SaveCode(hash string, expiresAt time.Time) error

    // ConsumeCode atomically validates and single-use-consumes the code
    // identified by hash. At most one caller - including a caller in a
    // separate process sharing the same backing storage - observes
    // success for a given hash.
    ConsumeCode(hash string) error

    // CleanExpiredCodes removes every expired, unconsumed code and
    // reports how many were removed.
    CleanExpiredCodes() (int, error)

    SavePending(p *PendingEnrollment) error
    GetPending(id string) (*PendingEnrollment, error)
    ListPending() ([]*PendingEnrollment, error)
    DeletePending(id string) error
}
```

Every `EnrollmentStore` implementation (`FileStore`,
`MemoryStore`, `DAOStore`, and any test double) must implement all eleven
methods; there is no default or embeddable base. `EnrollmentService` itself
holds no mutex and no in-memory state (its fields are the config, the CA,
the store and the logger), since every mutable fact it needs lives in the
store. Any number of `EnrollmentService` instances, in any number of
processes, backed by the same store observe and mutate the same state.

`FileStore.ConsumeCode`'s cross-process guarantee rests on `os.Remove`'s
atomicity, not on its own mutex (which only serializes calls within one
`FileStore` Go value): it reads the code file, then removes it; exactly one
caller's `os.Remove` for a given path succeeds, and every other caller -
racing at the same instant or arriving later - observes the file already
gone and reports `ErrEnrollmentCodeInvalid`. `MemoryStore.ConsumeCode` gets
the same guarantee from its mutex, sufficient since a `MemoryStore` is
never process-shared. `DAOStore.ConsumeCode` is Get-then-Delete, not a true
compare-and-delete - go-qrdb's `GenericDAO` has no atomic primitive for it
yet - documented as a gap in `DAOStore`'s doc comment, since it is the
clustered/embedded backend, not the default CLI/GUI path (`FileStore`).

`PendingEnrollment` carries `ID`, `CSR`, `Fingerprint`, `RequestedAt` and
`Status`, and no rejection reason: `RejectEnrollment` deletes the pending
record instead of marking it `"rejected"`, so there is no resting record
left to carry a reason. The reason parameter is logged and emitted as an
event at rejection time only.

## `EnrollmentService`

```go
// VerifyAgentCertificate is the connection-time gate. Two independent
// checks both have to pass: the certificate's public key fingerprint
// matches an enrolled, still-present agent, and the certificate's serial
// number is not on the CA's revocation list. Fails closed on any error,
// including a revocation-check failure.
func (s *EnrollmentService) VerifyAgentCertificate(cert *x509.Certificate) error

// RemoveAgent revokes the agent's certificate through the CA and only
// then deletes its enrollment record. If revocation fails, the record is
// left in place and the error is returned.
func (s *EnrollmentService) RemoveAgent(id string) error

// CleanExpiredCodes delegates to the store and can fail. No command and no
// background task calls it.
func (s *EnrollmentService) CleanExpiredCodes() (int, error)
```

`Server.buildTLSConfig` returns `ErrTLSCertificateRequired`
(`Config.RequireTLSCertificate`) unless both `tls_cert_file` and
`tls_key_file` are set, so `Server.Start` fails and nothing listens. With
them it requires TLS 1.3 and sets `SessionTicketsDisabled`, so every
connection makes a full handshake. When `tls_ca_file` is also configured
(mTLS mode) it requires and verifies a client certificate against that CA
and wires `Server.verifyConnection`, which calls `VerifyAgentCertificate`,
into `tls.Config.VerifyConnection`. `VerifyConnection` runs on every
handshake, resumed or not, so a revoked agent cannot get back in by
resuming a session. Without `tls_ca_file` there is no client certificate
to verify and the hook is not installed.

`ApproveEnrollment(requestID)` returns the signed certificate and the CA
certificate. It returns `ErrRequestNotFound` for a missing request and
`ErrEnrollmentFailed` for one whose status is not `"pending"`; before
signing it marks the request `"approved"`, so a concurrent second approval
of the same request fails. `ListPending` lists only requests whose status
is `"pending"`.

`RejectEnrollment(requestID, reason)` deletes the pending record. Approving or rejecting a request that was already rejected
returns `ErrRequestNotFound`, not a distinct "already rejected" sentinel:
once deleted, the two cases are indistinguishable.

## Errors

Sentinels in `pkg/agent/errors.go`. `VerifyAgentCertificate` and `RemoveAgent`
always wrap them in `*AgentError` (`Operation`, `Err`, optional `Cause`); other
functions return some of them bare. Match with `errors.Is`, which works for
both. The table lists the sentinels of removal and of the connection check;
`errors.go` has the rest:

| Sentinel | Meaning |
|---|---|
| `ErrCertificateSerialMissing` | `RemoveAgent` refuses to proceed: the record has no serial to revoke. |
| `ErrRevocationCheckFailed` | `VerifyAgentCertificate` could not determine revocation status (CA unreachable, etc.) — treated as a rejection. |
| `ErrAgentRevocationFailed` | The CA refused or failed to revoke a certificate during `RemoveAgent`. |
| `ErrAgentNotFound` | Returned by `VerifyAgentCertificate` and `RemoveAgent` when the store has no matching record. |
| `ErrCertificateRevoked` | `VerifyAgentCertificate` when the CA reports the certificate revoked. |
| `ErrCertificateInvalid` | Malformed certificate, an empty verified chain reaching `Server.verifyConnection`, or a CA file with no usable certificate. |

`pkg/agent/xkmsd_ca.go` defines `ErrCARevocationCheckFailed` for the
`XKMSdCA.IsRevoked` transport call, wrapped in an `AgentError` like
`ErrCARevokeFailed`.

`pkg/gui/services/agent_service.go` has its own sentinels: `RemoveAgent`
returns `ErrAgentEmptyID` for an empty ID, maps `agent.ErrAgentNotFound` to
the service's `ErrAgentNotFound` and any other failure of
`EnrollmentService.RemoveAgent` (including a revocation failure) to
`ErrAgentEnrollmentFailed`.

There is no "rejected" sentinel: `RejectEnrollment` deletes the pending
record instead of marking it `"rejected"`, so a subsequent
`ApproveEnrollment` call on the same request ID finds no record at all and
returns `ErrRequestNotFound`.

## Service layer: `services.AgentService`

`RemoveAgent(agentID string) error` calls
`EnrollmentService.RemoveAgent`, so the certificate is revoked before the
store record is deleted. It requires an enrollment store
(`SetEnrollmentStore`, else `ErrAgentNilStore`) and an enrollment service
(else `ErrAgentServiceNotReady`). The CLI sets the service with
`SetEnrollmentService`; in the GUI `SetClient` builds it over the store. `ListAgents` needs only the store.
`StartServer` and the code, pending, approve and reject methods need only the
enrollment service.

Two methods support certificate delivery and configurable code validity,
both used by the `xkey agent` verbs and available to the GUI:

```go
// GenerateEnrollmentCodeWithValidity generates a one-time code valid for
// the given duration; GenerateEnrollmentCode delegates to it with 0
// (the enrollment service's configured default).
func (s *AgentService) GenerateEnrollmentCodeWithValidity(validity time.Duration) (*EnrollmentCodeInfo, error)

// EnrollmentApprovalResult carries the certificate material an approval
// issued, for a caller (the CLI) that needs to deliver it to the
// enrolling agent out of band.
type EnrollmentApprovalResult struct {
    RequestID        string
    CertificatePEM   []byte
    CACertificatePEM []byte
}

// ApproveEnrollmentWithCertificate approves and returns the result;
// ApproveEnrollment delegates to it and discards the certificate material,
// keeping the signature the GUI binding uses.
func (s *AgentService) ApproveEnrollmentWithCertificate(requestID string) (*EnrollmentApprovalResult, error)
```

## Configuration

`agent.Config` fields (yaml tags): `listen_address`, `tls_cert_file`,
`tls_key_file`, `tls_ca_file`, `enrollment_methods`, `require_attestation`,
`cert_validity_days`, `max_agents`, `one_time_code_length`,
`one_time_code_validity`, `max_recv_msg_size`, `max_send_msg_size`,
`connection_timeout`, `max_concurrent_streams`. `DefaultConfig()` supplies
every default; the enrollment methods are `EnrollOneTimeCode`,
`EnrollAdminApproval`, `EnrollEnterpriseCA` and `EnrollNoiseDirect`. The last
two are names only: no code implements them.

The xkey configuration file reads `agent.listen_address`,
`agent.tls_cert_file`, `agent.tls_key_file` and `agent.tls_ca_file`
(`config.AgentConfig`), each also settable as `XKEY_AGENT_<KEY>`.
`xkey agent start` builds its `agent.Config` from `DefaultConfig()`, the
listen address (`agentListenAddress`) and the three TLS files
(`agentTLSFiles`, `cmd/xkey/cmd/listen_config.go`): each `--listen` or
`--tls-*` flag over its `agent.*` key. Without a certificate or key it
refuses to start before it claims the run-state file. The `xkey agent` verbs add `EnrollAdminApproval` to the methods. The defaults
are tabled in [user.md](user.md#server-configuration).

## Connection tracking

`Server.ConnectedAgents()` (`pkg/agent/server.go`) returns copies
of the tracked entries, so later activity never changes a returned value.
Only an RPC creates an entry. The server registers no gRPC services, so today
the table stays empty.

Invariants:

- An mTLS peer with a verified certificate is tracked under its agent ID
  (`peerAgentID`), the public-key fingerprint that also
  keys the enrollment store. Any other peer is tracked under its `ip:port`.
- Each gRPC connection holds its entry through a `connTag` that the
  `connTracker` stats handler attaches in `TagConn` and
  releases on `stats.ConnEnd`. The entry is deleted when its last
  connection closes (`connectionClosed`). A connection
  whose entry was evicted or replaced never deletes the newer entry.
- The table holds at most `maxConnectedAgents` (1024) entries. When full,
  entries idle for more than `agentIdleTimeout` (10 minutes) are evicted
  (`evictIdleLocked`); if the table is still full the
  activity goes untracked.

Neither limit is configurable.

## Tests

- `pkg/agent/enrollment_test.go` — `VerifyAgentCertificate` (enrolled
  accepted, revoked rejected, revocation-check-failure rejected, removed
  rejected), `RemoveAgent` (not found, revokes-then-deletes, revocation
  failure keeps the record, missing-serial refusal), and
  `CertificateSerial` capture on enroll.
- `pkg/agent/server_test.go` — `buildTLSConfig` installs
  `VerifyConnection` in mTLS mode and disables session tickets;
  `Server.verifyConnection` against enrolled/revoked/unenrolled
  certificates and an empty chain.
- `pkg/agent/server_resumption_test.go` — with session tickets turned on by
  hand in the test, `verifyConnection` refuses a revoked agent on a resumed
  session and lets a non-revoked agent resume.
- `pkg/agent/tls_returning_client_test.go` —
  `TestServer_ReturningClientMakesFullHandshake`: a client that keeps a
  session cache and connects twice is given no session, and neither
  connection resumes; `TestClient_OffersNoResumptionOrEarlyData`: the
  product client offers neither `pre_shared_key` nor `early_data`, even to
  a server that issues tickets.
- `pkg/agent/tls_early_data_test.go` — `TestServer_EarlyDataRefused`: the
  server refuses a ClientHello that offers early data and still answers an
  enrolled agent afterwards.
- `pkg/serverid/serveridtest/serveridtest_test.go` —
  `TestNewTLSServer_RefusesTLS12`: the test TLS server helper refuses a
  TLS 1.2 client and completes a TLS 1.3 handshake.
- `pkg/agent/tls_test.go` — server and client `buildTLSConfig` with
  certificates, with a CA and with bad CA input; the server starting with
  TLS and with mTLS.
- `pkg/agent/server_tracking_test.go` — entries removed on
  disconnect; 100 reconnects leave nothing behind; two connections from one
  mTLS agent share one ID-keyed entry that survives until the last closes;
  an unverified certificate is not used as an identity; the 1024-entry cap;
  idle eviction when full; a stale connection end never removes a newer
  entry.
- `pkg/agent/xkmsd_ca_test.go` — `XKMSdCA` sign, CA certificate,
  revoke and `IsRevoked` (not revoked, revoked, fails closed) against a fake
  transport client.
- `cmd/xkey/cmd/agent_ca_test.go` — the CLI's `newAgentCA` against a
  fake xkmsd endpoint.
- `pkg/gui/services/agent_service_test.go` — `RemoveAgent` revokes the
  certificate before deleting, and a revocation failure keeps the record.
- `pkg/gui/services/agent_service_client_test.go` — `SetClient`: binding
  a server client lets `StartServer` succeed and revokes through the
  server's CA; a nil client stops the server.
- `test/integration/agent_cli_test.go` — `xkey agent start`, `status` and
  `stop` against a built binary (build tags `integration` and `linux`; run
  by `make integration-test-cli`).
- `cmd/xkey/cmd/agent_verbs_test.go` — one success and one error case
  per CLI verb (`code`, `pending`, `approve`, `reject`, `remove`), `--json`
  output shape, and cross-process persistence: a code generated (or a
  request submitted) through one `EnrollmentService`/`FileStore` instance
  is honored by the command under test's own, separately-constructed
  instance sharing the same on-disk store.
- `pkg/agent/store_test.go`, `dao_store_test.go` — `SaveCode` /
  `ConsumeCode` (valid, invalid, expired, single-use) / `CleanExpiredCodes`
  and `SavePending` / `GetPending` / `ListPending` / `DeletePending` for
  `FileStore`, `MemoryStore`, and `DAOStore`.
- `pkg/agent/enrollment_test.go` — cross-instance tests built on two
  independent `EnrollmentService` values sharing one `FileStore` directory:
  a code generated by one is honored, and single-use, and expiry-checked,
  by the other; a concurrency test proves exactly one winner among many
  goroutines racing to consume the same code; admin-approval submit,
  approve, and reject each work across instances.

Every test that exercises `EnrollWithCode` or `ApproveEnrollment` needs
a `CAService.SignCSR` stub that returns a real, parseable certificate
embedding the CSR's own public key (`certificateSerialHex` parses it); a
placeholder string like `"fake-cert"` fails.

## See also

- [Architecture](architecture.md) — design and the connection-time model
- [CLI](cli.md) — `xkey agent` verbs
- [API](api.md) — service-layer surface reused by GUI and CLI
