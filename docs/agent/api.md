# Network Agent — API

> **Status: NORMATIVE** · Feature: `agent` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

No REST/gRPC/MCP transport surface of its own. This feature is reachable
through two façades that both call the same service layer
(`pkg/agent.EnrollmentService`, `pkg/agent.Server`), so there is
one capability list, not two:

| Capability | GUI (`services.AgentService`, Wails binding) | CLI (`xkey agent ...`) |
|---|---|---|
| Start / stop the agent server | `StartServer(listenAddress)` / `StopServer()` | `agent start` / `agent stop` |
| Server status | `GetServerStatus()` | `agent status` |
| Generate a one-time enrollment code | `GenerateEnrollmentCode()` / `GenerateEnrollmentCodeWithValidity(d)` | `agent code` |
| List pending enrollment requests | `ListPendingEnrollments()` | `agent pending` |
| Approve a pending request | `ApproveEnrollment(id)` / `ApproveEnrollmentWithCertificate(id)` | `agent approve <id>` |
| Reject a pending request | `RejectEnrollment(id, reason)` | `agent reject <id>` |
| List enrolled agents | `ListAgents()` | `agent status` |
| Remove an agent (revokes, then deletes) | `RemoveAgent(id)` | `agent remove <id>` |
| Bind the xkmsd CA client | `SetClient(client)` | per command, from `--xkmsd-url` and the xkmsd settings |

`SetContext`, `SetEventEmitter` and `SetEnrollmentStore` wire the GUI
service before use. The CLI sets its enrollment service with
`SetEnrollmentService`; in the GUI `SetClient` builds it. A method called
before the service and store are set returns `ErrAgentServiceNotReady` or
`ErrAgentNilStore`. The GUI binds the server's transport client with
`SetClient` on `EventServerConnected`. Each `SetClient` call stops a running
agent server first; a nil client also drops the enrollment service.
`NewAgentService` takes the option `WithAgentTLSFiles(load)`, which supplies
the server's certificate, key and CA files. The GUI reads them from the
`agent.tls_*` config keys. Without a certificate and key, `StartServer`
returns `ErrAgentServerCertificateRequired`.
`EnrollmentApprovalResult` (`request_id`, `certificate_pem`,
`ca_certificate_pem`) holds the PEM as bytes, so its JSON form carries
them base64-encoded.

The GUI calls these methods in the same process that hosts the agent
server it is managing. The CLI's `agent start` runs as its own long-lived
process; `code`, `pending`, `approve`, `reject` and `remove` each build a
separate, short-lived instance of the same service layer, backed by the
same on-disk `EnrollmentStore` `agent start` uses. `status` reads that
store directly, and `stop` uses only the run-state file.
Agent records, one-time codes (by hash), and pending requests (with their
CSR) are all persisted through that store, so every verb sees the same
state regardless of which process — the running daemon, the GUI, or a
separate CLI invocation — produced it. See
[architecture.md](architecture.md) for how single-use code consumption
stays atomic across processes sharing the store.

## Certificate authority transport calls

`EnrollmentService` and the connection-time verifier reach the certificate
authority through `agent.CAService`, implemented by
`pkg/agent.XKMSdCA` over the go-xkms SDK transport
(`go-xkms/sdk/go/transport.Client`). The four calls this feature uses:

- `SignCSR(csrPEM)` — called by `EnrollmentService.EnrollWithCode` and
  `EnrollmentService.ApproveEnrollment`.
- `GetCACertificate()` — called by the same two methods, and by the
  `xkey agent` commands to check that the authority is usable.
- `RevokeCertificate(serialNumber)` — called by
  `EnrollmentService.RemoveAgent`.
- `IsRevoked(serialNumber)` — wraps the transport client's
  `IsRevoked`, which reaches xkmsd's `GET /api/v1/ca/revoked/{serial}`
  (or the equivalent verb on gRPC/QUIC/Unix/embedded transports). See the
  xkms CA feature docs for the wire contract; this feature defines no
  wire format of its own.

## Agent-side connection protocol

Out of scope for this document: a remote agent (`pkg/agent.Client`) connects
over TLS 1.3, presenting its certificate; without both its certificate and
key files it does not connect (`ErrTLSCertificateRequired`). The master enforces the two
checks in [architecture.md](architecture.md) during the TLS handshake's
certificate verification, and only when its own `tls_ca_file` is set. There is no request/response shape
of its own on the wire; a
rejected agent sees a standard TLS handshake failure.
