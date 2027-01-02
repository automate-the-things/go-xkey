# ACME Client Namespace — API

> **Status: NORMATIVE** · Feature: `acme` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

xkey serves no ACME transport of its own: it is an ACME client of a
server reached at a directory URL. Its API is the GUI's Wails binding
`ACMEService` and the exported helpers in `pkg/gui/services` that the
`xkey acme` commands share with it. The protocol client itself is the
go-xkms SDK's `sdk/go/acme`. Design: [architecture.md](architecture.md).
Verbs and flags: [cli.md](cli.md). Code and tests:
[engineering.md](engineering.md).

## GUI binding: `ACMEService` (`acme_service.go`)

Every method takes an `ACMEConnection`: `DirectoryURL`, `AccountKeyPath`,
`TrustedRootPaths`, `SystemRoots`, and the optional external account
binding `EABKeyID` and `EABHMACKeyPath` (the view passes the path of the
HMAC key, never the key).

| Capability | Method |
|---|---|
| Register an account | `RegisterAccount(conn ACMEConnection, contact string) (info *ACMEAccountInfo, err error)` |
| Replace the account's contacts | `UpdateAccount(conn ACMEConnection, contacts []string) (info *ACMEAccountInfo, err error)` |
| Deactivate the account (permanent; refused unless `confirm` is true) | `DeactivateAccount(conn ACMEConnection, confirm bool) (err error)` |
| Revoke a certificate | `RevokeCertificate(conn ACMEConnection, certPath, reason string) (err error)` |
| Renew a certificate | `RenewCertificate(conn ACMEConnection, req ACMERenewRequest) (out string, err error)` |
| Enroll this device | `EnrollDevice(conn ACMEConnection, req ACMEEnrollRequest) (info *ACMEEnrollmentInfo, err error)` |
| Endorse this device | `EndorseDevice(conn ACMEConnection, req ACMEEnrollRequest) (out string, err error)` |
| Wiring (Go-side) | `NewACMEService`, `SetContext`, `SetTPMSource` |

`ShutdownACMEService(s *ACMEService, timeout time.Duration) error` is
called by `App` on shutdown and waits for running operations.

## Package API

Exported from `pkg/gui/services`. The commands in `cmd/xkey/cmd/acme*.go` use
all of them except `NewACMETPMSource`; they reach `LoadACMEEABKey` through
`LoadACMEEAB`:

| Function | Use |
|---|---|
| `NewACMEClient(opts ACMEClientOptions) (ACMEClient, error)` | Build the client both front ends drive |
| `RunACMEEnrollment(ctx context.Context, c ACMEClient, challenge string, cfg *sdkacme.ACMEEnrollmentConfig) (*ACMEEnrollment, error)` | Device enrollment |
| `ACMEEnrollContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc)`, `ACMERenewContext(...)` | Bounded contexts for enroll/endorse and renew |
| `ACMERenewInputsMissing(challenge, csrPath, challengeName, csrName string) error` | Renew input check |
| `SetACMERenewSolver(req *sdkacme.ACMECertificateRequest, httpAddr string) error` | Attach the http-01 solver |
| `ParseACMERevocationReason(s string) (acme.CRLReasonCode, error)` | Revocation reason by name or number |
| `LoadACMEAccountKey(path string) (crypto.Signer, error)`, `LoadCertificatePEM(path string) (*x509.Certificate, error)`, `LoadACMECSR(path string) ([]byte, error)`, `LoadACMEEABKey(path string) ([]byte, error)`, `LoadACMEEAB(kid, path, kidName, pathName string) (string, []byte, error)` | File loaders |
| `NewACMETPMSource(accessor *TPMAccessor, keys func() xkms.TPMKeyBackend) func() (sdkacme.ACMETPMModule, func(), error)` | The TPM source `App` hands to `SetTPMSource` |

## Errors

`ErrACMEShutDown` is returned once the service is shut down. `EnrollDevice`
and `EndorseDevice` return `ErrTPMNotAvailable` when there is no TPM or no TPM
key backend, and `ErrTPMShuttingDown` when the shared TPM is closing; both
start with `tpm_service:`. A panic in a bound method is returned as an
`acme_service:` error. Every other
failure is an `acme:`-prefixed error: an input check (a missing directory
URL, account key path, certificate path or domain; an unconfirmed
deactivation; dns-01 with no DNS provider) is a plain error, and an SDK
failure is wrapped with `%w`, so `errors.Is` against the SDK's sentinels
still works.

## See also

- [../gui/api.md](../gui/api.md) — every other bound GUI service
