# xkeysigner — Engineering

> **Status: NORMATIVE** · Feature: `xkeysigner` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`go-xkms/pkg/xkeysigner` lives in the **root `go-xkms` module**
(`github.com/jeremyhahn/go-xkms/pkg/xkeysigner`), not `xkey`; it is
documented in this folder because its only reason to exist is xkey's
GUI-side IPC daemon (`architecture.md`), and `docs/README.md` tracks
it as one of the product's feature folders.

## Exported surface

### `go-xkms/pkg/xkeysigner` (`signer.go`, `tls.go`)

| Symbol | Kind | Notes |
|---|---|---|
| `xkeysigner.SignerConfig` | type | `SocketPath string`, `Slot string` |
| `xkeysigner.NewSigner(config *SignerConfig) (*Signer, error)` | func | resolves socket path and slot, fetches the certificate to extract the public key |
| `xkeysigner.Signer` | type | implements `crypto.Signer` |
| `(*Signer).Public() crypto.PublicKey` | method | — |
| `(*Signer).Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)` | method | `rand` is ignored (signing happens on the far side of the IPC call); `digest` must be pre-hashed |
| `(*Signer).Certificate() (*x509.Certificate, error)` | method | fetches and parses the PIV slot certificate |
| `(*Signer).Close() error` | method | idempotent; marks the signer closed, `Sign`/`Certificate` return `ErrClosed` after |
| `xkeysigner.TLSConfig` | type | `SignerConfig *SignerConfig`, `CACertPEM []byte`, `ServerName string` |
| `xkeysigner.TLSCertificate(config *SignerConfig) (*tls.Certificate, error)` | func | `tls.Certificate{Certificate: [cert.Raw], PrivateKey: signer, Leaf: cert}` |
| `xkeysigner.TLSClientConfig(config *TLSConfig) (*tls.Config, error)` | func | `MinVersion: tls.VersionTLS13`; adds `CACertPEM` to `RootCAs` and `ServerName` when set |

`Sign()` and `Certificate()` check `s.closed` first (`atomic.Bool`) and
return `ErrClosed`, so a `Signer` is safe to `Close()` from a different
goroutine than the one calling `Sign`. `Public()` does not check it: it
returns the public key cached by `NewSigner`, closed or not.

`TLSCertificate` calls `NewSigner` (one `get_piv_certificate` round trip)
and then `Certificate()` again, so building a TLS certificate costs two
IPC exchanges.

### `go-xkms/sdk/go` — the xkey wiring

| Symbol | Kind | Notes |
|---|---|---|
| `xkms.WithXKeyAuth(socketPath string) Option` | func | `go-xkms/sdk/go/options.go`; empty `socketPath` falls back to `$XKEY_IPC_SOCKET`, then to the platform default inside `NewSigner` |
| `xkms.ErrXKeyAuthFailed` | var | returned by `WithXKeyAuth` when `xkeyAuthResolver.ResolveTLSConfig` fails |
| `xkeyAuthResolver` (unexported) | type | `go-xkms/sdk/go/xkey_auth.go`; `ResolveTLSConfig() (*tls.Config, error)`, `HasCertificate() bool` — both always request PIV slot `9a` |

`WithXKeyAuth` sets `opts.tlsConfig` and `opts.tlsEnabled = true` on the
client options; it is one functional option among the others in
`go-xkms/sdk/go/options.go` (`WithJWTToken`, `WithHeaders`, ...) and composes with
`NewWithOptions` the same way.

## Wire format

JSON over a Unix domain socket, one request/response pair per connection
(the unexported `ipc*` types in `signer.go`):

```go
type ipcMessage struct {
    Type   string     `json:"type"`             // "pkcs11"
    PKCS11 *ipcPKCS11 `json:"pkcs11,omitempty"`
}
type ipcPKCS11 struct {
    Action  string         `json:"action"`        // "sign" | "get_piv_certificate"
    Sign    *ipcSignParams `json:"sign,omitempty"`
    PIVCert *ipcPIVCert    `json:"get_piv_certificate,omitempty"`
}
type ipcSignParams struct {
    Backend      string `json:"backend"`
    KeyID        string `json:"key_id"`                   // "piv-" + slot, e.g. "piv-9a"
    Data         string `json:"data"`                     // base64
    Hash         string `json:"hash,omitempty"`           // "SHA-256" | "SHA-384" | "SHA-512"
    DataIsDigest bool   `json:"data_is_digest,omitempty"` // true whenever opts names a hash
    Padding      string `json:"padding,omitempty"`        // "pss" for *rsa.PSSOptions
    SaltLength   int    `json:"salt_length,omitempty"`    // PSSOptions.SaltLength
}
type ipcPIVCert struct {
    Backend string `json:"backend"`
    Slot    string `json:"slot"`
    Format  string `json:"format,omitempty"`      // "pem"
}
type ipcResponse struct {
    Status string           `json:"status"`           // "ok" on success
    Error  string           `json:"error,omitempty"`
    PKCS11 *ipcPKCS11Result `json:"pkcs11,omitempty"`
}
type ipcPKCS11Result struct {
    Sign    *ipcSignResult    `json:"sign,omitempty"`               // {"signature": base64}
    PIVCert *ipcPIVCertResult `json:"get_piv_certificate,omitempty"` // {"slot", "certificate": base64, "format"}
}
```

`Sign` receives a digest, as `crypto.Signer` defines, so whenever `opts`
names a hash the request sets `data_is_digest` and xkey signs the bytes as
is; `*rsa.PSSOptions` adds `padding: "pss"` and the salt length. With nil
`opts` or a zero hash (Ed25519) neither `hash` nor `data_is_digest` is set
and the bytes are the message itself. The client never sets `backend` in
either request, so it goes on the wire as `""`. A hash
outside the three above fails with `ErrUnsupportedHash` before anything is
sent (`signParams`, `signer.go`).

This is a client-side mirror of two actions of `pkg/ipc`'s
`MessageTypePKCS11` protocol, whose payloads are the SDK transport types
`SignRequest`/`SignResponse` and
`GetPIVCertificateRequest`/`GetPIVCertificateResponse`
(`pkg/ipc/pkcs11_types.go`); the server side that answers it is
`services.PKCS11IPCHandler` (`architecture.md`).

## Errors (`go-xkms/pkg/xkeysigner/errors.go`)

| Sentinel | Condition |
|---|---|
| `xkeysigner.ErrSocketNotFound` | `net.DialTimeout` got `os.IsNotExist` — no GUI IPC server listening |
| `xkeysigner.ErrConnectionFailed` | dial, deadline, encode, or decode failed for any other reason |
| `xkeysigner.ErrSignFailed` | response status was not `"ok"`, the sign result was missing, or the signature was not valid base64 |
| `xkeysigner.ErrUnsupportedHash` | `opts` names a hash other than SHA-256/384/512 |
| `xkeysigner.ErrClosed` | `Sign`/`Certificate` called after `Close()` |
| `xkeysigner.ErrInvalidSlot` | slot not one of `9a`/`9c`/`9d`/`9e` |
| `xkeysigner.ErrNoCertificate` | response status was not `"ok"`, the PIV cert result was missing, or the certificate PEM was empty |
| `xkeysigner.ErrInvalidCertFormat` | PEM did not decode, or the DER did not parse as an `x509.Certificate`; also from `TLSClientConfig` when `CACertPEM` holds no certificate it can add |
| `xkeysigner.ErrNilPublicKey` | the parsed certificate had a nil public key |
| `xkeysigner.ErrNilConfig` | `nil` passed to `NewSigner`, `TLSCertificate`, or `TLSClientConfig`, or a `TLSConfig` whose `SignerConfig` is `nil` |
| `xkeysigner.ErrTLSConfigFailed` | declared, but **not returned by any function in this package today** — `errors.go` defines it; no call site in `signer.go`/`tls.go` constructs it. Documented as-is rather than assumed to mean something. |

## Socket path resolution

In order (`NewSigner` and `defaultSocketPath` in `signer.go`):

1. `SignerConfig.SocketPath` (explicit)
2. `$XKEY_IPC_SOCKET`
3. `$XDG_RUNTIME_DIR/xkey/xkey.sock`
4. `/tmp/xkey-$UID/xkey.sock`

The fallback is a deliberately independent re-implementation of
`pkg/ipc/socket.go`'s `DefaultSocketPath()`, which the GUI's
`startIPCServer` listens on; the comment on `defaultSocketPath` states why:
avoiding a circular import from the root module back into `xkey`. The two
agree on `$XKEY_IPC_SOCKET` and on `$XDG_RUNTIME_DIR/xkey/xkey.sock`, but
not beyond. `DefaultSocketPath()` also honours `$XKEY_HOME` (an
instance-scoped socket under that home), and without `$XDG_RUNTIME_DIR` it
falls back to a per-user runtime directory (the sudo user's run directory,
`$TMPDIR` or `~/Library/Caches` on macOS, `~/.xkey/...` on Linux), never
`/tmp/xkey-$UID`. In those cases the signer dials a socket the GUI is not
listening on and fails with `ErrSocketNotFound` unless `SocketPath` or
`$XKEY_IPC_SOCKET` names the GUI's socket.

## Tests

| Layer | File | What it proves |
|---|---|---|
| `go-xkms/pkg/xkeysigner` | `signer_test.go` | valid/nil/default config resolution, all four valid slots, invalid slot, connection failure, `signParams` digest/PSS/no-hash/unsupported-hash encoding and the `data_is_digest` flag on the wire, `Public`/`Sign`/`Certificate` success, closed signer, IPC error, missing PKCS#11 result, invalid base64 signature, certificate not found / invalid PEM / empty, `Close` idempotency, `validPIVSlots`, `hashNames`, `defaultSocketPath`, `itoa` |
| `go-xkms/pkg/xkeysigner` | `tls_test.go` | `TLSCertificate`/`TLSClientConfig` success, nil config, nil `SignerConfig`, no certificate available, invalid slot, CA cert / server name wiring, invalid/empty CA PEM |
| `go-xkms/sdk/go` | `xkey_auth_test.go` | `WithXKeyAuth` success/empty-path/no-server, `xkeyAuthResolver.ResolveTLSConfig`/`HasCertificate` true and false paths |
| `pkg/gui/services` | `pkcs11_ipc_xkeysigner_test.go` | over a real IPC socket, without a backend: the fixed message of each of the six PIV refusals, and TLS 1.3 client authentication with the key and certificate in slot `9a`, on the `software` backend and on a second one. The test has its own signer (`pivSocketSigner`) and does not use `xkeysigner` |
| `pkg/gui/services` | `pkcs11_ipc_handler_test.go` | `TestPKCS11IPCHandler_PIVWithoutBackend_*`: the chosen backend answers, a changed key is refused until the certificate is requested again, a token or TPM that is not the chosen one is refused, a token stays connected while it signs, and key policy and key version apply. The tokens and TPMs are fakes |
| `pkg/gui/services` | `piv_service_backend_test.go` | `TestPIVService_SetBackend_WhileIPCRequestsRun`: the choice changes while requests run, and each answer comes from one of the two backends |
| `pkg/gui` | `app_pkcs11_softhsm_test.go` (build tag `pkcs11`) | `TestApp_PKCS11Connect_IPCRequestReachesOnlyTheChosenToken`: with two SoftHSM tokens, a request does not reach the token that is not chosen |
| `pkg/gui` | `pivcert_pkcs11_hook_test.go` (build tags `pkcs11 && !nogui`) | a certificate store goes only with the keys that the same connection opened |
| `pkg/pivslot` | `pivslot_test.go` | `TestBackendSigner_*`: an invalid slot is refused, and a token's key is used only when the token confirms it |
| `pkg/ipc` | `server_test.go` | `TestClientErrorMessage_NeverEchoesDetail`: the PIV refusals reach the client without their detail |
