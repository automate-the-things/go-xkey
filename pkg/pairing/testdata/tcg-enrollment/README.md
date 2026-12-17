# TCG enrollment wire fixtures

Pinned desktop release: `xkey/v0.66.0-alpha`

These files are the JSON of the four `remote.*` TCG enrollment messages the
phone exchanges with the desktop (go-xkms `xkey/pkg/pairing/bridge_attestation.go`
at the release above), and the enrollment error codes both sides share. Each
file is one message, named for its method and direction:

| File | Written by | Read by |
|------|------------|---------|
| `remote.getTCGCSRIDevID.request.json` | phone | desktop |
| `remote.getTCGCSRIDevID.result.json` | desktop | phone |
| `remote.getTCGCSRIDevID.error.without-ekCert.json` | desktop (a TPM with no EK certificate: a JSON-RPC error object, not a result) | phone |
| `remote.activateCredential.request.json` | phone | desktop |
| `remote.activateCredential.result.json` | desktop | phone |
| `remote.getAttestationQuote.request.json` | phone | desktop |
| `remote.getAttestationQuote.result.json` | desktop | phone |
| `remote.storeEnrollmentCerts.request.json` | phone | desktop |
| `remote.storeEnrollmentCerts.result.json` | desktop | phone |
| `remote.storeEnrollmentCerts.result.not-stored.json` | desktop (`stored = false`) | phone |
| `error-codes.json` | both | both |

Every byte field is standard base64 with padding, as Go's `encoding/json`
writes a `[]byte`; `pcrValues` is an object with decimal string keys, as Go
writes a `map[int][]byte`; an `omitempty` field the desktop leaves out is
absent. `error-codes.json` maps the phone's `ErrorCodes` names to their
JSON-RPC codes.

A TPM with no EK certificate cannot back a CSR a CA can act on, so the
desktop fails closed: `remote.getTCGCSRIDevID` answers with the JSON-RPC
error object in `remote.getTCGCSRIDevID.error.without-ekCert.json`
(`ATTESTATION_UNSUPPORTED`), never a result with `ekCert` left out. The
phone must handle that error.

One suite reads these files today:

- this repository's `protocol.TcgEnrollmentWireContractTest` (JVM): the phone
  parses every result file, builds every request file exactly from the inputs
  the test names, and its `ErrorCodes` match `error-codes.json`. The test also
  checks that the release named above equals the release it is pinned to.
  It pins the phone's messages to these files; it does not run the desktop.

The proof of interoperability is planned, not built: the desktop's
integration suite is to pair over TCP with a software TPM and drive the
desktop's enrollment handlers with these requests and results. The desktop
repository has no reader for these files yet, and the row does not ship until
that suite runs green against the release named above. A change to the
desktop's wire format is a new release: change the line above, the constant
in the contract test and the files together.
