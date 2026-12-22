# ACME Client Namespace

> **Status: NORMATIVE** · Last verified: 2026-12-22 · Built: `account`, `endorse`, `enroll`, `renew`, `revoke` in the CLI and in the GUI service and view
> Scope: the `xkey acme` namespace; the ACME client itself is [acme-issuance](https://github.com/automate-the-things/go-xkms/tree/main/docs/acme-issuance/).

## Purpose

`xkey acme` puts ACME certificate issuance beside xkey's TPM, seal,
platform-trust and device verbs, in the CLI and the GUI alike. It is a front
end only: the ACME client is one library, `go-xkms/pkg/acme/client`, and xkey carries
no client logic of its own.

## Verbs

| Verb | Purpose | State |
|---|---|---|
| `account register\|update\|deactivate` | Create and manage the ACME account | Implemented (CLI, GUI) |
| `enroll` | Enroll the local TPM through `enroll-01`, `endorse-01` or `device-attest-01`; writes the IDevID, IAK and chain as PEM | Implemented (CLI, GUI) |
| `endorse` | Obtain an EK certificate for the local TPM through `endorse-01` (`--ip` required); writes the PEM certificate only, to `--out` or stdout | Implemented (CLI, GUI) |
| `renew` | Renew an issued certificate (`--cert`, `--domain`, `--challenge`, `--csr`, all required: the ACME client has no default challenge and cannot derive a CSR from the old certificate); writes the PEM certificate only | Implemented (CLI, GUI) |
| `revoke` | Revoke an issued certificate (`--cert`, `--reason` RFC 5280 name or number) | Implemented (CLI, GUI) |

Shared flags: `--directory` (ACME directory URL), `--account-key` (PEM
account key; never printed), `--trusted-root` (repeatable) and
`--system-roots`. `account deactivate` is irreversible and needs `--yes`.
The server finds the account from the account key (RFC 8555 7.3.1), so the
verbs keep no local account state.

Code: `cmd/xkey/cmd/acme.go`, `acme_account.go`, `acme_endorse.go`,
`acme_enroll.go`, `acme_renew.go`, `acme_revoke.go`;
`pkg/gui/services/acme_client.go`, `acme_service.go`;
`frontend/src/views/ACME.svelte`.

## Tests

| Tests | Covers | Gate |
|---|---|---|
| `cmd/xkey/cmd/acme_test.go`, `acme_eab_test.go`, `acme_endorse_test.go`, `acme_enroll_test.go`, `acme_enroll_config_test.go`, `acme_enroll_dispatch_test.go`, `acme_enroll_ek_test.go`, `acme_enroll_iak_test.go`, `acme_enroll_identity_test.go`, `acme_enroll_timeout_test.go`, `acme_renew_test.go`, `acme_renew_atomic_test.go`, `acme_renew_deadline_test.go`, `acme_renew_http01_test.go`, `acme_renew_inputs_test.go`, `acme_csr_helper_test.go` | CLI verbs, EAB, EK attribute errors, atomic in-place renewal, http-01 listen address | `make test`, `make coverage` |
| `cmd/xkey/cmd/acme_enroll_iak_simulator_test.go`, `acme_enroll_reopen_simulator_test.go` | enrollment on the TPM simulator | `make test`, `make coverage` (`TEST_TAGS` includes `tpm_simulator`) |
| `pkg/gui/services/acme_service_test.go`, `acme_csr_test.go`, `acme_dispatch_test.go`, `acme_eab_test.go`, `acme_enroll_timeout_test.go`, `acme_https_test.go`, `acme_renew_deadline_test.go`, `acme_renew_http01_test.go`, `acme_renew_inputs_test.go`, `acme_shutdown_test.go` | GUI service, renewal without a certificate, shutdown cancel and drain | from the checkout root: `go test -tags "ble codec_json tpm_simulator" ./pkg/gui/...` |
| `go-xkms/pkg/acme/client/register_account_ctx_test.go`, `register_account_eab_test.go`, `renew_binding_test.go`, `request_authz_test.go` | client EAB, renewal bound to the old certificate, valid authorizations skipped, http-01 served by the client | `make coverage` in a go-xkms checkout (upstream client tests) |
| `frontend/src/views/ACME.test.ts` | GUI view | `make test-web` |

## Call path

```
xkey acme (CLI and GUI) -> go-xkms/sdk/go -> go-xkms/pkg/acme/client
```

xkey reaches the client only through `sdk/go`, as every xkey feature does.
The dedicated `go-xkms/cmd/acme-client` binary is the other front end over the same
library, for installers, the initrd and hosts without xkey.

## Status

`account`, `endorse`, `enroll`, `renew` and `revoke` are implemented in the
CLI. The GUI's Go side is implemented: the Wails-bound `services.ACMEService`
(`pkg/gui/services/acme_service.go`) serves account register, update and
deactivate, revoke and renew, on the client factory the CLI shares
(`pkg/gui/services/acme_client.go`), which also holds the one CSR loader
(`LoadACMECSR`) the CLI and GUI share. The GUI view
(`frontend/src/views/ACME.svelte`, nav entry "ACME") calls that service
for account register, update contacts and deactivate (after a confirm
dialog), revoke and renew; it handles paths only, never key material. GUI
`enroll` and `endorse` are implemented: `ACMEService.EnrollDevice` and
`EndorseDevice` run on the GUI's shared `TPMAccessor` (wired in
`pkg/gui/app.go` through `NewACMETPMSource`, which releases the accessor
and never closes the TPM), and the view's Device enrollment card calls them.
See the `acme` row in [docs/SPEC.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/SPEC.md#xkey).
