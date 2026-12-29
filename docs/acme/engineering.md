# ACME Client Namespace — Engineering

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design: [architecture.md](architecture.md). Verbs and flags: [cli.md](cli.md).

## Code

`cmd/xkey/cmd/acme.go`, `acme_account.go`, `acme_endorse.go`,
`acme_enroll.go`, `acme_renew.go`, `acme_revoke.go`;
`pkg/gui/services/acme_client.go`, `acme_service.go`;
`frontend/src/views/ACME.svelte`.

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
and never closes the TPM), and the view's Device enrollment card calls them. The GUI refuses a
timeout above `ACMEMaxTimeoutSeconds` (600 s) for enrollment and renewal;
zero takes the operation's default.

## Tests

| Tests | Covers | Gate |
|---|---|---|
| `cmd/xkey/cmd/acme_test.go`, `acme_eab_test.go`, `acme_endorse_test.go`, `acme_enroll_test.go`, `acme_enroll_config_test.go`, `acme_enroll_dispatch_test.go`, `acme_enroll_ek_test.go`, `acme_enroll_iak_test.go`, `acme_enroll_identity_test.go`, `acme_enroll_timeout_test.go`, `acme_renew_test.go`, `acme_renew_atomic_test.go`, `acme_renew_deadline_test.go`, `acme_renew_http01_test.go`, `acme_renew_inputs_test.go`, `acme_renew_write_cov2629_test.go`, `acme_csr_helper_test.go` | CLI verbs, EAB, EK attribute errors, atomic in-place renewal, http-01 listen address | `make test`, `make coverage` |
| `cmd/xkey/cmd/acme_enroll_iak_simulator_test.go`, `acme_enroll_reopen_simulator_test.go`, `acme_enroll_open_cov2629_test.go` | enrollment on the TPM simulator | `make test`, `make coverage` (`TEST_TAGS` includes `tpm_simulator`) |
| `pkg/gui/services/acme_service_test.go`, `acme_csr_test.go`, `acme_dispatch_test.go`, `acme_eab_test.go`, `acme_enroll_timeout_test.go`, `acme_https_test.go`, `acme_renew_deadline_test.go`, `acme_renew_http01_test.go`, `acme_renew_inputs_test.go`, `acme_shutdown_test.go`, `acme_timeout_cap_test.go` | GUI service, renewal without a certificate, shutdown cancel and drain, the GUI timeout cap | `make test`, `make test-gui` |
| `go-xkms/pkg/acme/client/register_account_ctx_test.go`, `register_account_eab_test.go`, `renew_binding_test.go`, `request_authz_test.go` | client EAB, renewal bound to the old certificate, valid authorizations skipped, http-01 served by the client | `make coverage` in a go-xkms checkout (upstream client tests) |
| `frontend/src/views/ACME.test.ts` | GUI view | `make test-web` |
