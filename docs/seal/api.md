# Seal & Auto-Unseal — API

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-23

No network-transport API surface. The Barrier and barrier auto-unseal are
local-only: reachable through the CLI (see [cli.md](cli.md)), and for the
GUI, through direct Go method calls on
`pkg/gui/services.BarrierService`/`BarrierAutoUnsealService` over Wails
bindings (`BarrierAutoUnsealService.GetAutoUnsealStatus`,
`EnableAutoUnseal(policyName, credential)`, `DisableAutoUnseal`). The named TPM
policies auto-unseal is bound to are the shared TPM policy service, whose
transports are documented in
[docs/tpm-policies/api.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/api.md). Neither is served over REST, gRPC, or any other transport, and
neither requires (or talks to) an `xkmsd` server.

This is not to be confused with `xkey platform-store`
([docs/architecture/platform-store.md](../architecture/platform-store.md)),
a key-value store of sealed secrets served by an `xkmsd` process — that
command group does need a running `xkmsd` (chosen with `--xkmsd-url`, the
`XKMSD_URL` environment variable or the `xkmsd_url` config key) and can
cross the network. Nothing in
this feature folder does.
