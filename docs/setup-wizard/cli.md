# Setup Wizard — CLI

> **Status: NORMATIVE** · Feature: `setup-wizard` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

No CLI surface: the wizard is reachable only through the desktop GUI's Wails
bindings (see [api.md](api.md)). There is deliberately no `xkey setup` verb,
because the flow exists to show a human the generated SO PIN once and take
their acknowledgement; a non-interactive path would have nowhere to put that.

After setup, the PINs the wizard established are managed with the `xkey pin`
group, which resolves the same governing PIN backend the wizard selected
(software or TPM2 — see [the shared PIN strategy](engineering.md#shared-governing-pin-strategy-go-xkms307)
and `xkey pin status`). Note that `xkey pin set-so` is the host PIN
service's SO PIN, not the FIDO2 authenticator's, which is a different
credential (go-xkms#233).

Before go-xkms#307 the wizard (running inside the GUI) could enroll the
user PIN on a TPM2 Platform SRK while `xkey pin` still hard-coded the
software store, so a PIN that verified through one answered "invalid" from
the other. `xkey pin` and the headless daemon now resolve through the same
`go-xkms/pkg/pinselect` (reached through `xkmssdk.ResolvePINBackend`) record the wizard persists, and refuse — rather than
silently falling back to software — when that record names a backend they
cannot reach.

The SO PIN is never retrievable from the CLI: `xkey password list` and
`xkey password get` read the password store, and the wizard does not put the
SO PIN there.

`xkey unlock` (a separate command, not under `xkey pin`) is what actually
opens a wizard-configured device from a script; its own 8-attempt budget and
the `xkey pin reset-lockout` / `xkey pin set-user` recovery path are
documented in [`../agent-automation/cli.md`](../agent-automation/cli.md#the-unlock-attempt-budget)
rather than duplicated here.
