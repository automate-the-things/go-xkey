# OATH TOTP/HOTP — API

> **Status: NORMATIVE** · Feature: `oath` · Module: `go-xkey` · Last verified: 2026-12-23

No network-transport surface. OATH credential management is reachable
through the CLI ([cli.md](cli.md)) and, for the desktop GUI, through direct
Go method calls on `pkg/gui/services.OATHService` over Wails bindings (see
[engineering.md](engineering.md) for the method list). Neither is served
over REST, gRPC, or any other transport, and neither requires an `xkmsd`
server.

One consumer crosses a feature boundary: browser autofill.
`pkg/gui/services.AutoFillService.GetTOTPForDomain`/`GetTOTPByID` call
`OATHService.GenerateTOTP` in the same process, and
`HandleAutofillTOTP`/`HandleAutofillTOTPByID` serve the resulting code over
the local autofill IPC (`pkg/ipc`, actions `totp` and `totp_by_id`) to the
browser extension's native-messaging host. The IPC server runs in the GUI
(`pkg/gui/app.go`) or headless in `xkey extension serve`, which opens the same
OATH store partitions as the CLI. Only a generated code crosses that
boundary, never a secret. The IPC surface is owned by the autofill feature —
see [autofill/api.md](../autofill/api.md#ipc-host--gui-or-headless-server).

Phone-backed OATH sync (`xkey oath sync`/`push`/`pull`,
`cmd/xkey/cmd/device_oath_sync.go`) does cross a transport, to a paired
phone, but it is owned by the `phone-hsm` feature folder, not this one — see
[phone-hsm/cli.md](../phone-hsm/cli.md#oath-sharing-and-sync).
