# ACME Client Namespace — Architecture

> **Status: NORMATIVE** · Last verified: 2026-12-23 · Built: `account`, `endorse`, `enroll`, `renew`, `revoke` in the CLI and in the GUI service and view
> Conflicts with this document are defects. Fix them here first.
> Scope: the `xkey acme` namespace; the ACME client itself is [acme-issuance](https://github.com/automate-the-things/go-xkms/tree/main/docs/acme-issuance/).
> Verbs and flags: [cli.md](cli.md). Wails binding and exported helpers: [api.md](api.md). Code, tests and status: [engineering.md](engineering.md).

## Purpose

`xkey acme` puts ACME certificate issuance beside xkey's TPM, seal,
platform-trust and device verbs, in the CLI and the GUI alike. It is a front
end only: the ACME client is one library, `go-xkms/pkg/acme/client`, and xkey carries
no client logic of its own.

## Call path

```
xkey acme (CLI and GUI) -> go-xkms/sdk/go -> go-xkms/pkg/acme/client
```

xkey reaches the client only through `go-xkms/sdk/go`, as every xkey feature does.
The dedicated `go-xkms/cmd/acme-client` binary is the other front end over the same
library, for installers, the initrd and hosts without xkey.

The server finds the account from the account key (RFC 8555 7.3.1), so the
verbs keep no local account state.

See the `acme` row in [docs/SPEC.md](../SPEC.md).
