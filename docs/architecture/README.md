# Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the cross-cutting architecture pages: the parts of xKey no single [SPEC.md](../SPEC.md) feature owns. Each feature's own design is in its folder, listed in [docs/README.md](../README.md).

| Page | What it covers |
|---|---|
| [app-architecture.md](app-architecture.md) | The application's layers, the unified config, enterprise mode detection and the authentication gate |
| [backend-selection.md](backend-selection.md) | How xKey picks a default backend and routes each GUI view to a backend |
| [setup-and-unlock-flow.md](setup-and-unlock-flow.md) | What the setup wizard applies, the returning-user startup, app lock and inactivity |
| [platform-store.md](platform-store.md) | The `xkey platform-store` CLI over xkmsd's named-secret store |
| [server-registry.md](server-registry.md) | The `serverregistry` package: registered xkms servers and their pins |
| [token-store.md](token-store.md) | The `tokenstore` package: login tokens keyed by server URL |
| [xhome.md](xhome.md) | The `xhome` package: home and data-directory resolution |

The virtual FIDO2 authenticator's layers (UHID device, CTAPHID framing,
the CTAP2 authenticator, its key manager, storage and key backends) are
go-xkms code in `go-xkms/pkg/fido2/`. They are documented in go-xkms's
[FIDO2/CTAP2 docs](https://github.com/automate-the-things/go-xkms/tree/main/docs/fido2-ctap2/),
and xKey's use of them in the [virtual-authenticator](../virtual-authenticator/)
and [fido2](../fido2/) feature folders. This index replaced a copy of that
overview: `git show ea23c1bd:docs/architecture/README.md`.
