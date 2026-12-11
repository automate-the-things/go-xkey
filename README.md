# go-xkey

xkey is a security key on the desktop: FIDO2/WebAuthn, OATH TOTP/HOTP, PIV
certificates, an SSH agent, OIDC login and static passwords, as a CLI, a
desktop GUI, a browser extension and local IPC. It works standalone against
its local store, or against go-xkms, go-quicbaas and go-trusted-platform. It
consumes go-xkms through its Go SDK, `github.com/jeremyhahn/go-xkms/sdk/go`.

- What it is and every feature it has: [docs/SPEC.md](docs/SPEC.md)
- The plan: [ROADMAP.md](ROADMAP.md)
- Documentation index: [docs/README.md](docs/README.md)
- CLI reference: [docs/usage/cli/](docs/usage/cli/)

## Licence

Dual-licensed: GNU Affero General Public License v3.0 ([LICENSE](LICENSE)) or
a commercial licence ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). See
[NOTICE](NOTICE) for third-party components.
