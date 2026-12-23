# Usage Documentation

> **Status: REFERENCE** · Last verified: 2026-12-23
> Index of the legacy usage guides; superseded by the feature folders listed in [docs/README.md](../README.md). Where they disagree, the feature folders win.

This directory contains guides for xkey and for the go-xkms library and server
that xkey builds on. Start with the [Quick Start](quickstart.md).

## Getting Started

- [Quick Start](quickstart.md) - First run of xkey: barrier, OATH, FIDO2 authenticator, connecting to xkmsd
- [API Parity](api-parity.md) - API compatibility across different backends

## Command Line Interface

The go-xkms CLI provides a comprehensive command-line interface for managing keys, certificates, users, and cryptographic operations.

- [CLI Documentation](cli/README.md) - Complete CLI reference and usage guide

Key CLI topics (`xkmsctl`, documented in go-xkms):
- [Key Management Commands](https://github.com/automate-the-things/go-xkms/blob/main/docs/key-management/cli.md) - Generate, import, export, and manage cryptographic keys; also `xkmsctl backends`
- [Certificate Management](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/cli.md) - Issue, import, and manage X.509 certificates
- [User and Administrator Management](https://github.com/automate-the-things/go-xkms/blob/main/docs/user-onboarding/cli.md) - `xkmsctl user` and `xkmsctl admin`
- [FIDO2 Security Keys](https://github.com/automate-the-things/go-xkms/blob/main/docs/fido2-ctap2/cli.md) - Hardware security key operations
- [Threshold Signatures (FROST)](https://github.com/automate-the-things/go-xkms/blob/main/docs/frost-threshold-signing/cli.md) - Distributed threshold cryptography
- [TLS Operations](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/cli.md) - TLS certificate and chain retrieval (canonical: `go-xkms/docs/certificate-authority/`)

## Key Management

- [Key Import/Export](key-import-export.md) - Importing and exporting cryptographic keys
- [Certificate Management](certificate-management.md) - Managing X.509 certificates

## Authentication & Authorization

- [WebAuthn](webauthn.md) - Passwordless authentication with FIDO2/passkeys

## Usage Guides

### Basic Operations (go-xkms library)

1. **Initialize go-xkms** with your chosen backend
2. **Generate or import keys** using the appropriate key type
3. **Perform cryptographic operations** (sign, verify, encrypt, decrypt)
4. **Manage certificates** for TLS and code signing

### Common Use Cases

- **TLS Server Authentication**: Generate TLS certificates and keys
- **Code Signing**: Sign and verify code artifacts
- **Data Encryption**: Encrypt sensitive data at rest
- **Hardware Security**: Use HSM or TPM for key protection

## Examples

The working examples are in go-xkms, not in this repository:

- `go-xkms/examples/basic/` - Basic key generation and usage
- `go-xkms/examples/advanced/` - Advanced usage
- `go-xkms/examples/attestation/` - Key attestation
- `go-xkms/examples/certificates/` - Certificate management
- `go-xkms/examples/quantum/` - Post-quantum algorithms
- `go-xkms/examples/signing/` - Digital signatures
- `go-xkms/examples/symmetric-encryption/` - Symmetric encryption
- `go-xkms/examples/tls/` - TLS client and server
- `go-xkms/examples/webauthn/` - WebAuthn relying party
- `go-xkms/examples/config/` and `go-xkms/examples/config.example.yaml` - Configuration

## See Also

- [Backend Documentation](https://github.com/automate-the-things/go-xkms/blob/main/docs/crypto-backends/user.md)
- [Configuration Guide](../configuration/)
- [Testing Documentation](../testing/)
