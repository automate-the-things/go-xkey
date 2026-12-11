# Usage Documentation

> **Status: REFERENCE** · Last verified: 2026-10-13
> Index of the legacy usage guides; superseded by the feature folders listed in [xkey/docs/README.md](../README.md). Where they disagree, the feature folders win.

This directory contains guides and tutorials for using go-xkms in your applications.

## Getting Started

- [Quick Start](quickstart.md) - First-time setup, unsealing, and initial admin connection
- [Live device state vs on-disk state](live-state.md) - How `pin status`, `barrier status` and the password commands choose between the running daemon and the data directory, and how they label the answer
- [Getting Started](getting-started.md) - Backend selection and Go API guide
- [Initialization](initialization.md) - Barrier, PIN, and backend setup procedures
- [API Parity](api-parity.md) - API compatibility across different backends

## Command Line Interface

The go-xkms CLI provides a comprehensive command-line interface for managing keys, certificates, users, and cryptographic operations.

- [CLI Documentation](cli/README.md) - Complete CLI reference and usage guide

Key CLI topics:
- [Key Management Commands](cli/key.md) - Generate, import, export, and manage cryptographic keys
- [Certificate Management](cli/cert.md) - Issue, import, and manage X.509 certificates
- [Backend Management](cli/backends.md) - Configure and switch between storage backends
- [User Management](cli/user.md) - User account operations and permissions
- [Administrator Management](cli/admin.md) - Administrative operations and controls
- [FIDO2 Security Keys](cli/fido2.md) - Hardware security key operations
- [Threshold Signatures (FROST)](cli/frost.md) - Distributed threshold cryptography
- [TLS Operations](https://github.com/automate-the-things/go-xkms/blob/main/docs/certificate-authority/cli.md) - TLS certificate and chain retrieval (canonical: `docs/certificate-authority/`)

## Key Management

- [Key Import/Export](key-import-export.md) - Importing and exporting cryptographic keys
- [Certificate Management](certificate-management.md) - Managing X.509 certificates

## Authentication & Authorization

- [User Management](user.md) - User accounts, roles, and permissions
- [WebAuthn](webauthn.md) - Passwordless authentication with FIDO2/passkeys

## Usage Guides

### Basic Operations

1. **Initialize a xkms** with your chosen backend
2. **Generate or import keys** using the appropriate key type
3. **Perform cryptographic operations** (sign, verify, encrypt, decrypt)
4. **Manage certificates** for TLS and code signing

### Common Use Cases

- **TLS Server Authentication**: Generate TLS certificates and keys
- **Code Signing**: Sign and verify code artifacts
- **Data Encryption**: Encrypt sensitive data at rest
- **Hardware Security**: Use HSM or TPM for key protection

## Examples

See the `examples/` directory in the repository for complete working examples:

- `examples/basic/` - Basic key generation and usage
- `examples/certificates/` - Certificate management
- `examples/signing/` - Digital signatures
- `examples/symmetric-encryption/` - Symmetric encryption
- `examples/tls/` - TLS client and server

## See Also

- [Backend Documentation](https://github.com/automate-the-things/go-xkms/blob/main/docs/crypto-backends/user.md)
- [Configuration Guide](../configuration/)
- [Testing Documentation](../testing/)
