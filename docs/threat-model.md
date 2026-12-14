# go-xkey threat model

go-xkey is a client authenticator and credential agent for workstations and servers. It provides:

- a FIDO2 / CTAP 2.1 authenticator over UHID;
- a password vault, with a browser extension;
- PIV, OATH and an SSH agent;
- TPM 2.0 operations and LUKS2 unlock;
- OIDC login;
- custody of Shamir unseal shares;
- pairing with a phone (xkey-android);
- a network agent for borrowing keys from go-xkms.

This threat model is built from the product design. It covers the product as a user installs and uses it, and as an operator deploys it. A control marked **planned** is part of the design; do not rely on it until the release notes for your version say it is available.

## Security properties the product provides

- **A hierarchical key store.**
  - Credential keys are wrapped under a key hierarchy rooted in the security officer (SO) PIN.
  - The attestation key is unwrapped for each signature and never kept in memory.
- **PINs with retry counters.** Separate user and SO PINs, each with a retry counter.
- **An encrypted vault.**
  - Vault entries are encrypted under a barrier (AES-GCM).
  - Optional LUKS2 storage, and optional field-level encryption through TPM 2.0, PKCS#11 or KMS.
- **A paired, encrypted browser channel.**
  - The browser extension and the local host communicate over X25519 ECDH and AES-256-GCM.
  - The channel is bound to an Ed25519 identity, paired with a pairing code.
  - Credentials are fetched for each fill and never cached in the browser.
- **Pinned trust import.** Platform CAs are imported only against an SPKI pin, never on first use.
- **Secure phone pairing.** Noise_XX with an identity-bound prologue, plus hardware attestation from the phone.
- **A local-only control socket.** The daemon's IPC socket is readable and writable only by its owner.
- **TPM-sealed secrets.** PINs and the barrier password can be sealed to the TPM instead of being typed or stored.

## Scope

### Deployment models

- A desktop install, with the browser extension and an optional paired phone.
- A server install, for SSH, PIV and LUKS2.
- An automation install for test pipelines, which is explicitly not for users' workstations.

### Assets

| Asset | Notes |
|---|---|
| FIDO2 credential keys and the attestation key | — |
| The SO PIN, the user PIN and their retry counters | — |
| Vault entries | Passwords and TOTP seeds. |
| Shamir shares held for unseal ceremonies | — |
| SSH, PIV and OATH keys | — |
| Browser pairing keys | — |
| Imported trust anchors | They decide which platform the user trusts. |
| OIDC tokens | — |

### Actors

- **Legitimate:**
  - the user;
  - browsers speaking CTAP2;
  - the browser extension;
  - go-xkms;
  - the paired phone;
  - automated test runs.
- **Adversaries:**
  - malware running as the same user;
  - another local user;
  - a malicious web page or browser extension;
  - a phishing site;
  - a network attacker during trust import or pairing;
  - a thief of the disk or the device.

### Trust boundaries

1. **Browser or operating system to the authenticator:** CTAP2, with presence and verification.
2. **Extension to the local host:** the paired, encrypted channel.
3. **CLI or GUI to the daemon:** the IPC socket.
4. **go-xkey to go-xkms:** the network agent and share ceremonies.
5. **go-xkey to a platform node:** CA import.
6. **Desktop to phone:** Noise_XX.
7. **Process to disk:** the barrier-encrypted home directory.

### Entry points

- CTAP commands over UHID, including vendor commands.
- Native-messaging input from the browser.
- The IPC socket.
- CLI commands.
- The pairing listener (TCP and BLE).
- Trust import.
- Vault import files.
- Environment variables used in automation.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing, Elevation of privilege | The first SO PIN is set by whatever reaches the device first. | **Planned:** the first SO PIN write is allowed only in a short window after power-up and with user presence, as CTAP 2.1 does for reset. **Planned:** the SO PIN verifier is held outside the key hierarchy it recovers. | Until the SO PIN is set, the SO role is unclaimed. | Set the SO PIN at install time, before other software runs as the user. |
| T2 | Elevation of privilege | Automation mode grants presence and verification with no human present. | Automation mode is explicit and documented for test pipelines only. **Planned:** a separate build or binary, a visible banner, and refusal to run in a desktop session. | In automation mode, any process that reaches the device gets assertions. | Never enable automation mode on a user's workstation. Use only test credentials with it. |
| T3 | Information disclosure | PINs or the barrier password are read from environment variables. | A TPM 2.0-sealed alternative. **Planned:** secrets passed on a file descriptor. | Environment variables are visible to same-user processes and to child processes. | Use TPM-sealed secrets. Do not put PINs in environment variables outside test pipelines. |
| T4 | Spoofing | A relying party treats the AAGUID as proof of the authenticator model. | The attestation certificate proves the issuing CA. **Planned:** AAGUID validation against an allowlist at issuance. | Until then, the AAGUID is a claim, not a proof. | Relying parties should not base access policy on the AAGUID alone. |
| T5 | Spoofing | Another extension, or a local process, talks to the native-messaging host. | A pairing code, an ECDH channel, an optional PIN for each fill, and rate limits. **Planned:** the extension ID pinned in the host manifest, and a cap on pairing attempts. | — | Enable the per-fill PIN for high-value entries. |
| T6 | Spoofing | A lookalike domain triggers autofill. | Domain matching at dot boundaries, and credentials fetched for each fill. **Planned:** IDN and punycode normalisation, and a warning on very broad URL patterns. | — | Use specific URL patterns for vault entries. |
| T7 | Information disclosure | The vault is attacked offline from a stolen disk. | Barrier encryption, with optional LUKS2 and field-level encryption. | A weak barrier password can be guessed offline when it is not TPM-sealed. | Seal the barrier password to the TPM, or use a strong password. Use full-disk encryption. |
| T8 | Tampering | A malicious vault import file exploits the importer. | **Planned:** fuzzed importers and size limits. | — | Import only files from sources you trust. |
| T9 | Information disclosure | Exported Shamir share files leave custody. | Shares are encrypted under the barrier on disk. **Planned:** export requires the SO PIN and is recorded in the ceremony audit. | An exported share is outside the device's protection. | Do not export shares except for a planned ceremony. |
| T10 | Spoofing | Trust import installs the wrong CA. | Import is SPKI-pinned, never trust-on-first-use. **Planned:** name constraints on imported CAs where the operating system's store supports them. | An imported CA may be trusted system-wide. | Obtain the SPKI pin out of band, from the platform operator. |
| T11 | Elevation of privilege | A borrowed key is used beyond the operation intended. | Mutual TLS to go-xkms. **Planned:** scope, lifetime and a presence check for each borrow, and audit of every signature. | — | Borrow keys only for named operations. |
| T12 | Elevation of privilege | The Chrome DevTools bridge (`--cdp`) exposes credentials to every page in a browser profile. | The bridge is meant for browser test automation. **Planned:** refusal to bridge production credentials. | — | Use `--cdp` only with test credentials and dedicated browser profiles. |
| T13 | Elevation of privilege | The virtual keyboard types a secret into the wrong window. | **Planned:** a check of the target window, and a preview of what will be typed. | — | Confirm the focused window before typing. |
| T14 | Information disclosure | Same-user malware uses the IPC socket. | The socket is readable and writable only by its owner. **Planned:** peer-credential checks and a per-session token for operations that release secrets. | Malware running as the same user is a strong adversary on any desktop. | Keep the workstation patched and run untrusted code in a separate account or VM. |
| T15 | Information disclosure | OIDC tokens are read from disk. | **Planned:** OIDC tokens stored under the barrier. | — | Protect the home directory and use full-disk encryption. |
| T16 | Information disclosure | A stolen device is used to brute-force PINs. | PIN retry counters, and keys wrapped under the PIN hierarchy. | — | Use non-trivial PINs. Revoke the device's credentials with relying parties if it is lost. |

## Out of scope

- The go-xkms service (its own model) and phone-side behaviour (xkey-android).
- An attacker with root or kernel control of the workstation.
- Browser and operating-system vulnerabilities.
- The build and release process of the product.
