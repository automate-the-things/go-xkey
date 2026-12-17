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

This threat model describes the product design. The release notes for your version list the controls it contains. It covers the product as a user installs and uses it, and as an operator deploys it.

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
| T2 | Elevation of privilege | Automation mode grants presence and verification with no human present. | Automation mode is explicit and documented for test pipelines only. | In automation mode, any process that reaches the device gets assertions. | Never enable automation mode on a user's workstation. Use only test credentials with it. |
| T3 | Information disclosure | PINs or the barrier password are read from environment variables. | A TPM 2.0-sealed alternative. | Environment variables are visible to same-user processes and to child processes. | Use TPM-sealed secrets. Do not put PINs in environment variables outside test pipelines. |
| T4 | Spoofing | A relying party treats the AAGUID as proof of the authenticator model. | The attestation certificate proves the issuing CA. | — | Relying parties should not base access policy on the AAGUID alone. |
| T5 | Spoofing | Another extension, or a local process, talks to the native-messaging host. | A pairing code, an ECDH channel, an optional PIN for each fill, and rate limits. The host manifest admits only the product's extension ID (`allowed_origins` for Chromium-based browsers, `allowed_extensions` for Firefox). Pairing locks out for 15 minutes after 3 failed attempts. | — | Enable the per-fill PIN for high-value entries. |
| T6 | Spoofing | A lookalike domain triggers autofill. | Domain matching at dot boundaries, and credentials fetched for each fill. | — | Use specific URL patterns for vault entries. |
| T7 | Information disclosure | The vault is attacked offline from a stolen disk. | Barrier encryption, with optional LUKS2 and field-level encryption. | A weak barrier password can be guessed offline when it is not TPM-sealed. | Seal the barrier password to the TPM, or use a strong password. Use full-disk encryption. |
| T9 | Information disclosure | Exported Shamir share files leave custody. | Shares are encrypted under the barrier on disk. | An exported share is outside the device's protection. | Do not export shares except for a planned ceremony. |
| T10 | Spoofing | Trust import installs the wrong CA. | Import is SPKI-pinned, never trust-on-first-use. | An imported CA may be trusted system-wide. | Obtain the SPKI pin out of band, from the platform operator. |
| T11 | Elevation of privilege | A borrowed key is used beyond the operation intended. | Mutual TLS to go-xkms. | — | Borrow keys only for named operations. |
| T12 | Elevation of privilege | The Chrome DevTools bridge (`--cdp`) exposes credentials to every page in a browser profile. | The bridge is meant for browser test automation. | — | Use `--cdp` only with test credentials and dedicated browser profiles. |
| T14 | Information disclosure | Same-user malware uses the IPC socket. | The socket is readable and writable only by its owner. The daemon reads the connecting process's uid from the kernel (peer credentials) and refuses any process that does not run as a trusted user; the CLI checks the daemon's uid the same way. | Malware running as the same user is a strong adversary on any desktop. | Keep the workstation patched and run untrusted code in a separate account or VM. |
| T16 | Information disclosure | A stolen device is used to brute-force PINs. | PIN retry counters, and keys wrapped under the PIN hierarchy. | — | Use non-trivial PINs. Revoke the device's credentials with relying parties if it is lost. |

## Out of scope

- The go-xkms service (its own model) and phone-side behaviour (xkey-android).
- An attacker with root or kernel control of the workstation.
- Browser and operating-system vulnerabilities.
- The build and release process of the product.
