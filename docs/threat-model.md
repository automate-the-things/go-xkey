# go-xkey threat model

go-xkey is a client authenticator and credential agent for workstations and servers. It provides:

- a FIDO2 / CTAP 2.1 authenticator over UHID;
- a password vault, with a browser extension;
- PIV, OATH and an SSH agent;
- TPM 2.0 operations and LUKS2 unlock;
- OIDC login;
- custody of Shamir unseal shares;
- pairing with a phone (xkey-android);
- a network agent, the trust layer between a master machine and enrolled remote machines.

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
- **A policy with an integrity check.** The Security Officer's rules for PINs, backends, autofill and phone pairing carry an HMAC keyed from the SO PIN. It shows that the rules were changed; it does not prevent the change.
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
| Network agent keys and enrollment records | They decide which remote machines the master trusts. |
| The SO signing key for policy files (planned) | It signs every policy file. |
| The SO public key that a device pins (planned) | It decides whose policy files the device accepts. |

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
  - an attacker who can reach the phone listener or the network agent;
  - a person who hands the user a hostile file to import;
  - a thief of the disk or the device.

### Trust boundaries

1. **Browser or operating system to the authenticator:** CTAP2, with presence and verification.
2. **Extension to the local host:** the paired, encrypted channel.
3. **CLI or GUI to the daemon:** the IPC socket.
4. **go-xkey to go-xkms:** key services and share ceremonies.
5. **go-xkey to a platform node:** CA import.
6. **Desktop to phone:** Noise_XX.
7. **Process to disk:** the barrier-encrypted home directory.
8. **Remote machine to the network agent:** TLS 1.3 with client certificates.

### Entry points

- CTAP commands over UHID, including vendor commands.
- Native-messaging input from the browser.
- The IPC socket.
- CLI commands.
- The phone listener (TCP and BLE).
- The network agent's listener.
- Trust import.
- Vault import files.
- Enterprise policy import (planned).
- Environment variables used in automation.

## Threats

The numbers T1, T8, T13 and T15 are not used. A number is never given to another threat, so that references to it stay correct.

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T2 | Elevation of privilege | Automation mode grants presence and verification with no human present. | Automation mode is explicit and documented for test pipelines only. | In automation mode, any process that reaches the device gets assertions. | Never enable automation mode on a user's workstation. Use only test credentials with it. |
| T3 | Information disclosure | PINs or the barrier password are read from environment variables. | A TPM 2.0-sealed alternative. | Environment variables are visible to same-user processes and to child processes. | Use TPM-sealed secrets. Do not put PINs in environment variables outside test pipelines. |
| T4 | Spoofing | A relying party treats the AAGUID as proof of the authenticator model. | The attestation certificate proves the issuing CA, once the operator has provisioned an attestation identity. | Until then, registrations carry no attestation. Any software can claim the same AAGUID. | Run `xkey fido2 provision-attestation` where relying parties check attestation. Relying parties should not base access policy on the AAGUID alone. |
| T5 | Spoofing | Another extension, or a local process, talks to the native-messaging host. | A pairing code, an ECDH channel and rate limits. The host manifest admits only the product's extension ID (`allowed_origins` for Chromium-based browsers, `allowed_extensions` for Firefox). Pairing locks out for 15 minutes after 3 failed attempts. | The user can pair the wrong extension or browser profile. A program that runs as the same user is not stopped by this channel (see T14). | Pair only browser profiles you trust, and remove pairings you no longer use. |
| T6 | Spoofing | A lookalike domain triggers autofill. | Domain matching at dot boundaries, and credentials fetched for each fill. | An entry also matches the subdomains of its host and other hosts under the same registrable domain. A hostile or taken-over subdomain is therefore offered the entry. Custom patterns add matches; they do not narrow them. | Check the address before you fill. On managed devices, set the domain allow and block lists in the policy. |
| T7 | Information disclosure | The vault is attacked offline from a stolen disk. | Barrier encryption, with optional LUKS2 and field-level encryption. | A weak barrier password can be guessed offline when it is not TPM-sealed. | Seal the barrier password to the TPM, or use a strong password. Use full-disk encryption. |
| T9 | Information disclosure | Exported Shamir share files leave custody. | Shares are encrypted under the barrier on disk. | An exported share is outside the device's protection. | Do not export shares except for a planned ceremony. |
| T10 | Spoofing | Trust import installs the wrong CA. | Import is SPKI-pinned, never trust-on-first-use. | An imported CA may be trusted system-wide. | Obtain the SPKI pin out of band, from the platform operator. |
| T11 | Elevation of privilege | A remote machine that is not enrolled reaches the network agent, or an enrolled one uses a borrowed key beyond the operation intended. | Mutual TLS, version 1.3 or later. Each connection checks that the client certificate is enrolled and not revoked. The agent carries no key operations today, so no key can be borrowed through it. | Without `tls_ca_file` the server asks for no client certificate, and neither check runs. A stolen agent key works until its enrollment is removed. | Always set `tls_ca_file`. Remove a lost machine with `xkey agent remove`. |
| T12 | Elevation of privilege | The Chrome DevTools bridge (`--cdp`) exposes credentials to every page in a browser profile. | The bridge is off by default and meant for browser test automation. | Anything that can reach the debugging port can use the passkeys. The browser holds the private keys, and nobody is asked for a touch or a PIN. With `--storage file` the keys are stored unencrypted. | Use `--cdp` only with test credentials and dedicated browser profiles. Keep the port on loopback. |
| T14 | Information disclosure | Same-user malware uses the IPC socket. | The socket is readable and writable only by its owner. The daemon reads the connecting process's uid from the kernel (peer credentials) and refuses any process that does not run as a trusted user; the CLI checks the daemon's uid the same way. | Malware running as the same user is a strong adversary on any desktop. | Keep the workstation patched and run untrusted code in a separate account or VM. |
| T16 | Information disclosure | A stolen device is used to brute-force PINs. | PIN retry counters, and keys wrapped under the PIN hierarchy. | With the `tpm2` PIN strategy the TPM counts wrong PINs, so a copy of the disk does not help. With the `software` strategy the counters are on disk, and an attacker with a copy can guess offline. | Use the `tpm2` strategy, full-disk encryption and non-trivial PINs. Revoke the device's credentials with relying parties if it is lost. |
| T17 | Spoofing, denial of service | An attacker who can reach the phone listener (Bluetooth or TCP) connects as the phone, or keeps the listener busy. | The listener serves only a phone that is already paired. The Noise handshake is pinned to that phone's key, and the phone passes a live hardware attestation before any request. TCP is off by default and listens on loopback unless configured otherwise. The number of TCP connections and the time for a handshake are limited. | An attacker in reach can hold connections open and so block the phone. | Keep TCP off if you do not need it, and never expose it beyond a trusted network. Run the listener only while you need it. Keep `allow_unattestable_devices` off. |
| T18 | Tampering, denial of service | A hostile website or local program sends malformed CTAP messages or vendor commands to the authenticator. | The authenticator refuses malformed packets and unknown commands. Vendor commands that change the token need the SO PIN. The first SO PIN can be set over the device only within 10 seconds of start and with user presence. | A program that can open the device can read the token's state and the per-site policies, and can use up PIN attempts. | Set the SO PIN before use. Give access to the device only to trusted users. |
| T19 | Tampering | The user imports a hostile or changed password file. | The import accepts only CSV, KeePass XML and KDBX. It overwrites an entry only when the user chooses that. | The app cannot tell whether an entry is honest, so a false address or password can enter the vault. | Import only files you exported yourself, and check the preview. Delete the export file afterwards. |
| T20 | Spoofing, information disclosure | A false server takes the place of go-xkms and receives tokens, secrets or shares. | With a TLS address (`https`, `grpcs`, `quic`, `mcps`) the server's certificate is checked against the xKey trust store, the system roots and the configured CA. A stored login is bound to the server's key and is never sent to another server. | An `http`, `grpc` or `mcp` address uses no TLS: nothing is encrypted and the server is not checked. A go-xkms server that is itself taken over sees what is sent to it. | Use only addresses with TLS outside a test. Configure the CA of your own server. |

### Threats to the signed policy file (planned)

These rows describe the signed policy file, which is designed but not shipped. Until a release contains it, its mitigations protect nothing.

| ID | STRIDE | Threat | How the design mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T21 | Spoofing, tampering | Someone imports a forged or changed policy file. | The file is signed by the SO key. The device checks the signature against the key it pinned, at every start and for every command that consults the policy. | The first import decides which key is pinned. A program that can change both the pin and the file can replace both, when the pin is not in a TPM. | Check the key at first import against a copy from the Security Officer. Use a device with a TPM. |
| T22 | Tampering | Someone imports an older, weaker policy that is correctly signed. | Each policy has a serial. A lower or equal serial is refused. The serial is kept in the TPM when there is one. | Without a TPM the serial is in a file, and a user who can write that file can roll it back. | Use a device with a TPM. Raise the serial with each policy, and set an expiry date: an expired file is refused at import. |
| T23 | Elevation of privilege | A local user removes the policy to get back to unmanaged settings. | The pinned key and the serial in the TPM stay when the file is removed, so the device can tell that it had a policy. | Without a TPM, a user who can delete the policy, the pin and the serial has an unmanaged device. A user with administrator rights is out of scope. | Do not give users write access to the configuration of a managed device. Check managed devices for their policy. |
| T24 | Spoofing | The SO signing key is lost or stolen. | The key is held in hardware. A policy can name the next key, so a key is replaced without a new first import. | Whoever holds the key can sign a policy that every device accepts. If the key is lost before a next key was named, each device needs a new first import. | Keep the key in a hardware token under the Security Officer's control. Name the next key early. |

## Cryptography that is not FIPS-approved

The browser channel uses X25519, and the phone channel uses X25519 and ChaCha20-Poly1305 (Noise). These are not FIPS-approved. With `GODEBUG=fips140=only` the browser channel cannot start, and in FIPS mode the phone channel is refused. The browser channel's Ed25519 identity is a FIPS 186-5 algorithm.

## Out of scope

- The go-xkms service. Its documentation is in the [go-xkms repository](https://github.com/automate-the-things/go-xkms).
- Phone-side behaviour. Its documentation is in the [xkey-android repository](https://github.com/automate-the-things/xkey-android).
- An attacker with root or kernel control of the workstation.
- Browser and operating-system vulnerabilities.
- The build and release process of the product. [Upgrade](configuration/upgrade.md) shows how to check a downloaded binary against its SHA-256 file. That shows the download is intact, not who built it: releases carry no signature yet.
