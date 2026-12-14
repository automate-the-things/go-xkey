# Threat model: go-xkey

**The client authenticator and credential agent.** go-xkey runs on a workstation or server. The repository is go-xkey; its parent is go-xkms, and the `go-xkms/xkey` copy is being deleted.

**Status:** design-level. Code verification is owed. Issue numbers below are go-xkms issues, filed before the split.

## Scope

- **In scope:**
  - the UHID FIDO2/CTAP2.1 authenticator;
  - packed Basic attestation (go-xkms #218, PR #223 in review);
  - the SO PIN hierarchy: SMK → AK → CMK; vendor CTAP subcommands 0x80–0x8B;
  - the password vault (`staticpw`, barrier-encrypted, KDBX/CSV import);
  - the MV3 browser extension and its native-messaging host;
  - Shamir share custody (`~/.xkey/shares/`);
  - trust import (`xkey trust import-platform`, SPKI-pinned);
  - PIV, OATH, the in-process SSH agent, TPM 2.0 operations, LUKS2, OIDC+PKCE, a virtual keyboard;
  - the network agent (key borrowing over mTLS gRPC);
  - phone pairing (the desktop side; the phone side is xkey-android.md);
  - the automation mode: auto-grant presence, environment PINs, `--cdp`;
  - the IPC socket (mode 0600).
- **Out of scope:**
  - the xkms CA profile (go-xkms);
  - the AVR backend (trusted-firmware).

## Assets

| Asset | Notes |
|---|---|
| X1: FIDO2 credential private keys and the attestation key | The attestation key is wrapped under AK ← SMK ← the SO PIN, unwrapped for each signature and never retained. |
| X2: the SO PIN and User PIN, and their retry counters | — |
| X3: vault entries | Passwords, TOTP seeds. |
| X4: Shamir shares held for barrier ceremonies | One share is part of a qrdb root-key recovery. |
| X5: SSH, PIV and OATH keys | — |
| X6: the browser pairing keys | Ed25519 identity, X25519 session. |
| X7: imported trust anchors | They decide which platform the user trusts. |
| X8: OIDC tokens | A plaintext CLI token store (go-xkms#4). |

## Actors

- **Legitimate:**
  - the device's user;
  - browsers speaking CTAP2 over UHID;
  - the MV3 extension;
  - xkmsd;
  - the paired phone;
  - automation runs (Playwright/Selenium through `--cdp`).
- **Adversaries:**
  - **local malware running as the same user**;
  - another local user;
  - a malicious web page or browser extension;
  - a malicious website (phishing);
  - a network attacker during trust import or pairing;
  - an attacker with the disk;
  - a compromised CI host that runs xkey in automation mode.

## Trust boundaries

1. **Browser or OS to the UHID device**: CTAP2, with presence and verification.
2. **Extension to the native-messaging host**: X25519-ECDH plus AES-256-GCM, an Ed25519 identity and a 6-digit pairing code.
3. **CLI or GUI to the daemon**: the IPC socket, mode 0600.
4. **xkey to xkmsd**: the network agent and the share ceremony.
5. **xkey to a TP node**: CA import.
6. **Desktop to phone**: Noise_XX.
7. **Process to disk**: `$XKEY_HOME`, barrier-encrypted.

## Entry points

- The UHID CTAP commands, including the vendor commands 0x80–0x8B.
- Native-messaging stdin.
- The IPC socket.
- CLI commands: `xkey touch`, `xkey auth login` and the rest.
- The pairing listener (TCP 8444, BLE).
- `xkey trust import-platform`.
- Vault import files.
- The environment variables `XKEY_PIN`, `XKEY_BARRIER_PASSWORD`, `XKEY_HOME`.

## Threats

| ID | STRIDE | Threat | Existing control (design) | Gap / question | Risk |
|---|---|---|---|---|---|
| XK-1 | S/E | **The first SO PIN write is trust-on-first-use (TOFU).** Anything that reaches the device first claims the SO role. | Design: bound it like CTAP 2.1 `authenticatorReset`, with a short window after power-up plus user presence. | Whether the bound is implemented. Unbounded, local malware sets the SO PIN and then controls the reset of the User PIN. | H |
| XK-2 | I | **The SO PIN is stored inside what it recovers.** | — | **go-xkms #290 open:** it breaks a stated key-hierarchy principle. | M |
| XK-3 | E | **Automation mode auto-grants UP and UV** and supplies the PIN from `XKEY_PIN`, so any process that can reach the UHID device or the IPC socket gets assertions with no human present. | Documented as automation-only. | The mode must be impossible to enable by accident on a user's workstation: a distinct binary or build tag, a loud banner, and refusal when a desktop session is detected. `--require-touch=false` and `--auto-uv` widen it further. | H |
| XK-4 | I | **PINs and the barrier password in environment variables** (`XKEY_PIN`, `XKEY_BARRIER_PASSWORD`). | A TPM2-sealed alternative exists. | The environment is readable through `/proc/<pid>/environ` by the same user and leaks into child processes and crash reports. Prefer the TPM2-sealed path, or a file descriptor. | M |
| XK-5 | S | **AAGUID not validated.** The AAGUID is copied verbatim from the CSR, so the certificate proves only that the xkey CA issued it. | It must not be called validated. | **go-xkms #242:** the allowlist is not built. A relying party must not make policy decisions on the xkey AAGUID until it is. | M |
| XK-6 | S | **The native-messaging host trusts any caller**: another extension, or a process that spawns the host directly. | Pairing code, ECDH channel, per-fill PIN option, rate limits. | Pin the extension ID in the host manifest (`allowed_origins`); the pairing code is 6 digits, so limit the number of attempts. | M |
| XK-7 | S | **Autofill on a lookalike domain.** | Dot-boundary domain matching; credentials fetched per fill, never cached in the browser. | Punycode and IDN homoglyphs; glob URL patterns that match too broadly (`*.example.*`). | M |
| XK-8 | I | **Vault exfiltration from disk.** | Barrier AES-GCM, optional LUKS2, optional field-level TPM2/PKCS#11/KMS encryption. | Offline attack on the barrier password when it is not TPM-sealed: the KDF parameters. | M |
| XK-9 | T | **Malicious vault import** (KDBX or CSV), for example a parser bug or an oversized file. | — | Fuzz the importers; set size limits. | L |
| XK-10 | I | **Shamir shares on disk** (`~/.xkey/shares/`, barrier-encrypted). Export and import move them around. | Barrier encryption. | Exported share files bypass custody, so mark exports in the ceremony audit, and require the SO PIN for export. | M |
| XK-11 | S | **Trust import trusts the wrong CA.** | `import-platform` is SPKI-pinned, no TOFU. | Where the pin comes from (out of band); whether the OS trust-store install is scoped (name constraints) or the CA becomes a full system root. | M |
| XK-12 | E | **Network agent key borrowing.** A remote party uses a borrowed key beyond the intended operation. | mTLS gRPC. | Per-borrow scope, TTL and a presence check; an audit of each signature. | M |
| XK-13 | E | **`--cdp` bridges credentials into Chrome's virtual authenticator**, where any page in that browser profile can use them. | Intended for Playwright and Selenium. | Test-only credentials; refuse `--cdp` with production credentials. | M |
| XK-14 | E | **The virtual keyboard types secrets into the focused window**, which may not be the intended one. | — | Check the target window before typing; show what is about to be typed. | L |
| XK-15 | I | **The IPC socket** (0600) can be reached by the same user. | Mode 0600. | Same-user malware is in scope. Peer-credential checks and a per-session token over IPC for operations that release secrets. | M |
| XK-16 | I | **Stale counters from disk.** | Live state comes from the daemon over IPC. | Good. Check that every display path follows it. | L |
| XK-17 | I | **OIDC tokens kept in a plaintext CLI store.** | — | **go-xkms#4**. Store them under the barrier. | M |

## Related boundary items

- C-1 to C-9.
- **Open issues** (go-xkms numbering): #223, #242, #290, #4.

## Recommendations (InfoSec proposes; Software applies)

1. **Bound the first SO PIN write** (power-up window plus presence) before any release that claims SO separation (XK-1).
2. **Close #290** so the SO PIN is stored outside the hierarchy it recovers.
3. **Build automation mode as a separate build tag or binary** that a desktop install cannot enable. Read PINs from a file descriptor or a TPM2 seal, not the environment (XK-3, XK-4).
4. **Pin the extension ID** in the native-messaging manifest and limit pairing-code attempts (XK-6).
5. **Build the AAGUID allowlist (#242)** before any relying-party policy leans on the attestation.
6. **Name-constrain imported platform CAs** where the OS store allows it (XK-11).
7. **Move OIDC tokens under the barrier** (go-xkms#4).

## Code verification owed

- [ ] SO PIN vendor-command handler: the power-up window and the presence check (XK-1).
- [ ] How the default presence handler is selected; which builds can auto-grant (XK-3).
- [ ] `allowed_origins` in the native-messaging manifest; pairing attempt limits (XK-6).
- [ ] Domain matching: IDN normalisation (XK-7).
- [ ] Peer checks on the IPC socket (XK-15).

## Basis, method and common threats

### Basis and limits

- **These models are design-level:** they were built from the design documents, not from a read of the source code. Each ends with a list of code verification still owed.
- **No secret values appear in any model.** Paths, shapes and evidence only.
- **Unconfirmed items stay here.** A threat in a model is a hypothesis until it is verified.

### Method

- **Decomposition.** For each model: the assets, the actors, the trust boundaries and the entry points.
- **Threats.** STRIDE per boundary crossing and per entry point. Each threat names its existing control (as the design states it), its gap, and a risk rating.
- **Risk rating.** Impact × likelihood at the project's current stage (alpha, not yet exposed to customers unless stated):
  - **H**: key or tenant-data compromise, or a cross-tenant break, reachable by a realistic actor;
  - **M**: needs an insider, a prior foothold or an unusual configuration, or a lower-impact break;
  - **L**: defence in depth, or hygiene.
- **Recommendations** prefer go-enclave (in-memory material), go-xkms (keys and certificates), go-quicbaas (credentials resolved at use time) and go-trusted-platform (attestation decides who receives what).

### Threats common to every model

These hold for all ten models and are not repeated in each one.

| ID | Threat | Evidence | Risk |
|---|---|---|---|
| C-1 | **Release tampering.** Releases are unsigned and replaceable, and a release tag has been moved once already. A consumer pinned by tag can receive different code. | | H |
| C-2 | **Unsigned history on main.** The signatures rule was removed from the P1 rulesets, and one ruleset requires no signed commits. A forged or unsigned commit is not stopped at merge. | | M |
| C-3 | **Review gate not enforced.** A required check that the ruleset does not require can be bypassed by merge. | Check every P1 ruleset the same way. | M |
| C-4 | **Rewritten or hidden history still served.** Old lineages, blobs included, are still fetchable by SHA from GitHub, and fold refs sit outside the branch view. Secrets removed by a rewrite remain public. | | M |
| C-5 | **CI host trust.** Host-local caches and shared builders written by PR jobs and read by main, and build entitlements on the host. | | M |
| C-6 | **Agentic SDLC injection.** Lane briefs and self-check lists can quote text from fork PRs and review titles, so a crafted title becomes an instruction to a coding agent. | | M |
| C-7 | **Dependency vulnerabilities and private modules.** Known-vulnerable modules, and builds that need private modules (reproducibility and exposure). | mcp-go SSRF | M |
| C-8 | **Duplicated security primitives.** Parallel transports, storage engines, locked memory and SPKI-pin copies outside their owning project mean a fix in the owner does not reach the copy. | V23, V27, V31, V33, V41 | M |
| C-9 | **FIPS posture drift.** FIPS is activated at runtime, so a non-FIPS curve or KDF can be selected silently when activation is missing. | | L |
