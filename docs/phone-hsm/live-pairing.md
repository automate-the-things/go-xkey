# Phone as HSM — live pairing runbook

> **Status: NORMATIVE** · Feature: `phone-hsm` · Module: `go-xkey` · Last verified: 2026-12-23
> Every command, flag, key and error text below was checked against the code on
> 2026-12-23. **Nobody has yet run this runbook end to end with the
> release-signed xkey-android app**, and two steps cannot be completed yet:
> see [What is still missing](#what-is-still-missing).

This runbook takes an operator from three installed products (xkmsd, the
`xkey` CLI on a Linux desktop, and xkey-android on a phone) to a WebAuthn
signature made with a key held in the phone. It then restarts each product in
turn. It links to the reference documents and does not repeat them:
[`user.md`](user.md) (pairing, allow-list, troubleshooting),
[`engineering.md`](engineering.md) (the attested-application check),
[`../configuration/enterprise-mode.md`](../configuration/enterprise-mode.md)
(the sealed policy) and [`../fido2/user.md`](../fido2/user.md) (the
`xkey fido2` daemon).

The examples use `https://xkms.example.com:8443` for xkmsd, `Pixel-8` for the
phone and `alice@example.com` for the account. Use your own values.

## What you need

- A Linux desktop with an `xkey` binary built with the `ble` tag. `make build`
  and `make build-cli` include it; the release binaries published up to
  23 December 2026 do not. `go version -m <binary>` prints the build's
  `-tags` line, which must name `ble`. Without the tag, `--backend phone`
  fails with the BLE-unavailable error.
- BlueZ running on the desktop, and `sudo` rights for `xkey fido2` (it
  creates a UHID device).
- The phone with xkey-android installed **from the release build**, Bluetooth
  on and the app open.
- The Android hardware attestation roots in the desktop's trust store with
  the purpose `android-hardware`: `xkey trust add <pem-file> --purpose
  android-hardware`, or `xkey trust classify <fingerprint> --purpose
  android-hardware` for a root that is already there. See
  [`../platform-trust/user.md`](../platform-trust/user.md). Note that
  `xkey trust add` writes to xkmsd's trust-root store, not the local one,
  when an xkmsd endpoint is configured.
- The SHA-256 digest of the xkey-android release signing certificate:
  `<MISSING: SHA-256 of the xkey-android release signing certificate>`.

## 1. Start xkmsd

`<MISSING: the xkmsd single-node install procedure (go-xkms row single-node-install)>`

This step cannot be completed from this repository until that procedure is
published. When it is, xkmsd must be reachable from the desktop at its
WebAuthn URL, and you need either its SPKI pin (for `--spki-pin`) or a PEM
bundle of the CA that issued its TLS certificate (for `--tls-ca`). If its
enrolment needs a pre-authorized token, get one for `--setup-token`.

## 2. Set the allow-list

xkey refuses every pairing until `devices.yaml` names the phone apps it
trusts. `devices.yaml` is in the xkey home: `$XKEY_HOME`, or `~/.xkey/` of
the user. Under `sudo`, xkey reads the home of the user in `SUDO_USER`, so
`xkey device pair` and `sudo xkey fido2` use the same file. If you set
`XKEY_HOME`, `sudo` must keep it in the environment (for example
`sudo --preserve-env=XKEY_HOME`).

```yaml
attestation_policy:
  allowed_applications:
    - package_name: com.automatethethings.xkey
      signing_digests:
        - <MISSING: SHA-256 of the xkey-android release signing certificate>
  allow_unpinned_signatures: false
```

Leave `allow_unpinned_signatures` at `false`. It accepts any APK that claims
the package name, which is the attack the allow-list exists to stop. Do not
put a test or debug digest here to get past this step: a debug build is the
package `com.automatethethings.xkey.debug`, a different package.

**This step cannot be completed until the release digest is published.**
Until then every pairing is refused with the unconfigured-policy error (see
[Refusals](#refusals)).

On a sealed enterprise machine, `lock_pairing_application_policy` in the
`policy:` section replaces this list with `pairing_allowed_applications`, and
pairing needs the SO PIN (`--so-pin-stdin`). See
[`user.md`](user.md#pairing) and
[`../configuration/enterprise-mode.md`](../configuration/enterprise-mode.md#phone-pairing-and-sync).

## 3. Pair

As your own user, not root:

```
xkey device scan
xkey device pair --device "Pixel-8" --timeout 60s
xkey device list
```

Accept the pairing on the phone. A successful pair writes the phone to
`devices.yaml`. If a barrier is initialized on this host, add
`--barrier-password-file <file>` so the desktop's pairing key is sealed;
without a barrier, xkey prints `pairing key stored unencrypted: no barrier is
initialized on this host; run `xkey barrier init` to protect it` and
continues. Do not use `--force` unless you mean to discard an existing
pairing.

See the stored pairing record: `xkey device status --device "Pixel-8"`. It does
not contact the phone; step 4 is the first check of the connection.

## 4. Offer the phone as a security key

Credential records must survive a restart, so do not keep the default
`--storage memory`, which holds them only in the process. Use `file` (or
`barrier`) with an explicit `--storage-path`: without it, the path resolves
through the home of the process, which under `sudo` is root's, not
`SUDO_USER`'s.

```
sudo install -d -m 0700 /var/lib/xkey/fido2
sudo xkey fido2 --backend phone --phone-device "Pixel-8" \
    --storage file --storage-path /var/lib/xkey/fido2
```

`--phone-device` takes the name or the address from `devices.yaml`. Without
it, xkey uses `default_device`, then the first paired phone. The daemon
connects to the phone before it starts and fails at once if the phone is not
reachable. Keep it running in its own terminal or service.

## 5. Register and log in with the phone

In another terminal, as your own user:

```
xkey auth register --server https://xkms.example.com:8443 \
    --spki-pin <xkmsd SPKI pin> --email alice@example.com
xkey auth login --server https://xkms.example.com:8443 --email alice@example.com
xkey auth status --server https://xkms.example.com:8443
```

Use `--tls-ca <pem-file>` instead of `--spki-pin` if you have xkmsd's CA,
and add `--setup-token <token>` if xkmsd requires one. If the authenticator
has a CTAP2 PIN, pass it with `--pin-stdin` or `--pin-file`, never on the
command line.

Each ceremony asks for a touch on the desktop and a biometric on the phone:
the phone signs with a key that its Keystore binds to biometric
authentication. After `auth login`, `xkey auth token --server
https://xkms.example.com:8443` prints the JWT that xkmsd issued.

## 6. Restart each product in turn

Do these one at a time, and run `xkey auth login` (step 5) after each.

| Restart | What to do | What you should see |
|---|---|---|
| **Desktop** (stop `xkey fido2`, or reboot) | Start step 4 again with the **same** `--storage` and `--storage-path`. With `barrier`, give the barrier password again. | The daemon connects to the phone again. If Android rotated the phone's BLE address, it logs `phone BLE address changed (Android RPA rotation), updating config` and writes the new address to `devices.yaml`. `auth login` succeeds with the credential you registered. |
| **Phone app** (force-stop and reopen xkey-android) | Nothing on the desktop. Open the app and keep it in the foreground. | The daemon reconnects when the next signature is asked for, if it has seen the session end. If the first `auth login` fails because the phone is not connected, run it again: a Noise session cannot resume mid-stream. The phone must prove the same hardware key it paired with; a fingerprint or key mismatch is a security event (see [`user.md`](user.md#troubleshooting)). |
| **xkmsd** | Restart it the way the install procedure says (missing, see step 1). | The desktop needs no change. `auth login` succeeds if xkmsd kept the registered credential. |

Reinstalling the app, or a factory reset, is not a restart: it gives the
phone a new hardware key, and the connection is refused. Re-pair with
`xkey device pair --force`, then register again.

## Refusals

When the phone's attestation names an app that is not on the allow-list (another
package, or the right package signed with another certificate), `xkey device
pair` and every re-attestation refuse. The error carries this text from
`pkg/pairing/application_policy.go`:

```
pairing: attested application is not allowed: packages [com.automatethethings.xkey] signed by [<hex digest of that build>]
```

inside `device: attestation verification failed`. An entry with no digests
while `allow_unpinned_signatures` is `false` adds `(an allow-listed entry
carries no signing digest and allow_unpinned_signatures is off)`. An
attestation that names no app ends with `: the attestation names no
application`. Nothing is written to `devices.yaml` on a refusal.

With no allow-list at all, the refusal is:

```
pairing: no application is allow-listed for device attestation - configure allowed_applications (package_name and signing_digests)
```

Compare the digest in the error with the one you listed. If they differ, the
installed app is not the release build: install the release build. Do not
add the digest from the error unless you know who signed that build.

## What is still missing

- **The release certificate digest** of xkey-android:
  `<MISSING: SHA-256 of the xkey-android release signing certificate>`.
  Steps 2 to 6 cannot be completed until it is published.
- **The xkmsd install procedure** (go-xkms row `single-node-install`):
  `<MISSING: the xkmsd single-node install procedure (go-xkms row single-node-install)>`.
  Step 1 and the xkmsd restart in step 6 depend on it.
- **A run with the release-signed app.** Nobody has run this runbook end to
  end yet. The outputs above come from the code, not from a recorded run.
