# Phone Handset Test

> **Status: REFERENCE** · Last verified: 2026-12-27
> Scope: the manual test of phone pairing and signing over Bluetooth with a real phone. The automated tests are in [phone-e2e.md](phone-e2e.md) and [xkmsd-suites.md](xkmsd-suites.md).
> The expected output below was read from the code. **No run of this procedure is recorded yet.**

The operator's steps are in the runbook,
[../phone-hsm/live-pairing.md](../phone-hsm/live-pairing.md). This page adds
what a tester needs: the order of the cases, the expected result of each, and
what to record.

## Before you start

- An `xkey` binary built with the `ble` tag. `go version -m <binary>` prints
  a `-tags` line: it must name `ble` and must not name `softphone`.
- A Linux desktop with BlueZ running, and `sudo` for `xkey fido2`.
- A phone with the xkey-android release build, Bluetooth on, a screen lock and
  a biometric enrolled. Keep every other xKey phone out of range: a
  reconnect scan takes the first phone it finds.
- The Android attestation roots, added with
  `xkey trust add <pem-file> --purpose android-hardware`. If this computer is
  configured to use an xkmsd, the command adds them to the server's trust store,
  not to the local one; see the runbook.
- The allow-list of runbook step 2, with the SHA-256 digest of the release
  signing certificate. Take the digest from the publisher, not from the APK
  under test.
- A running, unsealed xkmsd. If it needs a setup token or its own CA, add
  `--setup-token` or `--tls-ca` to `xkey auth register`, as in the runbook.
- If this computer has an initialized barrier, its password in a file:
  `xkey device pair` needs `--barrier-password-file <file>` then.

The runbook marks the release digest and the xkmsd install procedure as
missing. Without them, record the cases that need them as BLOCKED.

Set `PHONE` to the exact name or address that `xkey device scan` lists. The
scan exits 0 even when it finds no phone.

```bash
export PHONE="Pixel-8" XKMS="https://xkms.example.com:8443" EMAIL="alice@example.com"
umask 077
export EV="$PWD/evidence" && mkdir -p "$EV"
```

## Steps used by several cases

**Record the pairing.** Do not copy `devices.yaml` itself: it also holds the
desktop's pairing key.

```bash
grep -E '^[[:space:]-]*(name|address|noise_public_key|paired_at|default_device):' \
    "${XKEY_HOME:-$HOME/.xkey}/devices.yaml" > "$EV/<case>-pairing.txt"
```

**Start the daemon**, in its own terminal, and wait for
`phone key backend ready`:

```bash
sudo install -d -m 0700 /var/lib/xkey/fido2
sudo xkey fido2 --backend phone --phone-device "$PHONE" \
    --storage file --storage-path /var/lib/xkey/fido2
```

If you set `XKEY_HOME`, or if the pairing key is sealed by a barrier, use
`sudo --preserve-env=XKEY_HOME,XKEY_BARRIER_PASSWORD`.

**Log in:**

```bash
xkey auth login --server "$XKMS" --email "$EMAIL"
```

Approve the touch on the desktop (`xkey touch` in another terminal does it
too), then the biometric on the phone. Pass:
`Authenticated to <url> as "<email>". Token stored.` The touch, the
phone and the biometric share one 30 second limit.

## Main path

Run the cases in this order, with one pairing.

| Case | Do | Expected |
|---|---|---|
| H1 Pair | `xkey device scan`, then `xkey device pair --device "$PHONE" --timeout 60s`; accept on the phone; `xkey device list`; record the pairing | a `Verification code:` line, `Chain Status:   VERIFIED`, a `Security Level:` line, `Successfully paired with "<name>"!`, exit 0; the list shows `Paired Devices (1):` |
| H2 Register and log in | Start the daemon; `xkey auth register --server "$XKMS" --spki-pin <pin> --email "$EMAIL"`; log in; `xkey auth status --server "$XKMS"` | `Server registered: <url>`, `Credential registered: <id>`, the login passes, a `Token:` line that begins with `valid` |
| H3 The phone signs | Log in and cancel the biometric; log in again and accept it | The first login fails with a non-zero exit code; the second passes |
| H4 Desktop restart | Stop the daemon with Ctrl-C, start it with the same `--storage-path`, log in, record the pairing. Repeat after a reboot | Login passes without a new registration. `noise_public_key` and `paired_at` equal H1; `address` may differ |
| H5 Phone app restart | Leave the daemon running. Force-stop the app, open it again, log in; if that fails, log in once more | The first login may fail; the next one should pass. See the limit below |
| H6 Phone reboot | Reboot and unlock the phone, open the app, restart the daemon, log in, record the pairing | Login passes. If the phone's Bluetooth address changed, the daemon logs `phone BLE address changed (Android RPA rotation), updating config` and only `address` differs |
| H7 xkmsd restart | Restart and unseal xkmsd, wait until `$XKMS/health/ready` answers 200, log in | Login passes; no new pairing, registration or daemon restart |

`--timeout` limits the scan only. Connecting, the prompt on the phone and the
attestation share a fixed 60 seconds, so accept at once.

`xkey device status` is not evidence of a connection: it prints the stored
record and does not contact the phone. `xkey device status --check` is: it
connects to the phone, runs the identity check and the live attestation, and
prints what the phone reports. It is no evidence of a login or a signature.

**Limit of H5.** The first login after an app restart may fail, and the next
one should pass. A login that still fails until you restart `xkey fido2` is a
FAIL of H5. Record the login with the daemon still running as H5, and the login
after a daemon restart as H5b. A pass of H5b is not a pass of H5.

## Refusals

A refusal must exit non-zero and leave no new device in `devices.yaml`. Use a
separate xKey home, and add the attestation roots to it again:

```bash
export XKEY_HOME="$(mktemp -d)"
```

R7 and R8 use the pairing of H1. Before them, go back to its home: run
`unset XKEY_HOME`, or set the value you used for H1.

**These cases destroy data on the phone or the pairing. Use a test phone, and
run them last, R2 at the very end:**

- **R2**: Android does not install an APK over one signed with another
  certificate. You must uninstall the release app first, which deletes its keys
  and credentials.
- **R7**: `adb shell pm clear` deletes every key and credential the app
  holds. Logins that depend on them stop working, and `xkey device pair --force`
  then replaces the pairing of H1.

| Case | Do | Expected |
|---|---|---|
| R1 No allow-list | Pair with no `attestation_policy` in `devices.yaml` | `pairing: no application is allow-listed for device attestation - configure allowed_applications (package_name and signing_digests)` |
| R2 Another signer | Read the warning above. Install an APK of the same package signed with another certificate; pair with the release digest listed | `attestation: device attestation verification failed` and `pairing: attested application is not allowed: packages [com.automatethethings.xkey] signed by [<digest>]` |
| R3 Debug build | Pair with the debug app; only the release entry listed | As R2, with package `com.automatethethings.xkey.debug` |
| R4 Entry without a digest | Leave out `signing_digests`, keep `allow_unpinned_signatures: false`; pair | The text adds `(an allow-listed entry carries no signing digest and allow_unpinned_signatures is off)` |
| R5 Rejected on the phone | Pair and reject the prompt | Pairing fails |
| R6 Prompt not answered | Pair and wait | Pairing fails about 60 seconds after the connection starts; a new attempt can then pair |
| R7 App data cleared | Read the warning above. With the home of H1: `adb shell pm clear com.automatethethings.xkey`, open the app, start the daemon | The daemon stops with `phone connection failed`. Pair again with `--force`, then register again. If the phone's address also changed, pairing fails with `device pair: device name is already used by a different paired device`: run `xkey device unpair <name>` first |
| R8 Pair twice | With the home of H1: pair again and answer `N` | `Device "..." is already paired.`, then `device: device already paired`. The check compares the address, so the text can differ after the address changed |

## Record sheet

```
UTC start / tester:
xkey version, commit, sha256:
APK sha256, package, certificate sha256, where the digest was published:
xkmsd version:
Desktop: distribution, kernel, BlueZ version, Bluetooth adapter:
Phone: model, Android version, security patch level:
Case | PASS / FAIL / BLOCKED / NOT RUN | UTC | seconds | evidence file | note
```

BLOCKED and NOT RUN never count as PASS. Keep no token, PIN, password or private
key as evidence.

## Scripted run

**The scripted run uninstalls and reinstalls the app and clears its data: every
key and credential in it is lost. Use a test phone and run it last.**

`make integration-test-xkmsd-live-pairing-real` runs a scripted form of this
flow on a phone connected with `adb`. It needs `/dev/uhid`, `XKMS_SRC` and the
`XKEY_REAL_PHONE_*` variables. It also turns touch and PIN off, so it does not
replace H2 or H5. See
[xkmsd-suites.md](xkmsd-suites.md).
