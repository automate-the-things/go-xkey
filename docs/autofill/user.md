# Browser Extension AutoFill — User Guide

> **Status: NORMATIVE** · Feature: `autofill` · Module: `go-xkey` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Install the browser extension

1. Install the native messaging manifest so the browser can launch xKey:

   ```bash
   xkey extension install          # all supported browsers
   xkey extension install chrome   # Chrome and Chromium derivatives only
   xkey extension install firefox
   ```

   To pair one Chrome profile with this xKey instance only (for example,
   two xKey instances run as the same OS user, each with its own profile),
   name the profile's user-data directory:

   ```bash
   xkey extension install chrome --profile-dir ~/agents/agent-a/chrome-profile
   ```

2. Load the extension itself: your browser's extension store for a packaged
   release, or, for a development build, build it from a source checkout
   and load the unpacked folder:

   ```bash
   make extension-build           # Chrome → extension/dist/
   make extension-build-firefox   # Firefox → extension/dist-firefox/ and extension/xkey-autofill.xpi
   ```

3. Turn on local app access, which is off by default: **Settings → Browser →
   Let other apps use my keys while xKey is open**, or:

   ```bash
   xkey app-access enable
   ```

4. Run xKey and unlock it — either the desktop GUI, or headless. Headless
   needs an initialized barrier; create it once with `xkey barrier init`
   (`--strategy software` for the password-sealed barrier the command below
   unlocks), then:

   ```bash
   read -rs XKEY_BARRIER_PW
   printf '%s' "$XKEY_BARRIER_PW" | xkey extension serve --barrier-password-stdin
   ```

   The GUI listens for the extension only while it is unlocked. Locking it
   disconnects the extension until you unlock again.

## Pair the extension (first connection only)

The first time the extension connects, xKey shows a 6-digit code (in the
GUI's pairing dialog, or via the headless server's IPC notification to
whatever is watching it). Enter that code in the extension's prompt. After
that, the extension's identity is remembered — no code is needed again
unless you unpair it.

```bash
# Check pairing status
xkey extension pair-status

# Force a fresh pairing ceremony
xkey extension unpair
```

## Fill a credential

Click the xKey icon that appears on a password field. If more than one
saved credential matches the page, a chooser appears. If your policy
requires authentication, xKey prompts for touch (and PIN, if configured) on
its virtual authenticator before releasing the password — the same
touch/PIN ceremony a real WebAuthn login uses.

## Fill a TOTP code

When xKey detects a one-time-code field and you have a matching OATH
account (added via `xkey oath add` or the GUI — see [oath/](../oath/)), it
offers to fill the code automatically or on request, depending on your
`totp_policy` setting.

## Save a new credential from a form

When you submit a login form xKey doesn't recognize, the extension can
offer to save it. Choosing "never for this site" adds the domain to an
in-memory ignore list for the current session.

## Configure policy

Policy (fill mode, TOTP handling, domain allow/block lists, rate limit,
whether authentication is required, audit logging) is set through the GUI's
extension settings panel, or by an enterprise SO's policy configuration,
which always takes precedence over your own settings. There is no CLI verb
for editing the policy directly; `xkey extension serve`'s `--no-auth` flag
is the one CLI-level override, and it is meant for development, not daily
use.

## Run headless (server, SSH session, no desktop)

```bash
xkey barrier init --strategy software   # once, if the barrier does not exist yet
read -rs XKEY_BARRIER_PW
printf '%s' "$XKEY_BARRIER_PW" | xkey extension serve --barrier-password-stdin
# or, with an already-provisioned TPM-sealed barrier:
xkey extension serve --tpm-device /dev/tpmrm0
```

The extension talks to this the same way it talks to the desktop GUI — pair
it the same way described above. `serve` refuses to start while local app
access is off and tells you to run `xkey app-access enable`.

As a systemd service, run `xkey app-access enable` as the service user first:

```ini
[Unit]
Description=xkey extension server
After=network.target

[Service]
Type=simple
User=xkey
ExecStart=/usr/local/bin/xkey extension serve \
    --barrier-password-file /etc/xkey/barrier-pw \
    --log-file /var/log/xkey/extension.log \
    --auto-lock-minutes 0
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

To use a remote instance, forward its socket to the path the local host
resolves ([cli.md](cli.md#xkey-extension-serve) gives the default):

```bash
ssh -L "$XDG_RUNTIME_DIR/xkey/xkey.sock:/run/user/1000/xkey/xkey.sock" remote-host
```

## Troubleshooting

| Symptom | Check |
|---|---|
| The extension cannot connect | `xkey extension status`; the GUI or `xkey extension serve` is running; `xkey app-access status` is on; the socket exists |
| Pairing is asked for again after an update | Reinstalling the extension or clearing its storage makes a new identity key. Pair again |
| `extension serve: barrier password required` | Give `--barrier-password-stdin`, `--barrier-password-file` or `XKEY_BARRIER_PASSWORD`, or use a strategy that unseals headlessly |
| `nativemsg: identity verification locked due to too many failures` | Wait 5 minutes, or 15 after three wrong pairing codes. Restarting the host does not clear it |
| The host refuses the browser | On Linux it accepts only these parent binaries: `chrome`, `chromium`, `google-chrome`, `google-chrome-stable`, `chromium-browser`, `brave-browser`, `vivaldi-bin`, `opera`, `microsoft-edge`, `firefox`, `firefox-esr`, `firefox-bin` (`pkg/nativemsg/pairing.go`). Where `/proc` cannot be read the check is skipped |

## Uninstall

```bash
xkey extension unpair              # forget the paired identity
xkey extension uninstall           # remove the native messaging manifest
```
