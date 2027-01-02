# Browser Extension AutoFill — User Guide

> **Status: NORMATIVE** · Feature: `autofill` · Module: `go-xkey` · Last verified: 2026-12-27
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

   The command only writes the settings file. An xKey app that is already
   open reads it at startup, so restart the app after the command; the
   Settings toggle applies at once.

4. Run xKey and unlock it — either the desktop GUI, or headless. For
   headless, create the barrier once with `xkey barrier init --strategy
   software` (the password-sealed barrier the command below unlocks), or
   let `serve` create it: if no barrier exists, the password you give
   becomes the barrier password, so check it for typos. Then:

   Type the barrier password; the `read -rs` line waits for typed input, so
   paste it on its own:

   ```bash
   read -rs XKEY_BARRIER_PW
   ```

   Then start the server:

   ```bash
   printf '%s' "$XKEY_BARRIER_PW" | xkey extension serve --barrier-password-stdin
   ```

   The GUI listens for the extension only while it is unlocked. Locking it
   disconnects the extension until you unlock again.

## Pair the extension (first connection only)

The first time the extension connects, xKey shows a 6-digit code (in the
GUI's pairing dialog, or in the terminal running `xkey extension serve`; under
systemd it is in the journal, not in `--log-file`). Enter that code in the extension's prompt. After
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
account (added via `xkey oath add` or the GUI — see [oath/](../oath/)), click
the xKey icon on that field to fill the code. The extension does not read the
`totp_policy` setting.

## Save or update a credential from a form

When you submit a login form with a user name xKey has not stored for that
site, the extension can offer to save it. When the user name is stored with
another password, it offers to update the password. It saves nothing from a
form without a user name; add or change that entry in the app.

If the form loads a new page of the same site, the offer appears there too. It
ends when you answer it, one minute after you submitted the form, when you close
the tab, or when the tab goes to another site. Until then the extension keeps
the password in memory only.

- The site must be exactly the host of the stored entry, and the user name must
  be equal, with the same upper and lower case. A login of `example.com` is
  another login than one of `app.example.com`.
- An update is refused when the entry has changed since the offer, so a newer
  password is never overwritten. The extension does not send the version of the
  entry yet, so xKey refuses its updates for now: change the password in the
  app.
- An entry that is read-only is not updated.
- A domain that your policy or the enterprise policy blocks is neither saved
  nor updated.
- With audit logging on, xKey records the change first. If it cannot, it does
  not make the change.

Choosing "never for this site" adds the domain to an ignore list that the app
saves in its data directory, so the choice is kept when you restart the app.

## Configure policy

The app's Settings page sets only whether authentication is required. The
other policy fields (fill mode, TOTP handling, domain allow/block lists,
rate limit, audit logging) come from the app's saved `autofill_policy`; an
enterprise SO's policy always takes precedence over your own settings.
`xkey extension serve` does not read your saved policy and runs with the
defaults. There is no CLI verb
for editing the policy directly; `xkey extension serve`'s `--no-auth` flag
is the one CLI-level override, and it is meant for development, not daily
use. It does not override an enterprise policy: if the policy requires
authentication the flag is ignored, and if the policy does not let users
configure the extension, `serve` refuses to start with it.

`xkey extension serve` writes its audit events to its log: the file of
`--log-file`, or stderr. `--log-level` does not filter them.

## Run headless (server, SSH session, no desktop)

```bash
xkey barrier init --strategy software   # once, if the barrier does not exist yet
```

Type the barrier password; the `read -rs` line waits for typed input, so
paste it on its own:

```bash
read -rs XKEY_BARRIER_PW
```

Then start the server:

```bash
printf '%s' "$XKEY_BARRIER_PW" | xkey extension serve --barrier-password-stdin
# or, with a TPM-sealed barrier that has an enrolled auto-unseal policy:
xkey extension serve --tpm-device /dev/tpmrm0
```

If you have set a user PIN, `serve` starts locked (unless the barrier uses
the `tpm2` strategy) and locks again after 15 minutes without use. Unlock it
first: enter the PIN in the extension popup, or run
`printf '%s' "$PIN" | xkey unlock --pin-stdin` in another terminal.
`--auto-lock-minutes 0` turns off the inactivity lock.

The extension talks to this the same way it talks to the desktop GUI — pair
it the same way described above. `serve` refuses to start while local app
access is off and tells you to run `xkey app-access enable`.

As a systemd service, run it as a user unit of the user whose browser uses
it: a system unit with `User=` gets a socket under that user's home that
another user's browser cannot reach. As that user, first run
`xkey app-access enable`, then create the password file (mode `0600`, the
barrier password on its first line) and the log directory; `serve` does not
start if it cannot open its log file:

```bash
install -m 600 /dev/null ~/.xkey/barrier-password   # then add the password with an editor
mkdir -p ~/.local/state/xkey
```

Save the unit as `~/.config/systemd/user/xkey-extension.service`:

```ini
[Unit]
Description=xkey extension server

[Service]
Type=simple
ExecStart=/usr/local/bin/xkey extension serve \
    --barrier-password-file %h/.xkey/barrier-password \
    --log-file %h/.local/state/xkey/extension.log \
    --auto-lock-minutes 0
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Then start it with `systemctl --user daemon-reload` and
`systemctl --user enable --now xkey-extension.service`. The pairing code
appears in `journalctl --user -u xkey-extension`.

To use a remote instance, forward its socket to the path the local host
resolves ([cli.md](cli.md#xkey-extension-serve) gives the default):

```bash
install -d -m 700 "$XDG_RUNTIME_DIR/xkey"
ssh -L "$XDG_RUNTIME_DIR/xkey/xkey.sock:/run/user/1000/xkey/xkey.sock" remote-host
```

The remote path assumes `serve` runs with `XDG_RUNTIME_DIR` set; replace
1000 with the remote user's uid. The local socket directory must exist with
mode `0700` before `ssh` creates the socket in it. Do not run xKey locally
at the same time: both would use the same local socket path.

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
