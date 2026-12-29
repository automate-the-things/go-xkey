# Deploying xkey as a Service

> **Status: REFERENCE** · Last verified: 2026-12-23
> How to run the virtual FIDO2 authenticator (`xkey fido2`) as a systemd service on a Linux host.

This page covers one host running `xkey fido2` under systemd, with a service
user, `/dev/uhid` access, a configuration file and persistent credential
storage. Desktop users who start xkey from the GUI do not need it.

The steps below are not run by any test. The unit that ships in
`deploy/systemd/xkey.service` does not start as shipped (see
[Unit](#5-install-the-unit-and-the-drop-in)); the drop-in on this page gives
the lines that replace the broken ones.

## 1. Service user

The shipped unit runs as user and group `xkms`. No sysusers file ships with
xkey, so create the user and its directories yourself:

```bash
sudo useradd --system --home-dir /var/lib/xkms --shell /usr/sbin/nologin xkms
sudo install -d -m 700 -o xkms -g xkms /var/lib/xkms
sudo install -d -m 750 -o xkms -g xkms /var/log/xkms
sudo install -d -m 750 -o root -g xkms /etc/xkms
```

All three directories must exist: the unit names them in `ReadWritePaths=`
and `ReadOnlyPaths=`, and systemd refuses to start a unit whose listed path
is missing.

## 2. `/dev/uhid` access

The authenticator creates a virtual USB HID device through `/dev/uhid`.
`xkey uhid setup` prepares the host (`cmd/xkey/cmd/uhid_setup.go`). It is a
hidden command, normally run by the GUI through privilege escalation, and
needs root:

```bash
sudo xkey uhid setup
```

It:

1. writes `/etc/udev/rules.d/99-xkey-uhid.rules`, which gives group `input`
   read and write access to `/dev/uhid` (mode `0660`);
2. writes `/etc/modules-load.d/xkey-uhid.conf`, so the `uhid` module loads at
   boot;
3. runs `modprobe uhid`;
4. runs `udevadm control --reload-rules` and
   `udevadm trigger --subsystem-match=misc`;
5. adds the user who ran `sudo` (or `pkexec`) to group `input`.

Step 5 adds your login user, not `xkms`. The service gets group `input` from
`SupplementaryGroups=input` in the drop-in below. Check the device:

```bash
ls -l /dev/uhid    # expect group input, mode crw-rw----
```

The header of the shipped unit names `deploy/udev/70-xkey.rules` and a
sysusers `xkms.conf`. Neither file is in the repository; use
`xkey uhid setup` and step 1 instead.

## 3. Binary

Install the `xkey` binary as `/usr/bin/xkey`, the path the unit runs. A host
without a desktop can use the CLI-only release asset,
`xkey-cli-<version>-linux-<arch>`, built without the GUI. See
[upgrade.md](upgrade.md) for the assets and how to check a download.

## 4. Configuration file

The CLI does not read the file the desktop app reads
(`cmd/xkey/cmd/root.go`, `initConfig`; `pkg/config/load.go`):

| Used by | Order |
|---|---|
| CLI | `--config <file>`; `$XKEY_HOME/config.yaml` or `~/.xkey/config.yaml`; `/etc/xkey/xkey.yaml`; built-in defaults |
| Desktop app | `~/.config/xkey/xkey.yaml`; `/etc/xkey/xkey.yaml`; built-in defaults |

One exception: `xkey fido2`, `xkey provision` and `xkey extension serve` read
their `fido2.*` keys from the `--config` file or, without that flag, in the
desktop app's order: `~/.config/xkey/xkey.yaml` of the user who runs them, else
`/etc/xkey/xkey.yaml` (`selectedConfig` in `cmd/xkey/cmd/fido2.go`). The
`XKEY_FIDO2_*` variables override the file. A `fido2:` section in the home's
`config.yaml` has no effect on them.

A file that exists but cannot be loaded is an error, also when it is a symbolic
link with a missing target. The next file in the order is not tried.

The service names its file with `--config /etc/xkms/xkey.yaml`. With
`--config`, the file must exist: a missing file is an error before the
command runs (`LoadFromPath`). `xkey config init` writes a file of defaults
to the desktop path `~/.config/xkey/xkey.yaml` of the user who runs it
(`cmd/xkey/cmd/config.go`); copy it into place:

```bash
xkey config init
sudo install -m 640 -o root -g xkms ~/.config/xkey/xkey.yaml /etc/xkms/xkey.yaml
sudo xkey --config /etc/xkms/xkey.yaml config show
```

The file is mode 0640 `root:xkms` in a directory of mode 0750, so an
ordinary user cannot read it: show it with `sudo` (or as a member of the
`xkms` group).

Do not run `xkey --config /etc/xkms/xkey.yaml config init` to create the
file: the missing file stops the command before it runs. The keys are in
[app-configuration.md](app-configuration.md); the `xkey fido2` flags are in
[fido2/cli.md](../fido2/cli.md).

## 5. Install the unit and the drop-in

```bash
sudo install -m 644 deploy/systemd/xkey.service /etc/systemd/system/xkey.service
```

The shipped unit cannot start as it is:

- `ExecStart=/usr/bin/xkey -config /etc/xkms/xkey.yaml` has a single dash,
  which the flag parser reads as short flags, and names no subcommand. The
  flag is `--config` (`root.go`), and the daemon is `xkey fido2`.
- `XKEY_CONFIG` is set, but no code reads it.
- `XKEY_HOME` is not set, so xkey looks for its home under the service
  user's home directory, while `ProtectHome=true` and `ReadWritePaths=` allow
  writes only under `/var/lib/xkms` and `/var/log/xkms`.
- The unit does not give the service group `input`, which `/dev/uhid` needs.

Override those lines with a drop-in:

```bash
sudo systemctl edit xkey
```

```ini
[Service]
SupplementaryGroups=input
Environment=XKEY_HOME=/var/lib/xkms/xkey
ExecStart=
ExecStart=/usr/bin/xkey --config /etc/xkms/xkey.yaml fido2 --storage file --notify none
```

The empty `ExecStart=` clears the shipped command before the new one is set.
The FIDO2 daemon reads the `fido2:` section of `/etc/xkms/xkey.yaml`, because
it gets that file with `--config`. `Environment=XKEY_FIDO2_...` lines in the
drop-in override the file, and flags, as here, override both. A `fido2:`
section in `/etc/xkey/xkey.yaml` has no effect on this command. Each line was
checked against the code:

| Line | Code |
|---|---|
| `SupplementaryGroups=input` | the group the udev rule grants (`uhid_setup.go`) |
| `XKEY_HOME` | the home override (`pkg/xhome/xhome.go`, `EnvHome`); the directory is created mode `0700` if missing |
| `--config` | global flag (`root.go`) |
| `fido2 --storage file` | keeps the PIN and the credential records; the default, `memory`, loses them on exit. The signing keys of the `software` and `tpm2` backends are held in memory, so those credentials do not sign after a restart (`fido2.go`) |
| `--notify none` | no desktop dialog, which a service has no session for (`fido2.go`) |

For `--storage barrier`, `--backend tpm2` and the PIN flags, see
[fido2/cli.md](../fido2/cli.md). With `--backend tpm2 --pin-file`, exit
status 78 means the TPM rejected the PIN; the unit's
`RestartPreventExitStatus=78` stops systemd from retrying, because each start
counts as a TPM authorization failure. Fix the PIN file, then start the unit
again.

`EnvironmentFile=-/etc/xkms/environment` is read if it exists: put `XKEY_`
variables for configuration keys there
([app-configuration.md](app-configuration.md)).

## 6. Start and check

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now xkey
systemctl status xkey
journalctl -u xkey -e
```

Messages are logged to the journal under the identifier `xkey`.

## 7. Where the data is

With `XKEY_HOME=/var/lib/xkms/xkey` (`pkg/xhome/xhome.go`):

| Path | Content |
|---|---|
| `/var/lib/xkms/xkey/data/fido2` | credential records and authenticator profile (`--storage file`; `--storage-path` overrides) |
| `/var/lib/xkms/xkey/data` | other barrier-encrypted data |
| `/var/lib/xkms/xkey/data/trust` | trust store |
| `/var/lib/xkms/xkey/devices.yaml` | paired devices |
| `/var/lib/xkms/xkey/xkey.luks` | LUKS container, if one was created |
| `/etc/xkms/xkey.yaml` | configuration |

If `xkey.luks` exists and is not mounted, every command except the
`luks2`, `barrier`, `pin`, `usb` and `provision` commands and
`xkey extension host` asks for the passphrase on the terminal, and a
non-root user is refused (`checkLUKSVolume`, `root.go`). The exemption
(`isLUKSExempt`) matches a command whose own name or any parent's name is
`luks2`, `barrier`, `pin`, `usb` or `provision`, so `xkey tpm provision` is
exempt too. A service has no
terminal, so unlock the container before you start the unit
([luks/cli.md](../luks/cli.md)).

Run other commands against the service's home as the service user, for
example:

```bash
sudo -u xkms XKEY_HOME=/var/lib/xkms/xkey xkey --config /etc/xkms/xkey.yaml backup list
```

The home layout is in [architecture/xhome.md](../architecture/xhome.md).
Backups and upgrades are in [upgrade.md](upgrade.md).
