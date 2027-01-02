# USB — CLI

> **Status: NORMATIVE** · Feature: `usb` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

All USB commands live under `xkey usb` and are exempt from the LUKS unlock
gate ([`docs/luks/cli.md`, "The unlock gate"](../luks/cli.md#the-unlock-gate-every-other-command);
the group is in `luksExemptGroups`, `cmd/xkey/cmd/root.go`) — they must be reachable
before (or regardless of) an encrypted home directory being unlocked.

## Portable disk images

### `xkey usb create` — create an image or prepare a device

```bash
sudo xkey usb create <device-or-image> [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--size` | string | `4G` | Total image size (e.g. `1G`, `4G`, `8G`). Ignored for block devices — the full device size is used |
| `--binary` | stringArray | `[]` | Path to an xkey binary to include (repeatable). Defaults to the current binary |

Prompts for a LUKS passphrase with confirmation. When stdin is not a
terminal it reads two lines from stdin instead (passphrase, then
confirmation) with `fmt.Scanln` (`cmd/xkey/cmd/usb.go`), so a piped
passphrase that contains a space is refused, as is an empty or mismatched
one. Requires root.

The host needs `sgdisk`, `partprobe` (or `partx`), `mkfs.vfat`, `mount` and
`umount` on `PATH` (`pkg/usb/image.go`), loop devices for an image file, and
kernel device-mapper (dm-crypt) support to format and open the LUKS2
partition. `create` also needs a usable kernel keyring and checks it before
it creates anything.

The target must not exist yet: for an image file that already exists,
`create` fails with `ErrImageExists`.

When the FAT32 partition cannot be unmounted, `create` and `update` fail with
`ErrUnmountFailed`, name the mount directory and delete nothing: the image and
its files are kept. See [Troubleshooting](#troubleshooting).

Each binary is copied under its own file name, and the `xkey.sh` launcher
runs only `xkey-linux-amd64`, `xkey-linux-arm64` or `xkey-linux-arm`
(`pkg/usb/launcher.go`). Without `--binary`, the running program is copied
under its own name, usually `xkey`, which the launcher does not run. Always
pass `--binary` with a file of one of those names: copy a release asset,
`xkey-<version>-linux-<arch>`, or your installed `xkey` to that name first:

```bash
cp xkey-<version>-linux-amd64 xkey-linux-amd64
cp xkey-<version>-linux-arm64 xkey-linux-arm64
sudo xkey usb create /tmp/xkey.img --size 4G \
  --binary ./xkey-linux-amd64 --binary ./xkey-linux-arm64
sudo xkey usb create /dev/sdb --binary ./xkey-linux-amd64   # writes the whole device; --size ignored
```

`xkey-<version>-linux-<arch>` and its `-fips` file contain the desktop app,
and need GTK 3 and WebKitGTK 4.1 on each computer the drive is used on, also
for the command line. `xkey-cli-<version>-linux-<arch>` and its `-fips` file
are command line only and need no installed libraries. `xkey.sh` passes its
arguments on, so with a command-line file give it a command:
`./xkey.sh <command>`.

### `xkey usb status` — show image or device status

```bash
xkey usb status <device-or-image>
```

The argument is required (the help's `Use` line shows it in brackets, but
the command takes exactly one argument). Prints the type (image file or
block device), the total size, the FAT32 and LUKS2 sizes (computed from the
fixed 512 MB layout, not read from the partition table), the LUKS status
(`Unlocked` when the `xkey-usb-data` mapper is open, else `Locked`), and
the binaries found on the FAT32 partition. Binaries are only found for a
block device whose first partition is already mounted; for an image file
the line reads `(not detected)`. Does not require root.

### `xkey usb update` — refresh binaries and launcher

```bash
sudo xkey usb update <device-or-image> [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--binary` | stringArray | `[]` | Path to an xkey binary to include (repeatable). Defaults to the current binary |

Replaces binaries on the FAT32 partition and regenerates the launcher
script. Requires root.

```bash
sudo xkey usb update /tmp/xkey.img --binary ./xkey-linux-amd64
```

### Flashing an image

```bash
sudo dd if=/tmp/xkey.img of=/dev/sdX bs=4M status=progress
```

The image does not boot: it holds no bootloader, kernel or operating
system, only the FAT32 partition (marker, `xkey.sh`, `README.txt`,
binaries) and the LUKS2 data partition. To test it without a drive,
attach the image file as a raw disk to a virtual machine that runs its
own operating system and run `xkey.sh` from the first partition.

## Virtual CCID device

### `xkey usb device start` — start the virtual smartcard

```bash
sudo xkey usb device start [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--device-backend` | string | `software` | PKCS#11 backend: `software`, `tpm2`, `pkcs11` |
| `--transport` | string | `uhid` | USB transport: `uhid` (software HID emulation, any Linux) or `gadget` (real USB device, requires OTG hardware) |
| `--udc` | string | (auto-detect) | UDC controller name for gadget mode |

The three flags are bound to the keys `usb.device.backend`,
`usb.device.transport` and `usb.device.udc` of the CLI's global viper. Only
the flags set them: a config file or `XKEY_*` variable with these keys has
no effect.

Runs in the foreground until `Ctrl+C` or `SIGTERM`. Requires root or access
to `/dev/uhid`.

Local app access must be on (`usbDevicePKCS11Transport`,
`cmd/xkey/cmd/usb_device.go`). The device then uses the keys of the open,
unlocked xKey over its socket, and fails with `ErrUSBDeviceGUINotListening`
if none answers. With it off, which is the default, `start` fails with
`xkey/pkcs11: xkms service not initialized`: the command does not open the
keys itself. Under `sudo`, the settings file
(`$XDG_CONFIG_HOME/xkey/gui.json`) comes from the environment `sudo` passes
on, which is usually root's, so pass your own `HOME` and `XDG_CONFIG_HOME`.
The socket is normally looked up in your own runtime directory
(`/run/user/<your uid>`). Pass `XKEY_IPC_SOCKET` too if you set one (an
empty value counts as unset), or `XKEY_HOME` if your xKey runs with one:
its socket is then found from that home. See
[../pkcs11/cli.md](../pkcs11/cli.md).

```bash
xkey app-access enable          # once; then open (or restart) and unlock xKey
me=(HOME="$HOME" XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
    XKEY_IPC_SOCKET="$XKEY_IPC_SOCKET")
sudo "${me[@]}" xkey usb device start                        # UHID, software backend
sudo "${me[@]}" xkey usb device start --device-backend tpm2
sudo "${me[@]}" xkey usb device start --transport gadget
sudo "${me[@]}" xkey usb device start --transport gadget --udc dummy_udc.0
```

`xkey app-access enable` only writes the settings file; an xKey app that
is already open reads it at startup, so restart it after the command (the
Settings toggle in the app applies at once).

### `xkey usb device status` — show virtual device status

```bash
xkey usb device status
```

Prints UHID availability (`/dev/uhid`), USB gadget availability
(`/sys/kernel/config/usb_gadget`), the first UDC controller in
`/sys/class/udc` if there is one, whether any process has `/dev/uhid`
open (a heuristic: it does not see a device in gadget mode, and it counts
any other program that uses UHID), and the device name, serial, vendor ID and product ID of
`uhid` mode (gadget mode uses other values).

### `xkey usb device stop` — stop the running device

```bash
xkey usb device stop
```

`stop` does not reach into the other, already-running process (there is no
IPC channel between them) — it only prints the same instructions below.
Stop the running `xkey usb device start` directly:

```bash
sudo kill -TERM $(pgrep -f "xkey usb device start")
```

## Troubleshooting

- **`uhid: /dev/uhid not available`** — confirm `/dev/uhid` exists
  and is accessible (root, or membership in whatever group your
  distribution grants `/dev/uhid` access to).
- **"no unlocked xKey is listening"** — the device needs the open xKey's
  keys. Open and unlock xKey; under `sudo`, check that `XKEY_IPC_SOCKET`
  or `XKEY_HOME`, if you use one, reaches the command.
- **`xkey/pkcs11: xkms service not initialized`** — local app access is
  off. Run `xkey app-access enable`, open and unlock xKey, then start the
  device again.
- **`--transport gadget` fails to bind** (`gadget: configfs not available`,
  `gadget: UDC not found`) — needs ConfigFS and real OTG hardware with a
  UDC; `--udc` lets you pick one explicitly when auto-detection picks the
  wrong controller or more than one is present.
- **`usb create` fails on a real device** — `ValidateBlockDevice`
  refuses a target that looks like a mounted system disk
  (`ErrSystemDisk`); double-check the device path.
- **`usb: unmount failed`** — the FAT32 partition is still mounted on the
  directory in the message (`xkey-fat32-*` for `create`, `xkey-update-*` for
  `update`). Unmount it with `umount`, then remove the empty directory. Do not
  delete it while it is mounted.
