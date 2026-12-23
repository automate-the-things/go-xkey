# USB — CLI

> **Status: NORMATIVE** · Feature: `usb` · Module: `go-xkey` · Last verified: 2026-12-23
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
confirmation); an empty or mismatched passphrase is refused. Requires root.

Each binary is copied under its own file name, and the `xkey.sh` launcher
runs only `xkey-linux-amd64`, `xkey-linux-arm64` or `xkey-linux-arm`
(`pkg/usb/launcher.go`). Copy a release asset, `xkey-<version>-linux-<arch>`,
to that name first:

```bash
cp xkey-<version>-linux-amd64 xkey-linux-amd64
cp xkey-<version>-linux-arm64 xkey-linux-arm64
sudo xkey usb create /tmp/xkey.img --size 4G
sudo xkey usb create /tmp/xkey.img --size 4G \
  --binary ./xkey-linux-amd64 --binary ./xkey-linux-arm64
sudo xkey usb create /dev/sdb                 # writes the whole device; --size ignored
```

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

The keys come from the local app access setting
(`usbDevicePKCS11Transport`, `cmd/xkey/cmd/usb_device.go`). Off (the
default): the device opens the keys in this process. On: it uses the keys of
the open, unlocked xKey over its socket, and fails with
`ErrUSBDeviceGUINotListening` if none answers. It never falls back. Under
`sudo`, both the settings file (`$XDG_CONFIG_HOME/xkey/gui.json`) and the
socket path come from the environment `sudo` passes on, which is usually
root's. Set `XKEY_IPC_SOCKET` to reach your own GUI's socket. See
[../pkcs11/cli.md](../pkcs11/cli.md).

```bash
sudo xkey usb device start                                   # UHID, software backend
sudo xkey usb device start --device-backend tpm2
sudo xkey usb device start --transport gadget
sudo xkey usb device start --transport gadget --udc dummy_udc.0
```

### `xkey usb device status` — show virtual device status

```bash
xkey usb device status
```

Prints UHID availability (`/dev/uhid`), USB gadget availability
(`/sys/kernel/config/usb_gadget`), the first UDC controller in
`/sys/class/udc` if there is one, whether a CCID device process is
running, and the device name, serial, vendor ID and product ID.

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

- **"device not available" / UHID errors** — confirm `/dev/uhid` exists
  and is accessible (root, or membership in whatever group your
  distribution grants `/dev/uhid` access to).
- **"no unlocked xKey is listening"** — local app access is on, so the
  device wants the open xKey's keys. Open and unlock xKey, or run `xkey
  app-access disable` to use in-process keys.
- **`--transport gadget` fails to bind** (`gadget: configfs not available`,
  `gadget: UDC not found`) — needs ConfigFS and real OTG hardware with a
  UDC; `--udc` lets you pick one explicitly when auto-detection picks the
  wrong controller or more than one is present.
- **`usb create`/`usb update` fail on a real device** — `ValidateBlockDevice`
  refuses a target that looks like a mounted system disk
  (`ErrSystemDisk`); double-check the device path.
