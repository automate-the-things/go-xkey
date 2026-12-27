# USB — User Guide

> **Status: NORMATIVE** · Feature: `usb` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Carrying xKey on a USB drive

If you want xKey — the binaries and all your encrypted keys and data — on
a single USB drive you can plug into different machines. The drive's
launcher, `xkey.sh`, starts only a file named `xkey-linux-amd64`,
`xkey-linux-arm64` or `xkey-linux-arm`, so copy the program to that name
first and pass it with `--binary` (without `--binary`, the program is
copied as `xkey`, which the launcher does not start):

```bash
cp "$(command -v xkey)" xkey-linux-amd64   # or -arm64 / -arm
sudo xkey usb create /tmp/xkey.img --size 4G --binary ./xkey-linux-amd64
```

`create` needs root and the host tools `sgdisk`, `partprobe`, `mkfs.vfat`,
`mount` and `umount`, plus kernel support for LUKS2 (dm-crypt) and the
kernel keyring. It refuses to
overwrite an image file that already exists.

This creates an image file with two parts: a small unencrypted partition
with the xkey program itself (one copy for each `--binary` you give) and a
launcher script, and a
larger encrypted partition (LUKS2, the same encryption xKey's optional
full-home encryption uses — see [`docs/luks/`](../luks/)) that holds everything
else. You'll be asked to set a passphrase for the encrypted part; write it
down somewhere safe, because there's no way to recover it if you forget.

Write the image to a real USB drive:

```bash
sudo dd if=/tmp/xkey.img of=/dev/sdX bs=4M status=progress
```

Or skip the intermediate file and write directly to the device (the drive's
full size is used, so `--size` doesn't apply):

```bash
sudo xkey usb create /dev/sdb --binary ./xkey-linux-amd64
```

Then, on the drive, run `xkey.sh` — it figures out which binary matches
the machine you're on and starts xKey with its data pointed at the drive
itself.

To update the binaries later (say, after upgrading xKey) without
recreating the whole drive:

```bash
cp xkey-<version>-linux-amd64 xkey-linux-amd64
sudo xkey usb update /dev/sdb --binary ./xkey-linux-amd64
```

Name the drive itself (here `/dev/sdb`; check yours with `lsblk`).
Updating the image file you wrote the drive from changes only that file,
not a drive already written from it.

`xkey.sh` looks for a file named `xkey-linux-amd64`, `xkey-linux-arm64` or
`xkey-linux-arm`, so copy the downloaded `xkey-<version>-linux-<arch>` file
to that name before you add it.

That file contains the desktop app. It starts only on a computer with GTK 3
and WebKitGTK 4.1 installed. For computers without them, use
`xkey-cli-<version>-linux-<arch>` instead: it has only the command line and
needs no installed libraries. Give `xkey.sh` a command then, for example
`./xkey.sh --help`.

Check a drive or image's sizes and whether its encrypted part is unlocked
(the list of binaries is shown only for a drive whose first partition is
already mounted):

```bash
xkey usb status /tmp/xkey.img
```

The small partition with the program is **not encrypted**: do not store
secrets on it. Always safely eject the drive before removing it.

The image does not boot: it holds no bootloader, kernel or operating
system. Its first partition holds only the `.xkey-home` marker, `xkey.sh`,
`README.txt` and the xKey binaries; the second holds the encrypted data.
To try an image without a drive, attach it as a raw disk to a virtual
machine that runs its own operating system, and run `xkey.sh` from the
first partition there, as you would on a real drive.

## Using xKey as a hardware smartcard

If you want an application that expects a real smartcard reader (OpenSC,
GnuPG, a browser's smartcard login, a VM you're passing a reader into) to
see xKey as one, start the virtual CCID device in gadget mode (see the end
of this section). The default `uhid` mode is a HID device that carries
smartcard messages, and an application must know this format to use it.
The device uses the keys of the
open, unlocked xKey app, so turn on local app access first, open and
unlock xKey, then start the device. Under `sudo`, pass your own `HOME`
and `XDG_CONFIG_HOME` (and `XKEY_IPC_SOCKET` or `XKEY_HOME`, if you set one) so the
device finds your settings and your xKey's socket:

```bash
xkey app-access enable
sudo HOME="$HOME" XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}" \
  XKEY_IPC_SOCKET="$XKEY_IPC_SOCKET" xkey usb device start
```

`xkey app-access enable` only writes the settings file. An xKey app that
is already open reads that file at startup, so restart it after the
command, or turn the setting on in the app's **Settings → Browser**, which
applies at once.

With local app access off, which is the default, `start` fails with
`xkey/pkcs11: xkms service not initialized`.

Leave it running. It does not present the PIV or OpenPGP certificates of
your xkey backend. Stop it with `Ctrl+C`, or from another
terminal:

```bash
sudo kill -TERM $(pgrep -f "xkey usb device start")
```

See basic device info and whether any program has `/dev/uhid` open (a
hint that the device is running; it does not see gadget mode):

```bash
xkey usb device status
```

If you're on hardware that supports acting as a real USB device (for
example, a Raspberry Pi Zero 2W plugged into another computer's USB port
via its OTG connector), you can present a genuine USB smartcard reader
that any OS recognizes without a custom driver:

```bash
sudo HOME="$HOME" XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}" \
  XKEY_IPC_SOCKET="$XKEY_IPC_SOCKET" xkey usb device start --transport gadget
```

This needs OTG-capable hardware; on an ordinary laptop or desktop, leave
`--transport` at its default (`uhid`).
