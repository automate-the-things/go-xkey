# Upgrading xkey

> **Status: REFERENCE** · Last verified: 2026-12-25
> How to replace the xkey binary with a new release: back up, verify, install, check, and go back.

No code or test checks that data written by one release opens with another.
An upgrade can therefore fail in ways no check below catches. Keep the old
binary and a copy of the home until the new release has run.

## 1. Back up

Take both: an `xkey backup create` file and a copy of the home directory.

### `xkey backup create`

```bash
xkey backup create --password-stdin < password.txt
xkey backup list
```

`xkey backup create` (`cmd/xkey/cmd/backup.go`) writes an encrypted file,
by default `$XKEY_HOME/backups/backup-<timestamp>.xkb` (`--output` overrides).
It holds only:

- the trust store certificates (`--trust-store`, default `<home>/data/trust`);
- OATH credentials (`--oath-store`; the barrier store when a barrier is
  initialized, else `<home>/data/oath.json`);
- static passwords (`--password-store`, default `<home>/data/staticpw`).

Its limits:

- It does not hold FIDO2 credentials, the configuration file, the LUKS
  container, barrier state or CA material (`backupCASkipReason`: xkmsd serves
  it).
- Without `--password-stdin` or `XKEY_BACKUP_PASSWORD`, it generates a random
  key and prints it once in hex. Without that key the file cannot be read.
- It fails, rather than writing an empty file, when every store is empty or
  unreachable.
- When the OATH store is barrier-encrypted, give the barrier password with
  `--barrier-password-stdin`, `--barrier-password-file` or
  `XKEY_BARRIER_PASSWORD`. A `tpm2` barrier made by `xkey barrier init` opens
  for `xkey oath` only through an enrolled
  TPM auto-unseal policy (`xkey tpm policy auto-unseal`); the barrier password
  does not open it.
- Once `xkey barrier init` has run, `xkey backup create` (and `restore`)
  fails with `ErrBackupBarrierEncrypted` unless both `--trust-store` and
  `--password-store` are given: the trust and password stores have no
  barrier-backed CLI path, so it refuses to back up stale plaintext copies of
  them. An explicit path takes that store out of the barrier.
- Backups in format version 1 or 2 are refused by this code and never
  migrated.

Check that a backup opens without restoring it:

```bash
xkey backup contents <file> --password-stdin < password.txt
```

### Copy the home directory

Stop everything that uses the home, then copy it. For the service on
[deployment.md](deployment.md):

```bash
sudo systemctl stop xkey
sudo tar -C /var/lib/xkms -cpf xkey-home-before-upgrade.tar xkey
sudo cp -p /etc/xkms/xkey.yaml xkey.yaml.before-upgrade
```

For a desktop user, the home is `$XKEY_HOME` or `~/.xkey`
([architecture/xhome.md](../architecture/xhome.md)). The copy holds what
`backup create` leaves out, including `data/fido2`. Barrier-encrypted data
stays encrypted in the copy; it opens only with the same barrier password or
unseal method.

## 2. Download and verify the release

The release workflow (`.github/workflows/release.yml`) publishes, for each
`v<version>` tag, Linux binaries for `amd64` and `arm64` in four variants:

| Asset | Build |
|---|---|
| `xkey-<version>-linux-<arch>` | standard: desktop app and command line, needs GTK 3 and WebKitGTK 4.1 |
| `xkey-<version>-linux-<arch>-fips` | standard, FIPS 140-3 capable |
| `xkey-cli-<version>-linux-<arch>` | CLI only: the `nogui` tag, links no Wails or WebKit |
| `xkey-cli-<version>-linux-<arch>-fips` | CLI only, FIPS 140-3 capable |

The `xkey-cli` assets are the command line only, static, and need no other
package: **a server takes `xkey-cli`**. The other two hold the desktop app as
well, and **do not start at all, not even for a command, without GTK 3 and
WebKitGTK 4.1**. Install those before you replace the binary:

```bash
sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0   # Debian 12, Ubuntu 24.04 or later
sudo dnf install gtk3 webkit2gtk4.1               # Fedora
```

All four are built with the tag set `XKEY_RELEASE_TAGS`
(`pkcs8,tpm2,pkcs11,awskms,gcpkms,azurekv,vault,frost,ble`), so each one has the
phone commands over Bluetooth. `go version -m <binary>` prints the tags of a
binary: `production` stands for the desktop app, `ble` for Bluetooth.

**If you replace an older binary, check which asset it was.** Up to
`v0.67.29-alpha` every asset was a CLI, also the ones named
`xkey-<version>-linux-<arch>`, and ran without GTK. On a server that has one of
those, change to `xkey-cli-<version>-linux-<arch>`, which is a CLI as well.
Some older releases have no Bluetooth in any asset either
([release.md](../release.md#the-binaries)).

`<version>` is the tag without its leading `v`. Each binary has a
`<asset>.sha256` file, the output of `sha256sum`, and an SBOM,
`<asset>.cdx.json` ([release.md](../release.md#the-sbom-files)). Tags with `alpha`, `beta` or
`rc` in the version are published as pre-releases.

The workflow publishes no signature or attestation, and the SBOM is not signed
either. The `.sha256` file shows the download is intact; it comes from the same release, so it does not prove
who built the binary.

```bash
asset=xkey-cli-<version>-linux-amd64
gh release download v<version> --repo automate-the-things/go-xkey \
  --pattern "$asset" --pattern "$asset.sha256"
sha256sum -c "$asset.sha256"
```

## 3. Replace the binary

Keep the old binary, then install the new one:

```bash
sudo cp -p /usr/bin/xkey /usr/bin/xkey.previous
sudo install -m 755 "$asset" /usr/bin/xkey
xkey version
```

## 4. `xkey luks2 migrate` is not an upgrade step

No xkey command converts data from one release to the next. The only
`migrate` command is `xkey luks2 migrate` (`cmd/xkey/cmd/migrate.go`). It
moves the data in the LUKS container to a new container, to make it larger
(`--size`, default twice the current size) or to move it (`--path`). It needs
root. The old container is renamed to its path plus `.old` and then removed,
kept with `--keep-old`, or overwritten with `--wipe` (`--wipe-standard`
`nist`, `dod3` or `dod7`, default `dod3`). Use it when the container is full,
not because the release changed. Its flags are in
[luks/cli.md](../luks/cli.md).

## 5. Check the result

```bash
sudo systemctl start xkey
systemctl status xkey
journalctl -u xkey -e
xkey backup contents <file> --password-stdin < password.txt
```

Then sign in with a FIDO2 credential made before the upgrade. A
credential that no longer works means the new release does not read the old
`data/fido2`: go back.

## 6. Go back

```bash
sudo systemctl stop xkey
sudo install -m 755 /usr/bin/xkey.previous /usr/bin/xkey
sudo rm -rf /var/lib/xkms/xkey
sudo tar -C /var/lib/xkms -xpf xkey-home-before-upgrade.tar
sudo install -m 640 -o root -g xkms xkey.yaml.before-upgrade /etc/xkms/xkey.yaml
sudo systemctl start xkey
```

Restore the home copy, not only the binary: the new release may have written
data the old one cannot read. To bring back only the trust store, OATH
credentials and static passwords, use `xkey backup restore <file>`. It merges
the backup into the current stores and skips entries that already exist.
