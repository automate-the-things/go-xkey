# LUKS2 Encrypted Storage — CLI

> **Status: NORMATIVE** · Feature: `luks` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

All LUKS commands live under `xkey luks2` and require root (directly, or via
`sudo`). They are exempt from the ordinary unlock gate described below —
they *are* the commands that manage the volume the gate checks.

The default container is `<home>/xkey.luks`, that is `~/.xkey/xkey.luks`
(or `$XKEY_HOME/xkey.luks`), and the default mount point is the home
itself, `~/.xkey` (`pkg/xhome/xhome.go`). Every `luks2` command resolves
the home from the environment it runs in: under `sudo`, `HOME` is usually
root's, so the defaults become `/root/.xkey/...`. Pass your own home
(`sudo XKEY_HOME="$HOME/.xkey" xkey luks2 ...`), or give
`--path` and `--mount-point` explicitly. The exception is `migrate`: it has
no `--mount-point`, its `--path` names the new container and `--source-path`
the existing one, and its mount point always comes from the home, so under
`sudo` it always needs `HOME` or `XKEY_HOME` (`cmd/xkey/cmd/migrate.go`).
The examples below assume one of these.

The unlock gate sees only the default path. A container made with `--path`
elsewhere is not detected by the gate, and every later `luks2` command
needs the same `--path` (for `migrate`, the same `--source-path`).

## The unlock gate (every other command)

Every `xkey` command **other than** `luks2 *`, `barrier *`, `pin *`, `usb *`,
`provision *` (the groups in `luksExemptGroups`) and the Chrome
native-messaging host `extension host` (see `isLUKSExempt`,
`cmd/xkey/cmd/root.go`) passes through `checkLUKSVolume()` before it runs.
Exemption is decided by command group, walking up the parent chain, so a
leaf that merely shares a name with an exempt command (`piv status`,
`extension status`) is still gated:

- No container at the default path (`~/.xkey/xkey.luks` does not exist): no-op, the
  command runs against the plain data directory exactly as it always has.
- Container exists and is already mounted: no-op, the command runs.
- Container exists but its mount state cannot be determined: the command
  fails (`ConfigError`, operation `check_mounted`) rather than treating the
  volume as unmounted.
- Container exists, is not mounted, and the process is not root:

  ```
  Encrypted storage detected at /home/you/.xkey/xkey.luks
  Run with sudo to unlock: sudo xkey luks2 unseal
  ```

  and the command exits with an error matching
  `errors.Is(err, xkms.ErrLUKSVolumeLocked)` — the same sentinel the GUI
  reports for the identical condition. `errors.Is(err,
  luks.ErrPermissionDenied)` also matches, for the more specific cause.
- Container exists, is not mounted, process is root: prompts
  `Encrypted storage detected. Enter passphrase to unlock:` on stderr,
  unlocks and mounts, then the command runs. A failed read or unlock
  returns a `ConfigError` wrapping `ErrLUKSPassphraseRead` or
  `ErrLUKSUnlockFailed`.

## seal — create an encrypted container

```bash
sudo xkey luks2 seal [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--size` | Container size (e.g. `100M`, `1G`, `500M`) | `100M` |
| `--path` | Custom LUKS file path | `~/.xkey/xkey.luks` |
| `--mount-point` | Custom mount point | `~/.xkey` |
| `--unseal` | Unlock immediately after creating | `false` |
| `--skip-migrate` | Do not migrate existing plaintext data into the new container | `false` |

```bash
sudo xkey luks2 seal                              # 100MB, default paths
sudo xkey luks2 seal --size 500M
sudo xkey luks2 seal --size 1G --path /secure/mydata.luks
sudo xkey luks2 seal --mount-point /mnt/xkey
echo -e "mypassphrase\nmypassphrase" | sudo xkey luks2 seal   # scripted (passphrase + confirmation)
```

Process: prompts for passphrase with confirmation → waits for a running write
to the data directory and locks the directory → checks it for existing data →
creates a sparse file of the requested size → formats it LUKS2 → creates an ext4
filesystem inside → migrates the existing plaintext data from the mount point →
leaves the container locked, or unlocks and mounts it with `--unseal`. With
`--skip-migrate`, `seal` does not wait, lock, check or migrate.

The data directory is the mount point. The rest of this section is about `seal`
without `--skip-migrate`:

- **The wait.** `seal` waits up to 30 seconds for a password import in the xKey
  app to end its write. If the write still runs then, `seal` fails: no volume was
  created and no data was moved. Close the app or let the import end, then run
  the command again. Ctrl+C (SIGINT) or SIGTERM ends the wait with the same
  result.
- **A signal later.** From the creation on, a signal ends the command at once,
  without a clean-up. The new container, the staging copy of your data or a
  mounted volume can stay behind. See
  [user.md](user.md#if-seal-or-import-data-is-interrupted-partway-through).
- **A missing data directory.** `seal` creates it with mode 0700 and owner root,
  and locks it. Without `--unseal` it stays behind, empty unless the container is
  in it. If no volume is created, `seal` removes it again. This is about a
  directory given with `--mount-point`: every `xkey` command creates a missing
  home when it starts, and that one stays. If the directory cannot be created,
  `seal` fails before it creates the volume.
- **The lock.** `seal` holds it until the command ends, so also during the mount
  of `--unseal`. Until then a password import in the app saves nothing there.

## unseal — unlock and mount

```bash
sudo xkey luks2 unseal [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--path` | Custom LUKS file path | `~/.xkey/xkey.luks` |
| `--mount-point` | Custom mount point | `~/.xkey` |

```bash
sudo xkey luks2 unseal
sudo xkey luks2 unseal --path /secure/mydata.luks
echo "mypassphrase" | sudo xkey luks2 unseal   # scripted
```

## lock — unmount and close

```bash
sudo xkey luks2 lock [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--path` | Custom LUKS file path | `~/.xkey/xkey.luks` |
| `--mount-point` | Custom mount point | `~/.xkey` |

```bash
sudo xkey luks2 lock
```

## import-data — copy existing data into an already-created container

```bash
sudo xkey luks2 import-data [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--source` | Source directory to import from | `~/.xkey` |
| `--path` | LUKS file path | `~/.xkey/xkey.luks` |
| `--cleanup` | Remove the original plaintext data after a successful import | `false` |
| `--backup` | With `--cleanup`, rename the source directory to `<source>-backup` (replacing any earlier `<source>-backup`) instead of deleting it | `false` |
| `--unseal` | Unlock the volume at `--mount-point` after import/cleanup, in the same elevated command | `false` |
| `--mount-point` | Final mount point used with `--unseal` | `~/.xkey` |

`import-data` copies every file and directory under `--source` into the volume,
except the container itself. So the source can hold the container, as the default
source `~/.xkey` does with the default container `~/.xkey/xkey.luks`. `--cleanup`
leaves the container where it is, with and without `--backup`. `--backup` fails
if the container is in the earlier `<source>-backup`, which it would replace.

`import-data` refuses a source with a link to a directory in it. It names the
link, and nothing is copied or removed. Replace the link with the directory, or
move it out of the source. For a link to a file, it copies the content of the
file. `--source` itself can be a link to a directory.

In these examples the data to import is in `~/xkey-import`:

```bash
sudo xkey luks2 import-data --source ~/xkey-import --path ~/.xkey/xkey.luks --cleanup
sudo xkey luks2 import-data --source ~/xkey-import --path ~/.xkey/xkey.luks --cleanup --backup
sudo xkey luks2 import-data --source ~/xkey-import --path ~/.xkey/xkey.luks --cleanup --unseal --mount-point ~/.xkey
```

Unlike `seal`, which migrates data into a container it just created,
`import-data` targets a container that already exists: it unlocks the
volume at a temporary mount point (not `--mount-point`), copies `--source`
into it with `Volume.CopyDataToVolume`, and locks it again before any
`--cleanup`/`--unseal` step runs — this ordering closes the window in which
a still-running application could recreate plaintext data in `--source`
between cleanup and the final mount. After `--cleanup`, `--source` is
a directory that is empty or holds only the container, so the volume can be
mounted on it.

When `--source` is the data directory of a running xKey app, `import-data` waits
until a password import in the app has ended the write in progress, and only then
starts to copy. Until the command ends, a password import in the app saves
nothing there: it stops and reports the entries it did not import as failed.
After `--cleanup`, the app refuses password imports into the directory that is
left. Fails
with `ImportDataError` if
`--source` does not exist or is empty, or if the LUKS volume at `--path`
does not exist yet (create it first with `luks2 seal`). A source that holds only
the container does not count as empty, so a second run after `--cleanup` does not
fail for that reason. Requires root.

## migrate — move to a new or larger container

```bash
sudo xkey luks2 migrate [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--size` | New container size | 2x current |
| `--path` | New container path | same as current |
| `--source-path` | Source container path | `~/.xkey/xkey.luks` |
| `--keep-old` | Keep old container as `.old` backup | `false` |
| `--wipe` | Securely wipe the old container after migration | `false` |
| `--wipe-standard` | `nist` \| `dod3` \| `dod7` | `dod3` |

```bash
sudo xkey luks2 migrate                        # double the size
sudo xkey luks2 migrate --size 500M
sudo xkey luks2 migrate --path /new/location.luks
sudo xkey luks2 migrate --keep-old
sudo xkey luks2 migrate --wipe --wipe-standard dod7
```

`migrate` locks both containers after the copy, before it removes or wipes
the old one. If only the old container does not lock, that is a warning and
the migration goes on. If the new container does not lock, the command fails
with a `MigrateError` (operation `lock_new`), and the old container is
neither removed nor wiped, with or without `--wipe`. The output names the old
container's path and its `.old` name, and the temporary mount point of the
new container. Lock the new container with the `luks2 lock` command that the
output shows, check its contents, then remove the old container yourself.

A temporary mount point (`xkey-migrate-old-*` or `xkey-migrate-new-*` in the
temporary directory) that is still mounted is left in place with a warning,
because removing it would remove the contents of the container. Lock it with
`xkey luks2 lock --path <container> --mount-point <directory>`, then remove
the empty directory.

## wipe — securely destroy a container

```bash
sudo xkey luks2 wipe [flags]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--standard` | `nist` \| `dod3` \| `dod7` | `dod3` |
| `--force` | Skip the "type DESTROY to confirm" prompt | `false` |
| `--path` | Custom LUKS file path | `~/.xkey/xkey.luks` |
| `--mount-point` | Custom mount point | `~/.xkey` |

```bash
sudo xkey luks2 wipe                     # DoD 3-pass, prompts for confirmation
sudo xkey luks2 wipe --standard nist     # fastest
sudo xkey luks2 wipe --standard dod7     # most thorough
sudo xkey luks2 wipe --force             # scripting
```

Wipe standards: `nist` (NIST SP 800-88 Rev 1, single random pass — fastest,
recommended for SSDs with TRIM), `dod3` (DoD 5220.22-M, zeros → ones →
random — default), `dod7` (DoD 5220.22-M ECE, extended 7-pass — slowest,
most thorough).

## Automation

```bash
# systemd unit to auto-unlock on boot (prompts for the passphrase on the console)
[Unit]
Description=xkey LUKS Unlock
After=local-fs.target

[Service]
Type=oneshot
Environment=XKEY_HOME=/home/you/.xkey
ExecStart=/usr/local/bin/xkey luks2 unseal
StandardInput=tty-force

[Install]
WantedBy=multi-user.target
```

The unit runs as root, so without `XKEY_HOME` it would look for
`/root/.xkey/xkey.luks`. `StandardInput=tty-force` makes `unseal` prompt on
the console at boot; it does not read a stored passphrase.

For an unattended, hardware-backed alternative see the GUI's TPM
auto-unseal (`docs/seal/`, `AutoUnsealService`) — it does not use this
systemd unit.

## Troubleshooting

- **"Encrypted storage detected ... Run with sudo to unlock"** — expected
  when a non-root invocation hits a locked, configured volume; run the
  suggested `sudo xkey luks2 unseal`, or re-run your original command as
  root.
- **"unseal: check_volume: no encrypted volume found"**,
  **"import-data: validate: LUKS volume does not exist"**,
  **"migrate: no source container found"** or
  **"wipe: check_container: no container found"** — no container at
  the expected path;
  check `ls -la ~/.xkey/xkey.luks` or pass `--path`.
- **"Volume already unlocked and mounted at …"** from `unseal` — not an
  error: the volume is already open and `unseal` succeeds without doing
  anything.
- **"Device or resource busy"** — the container is already open/mounted
  (possibly by another process); run `sudo xkey luks2 lock` first, or — if a
  second process legitimately needs to use an already-mounted volume —
  that is exactly what `Backend.Attach` (architecture.md) is for; no
  command-line action needed.
- **Wrong passphrase** — the unlock fails; retry.
- **"luks: encrypted container already exists"** from `seal` — a container
  is already at `--path`; use `luks2 import-data` to put data into it, or
  `luks2 wipe` first to destroy it.
- **Kernel keyring preflight failure** (`luks.KeyringError`, matching
  `luks.ErrKeyringUnavailable`; `migrate` reports it as operation
  `keyring_preflight`) — every operation that creates or unlocks a volume
  needs `add_key`/`keyctl`/`request_key`, which a
  container's default seccomp profile (Docker) blocks even with
  `--cap-add SYS_ADMIN`; allow those three syscalls in a custom profile or
  run on the host.
