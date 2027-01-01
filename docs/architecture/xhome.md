# xhome - Unified Path Resolution

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `xhome` package's home and data-directory resolution, cited from `pkg/xhome/xhome.go`; cross-cutting, no feature folder.

The `xhome` package (`pkg/xhome`) provides unified path resolution for xKey. Every component -- CLI, GUI, LUKS, barrier, config loader -- resolves paths through a single `Home` value so that the data directory is never hard-coded in multiple places.

## Resolution Order

`Resolve()` probes four strategies in order and returns the first valid candidate (`resolve`, `pkg/xhome/xhome.go:161`):

| Priority | Strategy | Path | Notes |
|----------|----------|------|-------|
| 1 | `XKEY_HOME` env var | Value of the variable | Created with 0700 if it does not exist. Relative paths are resolved to absolute. |
| 2 | Binary directory marker | Directory containing the running binary | Only if a `.xkey-home` file exists in that directory (portable/USB mode). |
| 3 | User home | `~/.xkey/` | Created with 0700 on first use. |
| 4 | System fallback | `/etc/xkey/` | Read-only, last resort. |

If none of the strategies succeed, `Resolve()` returns `ErrHomeNotResolved`.

An `XKEY_HOME` with a `..` in it is resolved name by name, as the system does it
(`SystemPath`, `pkg/xhome/xhome.go`). A symbolic link is followed before the `..`
after it is applied. For example, when `/srv/link` leads to `/data/a`,
`/srv/link/../xkey` is `/data/xkey` and not `/srv/xkey`. Each name before the last
`..` must exist. Names after it can be missing, and `Resolve()` then creates them.
If the path cannot be resolved, `Resolve()` returns a `ResolveError` and tries no
other strategy. An `XKEY_HOME` without a `..` is only made absolute, and links in
it stay as they are.

## Directory Layout

Once a root is resolved, the CLI keeps its files in these places beneath it:

```
<root>/
  config.yaml      # ConfigPath()   - application configuration
  xkey.luks        # LUKSPath()     - LUKS2 encrypted container
  devices.yaml     # paired device configs (getDevicesConfigPath, cmd/xkey/cmd/device.go)
  backups/         # default `xkey backup` directory (see the API Reference below)
  data/            # DataDir()      - barrier-encrypted data
    trust/         # public CA certificates (`xkey trust`, the same <data>/trust the GUI opens)
```

`Home` also has `TrustDir()`, `CADir()` and `DevicesDir()` (`<root>/trust`,
`<root>/ca`, `<root>/devices`, below), but no code outside `pkg/xhome` calls
them, so none of those directories is used.

## API Reference

### Resolve

```go
func Resolve() (*Home, error)
```

Probes the resolution strategies in order and returns a `Home` pointing at the first valid directory. Directories for strategies 1 and 3 are created automatically with 0700 permissions if they do not exist.

### ResolveForUser

```go
func ResolveForUser(homeDir string) (*Home, error)
```

Probes the same strategies in the same order, but evaluates strategy 3
(`~/.xkey/`) against `homeDir` instead of the current process's home. A
command running under `sudo` passes the invoking user's home (looked up from
`SUDO_USER`) so that it shares state with that user's own session rather
than with root's; `XKEY_HOME` and the portable marker still take precedence.
An empty `homeDir` skips strategy 3. `xkey device` uses it for the shared
`devices.yaml`.

### ResolveExisting

```go
func ResolveExisting() (*Home, error)
```

Probes the same strategies in the same order but never creates a directory:
a candidate wins only if it already exists. Read-only commands use it.

### ResolvePlanned

```go
func ResolvePlanned() (*Home, error)
```

Returns the home `Resolve` would return, but creates nothing: a missing
`XKEY_HOME`, or a missing `~/.xkey/` that `Resolve` could create, is returned
as it would be once created. Unlike `ResolveExisting`, a missing `~/.xkey/`
does not yield to `/etc/xkey/`. An `XKEY_HOME` that `Resolve` could not create
is an error. The desktop app uses it to find the home without creating it.

### Login store helpers

```go
func MakeStorage(dataDir string, open func() error) error
func CheckStorage(dataDir string, open func() error) error
func RestoreLoginStore(dataDir string) error
func IsForeignDirError(err error) bool
```

`MakeStorage` makes the storage in a data directory that already holds the login
store. `CheckStorage` reports the `ForeignEntriesError` that `MakeStorage` would
return, and moves nothing. `RestoreLoginStore` puts back a login store that an
interrupted `MakeStorage` left beside the data directory. `IsForeignDirError`
reports whether the storage engine refused a directory it did not make.

### Constants

| Constant | Value |
|----------|-------|
| `EnvHome` | `"XKEY_HOME"` |
| `MarkerFile` | `".xkey-home"` |
| `AuthDirName` | `"auth"` (the segment `AuthDir()` appends to the data directory). While `xkey barrier init` or the setup wizard makes the storage, the directory can have the name `<data directory>.login-store` for a moment; a later start puts it back when the run was interrupted (`MakeStorage`, `RestoreLoginStore`) |

### Home

```go
type Home struct {
    Root string // Resolved root directory
}
```

**Path accessors** (all return `filepath.Join(Root, ...)`):

| Method | Returns |
|--------|---------|
| `ConfigPath()` | `<root>/config.yaml` |
| `DataDir()` | `<root>/data` |
| `AuthDir()` | `<root>/data/auth` (registered servers and login tokens) |
| `TrustDir()` | `<root>/trust` |
| `CADir()` | `<root>/ca` |
| `DevicesDir()` | `<root>/devices` |
| `LUKSPath()` | `<root>/xkey.luks` |
| `MountPoint()` | `<root>` (the root itself) |

**Directory creators** (create with 0700 if missing, return the path):

| Method | Creates |
|--------|---------|
| `EnsureDataDir()` | `<root>/data` |
| `EnsureTrustDir()` | `<root>/trust` |
| `EnsureCADir()` | `<root>/ca` |
| `EnsureDevicesDir()` | `<root>/devices` |

### Test Helpers

```go
func SetRoot(dir string)  // Override resolved root for testing
func ResetRoot()           // Clear the override
```

`SetRoot` takes priority over all strategies including `XKEY_HOME`. Always pair with `ResetRoot` in test cleanup.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `XKEY_HOME` | Overrides all other resolution strategies. The directory is created if it does not exist. Relative paths are resolved to absolute. |
| `XKEY_DATA_DIR` | Names the data directory, for the CLI and the desktop app. See the next section. |

## CLI Data Directory Chain

The `xkey` CLI never hard-codes `~/.xkey/data`. The command groups in the second
table below resolve the data directory through one chain in
`cmd/xkey/cmd/datadir.go`, then append their own feature segment. Some commands do not
use the chain and open their storage in `Home.DataDir()`, so `XKEY_DATA_DIR` does
not move it: `xkey fido2 --storage barrier` (its barrier), `xkey extension
serve`, `xkey ssh` on its local store, and the `xkey device` commands that open the
barrier for a pairing key.

| Priority | Source | Notes |
|----------|--------|-------|
| 1 | The group's `--data-dir` flag | Only `pin`, `barrier`, `secret-service`, `acme enroll` and `acme endorse` expose one (`pin.go`, `barrier.go`, `secret_service.go`, `acme_enroll.go`, `acme_endorse.go` in `cmd/xkey/cmd`). |
| 2 | `XKEY_DATA_DIR` env var | Used as given (cleaned), whether or not it exists. |
| 3 | `Home.DataDir()` | `<root>/data` under the home resolved by the order above. |

The chain has a creating variant (`resolveDataDir`, used by commands that
initialise state) and a non-creating variant (`resolveDataDirExisting`,
used by read-only commands so that inspecting state never manufactures an
empty data directory). Feature groups obtain `<dataDir>/<feature>` from
`featureDataDir` / `featureDataDirExisting`.

The desktop app uses `XKEY_DATA_DIR`, else the home's data directory
(`dataDir`, `pkg/gui/app.go`). When the home is an encrypted volume, it refuses
a data directory outside that volume. `XKEY_DATA_DIR` moves no data: the app
logs a warning when the directory in use is empty and the one in the home holds
data.

| Group | Location | Variant |
|-------|----------|---------|
| `pin` | `<dataDir>/pin` | creating for `set-*`, existing for reads |
| `barrier`, `secret-service` | `<dataDir>` | creating |
| `extension` | `<dataDir>/extension/pairing.json` | creating for `host`, existing for `unpair` / `pair-status` |
| `trust` (and `browser launch`) | `<dataDir>/trust` (`trustStoreDir`), unless the config key `trust.store_path` names another directory | creating (the store creates itself on open) |
| `auth` | `<dataDir>/auth` | creating (the storage backend creates itself on open); existing when another command looks up a stored login |
| `agent` / `device enroll` | `<dataDir>/agent` | creating |
| `backup` / `device sync` | `<dataDir>` | creating |
| `password` (and the FIDO2 password store) | `<dataDir>/staticpw` | creating |
| `fido2` | `<dataDir>/fido2` | creating |
| `piv` | `<dataDir>/piv` | creating |
| `tpm`, `acme enroll`, `acme endorse` | `<dataDir>/tpm` | creating |
| `oath`, the OIDC token and AWS session stores | the secret-store backend opened over `<dataDir>` (`resolveSecretStoreBackend`) | creating |

Because they share the chain, all of these groups honour `XKEY_HOME`, the
portable `.xkey-home` marker, and `XKEY_DATA_DIR` identically. No config key moves
the data directory: the config file has no `data_dir` key, and only
`--data-dir`, `XKEY_DATA_DIR`, `XKEY_HOME` and the `.xkey-home` marker do.
A test in the CLI package (`TestNoAdHocDataDirLiterals`, `cmd/xkey/cmd/datadir_adoption_test.go:724`) fails the build
if any command source outside `datadir.go` spells the data directory by
hand.

The TPM settings in a config file do not treat an unreachable file as a missing
one. Only a file that does not exist gives the defaults. A file that exists but
cannot be reached or read is refused (`mergeFile`,
`internal/tpmparams/tpmparams.go`): the desktop app does not open the TPM, and
`xkey acme enroll` fails with a config load error.

The home **root** is addressed the same way. `backup` keeps its default
directory at `<root>/backups` and `device` keeps the shared `devices.yaml`
at `<root>/devices.yaml`, both under `Resolve()` (or `ResolveForUser` under
`sudo`), never under `$HOME/.xkey` directly. A companion gate
(`TestNoAdHocHomeRootLiterals`) fails the build on a quoted `".xkey"` path
segment in any command source (`datadir_adoption_test.go:733`).

## Binary Directory Marker

For portable or USB deployments, place an empty `.xkey-home` file next to the xkey binary:

```
/mnt/usb/
  xkey              # binary
  .xkey-home        # marker file (can be empty)
  config.yaml
  devices.yaml
  data/
    trust/
```

When the binary detects this marker in its own directory, it uses that directory as the xKey home without requiring environment variables or a user home directory.

## Errors

| Error | Description |
|-------|-------------|
| `ErrHomeNotResolved` | No strategy found a valid directory |
| `ErrRootNotDirectory` | Resolved path exists but is not a directory. Declared, but no code returns it |
| `ErrRootNotAccessible` | Resolved directory cannot be read. Declared, but no code returns it |
| `ResolveError` | Wraps a failed resolution attempt with strategy name, path, and underlying error |
| `ErrLoginStoreConflict` | The login store was not moved, because its new name is taken |
| `ForeignEntriesError` | The data directory cannot become xKey storage, because it holds more than the login store |

## Usage Examples

### Basic resolution

```go
home, err := xhome.Resolve()
if err != nil {
    log.Fatal(err)
}
fmt.Println("Config:", home.ConfigPath())
fmt.Println("Data:  ", home.DataDir())
```

### Ensure directories exist before writing

```go
home, _ := xhome.Resolve()

dataDir, err := home.EnsureDataDir()
if err != nil {
    return fmt.Errorf("creating data dir: %w", err)
}
// Write files into dataDir
```

### Override for testing

```go
func TestMyComponent(t *testing.T) {
    dir := t.TempDir()
    xhome.SetRoot(dir)
    t.Cleanup(xhome.ResetRoot)

    home, err := xhome.Resolve()
    // home.Root == dir
}
```

## See Also

- [xkey Configuration](../configuration/README.md) - Application configuration
- [xkey Architecture](app-architecture.md) - System design and component layout
- [LUKS2 Encrypted Storage](../luks/) - LUKS container at `LUKSPath()`
- [Seal](../seal/) - Barrier and LUKS auto-unseal via TPM
