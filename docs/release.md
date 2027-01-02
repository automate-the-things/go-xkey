# Releases

> **Status: REFERENCE** · Last verified: 2027-01-02
> How `main` is released: `.github/workflows/release-on-push.yml` tags `main`'s head as an `-alpha` after a green CI run (a waiting run that a newer one replaces, and a commit older than the highest tag, get none), and `.github/workflows/release.yml` builds and publishes it. SPEC row `release`.

## Release on push

Each CI run that succeeds for a push to `main` publishes the commit it tested
as an `-alpha` release (`.github/workflows/release-on-push.yml`): at most one
alpha per green CI run of `main`'s head, not one per commit. A commit that was
not the head of its push, or whose CI did not pass, gets no alpha of its own; the
next green push contains it. Release runs wait for each other, and one that
waits is replaced by the next that arrives, so a green run may get no alpha.
That is normal and no failed release. Older commits are never tagged afterwards.

The version is the highest `v*` tag with its pre-release dropped and PATCH
incremented (`v0.67.1-alpha` gives `v0.67.2-alpha`). The workflow publishes
nothing, and succeeds, when:

- the tested commit already has a `v*` tag, such as a release cut by hand
  (for an alpha without a release, see
  [When the dispatch failed](#when-the-dispatch-failed));
- the tested commit is not a descendant of the highest tag's commit: a higher
  version never names older code.

With no `v*` tag at all the run fails: the first release is cut by hand.

The workflow signs an annotated tag, verifies the signature, pushes the tag
with the job token, and dispatches `.github/workflows/release.yml` on it, which
builds the binaries and publishes the release. A tag is never forced or moved:
if the name is already taken, the push and the run fail. The workflow needs no
secret or variable of its own.

### The tag signature

The tag is signed keyless with [gitsign](https://github.com/sigstore/gitsign),
under the workflow's own OIDC identity, and the signature is recorded in the
public Rekor transparency log. If the signature does not verify within about
two minutes, the run fails and pushes nothing. To check a tag, install gitsign
and run, in a clone that has the tag:

```bash
gitsign verify-tag \
  --certificate-identity=https://github.com/automate-the-things/go-xkey/.github/workflows/release-on-push.yml@refs/heads/main \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  v0.67.2-alpha
```

Tags cut by hand, and the alphas up to `v0.67.1-alpha`, do not carry this
signature.

### When the dispatch failed

If the tag was pushed but `release.yml` was not dispatched, or its run made no
release ([What a run publishes](#what-a-run-publishes)), the tag has no
release. Re-run the "Release on push" run, or the CI run of that commit: the workflow finds its own
tag on the commit, makes no new one, and dispatches `release.yml` on it again,
unless a `release.yml` run for the tag has not completed. The same can be done
by hand:

```bash
gh workflow run release.yml --ref v0.67.2-alpha -f tag=v0.67.2-alpha
```

A later green push does not go back to that tag; it publishes the next version.

### The binaries

`release.yml` publishes Linux binaries for `amd64` and `arm64`, each with a
`<asset>.sha256` file and its SBOM, `<asset>.cdx.json`
([The SBOM files](#the-sbom-files)), in four variants (`<version>` is the tag
without its leading `v`):

| Asset | Build |
|---|---|
| `xkey-<version>-linux-<arch>` | standard: desktop app and command line, loads GTK 3, WebKitGTK 4.1 and libusb |
| `xkey-<version>-linux-<arch>-fips` | standard, FIPS 140-3 capable (`GOFIPS140=latest`, `fips` tag) |
| `xkey-cli-<version>-linux-<arch>` | CLI only: `make build-cli`, the `nogui` tag, links no Wails or WebKit and loads only glibc |
| `xkey-cli-<version>-linux-<arch>-fips` | CLI only, FIPS 140-3 capable |

`scripts/release-build.sh` builds and checks each binary in the pinned Go
image, and `make release-build-selftest` (in `make lint-gates`) tests the
script on a pull request. All four are built with `XKEY_RELEASE_TAGS` in
`.github/workflows/release.yml`; the script adds the desktop tags
(`production`, `webkit2_41`, `usb` and `codec_json`) to the standard and FIPS
builds. The arm64 builds with the desktop app run on an arm64 runner; the CLI
builds for arm64 are cross-compiled.

Every binary loads the C library of your system, so it looks up names the way
your system is set up to (`nsswitch.conf`). It needs **glibc 2.36 or newer**:
Debian 12 or later, Ubuntu 24.04 or later, or a current Fedora. On a system
with an older glibc, or without glibc (Alpine Linux, for example), build `xkey`
from source (see [README.md](../README.md#building)). The limit is `GLIBC_LIMIT`
in the script. For each binary the build prints the glibc version and the
libraries it asks for.

The desktop binaries also need these packages at run time, and without them
they do not start at all:

| Distribution | Packages |
|---|---|
| Debian 12 or later, Ubuntu 24.04 or later | `libgtk-3-0`, `libwebkit2gtk-4.1-0`, `libusb-1.0-0` |
| Fedora | `gtk3`, `webkit2gtk4.1`, `libusb1` |

A server without a desktop takes `xkey-cli`, which needs no library but glibc.
The desktop binaries name only glibc, libusb, GTK, WebKitGTK, the libraries
those two need, and `libudev`. The lists are `GLIBC_LIBRARIES` and
`DESKTOP_LIBRARIES` in the script, and everything else is linked statically.

The build of a variant stops, and hands over nothing, when:

- a binary has glibc or libusb built in, names a library outside its list, or
  asks for a newer glibc than the limit;
- a desktop binary lacks a desktop tag, does not name the WebKitGTK library, or
  does not reach the desktop app when it is started with `--gui`;
- a CLI binary links the desktop app;
- its SBOM cannot be written or does not agree with the binary.

### What a run publishes

The eight builds (four variants for two architectures) write to no release:
each hands its files to the run. The look-up test then runs every CLI binary,
on its own architecture, in an image with another glibc
(`test/release/nss/`). It passes when the binary finds a host name that only a
name-service module of that image knows. The last job, the only one that may
write to a release, publishes the desktop binaries that were handed over and
the CLI binaries that also passed the look-up test.

- **When a build or a test fails**, the other variants are still published. The
  run is red, and the release notes name what is missing.
- **When no variant passed**, there is no release. Start the run again as in
  [When the dispatch failed](#when-the-dispatch-failed).
- **"Re-run failed jobs"** on the run adds what the release lacks and brings its
  notes up to date. It replaces no complete variant: one whose binary and
  `.sha256` file are fully uploaded and agree. Of a variant whose upload
  stopped, it adds the `.sha256` file when the binary is the one the run built,
  and otherwise uploads the files again. The job stays red while a variant is
  incomplete.
- **When only the SBOM of a variant is missing**, the binary and its `.sha256`
  file stay as they are. A run that built the same binary adds the SBOM. Any
  other run publishes the other variants, then ends red and names the binary.

`scripts/release-publish.sh` makes these decisions, and
`make release-publish-selftest` (in `make lint-gates`) tests it, the publishing
step and the order of the jobs on a pull request.

Releases made before those checks, `v0.67.18-alpha` among them, have no
desktop app in any asset: they were built without the `production` tag, and
`xkey --gui` prints build instructions. For the releases published up to
23 December 2026 the tag set was
`pkcs8,tpm2,pkcs11,awskms,gcpkms,azurekv,vault,frost`, without `ble`, so they
have no BLE either: the phone and BLE commands under `xkey device` are stubs,
and `attest-device` and `enroll-phone` are missing (they have no stub).
`go version -m <binary>` prints the `-tags` a binary was built with. With such
a release, take a newer one or build from source (`make build` or
`make build-local`, see [README.md](../README.md#building)). Downloading and
verifying a release is in
[configuration/upgrade.md](configuration/upgrade.md#2-download-and-verify-the-release).

### The SBOM files

`<asset>.cdx.json` lists what is in one binary, as CycloneDX 1.7 JSON.
Releases made before the workflow wrote these files have none. **The files are
not signed yet**: like the `.sha256`, an SBOM comes from the same release as the
binary, so it does not prove who made either.

| In the SBOM | Where it comes from |
|---|---|
| `metadata.component`: the asset, its version, licence and SHA-256, and as properties the tag commit, variant, architecture, Go version, `GOFIPS140` and build tags | the release and the binary |
| Go modules (`pkg:golang/`), a replaced module as its replacement, and the standard library (`std`) | `go version -m` of the binary |
| npm packages (`pkg:npm/`) and the vendored `@go-xkms/sdk`, in the standard and FIPS builds | `make licence-inventory` |
| C libraries linked statically (`pkg:deb/`): one component per Debian package, with the files the linker took from it in `xkey:file` | the linker's map and `dpkg` in the build image |
| Libraries a binary loads from your system (glibc, and in the desktop binaries libusb, GTK and WebKitGTK), with `"isExternal": true` and no version | the binary's dynamic section |

Every component has a licence; a component without one stops the release of that
binary. The licences of Go modules and npm packages are those of
`make licence-inventory`, which one job of `release.yml` runs for all builds.
Those of the C libraries are in `licence` in `scripts/release-build.sh`, which
stops at a package it does not know. [NOTICE](../NOTICE) says where the source
of the static C libraries is.

`scripts/release-sbom.sh` writes the file in the build image.
`scripts/release-sbom-check.sh`, which shares no code with it, then compares it
with the binary, the linker's map and the frontend's notices, and nothing is
handed over unless they agree. `make release-sbom-selftest` (in `make lint-gates`)
tests both on a pull request.

To compare a downloaded SBOM with its binary, with `jq` and Go installed:

```bash
asset=xkey-cli-<version>-linux-amd64
gh release download v<version> --repo automate-the-things/go-xkey \
  --pattern "$asset" --pattern "$asset.cdx.json"

# The SBOM is about this file: prints "<asset>: OK".
echo "$(jq -r '.metadata.component.hashes[0].content' "$asset.cdx.json")  $asset" | sha256sum -c

# It lists the Go modules of the binary: prints nothing when they agree.
diff \
  <(jq -r '.components[] | select((.purl // "") | startswith("pkg:golang/"))
      | select(.name != "std") | "\(.name) \(.version)"' "$asset.cdx.json" | sort) \
  <(go version -m "$asset" | jq -Rrn '
      reduce (inputs | split("\t") | select(.[1] == "dep" or .[1] == "=>")) as $line ([];
        (if $line[1] == "=>" then .[:-1] else . end) + ["\($line[2]) \($line[3])"])
      | .[]' | sort)
```

For a desktop binary, `readelf -d "$asset"` names the external libraries
(`NEEDED`). The linker's map is not published, so the static C libraries can
only be compared during the build.
