# Releases

> **Status: REFERENCE** · Last verified: 2026-12-23
> How `main` is released: `.github/workflows/release-on-push.yml` tags every green push as an `-alpha`, and `.github/workflows/release.yml` builds and publishes it. Cross-cutting, no SPEC feature.

## Release on push

Every green push to `main` is published as an `-alpha` release
(`.github/workflows/release-on-push.yml`). Each completed CI run for a
push to `main` starts the workflow. It walks `main`'s first-parent history
from the highest `v*` tag, oldest first, and gives every untagged commit whose
CI push run succeeded the next `-alpha` version: the highest tag with its
pre-release dropped and PATCH incremented (`v0.67.1-alpha` gives
`v0.67.2-alpha`). A commit whose CI is still running stops the walk until its
own CI run completes. A tag is never forced or moved: a tag that already
exists fails the run.

The workflow creates each tag through the REST API (an annotated tag, then
its `refs/tags` ref). That tag push starts `.github/workflows/release.yml`,
which builds the binaries and publishes the release. If no release run for
the tag is listed within a minute, the workflow dispatches `release.yml` from
`main` with the tag as its input. If the highest `v*` tag has no release and
no release run in flight, the next run dispatches `release.yml` for it again.
With no `v*` tag at all the run fails: the first release is cut by hand.

### The binaries

`release.yml` publishes Linux binaries for `amd64` and `arm64`, each with a
`<asset>.sha256` file, in four variants (`<version>` is the tag without its
leading `v`):

| Asset | Build |
|---|---|
| `xkey-<version>-linux-<arch>` | standard: the release tag set, without the `nogui` tag |
| `xkey-<version>-linux-<arch>-fips` | standard, FIPS 140-3 capable (`GOFIPS140=latest`, `fips` tag) |
| `xkey-cli-<version>-linux-<arch>` | CLI only: `make build-cli`, the `nogui` tag, links no Wails or WebKit |
| `xkey-cli-<version>-linux-<arch>-fips` | CLI only, FIPS 140-3 capable |

All four are built with `XKEY_RELEASE_TAGS` in `.github/workflows/release.yml`,
which has no `production` tag. For the releases published up to
23 December 2026 it was `pkcs8,tpm2,pkcs11,awskms,gcpkms,azurekv,vault,frost`,
without `ble`. No release asset opens the desktop GUI: without a
Wails tag `cmd/xkey/gui_disabled.go` is built in and a bare `xkey` prints build
instructions. No release asset published up to 23 December 2026 has BLE: the
phone and BLE commands under `xkey device` are stubs, and `attest-device` and
`enroll-phone` are missing (they have no stub). `go version -m <binary>` prints
the `-tags` a binary was built with. The desktop GUI, and BLE in those
releases, need a source build (`make build` or
`make build-local`, see [README.md](README.md#building)). Downloading and
verifying a release is in
[configuration/upgrade.md](configuration/upgrade.md#2-download-and-verify-the-release).

### The release App

GitHub refuses a tag that points at a commit that adds or changes a file in
`.github/workflows/` unless the token holds the **Workflows** permission. The
job token (`GITHUB_TOKEN`) can never hold it, so the workflow tags with a
GitHub App installation token, minted on each run by
`actions/create-github-app-token`. Two repository settings give the App:

| Setting | Kind | Value |
|---------|------|-------|
| `RELEASE_APP_ID` | Actions variable | The GitHub App's ID |
| `RELEASE_APP_KEY` | Actions secret | A private key (PEM) of that App |

The App is installed on this repository with these repository permissions:

| Permission | Access | Used for |
|------------|--------|----------|
| Contents | Read and write | Creating the tag objects and their refs; reading releases |
| Workflows | Read and write | Creating a tag on a commit that carries a workflow file |
| Actions | Read and write | Reading CI and release runs; dispatching `release.yml` |
| Metadata | Read | Required by GitHub for every App |

The repository owner provisions the App and both settings; no workflow creates them.

If either setting is unset, the run fails at its first step with one error
naming `RELEASE_APP_ID` and `RELEASE_APP_KEY`, and nothing is tagged. If the
tag API refuses a request, the run prints the HTTP status and GitHub's
`X-Accepted-GitHub-Permissions` header, which names the permissions the App
lacks. It never prints the token. Once both settings are present, the next
green push to `main` tags every green commit since the highest tag, oldest
first.
