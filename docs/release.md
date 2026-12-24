# Releases

> **Status: REFERENCE** · Last verified: 2026-12-23
> How `main` is released: `.github/workflows/release-on-push.yml` tags `main`'s head as an `-alpha` after each green CI run, and `.github/workflows/release.yml` builds and publishes it. Cross-cutting, no SPEC feature.

## Release on push

Each CI run that succeeds for a push to `main` publishes the commit it tested
as an `-alpha` release (`.github/workflows/release-on-push.yml`): one alpha
per green CI run of `main`'s head, not one per commit. A commit that was not
the head of its push, or whose CI did not pass, gets no alpha of its own; the
next green push contains it. Older commits are never tagged afterwards.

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

If the tag was pushed but `release.yml` was not dispatched, or its run failed
before it created the release, the tag has no release. Re-run the failed
"Release on push" run, or the CI run of that commit: the workflow finds its own
tag on the commit, makes no new one, and dispatches `release.yml` on it again,
unless a `release.yml` run for the tag has not completed. The same can be done
by hand:

```bash
gh workflow run release.yml --ref v0.67.2-alpha -f tag=v0.67.2-alpha
```

A later green push does not go back to that tag; it publishes the next version.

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
