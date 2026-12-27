# Unit-test coverage and its gate

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> How the unit suite's coverage profile is made and where CI enforces the threshold.

## The Makefile targets

| Target | What it does |
|---|---|
| `make coverage-profile` | Runs the unit suite over `GO_TEST_PKGS` with `-race`, `-covermode=atomic` and `XKMS_DENY_HARDWARE_TPM=1` (no test reaches a real TPM), and writes the profile to `COVERAGE_FILE` (`build/coverage/coverage.out` under `BUILD_DIR`). It applies no threshold. |
| `make coverage-check` | Writes the HTML report (`COVERAGE_HTML`) from `COVERAGE_FILE`, prints the total and fails when it is below `COVERAGE_THRESHOLD` or when no total can be read. |
| `make coverage` | `coverage-profile`, then `coverage-check`: the local form of the gate. |
| `make print-coverage-threshold` | Prints `COVERAGE_THRESHOLD`. |

`COVERAGE_THRESHOLD` defaults to 90 (percent of statements) in the
Makefile; CI sets the same value in `ci.yml` and passes it to
`coverage-check`. Per-package reports (`make coverage-<package>`,
`coverage-gui` and others) and `coverage-full` (unit plus integration)
are reports only and gate nothing.

## Where CI runs it

The gate is two jobs of `.github/workflows/ci.yml`:

1. **`image-tests`** — the unit suite, split into `CI_TEST_SHARDS` (4)
   shards by `scripts/ci-test-shard.sh`. On a full run each shard runs
   `make coverage-profile` on its packages and uploads its profile as an
   artifact. On a scoped pull request a shard runs `make test` on only
   the affected packages and uploads a `scoped` marker in place of a
   profile. A docs-only pull request skips `make coverage`.
2. **`image-coverage`** (Devcontainer image [coverage threshold]) —
   joins the shards' profiles into one `build/coverage/coverage.out`
   (`scripts/ci-join-coverage.sh`) and
   runs `make coverage-check COVERAGE_THRESHOLD=$COVERAGE_THRESHOLD` on
   it, so the threshold judges the whole suite, as a single
   `make coverage` would. After a re-run it takes each shard's newest
   attempt. A shard with neither a profile nor a marker fails the job,
   and so does a shard with both. The job passes without the threshold
   only when every shard is scoped: the merge queue run, which never
   scopes, applies it to every package. When some shards are scoped and
   others have a profile, the job fails.

The run's final check job needs `image-coverage` and fails when it does.

## Running it locally

```sh
make coverage                      # every package but ./frontend, and the gate
make coverage-profile GO_TEST_PKGS=./pkg/oath/...   # one package's profile
make coverage-check                # the gate on the last profile
```
