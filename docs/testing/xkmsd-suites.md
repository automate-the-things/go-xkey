# Suites against a live xkmsd

> **Status: NORMATIVE** · Last verified: 2026-12-22
> How the tests that drive xkey against a real go-xkms server (`xkmsd`) run, locally and in CI.

These suites live under `test/xkmsd/`, outside `./test/integration/...`, which runs without a server. Each keeps its go-xkms build tags.

| Make target | Runs | In CI |
|---|---|---|
| `make integration-test-xkmsd` | `test/xkmsd/api`, tag `integration`: `xkey ssh` against xkmsd on every remote transport | the `xkmsd-suites` job |
| `make integration-test-xkmsd-logins` | `test/xkmsd/logins`, tags `integration logins`: `xkey auth register`, `login` and `token` through a headless virtual authenticator | the `xkmsd-suites` job |
| `make integration-test-xkmsd-oidc-credentials` | `test/xkmsd/oidccredentials`, tags `integration codec_cbor codec_json codec_msgpack`: PIV login, server credentials and local-only mode | the `xkmsd-suites` job |
| `make integration-test-xkmsd-live-pairing` | `test/xkmsd/livepairing`, tag `integration`: `xkey auth login --piv` through SoftHSM, an authenticated call, an `xkmsd` restart on the same data and address, and the call again. It never skips, so it fails at go-xkms v0.67.0-alpha | no: CI does not run it yet |
| `make integration-test-xkmsd-truststrap` | `test/xkmsd/scripts/run-xkey-truststrap-tests.sh` inside go-xkms's bootstrap compose stack | no: it needs that stack and root |
| `make build-tags-selftest` | `scripts/xkey-build-tags.test.sh`: `print-build-tags` follows the `WITH_*` toggles | the lint-gates job (`make lint-gates`) |

## Running them

- Set `XKMS_SRC` to a go-xkms checkout at the version `go.mod` requires. Each suite's `TestMain` builds `xkmsd` (and `xkmsctl`) from it, starts the server and sets the environment the harness reads. A go-xkms release cannot be built from the module cache, because its `go.mod` replaces `sdk/go` with a local path.
- The `xkey` binary each target runs:
  - `make integration-test-xkmsd`: the API suite runs the binary `XKEY_CLI_BIN` names; unset, it builds `xkey` (tag `codec_json`) from the repository root.
  - `make integration-test-xkmsd-logins`: the recipe builds `build/bin/xkey-logins` (tag `codec_json`) and sets `XKEY_CLI_BIN` to it, so a caller's `XKEY_CLI_BIN` has no effect.
  - `make integration-test-xkmsd-oidc-credentials`: the suite's `TestMain` always builds its own `xkey` from this module (`env.xkey`) and ignores `XKEY_CLI_BIN`.
- The logins suite uses `sudo` for uhid only where `sudo -n` works. Without uhid the virtual authenticator cannot start.
- The truststrap runner needs `XKMSCTL` and go-xkms's bootstrap stack. It runs where that stack runs.

## Known skip

At go-xkms v0.67.0-alpha the server's sealed window reports barrier status without `initialized_at`, so `xkmsdtest.Start` fails with `xkmsdtest.ErrBarrierUninitialized`. Each suite's `TestMain` then prints `SKIP` and passes; any other failure still fails. The live-pairing suite is the exception: it fails on this fault and never skips. Set `XKMSDTEST_REQUIRE_UNSEAL=1` to make the skip fail. It lifts when `go.mod` moves to a go-xkms whose sealed window reports `initialized_at` (bump `XKMS_REF` in CI with it).
