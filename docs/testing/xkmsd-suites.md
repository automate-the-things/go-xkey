# Suites against a live xkmsd

> **Status: NORMATIVE** · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> How the tests that drive xkey against a real go-xkms server (`xkmsd`) run, locally and in CI.

These suites live under `test/xkmsd/`, outside `./test/integration/...`, which runs without a server. Each keeps its go-xkms build tags.

| Make target | Runs | In CI |
|---|---|---|
| `make integration-test-xkmsd` | `test/xkmsd/api`, tag `integration`: `xkey ssh` against xkmsd on every remote transport | the `xkmsd-suites` job |
| `make integration-test-xkmsd-logins` | `test/xkmsd/logins`, tags `integration logins`: `xkey auth register`, `login` and `token` through a headless virtual authenticator | the `xkmsd-suites` job, on the runner host and only on a GitHub-hosted runner (see below) |
| `make integration-test-xkmsd-oidc-credentials` | `test/xkmsd/oidccredentials`, tags `integration codec_cbor codec_json codec_msgpack`: PIV login, server credentials and local-only mode | the `xkmsd-suites` job |
| `make integration-test-xkmsd-live-pairing` | `test/xkmsd/livepairing`, tag `integration`, under sudo: `xkey auth login --piv` through SoftHSM across an `xkmsd` restart; and `TestLivePairing_SoftwarePhone`, which pairs the `softphone` build of xkey with attesttest's software phone, registers and logs in through `xkey fido2 --backend phone` over uhid, restarts the desktop, the phone and `xkmsd` in turn and logs in again after each with no new pairing, refuses an app signed by another signer, and fails to sign once the phone's state is emptied. It needs uhid and fails without it, never skips. Its last line is `real phone: NOT RUN` | no: CI does not run it yet |
| `make integration-test-xkmsd-live-pairing-real` | the same flow, tags `integration realphone`: `TestLivePairing_RealPhone`, the xkey app on a handset over adb and the release xkey. Every `XKEY_REAL_PHONE_*` input the Makefile lists is required, and a `softphone` build of xkey is refused | no: it needs a handset |
| `make integration-test-xkmsd-truststrap` | `test/xkmsd/scripts/run-xkey-truststrap-tests.sh` inside go-xkms's bootstrap compose stack | no: it needs that stack and root |
| `make build-tags-selftest` | `scripts/xkey-build-tags.test.sh`: `print-build-tags` follows the `WITH_*` toggles | the lint-gates job (`make lint-gates`) |
| `make pkcs11-test-guards-selftest` | `scripts/pkcs11-test-guards.test.sh`: the PKCS#11 test targets stop without `WITH_PKCS11=1` and fail when no test ran (stand-ins for go and SoftHSM) | the lint-gates job (`make lint-gates`) |

## Running them

- Set `XKMS_SRC` to a go-xkms checkout at the version `go.mod` requires. Each suite's `TestMain` builds `xkmsd` (and `xkmsctl`) from it, starts the server and sets the environment the harness reads. A go-xkms release cannot be built from the module cache, because its `go.mod` replaces `go-xkms/sdk/go` with a local path.
- `make integration-test-xkmsd` and `make integration-test-xkmsd-oidc-credentials` compile before `go test` starts, because `-timeout` counts from the start of the test program and a slow build in `TestMain` would use up the tests' time. The recipe builds `xkmsd` and `xkmsctl` from `XKMS_SRC` with the tags and flags of `xkmsdtest.Build` and discards the programs; `TestMain`'s own build then finds the packages in the Go build cache and only links. Keep the two sets of flags the same: a different flag misses the cache. Without `XKMS_SRC` both targets stop with a message that says what to set, and a failed build stops them with its own error. These two targets resolve a relative `XKMS_SRC` from the repository root; the logins and live-pairing targets need an absolute path.
- The `xkey` binary each target runs:
  - `make integration-test-xkmsd`: the API suite runs the binary `XKEY_CLI_BIN` names. A caller's value wins; unset, the recipe builds `build/bin/xkey-xkmsd-api` (tag `codec_json`) and sets `XKEY_CLI_BIN` to it.
  - `make integration-test-xkmsd-logins`: the recipe builds `build/bin/xkey-logins` (tag `codec_json`) and sets `XKEY_CLI_BIN` to it, so a caller's `XKEY_CLI_BIN` has no effect.
  - `make integration-test-xkmsd-oidc-credentials`: the suite's `TestMain` always builds its own `xkey` from this module (`env.xkey`, tags `codec_cbor codec_json codec_msgpack pkcs11`) and ignores `XKEY_CLI_BIN`; the recipe compiles it into the build cache first.
  - `make integration-test-xkmsd-live-pairing`: the suite builds its own binaries and ignores `XKEY_CLI_BIN`. `TestMain` builds the one for the PIV login (tags `codec_cbor codec_json codec_msgpack pkcs11`), and the phone test builds one with tags `ble codec_json softphone`.
  - `make integration-test-xkmsd-live-pairing-real`: the phone test runs the release binary `XKEY_REAL_PHONE_XKEY` names.
- The suites that need root get the environment they read through `scripts/sudo-with-env.sh`: a temporary file of mode 0600 that the root shell reads and removes, so no value is in an argument list. `make sudo-with-env-selftest`, in the lint-gates job, proves it.
- The logins suite uses `sudo` for uhid only where `sudo -n` works. Without uhid the virtual authenticator cannot start.
- The logins suite needs root and `/dev/uhid`: the virtual authenticator opens uhid and the harness creates a hidraw node. Its build needs only Go (the version `go.mod` names) and a C compiler: `xkey`, `xkmsd` and the suite link no C library beyond libc.
- The OIDC credential suite and both live-pairing targets need `softhsm2-util` and `/usr/lib/softhsm/libsofthsm2.so`: the PIV login keeps its key on a SoftHSM token. Without them they fail.
- The truststrap runner needs go-xkms's bootstrap stack and runs as root inside it. It runs `xkmsctl` from `XKMSCTL`; unset, it runs `go-xkms/cmd/xkmsctl` through `go run` at the go-xkms version `go.mod` requires.

## Where the logins suite runs in CI

The toolchain image runs non-root, with no capabilities, `no-new-privileges` and no device, so the `xkmsd-suites` job runs the API and OIDC credential suites in the image and the logins suite on the runner host:

- On a GitHub-hosted runner (a throwaway VM whose `sudo` needs no prompt), the job installs Go from `go.mod` with `actions/setup-go`, loads uhid (`sudo modprobe uhid`; if that fails, it installs `linux-modules-extra-$(uname -r)` and tries again) and runs `make integration-test-xkmsd-logins` with `XKMS_SRC` set to its go-xkms checkout. If `/dev/uhid` is still missing, the job fails with an `::error::`; it never skips the suite or passes it without uhid.
- The suite runs as root, so a later step gives the workspace and the Go caches back to the runner user.
- On a self-hosted runner, which is not throwaway, the job does not run the logins suite and prints a `::warning::` that it did not run there.
- The logins steps run even when the image suites fail, and the job fails if any suite failed.

## A server that does not initialise its barrier

`xkmsdtest.Start` fails with `xkmsdtest.ErrBarrierUninitialized` when the server's barrier is not initialised. Every suite then fails, locally and in CI: no suite skips it or passes on it. CI builds xkmsd at v0.70.25-alpha (`XKMS_REF`).
