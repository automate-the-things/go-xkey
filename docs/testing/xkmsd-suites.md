# Suites against a live xkmsd

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> How the tests that drive xkey against a real go-xkms server (`xkmsd`) run, locally and in CI.

These suites live under `test/xkmsd/`, outside `./test/integration/...`, which runs without a server. Each keeps its go-xkms build tags.

| Make target | Runs | In CI |
|---|---|---|
| `make integration-test-xkmsd` | `test/xkmsd/api`, tag `integration`: `xkey ssh` against xkmsd on every remote transport | the `xkmsd-suites` job |
| `make integration-test-xkmsd-logins` | `test/xkmsd/logins`, tags `integration logins`: `xkey auth register`, `login` and `token` through a headless virtual authenticator | the `xkmsd-suites` job, on the runner host and only on a GitHub-hosted runner (see below) |
| `make integration-test-xkmsd-oidc-credentials` | `test/xkmsd/oidccredentials`, tags `integration codec_cbor codec_json codec_msgpack`: PIV login, server credentials and local-only mode | the `xkmsd-suites` job |
| `make integration-test-xkmsd-live-pairing` | `test/xkmsd/livepairing`, tag `integration`, under sudo: `xkey auth login --piv` through SoftHSM across an `xkmsd` restart; and `TestLivePairing_SoftwarePhone`, which pairs the `softphone` build of xkey with attesttest's software phone, registers and logs in through `xkey fido2 --backend phone` over uhid, restarts the desktop, the phone and `xkmsd` in turn and logs in again after each with no new pairing, refuses an app signed by another signer, and fails to sign once the phone's state is emptied. It needs uhid and fails without it, never skips, and fails at go-xkms v0.67.0-alpha. Its last line is `real phone: NOT RUN` | no: CI does not run it yet |
| `make integration-test-xkmsd-live-pairing-real` | the same flow, tags `integration realphone`: `TestLivePairing_RealPhone`, the xkey app on a handset over adb and the release xkey. Every `XKEY_REAL_PHONE_*` input the Makefile lists is required, and a `softphone` build of xkey is refused | no: it needs a handset |
| `make integration-test-xkmsd-truststrap` | `test/xkmsd/scripts/run-xkey-truststrap-tests.sh` inside go-xkms's bootstrap compose stack | no: it needs that stack and root |
| `make build-tags-selftest` | `scripts/xkey-build-tags.test.sh`: `print-build-tags` follows the `WITH_*` toggles | the lint-gates job (`make lint-gates`) |

## Running them

- Set `XKMS_SRC` to a go-xkms checkout at the version `go.mod` requires. Each suite's `TestMain` builds `xkmsd` (and `xkmsctl`) from it, starts the server and sets the environment the harness reads. A go-xkms release cannot be built from the module cache, because its `go.mod` replaces `go-xkms/sdk/go` with a local path.
- The `xkey` binary each target runs:
  - `make integration-test-xkmsd`: the API suite runs the binary `XKEY_CLI_BIN` names; unset, it builds `xkey` (tag `codec_json`) from the repository root.
  - `make integration-test-xkmsd-logins`: the recipe builds `build/bin/xkey-logins` (tag `codec_json`) and sets `XKEY_CLI_BIN` to it, so a caller's `XKEY_CLI_BIN` has no effect.
  - `make integration-test-xkmsd-oidc-credentials`: the suite's `TestMain` always builds its own `xkey` from this module (`env.xkey`, tags `codec_cbor codec_json codec_msgpack pkcs11`) and ignores `XKEY_CLI_BIN`.
- The logins suite uses `sudo` for uhid only where `sudo -n` works. Without uhid the virtual authenticator cannot start.
- The logins suite needs root and `/dev/uhid`: the virtual authenticator opens uhid and the harness creates a hidraw node. Its build needs only Go (the version `go.mod` names) and a C compiler: `xkey`, `xkmsd` and the suite link no C library beyond libc.
- The truststrap runner needs go-xkms's bootstrap stack and runs as root inside it. It runs `xkmsctl` from `XKMSCTL`; unset, it runs `go-xkms/cmd/xkmsctl` through `go run` at the go-xkms version `go.mod` requires.

## Where the logins suite runs in CI

The toolchain image runs non-root, with no capabilities, `no-new-privileges` and no device, so the `xkmsd-suites` job runs the API and OIDC credential suites in the image and the logins suite on the runner host:

- On a GitHub-hosted runner (a throwaway VM whose `sudo` needs no prompt), the job installs Go from `go.mod` with `actions/setup-go`, loads uhid (`sudo modprobe uhid`; if that fails, it installs `linux-modules-extra-$(uname -r)` and tries again) and runs `make integration-test-xkmsd-logins` with `XKMS_SRC` set to its go-xkms checkout. If `/dev/uhid` is still missing, the job fails with an `::error::`; it never skips the suite or passes it without uhid.
- The suite runs as root, so a later step gives the workspace and the Go caches back to the runner user.
- On a self-hosted runner, which is not throwaway, the job does not run the logins suite and prints a `::warning::` that it did not run there.
- The logins steps run even when the image suites fail, and the job fails if any suite failed.

## Known skip

At go-xkms v0.67.0-alpha the server's sealed window reports barrier status without `initialized_at`, so `xkmsdtest.Start` fails with `xkmsdtest.ErrBarrierUninitialized`. Each suite's `TestMain` then prints `SKIP` and passes; any other failure still fails. The live-pairing suite is the exception: it fails on this fault and never skips. Set `XKMSDTEST_REQUIRE_UNSEAL=1` to make the skip fail. It lifts when `go.mod` moves to a go-xkms whose sealed window reports `initialized_at` (bump `XKMS_REF` in CI with it).

At go-xkms v0.70.6-alpha (`XKMS_REF` in CI) the API suite's xkmsd starts unsealed with `XKMSDTEST_REQUIRE_UNSEAL=1` set, so the skip no longer fires there.

## Known failure

At go-xkms v0.70.6-alpha, `TestXkeySSHConsoleNoKeyOwner/mcp` and `TestXkeySSHMultiProtocol/mcp` fail with `tool 'xkms_ssh_keys_generate' not found`. The server serves the SSH tools under their `xkms_v1_KeystoreService_SSH*` names, while the SDK's MCP client (sdk/go `client/ssh/mcp.go`, through go-xkms `pkg/mcptool.ToolName`) still calls `ssh.keys.generate` and the other old names. The fix belongs in go-xkms; go-xkey does not adapt the names and does not skip the tests.
