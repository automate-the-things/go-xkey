# Live-backend Playwright tests

These tests drive the **real** xkey Wails app (backend + frontend) against a
**real** xkms-server. They are the end-to-end safety net for everything
the unit / mocked-UI tests cannot catch: Wails RPC wiring, native
dialogs, real file I/O, real TLS handshakes, and real bootstrap wire
format.

Unlike `tests/e2e/*.spec.ts`, which run against `vite dev` unless `BASE_URL`
is set (some stub `window.go` via `addInitScript`), the tests here assume:

1. An **xkms-server** is reachable at the URL in `LIVE_XKMS_REST_URL`.
2. An **xkey Wails dev server** is reachable at `http://localhost:34115`.
3. The server's REST URL, SPKI pin, Noise address, Noise key and CA cert
   path are exported as `LIVE_XKMS_REST_URL`, `LIVE_XKMS_SPKI_PIN`,
   `LIVE_XKMS_NOISE_ADDR`, `LIVE_XKMS_NOISE_KEY` and `LIVE_XKMS_CA_PEM`.
   The tests skip when any of them is unset.

This repository's Makefile has no target that starts an xkms-server; start
one from its own repository and read the values above from it.

## Running

### Why you must use `dev-browser-e2e`, not `dev-browser`

The xkey GUI resolves its bootstrap config through `os.UserConfigDir()` (on
Linux: `$XDG_CONFIG_HOME`, defaulting to `~/.config`) to find
`~/.config/xkey/gui.json`. This path is **outside** `XKEY_HOME`.

Running `make dev-browser` with only `XKEY_HOME` overridden still reads and
writes the developer's real `~/.config/xkey/gui.json`. If that file contains
`setup_complete=true` while the sandbox `XKEY_HOME` has no PINs, the app boots
into an App-Locked screen that no PIN can unlock — a corrupt, developer-data-
mutating state.

`make dev-browser-e2e` sets **both** `XKEY_HOME` and `XDG_CONFIG_HOME` to
isolated sandbox directories (`/tmp/xkey-e2e-home` and `/tmp/xkey-e2e-config`)
so neither your data directory nor your config file is ever touched. It also
runs `make e2e-softhsm-setup`, which provisions a sandboxed SoftHSM2 token
under `/tmp/xkey-e2e-softhsm` and points `SOFTHSM2_CONF` at it. Override the
directories with `E2E_HOME`, `E2E_CONFIG` and `E2E_SOFTHSM_DIR`.

Use `make dev-browser-e2e-clean` to remove `E2E_HOME` and xkey's directory in
`E2E_CONFIG` (it keeps the SoftHSM token) before a run that needs
the first-run wizard (e.g. global-setup initialisation tests).

### Steps

From the repo root:

```shell
# Terminal 1: with an xkms-server running, export its connection details.
export LIVE_XKMS_REST_URL=https://localhost:<rest port>
export LIVE_XKMS_SPKI_PIN=<server SPKI pin>
export LIVE_XKMS_NOISE_ADDR=localhost:<noise port>
export LIVE_XKMS_NOISE_KEY=<server Noise key>
export LIVE_XKMS_CA_PEM=<path to the server CA certificate>

# Terminal 2: reset the e2e sandbox so the app boots into the wizard.
make dev-browser-e2e-clean

# Terminal 2 (continued): start xkey in hermetic browser mode.
make dev-browser-e2e

# Terminal 1 (continued): run the live Playwright tests.
cd frontend
BASE_URL=http://localhost:34115 \
  npx playwright test tests/e2e/live/ --reporter=list
```

The Playwright process reads the `LIVE_XKMS_*` variables, so export them in
the terminal that runs it.

## Adding a new live test

1. Put the spec under `tests/e2e/live/<domain>.spec.ts`.
2. Call `requireLiveEnv()` in each test (or in `beforeAll` / `beforeEach`
   of the describe) so tests skip cleanly when the live stack isn't present.
   It returns the `LIVE_XKMS_*` values.
3. Use the helpers in `./helpers.ts` (sibling to this file) rather than
   re-rolling navigation logic.
4. Never mock `window.go` — that defeats the purpose of this tier.

## Scope

The live tier has one spec, `truststrap-import.spec.ts`, with three tests,
all of the Trust Store's truststrap import from the live xkms-server:

- SPKI: fetches and imports a real CA bundle
- SPKI: a wrong SPKI pin is rejected without corrupting the trust store
- Noise: fetches a CA bundle over Noise_NK

No other feature (CA operations, key management, admin, OIDC, tenants,
the Direct or DANE truststrap methods) has a live test.

Purely local features (local FIDO2 virtual authenticator, TPM, local
password store, etc.) are covered by the mocked-UI tests and do not
need a live backend.
