#!/usr/bin/env bash
# run-fido2-uhid.sh: run the FIDO2 daemon tests on a virtual HID device (#98).
#
#   run-fido2-uhid.sh load         load uhid; fail when /dev/uhid is unusable
#   run-fido2-uhid.sh test         run the three tests and check their log
#   run-fido2-uhid.sh check <log>  fail unless the log shows each test passed
#
# `go test` exits 0 for a skipped test and for a -run pattern that matches
# none, so `test` also reads the log.
set -euo pipefail

tests=(TestFIDO2_RegisterAndSign TestFIDO2_MakeCredential TestFIDO2_GetAssertion)

as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -E "$@"; fi
}

load() {
  # A static /dev/uhid can exist without the module, so always modprobe.
  # The cloud kernels ship uhid in linux-modules-extra.
  if ! as_root modprobe uhid; then
    echo "uhid is not in the installed modules; installing linux-modules-extra-$(uname -r)"
    as_root apt-get update || true
    as_root apt-get install -y --no-install-recommends "linux-modules-extra-$(uname -r)" || true
    as_root modprobe uhid || true
  fi
  if [ ! -c /dev/uhid ]; then
    echo "::error::/dev/uhid is missing after the attempt to load uhid: the FIDO2 daemon tests cannot run"
    return 1
  fi
  if ! as_root sh -c ': <> /dev/uhid'; then
    echo "::error::/dev/uhid cannot be opened: the FIDO2 daemon tests cannot run"
    return 1
  fi
  echo "/dev/uhid is ready"
}

check() { # <log>
  local log=$1 t bad=0
  if [ ! -r "$log" ]; then
    echo "::error::no test log at $log"
    return 1
  fi
  if grep -E '^ *--- SKIP: ' "$log"; then
    echo "::error::a FIDO2 daemon test was skipped"
    bad=1
  fi
  for t in "${tests[@]}"; do
    if grep -qE "^--- PASS: $t \(" "$log"; then
      echo "passed: $t"
    else
      echo "::error::$t did not pass: it failed, was skipped or did not run"
      bad=1
    fi
  done
  return "$bad"
}

run_tests() {
  local log rc=0 pattern
  log=$(mktemp)
  pattern="^($(IFS='|'; echo "${tests[*]}"))\$"
  # Root opens /dev/uhid and the hidraw node. sudo resets PATH, which must
  # find go. GOFLAGS reaches the `go build` of xkey inside the tests: its
  # stores need codec_json. The -tags of the command line win over GOFLAGS
  # for the tests themselves.
  as_root env "PATH=$PATH" GOFLAGS='-buildvcs=false -tags=codec_json' \
    go test -v -count=1 -tags=integration -timeout=10m \
    -run "$pattern" ./test/integration/fido2/ 2>&1 | tee "$log" || rc=$?
  check "$log" || rc=1
  rm -f "$log"
  return "$rc"
}

case ${1:-} in
  load) load ;;
  test) run_tests ;;
  check) check "${2:?usage: run-fido2-uhid.sh check <log>}" ;;
  *) echo "usage: run-fido2-uhid.sh load|test|check <log>" >&2; exit 2 ;;
esac
