#!/usr/bin/env bash
# run-fido2-uhid.sh: run the FIDO2 daemon tests on a virtual HID device (#98).
#
#   run-fido2-uhid.sh load         load uhid; fail when /dev/uhid is unusable
#   run-fido2-uhid.sh install      build and install the pinned libfido2
#   run-fido2-uhid.sh test         fetch the modules, run the three tests and
#                                  check their log
#   run-fido2-uhid.sh check <log>  fail unless the log shows each test passed
#
# `go test` exits 0 for a skipped test and for a -run pattern that matches
# none, so `test` also reads the log.
set -euo pipefail

tests=(TestFIDO2_RegisterAndSign TestFIDO2_MakeCredential TestFIDO2_GetAssertion)

# as_root COMMAND...: sudo gives the command none of the caller's environment
# (the sudo of the hosted runner ignores -E), so a caller passes each variable
# by name: as_root env NAME=value COMMAND.
as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi
}

apt_get() { as_root env DEBIAN_FRONTEND=noninteractive apt-get "$@" </dev/null; }

load() {
  # A static /dev/uhid can exist without the module, so always modprobe.
  # The cloud kernels ship uhid in linux-modules-extra.
  if ! as_root modprobe uhid; then
    echo "uhid is not in the installed modules; installing linux-modules-extra-$(uname -r)"
    apt_get update || true
    apt_get install -y --no-install-recommends "linux-modules-extra-$(uname -r)" || true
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

# show_token VERSION [COMMAND...]: print the path and the version of the
# fido2-token on this PATH, looked up through COMMAND, and fail when it is not
# VERSION.
show_token() {
  local want=$1 path got
  shift
  if ! path=$("$@" sh -c 'command -v fido2-token'); then
    echo "::error::fido2-token is not in PATH"
    return 1
  fi
  # The tool prints its version on standard error. Join the streams inside
  # COMMAND, so that a line sudo prints there is not taken for the version.
  # shellcheck disable=SC2016 # expanded by the inner sh
  got=$("$@" sh -c '"$1" -V 2>&1' sh "$path") || true
  echo "fido2-token ${got} at ${path}"
  if [ "$got" != "$want" ]; then
    echo "::error::${path} reports '${got}', not the pinned libfido2 ${want}"
    return 1
  fi
}

# The tests find the daemon by its device name in `fido2-token -L`, which
# needs the HID_NAME fallback of libfido2 (src/hid_linux.c, since 1.15.0): a
# uhid device has no USB parent to name it, so -L prints the HID_NAME of its
# uevent. An older one lists the device without that name, so the job builds
# the pinned release as build/docker/devcontainer/Dockerfile does.
install_libfido2() {
  local pins work name tgz
  pins=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/tool-pins.sh
  # shellcheck source=scripts/tool-pins.sh
  . "$pins"
  apt_get update
  apt_get install -y --no-install-recommends build-essential cmake \
    curl pkg-config libcbor-dev libpcsclite-dev libssl-dev libudev-dev zlib1g-dev
  work=$(mktemp -d)
  name="libfido2-${LIBFIDO2_VERSION}"
  tgz="$work/$name.tar.gz"
  curl -fsSL --retry 8 --retry-all-errors --retry-max-time 300 --connect-timeout 20 \
    -o "$tgz" "https://developers.yubico.com/libfido2/Releases/$name.tar.gz"
  echo "${LIBFIDO2_SHA256}  $tgz" | sha256sum -c -
  tar -xzf "$tgz" -C "$work"
  cmake -S "$work/$name" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
  make -C "$work/build" -j"$(nproc)"
  as_root make -C "$work/build" install
  as_root ldconfig
  rm -rf "${work:?}"
  # The tests run as root with this PATH (see run_tests).
  echo "as $(id -un):"
  show_token "$LIBFIDO2_VERSION" env
  echo "as root:"
  show_token "$LIBFIDO2_VERSION" as_root env "PATH=$PATH"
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

# download_modules COMMAND...: fetch the modules that the job compiles through
# COMMAND, which sets the environment of the tests, before any test runs. The
# tests build xkey, and a reset connection to the proxy in that build reads as
# a failed test. go list fetches what it needs to load the packages: those of
# the tests with their tag, and those of xkey with the tag in GOFLAGS, as the
# tests build it. A module that only another platform or another test suite
# uses is not fetched. A try continues from what the last one left in the
# module cache; the time limit is for both lists and ends a try whose
# connection hangs.
download_modules() {
  local try tries=4 lists
  lists='go list -deps -test -tags=integration ./test/integration/fido2/ >/dev/null &&
    go list -deps ./cmd/xkey >/dev/null'
  for ((try = 1; try <= tries; try++)); do
    if as_root "$@" timeout 180 sh -c "$lists"; then return 0; fi
    echo "the module download failed (try $try of $tries)"
    if [ "$try" -lt "$tries" ]; then sleep 10; fi
  done
  echo "::error::the Go modules could not be downloaded in $tries tries: no FIDO2 daemon test ran"
  return 1
}

run_tests() {
  local log rc=0 pattern goenv
  pattern="^($(IFS='|'; echo "${tests[*]}"))\$"
  # Root opens /dev/uhid and the hidraw node. sudo resets PATH, which must
  # find go. GOFLAGS reaches the `go build` of xkey inside the tests: its
  # stores need codec_json. The -tags of the command line win over GOFLAGS
  # for the tests themselves. setup-go sets GOTOOLCHAIN. HOME and the Go
  # caches are left out: go then uses root's own, and puts no file of root in
  # those of the user. GOPROXY too is a fixed value, not the caller's: the
  # hosted runner has no module cache of ours, and without a value go would
  # end in `direct`, which the workflow allows nowhere (ci.yml, v1.34.1). Only
  # the download gets the proxy. The tests, and the build of xkey they start,
  # get GOPROXY=off, which stands last and so wins: a module that the download
  # missed ends the job with the message of go that names it.
  goenv=(env "PATH=$PATH" ${GOTOOLCHAIN:+"GOTOOLCHAIN=$GOTOOLCHAIN"}
    GOPROXY=https://proxy.golang.org
    GOFLAGS='-buildvcs=false -tags=codec_json')
  download_modules "${goenv[@]}" || return 1
  log=$(mktemp)
  as_root "${goenv[@]}" GOPROXY=off go test -v -count=1 -tags=integration -timeout=10m \
    -run "$pattern" ./test/integration/fido2/ 2>&1 | tee "$log" || rc=$?
  check "$log" || rc=1
  rm -f "${log:?}"
  return "$rc"
}

case ${1:-} in
  load) load ;;
  install) install_libfido2 ;;
  test) run_tests ;;
  check) check "${2:?usage: run-fido2-uhid.sh check <log>}" ;;
  *) echo "usage: run-fido2-uhid.sh load|install|test|check <log>" >&2; exit 2 ;;
esac
