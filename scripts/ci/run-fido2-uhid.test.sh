#!/usr/bin/env bash
#
# Self-test of scripts/ci/run-fido2-uhid.sh (#98) on log fixtures: `check`
# passes only a log that shows each of the three tests passed, and names the
# test that did not. It also proves `install` stops at a wrong hash and
# refuses a fido2-token of another version, with stubs in place of every tool
# that downloads, builds or installs. No uhid device, no network, no root.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/ci/run-fido2-uhid.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# fails NAME RC: the run exited non-zero.
fails() { if [ "$2" -ne 0 ]; then ok "$1 ($2)"; else no "$1" "non-zero" "$2"; fi; }
# has NAME WANT: the output of the last run holds WANT.
has() { case $OUT in *"$2"*) ok "$1" ;; *) no "$1" "$2" "$OUT" ;; esac; }
# hasnt NAME TEXT: the output of the last run does not hold TEXT.
hasnt() { case $OUT in *"$2"*) no "$1" "no '$2'" "$OUT" ;; *) ok "$1" ;; esac; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
LOG="$WORK/log"
R=TestFIDO2_RegisterAndSign
M=TestFIDO2_MakeCredential
G=TestFIDO2_GetAssertion

# result PASS|FAIL|SKIP NAME prints what `go test -v` prints for one test.
result() { printf '=== RUN   %s\n--- %s: %s (1.23s)\n' "$2" "$1" "$2"; }
# check runs the script's check on the log; OUT and RC hold its result.
check() { OUT=$("$SCRIPT" check "$LOG" 2>&1); RC=$?; }

section "all three passed"
{ result PASS "$R"; result PASS "$M"; result PASS "$G"; echo PASS; } >"$LOG"
check
eq "check passes" 0 "$RC"
for t in "$R" "$M" "$G"; do has "it names $t" "passed: $t"; done

section "one skipped"
{ result PASS "$R"; result SKIP "$M"; result PASS "$G"; echo PASS; } >"$LOG"
check
fails "check fails" "$RC"
has "it reports the skip" "::error::a FIDO2 daemon test was skipped"
has "it names the skipped test" "::error::$M did not pass"
hasnt "it does not blame a test that passed" "::error::$R"

section "a skipped subtest under three passes"
{
	result PASS "$R"
	printf '    --- SKIP: %s/pin (0.00s)\n' "$R"
	result PASS "$M"
	result PASS "$G"
	echo PASS
} >"$LOG"
check
fails "check fails" "$RC"
has "it names the skipped subtest" "--- SKIP: $R/pin"

section "one missing"
{ result PASS "$R"; result PASS "$M"; echo PASS; } >"$LOG"
check
fails "check fails" "$RC"
has "it names the missing test" "::error::$G did not pass"
hasnt "it reports no skip" "was skipped"$'\n'

section "a longer test name does not stand for a missing one"
{ result PASS "$R"; result PASS "$M"; result PASS "${G}Twice"; echo PASS; } >"$LOG"
check
fails "check fails" "$RC"
has "it names the missing test" "::error::$G did not pass"

section "one failed"
{ result FAIL "$R"; result PASS "$M"; result PASS "$G"; echo FAIL; } >"$LOG"
check
fails "check fails" "$RC"
has "it names the failed test" "::error::$R did not pass"

section "an empty log"
: >"$LOG"
check
fails "check fails" "$RC"
for t in "$R" "$M" "$G"; do has "it names $t" "::error::$t did not pass"; done

section "a log that is not there"
rm -f "$LOG"
check
fails "check fails" "$RC"
has "it names the log" "::error::no test log at $LOG"

# Stubs for install. Each records its name; sudo runs its command, so that
# the run is the same for root and for a user.
STUBS="$WORK/bin"
mkdir "$STUBS"
stub() { # NAME [BODY]
	printf '#!/bin/sh\necho %s >>"%s/calls"\n%s\n' "$1" "$WORK" "${2:-}" >"$STUBS/$1"
	chmod +x "$STUBS/$1"
}
for t in apt-get tar cmake make ldconfig; do stub "$t"; done
# shellcheck disable=SC2016 # expanded by the stub
stub sudo '[ "$1" != -E ] || shift
exec "$@"'
# shellcheck disable=SC2016 # expanded by the stub
stub curl 'while [ $# -gt 0 ]; do [ "$1" != -o ] || echo other >"$2"; shift; done'
# install runs the script's install on the stubs; OUT and RC hold its result.
install() {
	: >"$WORK/calls"
	OUT=$(TMPDIR="$WORK" PATH="$STUBS:$PATH" "$SCRIPT" install 2>&1)
	RC=$?
}
# called NAME: whether the last install ran the stub.
called() { if grep -qx "$1" "$WORK/calls"; then echo yes; else echo no; fi; }
VERSION=$(. "$ROOT/scripts/tool-pins.sh" && echo "$LIBFIDO2_VERSION")

section "install: a download with another hash"
stub fido2-token "echo $VERSION >&2"
install
fails "install fails" "$RC"
eq "curl ran" yes "$(called curl)"
eq "the archive is not unpacked" no "$(called tar)"
eq "nothing is built" no "$(called cmake)"

section "install: the version of fido2-token"
stub sha256sum
install
eq "the pinned version passes" 0 "$RC"
has "it prints the version and the path" "fido2-token $VERSION at $STUBS/fido2-token"
has "it looks as root too" "as root:"
stub fido2-token 'echo 0.0.1 >&2'
install
fails "another version fails" "$RC"
has "it names both versions" "reports '0.0.1', not the pinned libfido2 $VERSION"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
