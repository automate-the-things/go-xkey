#!/usr/bin/env bash
#
# Tests scripts/assert-tests-in-ci.sh (go-xkey #36) on a throwaway module:
# it passes when every tested package is in the patterns, and fails
#   - when module-wide discovery (`go list ./...`) fails while the configured
#     patterns still list (a pipeline would have hidden that status), and
#   - when a package whose only test file is `//go:build race` lies outside
#     the patterns (discovery has to build as `go test -race` does).
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/assert-tests-in-ci.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n%s\n' "$1" "$2" >&2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# A module of its own, outside the repository's go.mod, go.work and vendor.
export GOWORK=off GOFLAGS='' GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1

# module DIR writes a module with a tested package a/ into DIR.
module() {
	mkdir -p "$1/a"
	printf 'module example.test/m\n\ngo 1.21\n' >"$1/go.mod"
	printf 'package a\n' >"$1/a/a.go"
	printf 'package a\n\nimport "testing"\n\nfunc TestA(t *testing.T) {}\n' >"$1/a/a_test.go"
}

# run NAME WANT DIR PKGS [EXEMPT] runs the script in DIR and checks that it
# exits 0 (WANT=pass) or not (WANT=fail).
run() {
	local name=$1 want=$2 dir=$3 pkgs=$4 exempt=${5-} out rc
	out=$(cd "$dir" && GO_BUILD_TAGS='' GO_TEST_PKGS="$pkgs" GO_TEST_EXEMPT_PKGS="$exempt" sh "$SCRIPT" 2>&1)
	rc=$?
	if { [ "$want" = pass ] && [ "$rc" -eq 0 ]; } || { [ "$want" = fail ] && [ "$rc" -ne 0 ]; }; then
		ok "$name"
	else
		no "$name (want $want, exit $rc)" "$out"
	fi
}

module "$WORK/clean"
run "every tested package in the patterns passes" pass "$WORK/clean" "./a/..."
run "a tested package outside the patterns fails" fail "$WORK/clean" "./b/..."

# A package that does not parse: `go list ./...` fails, `go list ./a/...`
# still lists.
module "$WORK/broken"
mkdir -p "$WORK/broken/b"
printf 'not go\n' >"$WORK/broken/b/b.go"
run "a failed module-wide go list fails, though the patterns list" fail "$WORK/broken" "./a/..."

# A package whose only test file builds under -race alone.
module "$WORK/race"
mkdir -p "$WORK/race/r"
printf 'package r\n' >"$WORK/race/r/r.go"
printf '//go:build race\n\npackage r\n\nimport "testing"\n\nfunc TestR(t *testing.T) {}\n' >"$WORK/race/r/r_test.go"
run "a race-only tested package outside the patterns fails" fail "$WORK/race" "./a/..."
run "a race-only tested package in the patterns passes" pass "$WORK/race" "./a/... ./r/..."
run "a race-only tested package in the exemptions passes" pass "$WORK/race" "./a/..." "./r"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
