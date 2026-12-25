#!/usr/bin/env bash
#
# Self-test of scripts/ci-test-shard.sh (#119) on a throwaway module: for
# several shard counts, more shards than packages included, every package is
# in exactly one shard, a package without tests and one whose only test is
# `//go:build race` too. It also proves the split is by weight, that a scoped
# selection is split alone, and that shard 1 runs assert-tests-in-ci. No
# network.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/ci-test-shard.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# fails NAME RC: the run exited non-zero.
fails() { if [ "$2" -ne 0 ]; then ok "$1 ($2)"; else no "$1" "non-zero" "$2"; fi; }
section() { printf '\n%s\n' "$1"; }

# `make lint-gates` exports its own flags and overrides; the script's makes
# start without them.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEOVERRIDES MAKELEVEL GO_TEST_PKGS GO_BUILD_TAGS
# A module of its own, outside the repository's go.mod, go.work and vendor.
export GOWORK=off GOFLAGS='' GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
MOD="$WORK/m"

# pkg NAME [BYTES [CONSTRAINT]] writes a package, with a test file padded by
# BYTES when given, behind a build constraint when given.
pkg() {
	mkdir -p "$MOD/$1"
	printf 'package %s\n' "$1" >"$MOD/$1/$1.go"
	[ -n "${2:-}" ] || return 0
	{
		[ -z "${3:-}" ] || printf '//go:build %s\n\n' "$3"
		printf 'package %s\n\nimport "testing"\n\nfunc Test(t *testing.T) {}\n\n// ' "$1"
		printf '%*s\n' "$2" '' | tr ' ' x
	} >"$MOD/$1/$1_test.go"
}

mkdir -p "$MOD"
printf 'module example.test/m\n\ngo 1.21\n' >"$MOD/go.mod"
pkg a 300
pkg b 200
pkg c 100
pkg notest
pkg racy 5000 race
ALL='a b c notest racy'

# The three targets the script calls.
cat >"$MOD/Makefile" <<'EOF'
print-test-pkgs:
	@echo ./...
print-test-tags:
	@echo codec_json
assert-tests-in-ci:
	@echo "GO_TEST_PKGS=[$$GO_TEST_PKGS]" >>asserted
	@echo assert-tests-in-ci ran
	@test ! -e untested
EOF

# shard I N prints the shard's package names, without the module path.
shard() { (cd "$MOD" && "$SCRIPT" "$1" "$2" 2>"$WORK/stderr") | sed 's|example.test/m/||g'; }
# exact NAME N WANT: every shard of N exits 0, and together they hold each
# package of WANT once.
exact() {
	local i out rc bad='' got=''
	for i in $(seq 1 "$2"); do
		out=$(shard "$i" "$2")
		rc=$?
		[ "$rc" -eq 0 ] || bad="$bad shard $i exited $rc: $(cat "$WORK/stderr")"
		got="$got $out"
	done
	eq "$1: every shard exits 0" "" "$bad"
	# shellcheck disable=SC2086 # a list of names
	eq "$1: each package in exactly one shard" "$3" "$(printf '%s\n' $got | sort | xargs)"
}

section "every package is in exactly one shard"
for n in 1 2 3 4 5; do exact "$n shard(s)" "$n" "$ALL"; done
exact "more shards than packages" 9 "$ALL"
eq "a shard beyond the packages prints nothing" "" "$(shard 9 9)"

section "the split"
# Without -race in go list, racy weighs nothing and shares its shard.
eq "the race-only test weighs: its package fills shard 1 of 2" "racy" "$(shard 1 2)"
eq "the other packages, heaviest first, fill shard 2" "a b c notest" "$(shard 2 2)"
eq "a second run gives the same split" "$(shard 1 3)/$(shard 2 3)/$(shard 3 3)" "$(shard 1 3)/$(shard 2 3)/$(shard 3 3)"

section "a scoped selection"
export GO_TEST_PKGS='./b ./notest'
exact "GO_TEST_PKGS of two packages" 4 "b notest"
rm -f "$MOD/asserted"
shard 1 4 >/dev/null
eq "assert-tests-in-ci checks the Makefile's list, not the selection" "GO_TEST_PKGS=[]" "$(cat "$MOD/asserted" 2>&1)"
unset GO_TEST_PKGS

section "assert-tests-in-ci"
rm -f "$MOD/asserted"
shard 2 2 >/dev/null
eq "shard 2 does not run it" "no" "$([ -e "$MOD/asserted" ] && echo yes || echo no)"
: >"$MOD/untested"
shard 1 2 >/dev/null
fails "shard 1 fails when it fails" $?
rm -f "$MOD/untested"

section "a failed package list"
cp "$MOD/Makefile" "$WORK/Makefile"
printf 'print-test-pkgs:\n\t@exit 1\nprint-test-tags:\n\t@echo\nassert-tests-in-ci:\n\t@true\n' >"$MOD/Makefile"
shard 2 2 >/dev/null
fails "a shard fails when print-test-pkgs fails" $?
cp "$WORK/Makefile" "$MOD/Makefile"

section "arguments"
for args in "0 4" "5 4" "x 4" "1 0" "1 x" "1"; do
	# shellcheck disable=SC2086 # two arguments
	(cd "$MOD" && "$SCRIPT" $args >/dev/null 2>&1)
	eq "'$args' is refused" 2 $?
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
